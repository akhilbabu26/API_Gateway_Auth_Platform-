package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"platform/jwt"
	"strings"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

var apiKeyContextKey = &contextKey{name: "gateway_api_key_principal"}

// APIKeyPrincipal represents an authenticated API key attached to the request context.
type APIKeyPrincipal struct {
	APIKeyID uuid.UUID
	TenantID uuid.UUID
	Name     string
}

// APIKeyRecord represents a stored API key credential from a tenant snapshot.
type APIKeyRecord struct {
	APIKeyID  uuid.UUID
	TenantID  uuid.UUID
	Name      string
	KeyHash   string
	Status    string
	ExpiresAt *time.Time
}

// ContextWithAPIKey returns a new context containing the authenticated API key principal.
func ContextWithAPIKey(ctx context.Context, principal *APIKeyPrincipal) context.Context {
	return context.WithValue(ctx, apiKeyContextKey, principal)
}

// APIKeyFromContext retrieves the authenticated API key principal from the request context.
func APIKeyFromContext(ctx context.Context) (*APIKeyPrincipal, bool) {
	if ctx == nil {
		return nil, false
	}
	p, ok := ctx.Value(apiKeyContextKey).(*APIKeyPrincipal)
	return p, ok && p != nil
}

func writeForbidden(c *fiber.Ctx, message string) error {
	return c.Status(fiber.StatusForbidden).JSON(errorResponse{
		Error:   "Forbidden",
		Message: message,
	})
}

// CheckAllowedRoles enforces per-route role-based access when allowedRoles is non-empty.
// If allowedRoles is empty, any authenticated (or public) request is permitted.
func CheckAllowedRoles(c *fiber.Ctx, allowedRoles []string) (bool, error) {
	if len(allowedRoles) == 0 {
		return true, nil
	}
	claims, ok := ClaimsFromContext(c.UserContext())
	if !ok || claims == nil {
		return false, writeForbidden(c, "insufficient role permissions")
	}
	allowed := make(map[string]struct{}, len(allowedRoles))
	for _, r := range allowedRoles {
		if normalized := strings.ToLower(strings.TrimSpace(r)); normalized != "" {
			allowed[normalized] = struct{}{}
		}
	}
	for _, role := range claims.Roles {
		if _, exists := allowed[strings.ToLower(strings.TrimSpace(role))]; exists {
			return true, nil
		}
	}
	return false, writeForbidden(c, "insufficient role permissions")
}

// AuthenticateDynamicRoute enforces per-route authentication ("none", "jwt", "api_key", "jwt_or_api_key")
// and binds the authenticated identity to c.UserContext(). It rejects cross-tenant JWTs with 403.
func AuthenticateDynamicRoute(
	c *fiber.Ctx,
	authMode string,
	expectedTenantID uuid.UUID,
	tm *jwt.TokenManager,
	expectedIssuer string,
	apiKeys []APIKeyRecord,
) (bool, error) {
	mode := strings.ToLower(strings.TrimSpace(authMode))
	if mode == "" {
		mode = "jwt"
	}

	switch mode {
	case "none", "public":
		return true, nil

	case "jwt":
		claims, status, msg := validateBearerJWT(c, tm, expectedIssuer, expectedTenantID)
		if status != 0 {
			if status == fiber.StatusForbidden {
				return false, writeForbidden(c, msg)
			}
			return false, writeUnauthorized(c, msg)
		}
		c.SetUserContext(ContextWithClaims(c.UserContext(), claims))
		return true, nil

	case "api_key":
		principal, msg := validateAPIKey(c, expectedTenantID, apiKeys)
		if principal == nil {
			return false, writeUnauthorized(c, msg)
		}
		c.SetUserContext(ContextWithAPIKey(c.UserContext(), principal))
		return true, nil

	case "jwt_or_api_key":
		if hasBearerHeader(c) {
			claims, status, msg := validateBearerJWT(c, tm, expectedIssuer, expectedTenantID)
			if status == 0 {
				c.SetUserContext(ContextWithClaims(c.UserContext(), claims))
				return true, nil
			}
			if status == fiber.StatusForbidden {
				return false, writeForbidden(c, msg)
			}
			// If Bearer was explicitly provided and invalid, do not silently fall back unless API key is also provided.
			if !hasAPIKeyHeader(c) {
				return false, writeUnauthorized(c, msg)
			}
		}
		if hasAPIKeyHeader(c) {
			principal, msg := validateAPIKey(c, expectedTenantID, apiKeys)
			if principal != nil {
				c.SetUserContext(ContextWithAPIKey(c.UserContext(), principal))
				return true, nil
			}
			return false, writeUnauthorized(c, msg)
		}
		return false, writeUnauthorized(c, "missing authentication credentials (Bearer JWT or API key required)")

	default:
		return false, writeUnauthorized(c, "unsupported route authentication mode")
	}
}

func hasBearerHeader(c *fiber.Ctx) bool {
	authHeader := strings.TrimSpace(c.Get("Authorization"))
	parts := strings.SplitN(authHeader, " ", 2)
	return len(parts) == 2 && strings.EqualFold(parts[0], "Bearer")
}

func hasAPIKeyHeader(c *fiber.Ctx) bool {
	if strings.TrimSpace(c.Get("X-API-Key")) != "" {
		return true
	}
	authHeader := strings.TrimSpace(c.Get("Authorization"))
	parts := strings.SplitN(authHeader, " ", 2)
	return len(parts) == 2 && strings.EqualFold(parts[0], "ApiKey")
}

func extractRawAPIKey(c *fiber.Ctx) string {
	if key := strings.TrimSpace(c.Get("X-API-Key")); key != "" {
		return key
	}
	authHeader := strings.TrimSpace(c.Get("Authorization"))
	parts := strings.SplitN(authHeader, " ", 2)
	if len(parts) == 2 && strings.EqualFold(parts[0], "ApiKey") {
		return strings.TrimSpace(parts[1])
	}
	return ""
}

func validateBearerJWT(c *fiber.Ctx, tm *jwt.TokenManager, expectedIssuer string, expectedTenantID uuid.UUID) (*jwt.Claims, int, string) {
	if tm == nil {
		return nil, fiber.StatusUnauthorized, "jwt authenticator not configured"
	}
	authHeader := strings.TrimSpace(c.Get("Authorization"))
	if authHeader == "" {
		return nil, fiber.StatusUnauthorized, "missing authorization header"
	}
	parts := strings.SplitN(authHeader, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return nil, fiber.StatusUnauthorized, "invalid authorization header format: must be 'Bearer <token>'"
	}
	tokenStr := strings.TrimSpace(parts[1])
	if tokenStr == "" {
		return nil, fiber.StatusUnauthorized, "token is empty"
	}

	claims, err := tm.ValidateAccessToken(tokenStr)
	if err != nil {
		if errors.Is(err, jwt.ErrExpiredToken) {
			return nil, fiber.StatusUnauthorized, "access token has expired"
		}
		return nil, fiber.StatusUnauthorized, "invalid or tampered access token"
	}

	if expectedIssuer != "" && claims.Issuer != expectedIssuer {
		return nil, fiber.StatusUnauthorized, "invalid token issuer"
	}
	if claims.UserID == uuid.Nil || claims.TenantID == uuid.Nil {
		return nil, fiber.StatusUnauthorized, "invalid token: missing user or tenant id"
	}
	if expectedTenantID != uuid.Nil && claims.TenantID != expectedTenantID {
		return nil, fiber.StatusForbidden, "token tenant does not match route tenant"
	}
	return claims, 0, ""
}

func validateAPIKey(c *fiber.Ctx, expectedTenantID uuid.UUID, apiKeys []APIKeyRecord) (*APIKeyPrincipal, string) {
	rawKey := extractRawAPIKey(c)
	if rawKey == "" {
		return nil, "missing api key"
	}

	sum := sha256.Sum256([]byte(rawKey))
	candidateHash := []byte(hex.EncodeToString(sum[:]))
	now := time.Now().UTC()

	for _, k := range apiKeys {
		if expectedTenantID != uuid.Nil && k.TenantID != expectedTenantID {
			continue
		}
		if !strings.EqualFold(k.Status, "ACTIVE") {
			continue
		}
		if k.ExpiresAt != nil && !k.ExpiresAt.After(now) {
			continue
		}
		storedHash := []byte(strings.ToLower(strings.TrimSpace(k.KeyHash)))
		if len(storedHash) == 0 || len(storedHash) != len(candidateHash) {
			continue
		}
		if subtle.ConstantTimeCompare(candidateHash, storedHash) == 1 {
			return &APIKeyPrincipal{
				APIKeyID: k.APIKeyID,
				TenantID: k.TenantID,
				Name:     k.Name,
			}, ""
		}
	}

	return nil, "invalid, expired, or revoked api key"
}
