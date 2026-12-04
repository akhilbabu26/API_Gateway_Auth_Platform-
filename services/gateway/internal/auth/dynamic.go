package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"platform/jwt"
	"strings"
	"time"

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

func writeForbidden(w http.ResponseWriter, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(w).Encode(errorResponse{
		Error:   "Forbidden",
		Message: message,
	})
}

// AuthenticateDynamicRoute enforces per-route authentication ("none", "jwt", "api_key", "jwt_or_api_key")
// and binds the authenticated identity to the request context. It rejects cross-tenant JWTs with 403.
func AuthenticateDynamicRoute(
	w http.ResponseWriter,
	r *http.Request,
	authMode string,
	expectedTenantID uuid.UUID,
	tm *jwt.TokenManager,
	expectedIssuer string,
	apiKeys []APIKeyRecord,
) (*http.Request, bool) {
	mode := strings.ToLower(strings.TrimSpace(authMode))
	if mode == "" {
		mode = "jwt"
	}

	switch mode {
	case "none":
		return r, true

	case "jwt":
		claims, status, msg := validateBearerJWT(r, tm, expectedIssuer, expectedTenantID)
		if status != 0 {
			if status == http.StatusForbidden {
				writeForbidden(w, msg)
			} else {
				writeUnauthorized(w, msg)
			}
			return r, false
		}
		return r.WithContext(ContextWithClaims(r.Context(), claims)), true

	case "api_key":
		principal, msg := validateAPIKey(r, expectedTenantID, apiKeys)
		if principal == nil {
			writeUnauthorized(w, msg)
			return r, false
		}
		return r.WithContext(ContextWithAPIKey(r.Context(), principal)), true

	case "jwt_or_api_key":
		if hasBearerHeader(r) {
			claims, status, msg := validateBearerJWT(r, tm, expectedIssuer, expectedTenantID)
			if status == 0 {
				return r.WithContext(ContextWithClaims(r.Context(), claims)), true
			}
			if status == http.StatusForbidden {
				writeForbidden(w, msg)
				return r, false
			}
			// If Bearer was explicitly provided and invalid, do not silently fall back unless API key is also provided.
			if !hasAPIKeyHeader(r) {
				writeUnauthorized(w, msg)
				return r, false
			}
		}
		if hasAPIKeyHeader(r) {
			principal, msg := validateAPIKey(r, expectedTenantID, apiKeys)
			if principal != nil {
				return r.WithContext(ContextWithAPIKey(r.Context(), principal)), true
			}
			writeUnauthorized(w, msg)
			return r, false
		}
		writeUnauthorized(w, "missing authentication credentials (Bearer JWT or API key required)")
		return r, false

	default:
		writeUnauthorized(w, "unsupported route authentication mode")
		return r, false
	}
}

func hasBearerHeader(r *http.Request) bool {
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	parts := strings.SplitN(authHeader, " ", 2)
	return len(parts) == 2 && strings.EqualFold(parts[0], "Bearer")
}

func hasAPIKeyHeader(r *http.Request) bool {
	if strings.TrimSpace(r.Header.Get("X-API-Key")) != "" {
		return true
	}
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	parts := strings.SplitN(authHeader, " ", 2)
	return len(parts) == 2 && strings.EqualFold(parts[0], "ApiKey")
}

func extractRawAPIKey(r *http.Request) string {
	if key := strings.TrimSpace(r.Header.Get("X-API-Key")); key != "" {
		return key
	}
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	parts := strings.SplitN(authHeader, " ", 2)
	if len(parts) == 2 && strings.EqualFold(parts[0], "ApiKey") {
		return strings.TrimSpace(parts[1])
	}
	return ""
}

func validateBearerJWT(r *http.Request, tm *jwt.TokenManager, expectedIssuer string, expectedTenantID uuid.UUID) (*jwt.Claims, int, string) {
	if tm == nil {
		return nil, http.StatusUnauthorized, "jwt authenticator not configured"
	}
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	if authHeader == "" {
		return nil, http.StatusUnauthorized, "missing authorization header"
	}
	parts := strings.SplitN(authHeader, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return nil, http.StatusUnauthorized, "invalid authorization header format: must be 'Bearer <token>'"
	}
	tokenStr := strings.TrimSpace(parts[1])
	if tokenStr == "" {
		return nil, http.StatusUnauthorized, "token is empty"
	}

	claims, err := tm.ValidateAccessToken(tokenStr)
	if err != nil {
		if errors.Is(err, jwt.ErrExpiredToken) {
			return nil, http.StatusUnauthorized, "access token has expired"
		}
		return nil, http.StatusUnauthorized, "invalid or tampered access token"
	}

	if expectedIssuer != "" && claims.Issuer != expectedIssuer {
		return nil, http.StatusUnauthorized, "invalid token issuer"
	}
	if claims.UserID == uuid.Nil || claims.TenantID == uuid.Nil {
		return nil, http.StatusUnauthorized, "invalid token: missing user or tenant id"
	}
	if expectedTenantID != uuid.Nil && claims.TenantID != expectedTenantID {
		return nil, http.StatusForbidden, "token tenant does not match route tenant"
	}
	return claims, 0, ""
}

func validateAPIKey(r *http.Request, expectedTenantID uuid.UUID, apiKeys []APIKeyRecord) (*APIKeyPrincipal, string) {
	rawKey := extractRawAPIKey(r)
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
