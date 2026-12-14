package auth

import (
	"context"
	"errors"
	"platform/jwt"
	"strings"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

type contextKey struct {
	name string
}

var claimsContextKey = &contextKey{name: "gateway_jwt_claims"}

// ContextWithClaims returns a new context containing the validated JWT claims.
func ContextWithClaims(ctx context.Context, claims *jwt.Claims) context.Context {
	return context.WithValue(ctx, claimsContextKey, claims)
}

// ClaimsFromContext retrieves the validated JWT claims from the request context.
func ClaimsFromContext(ctx context.Context) (*jwt.Claims, bool) {
	if ctx == nil {
		return nil, false
	}
	claims, ok := ctx.Value(claimsContextKey).(*jwt.Claims)
	return claims, ok && claims != nil
}

type errorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

func writeErrorJSON(c *fiber.Ctx, status int, errTitle, message string) error {
	return c.Status(status).JSON(errorResponse{
		Error:   errTitle,
		Message: message,
	})
}

func writeUnauthorized(c *fiber.Ctx, message string) error {
	return writeErrorJSON(c, fiber.StatusUnauthorized, "Unauthorized", message)
}

func extractValidatedClaims(c *fiber.Ctx, tm *jwt.TokenManager, expectedIssuer string) (*jwt.Claims, error) {
	authHeader := strings.TrimSpace(c.Get("Authorization"))
	if authHeader == "" {
		return nil, writeUnauthorized(c, "missing authorization header")
	}

	parts := strings.SplitN(authHeader, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return nil, writeUnauthorized(c, "invalid authorization header format: must be 'Bearer <token>'")
	}

	tokenStr := strings.TrimSpace(parts[1])
	if tokenStr == "" {
		return nil, writeUnauthorized(c, "token is empty")
	}

	claims, err := tm.ValidateAccessToken(tokenStr)
	if err != nil {
		if errors.Is(err, jwt.ErrExpiredToken) {
			return nil, writeUnauthorized(c, "access token has expired")
		}
		return nil, writeUnauthorized(c, "invalid or tampered access token")
	}

	// Validate expected issuer defensively
	if expectedIssuer != "" && claims.Issuer != expectedIssuer {
		return nil, writeUnauthorized(c, "invalid token issuer")
	}

	// Validate essential identity claim
	if claims.UserID == uuid.Nil {
		return nil, writeUnauthorized(c, "invalid token: missing or zero user id")
	}

	return claims, nil
}

// JWTAuth returns a Fiber middleware that extracts and validates a Bearer access token
// using the provided platform/jwt.TokenManager and verifies the expected issuer and required claims.
func JWTAuth(tm *jwt.TokenManager, expectedIssuer string) fiber.Handler {
	return func(c *fiber.Ctx) error {
		claims, err := extractValidatedClaims(c, tm, expectedIssuer)
		if claims == nil {
			return err
		}

		if claims.TenantID == uuid.Nil {
			return writeUnauthorized(c, "invalid token: missing or zero tenant id")
		}

		// Attach validated claims to request context
		c.SetUserContext(ContextWithClaims(c.UserContext(), claims))
		return c.Next()
	}
}

// SuperAdminJWTAuth enforces Bearer JWT authentication and requires the global "admin" role
// for platform-wide /v1/admin/* endpoints. User-level tokens without TenantID are accepted.
func SuperAdminJWTAuth(tm *jwt.TokenManager, expectedIssuer string) fiber.Handler {
	return func(c *fiber.Ctx) error {
		claims, err := extractValidatedClaims(c, tm, expectedIssuer)
		if claims == nil {
			return err
		}

		isAdmin := false
		for _, role := range claims.Roles {
			if strings.EqualFold(strings.TrimSpace(role), "admin") {
				isAdmin = true
				break
			}
		}
		if !isAdmin {
			return writeForbidden(c, "platform super admin privileges required")
		}

		return c.Next()
	}
}
