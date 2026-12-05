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

func writeUnauthorized(c *fiber.Ctx, message string) error {
	return c.Status(fiber.StatusUnauthorized).JSON(errorResponse{
		Error:   "Unauthorized",
		Message: message,
	})
}

// JWTAuth returns a Fiber middleware that extracts and validates a Bearer access token
// using the provided platform/jwt.TokenManager and verifies the expected issuer and required claims.
func JWTAuth(tm *jwt.TokenManager, expectedIssuer string) fiber.Handler {
	return func(c *fiber.Ctx) error {
		authHeader := strings.TrimSpace(c.Get("Authorization"))
		if authHeader == "" {
			return writeUnauthorized(c, "missing authorization header")
		}

		parts := strings.SplitN(authHeader, " ", 2)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			return writeUnauthorized(c, "invalid authorization header format: must be 'Bearer <token>'")
		}

		tokenStr := strings.TrimSpace(parts[1])
		if tokenStr == "" {
			return writeUnauthorized(c, "token is empty")
		}

		claims, err := tm.ValidateAccessToken(tokenStr)
		if err != nil {
			if errors.Is(err, jwt.ErrExpiredToken) {
				return writeUnauthorized(c, "access token has expired")
			}
			return writeUnauthorized(c, "invalid or tampered access token")
		}

		// Validate expected issuer defensively
		if expectedIssuer != "" && claims.Issuer != expectedIssuer {
			return writeUnauthorized(c, "invalid token issuer")
		}

		// Validate essential identity claims
		if claims.UserID == uuid.Nil {
			return writeUnauthorized(c, "invalid token: missing or zero user id")
		}
		if claims.TenantID == uuid.Nil {
			return writeUnauthorized(c, "invalid token: missing or zero tenant id")
		}

		// Attach validated claims to request context
		c.SetUserContext(ContextWithClaims(c.UserContext(), claims))
		return c.Next()
	}
}
