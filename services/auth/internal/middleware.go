package internal

import (
	"context"
	"errors"
	"strings"

	"platform/jwt"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

const (
	authUserLocalKey   = "auth_user"
	authClaimsLocalKey = "auth_user_claims"
)

type authUserStdCtxKey struct{}

// AuthenticatedUser holds user identity extracted from a validated user-level JWT.
type AuthenticatedUser struct {
	UserID uuid.UUID `json:"user_id"`
	Email  string    `json:"email"`
	Roles  []string  `json:"roles"`
}

// RequireAuth validates a Bearer JWT access token without requiring Tenant ID or Project ID.
// It extracts User ID (sub), email, and roles and stores them in Fiber locals and UserContext.
func RequireAuth(manager interface {
	ValidateAccessToken(string) (*jwt.Claims, error)
}, expectedIssuer string) fiber.Handler {
	return func(c *fiber.Ctx) error {
		parts := strings.Fields(strings.TrimSpace(c.Get("Authorization")))
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			return writeError(c, fiber.StatusUnauthorized, "bearer token required")
		}

		claims, err := manager.ValidateAccessToken(parts[1])
		if err != nil {
			if errors.Is(err, jwt.ErrExpiredToken) {
				return writeError(c, fiber.StatusUnauthorized, "access token has expired")
			}
			return writeError(c, fiber.StatusUnauthorized, "invalid access token")
		}

		if expectedIssuer != "" && claims.Issuer != expectedIssuer {
			return writeError(c, fiber.StatusUnauthorized, "invalid token issuer")
		}

		if claims.UserID == uuid.Nil {
			return writeError(c, fiber.StatusUnauthorized, "invalid access token: missing subject")
		}

		roles := make([]string, len(claims.Roles))
		copy(roles, claims.Roles)
		if len(roles) == 0 {
			roles = []string{"user"}
		}

		authUser := &AuthenticatedUser{
			UserID: claims.UserID,
			Email:  claims.Email,
			Roles:  roles,
		}

		c.Locals(authUserLocalKey, authUser)
		c.Locals(authClaimsLocalKey, claims)
		c.SetUserContext(context.WithValue(c.UserContext(), authUserStdCtxKey{}, authUser))
		return c.Next()
	}
}

// AuthUserFromContext retrieves the authenticated user from Fiber locals.
func AuthUserFromContext(c *fiber.Ctx) (*AuthenticatedUser, bool) {
	u, ok := c.Locals(authUserLocalKey).(*AuthenticatedUser)
	return u, ok && u != nil && u.UserID != uuid.Nil
}

// AuthUserFromStdContext retrieves the authenticated user from a standard context.Context.
func AuthUserFromStdContext(ctx context.Context) (*AuthenticatedUser, bool) {
	if ctx == nil {
		return nil, false
	}
	u, ok := ctx.Value(authUserStdCtxKey{}).(*AuthenticatedUser)
	return u, ok && u != nil && u.UserID != uuid.Nil
}

// AuthClaimsFromContext retrieves the validated JWT claims stored by RequireAuth.
func AuthClaimsFromContext(c *fiber.Ctx) (*jwt.Claims, bool) {
	claims, ok := c.Locals(authClaimsLocalKey).(*jwt.Claims)
	return claims, ok && claims != nil
}
