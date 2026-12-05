package middleware

import (
	"errors"
	"slices"
	"strings"

	"platform/jwt"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

const (
	tenantIDLocalKey = "control_tenant_id"
	userIDLocalKey   = "control_user_id"
)

// AdminAuth validates Bearer JWTs and enforces tenant-admin role membership.
// Tenant identity is taken strictly from verified JWT claims, never from headers or bodies.
func AdminAuth(tm *jwt.TokenManager, expectedIssuer string) fiber.Handler {
	return func(c *fiber.Ctx) error {
		parts := strings.Fields(strings.TrimSpace(c.Get("Authorization")))
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			return writeJSONError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing or malformed bearer token")
		}

		claims, err := tm.ValidateAccessToken(parts[1])
		if err != nil {
			if errors.Is(err, jwt.ErrExpiredToken) {
				return writeJSONError(c, fiber.StatusUnauthorized, "TOKEN_EXPIRED", "access token has expired")
			}
			return writeJSONError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "invalid access token")
		}

		if expectedIssuer != "" && claims.Issuer != expectedIssuer {
			return writeJSONError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "invalid token issuer")
		}
		if claims.TenantID == uuid.Nil || claims.UserID == uuid.Nil {
			return writeJSONError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing tenant or user identity in token")
		}
		if !slices.Contains(claims.Roles, "admin") {
			return writeJSONError(c, fiber.StatusForbidden, "FORBIDDEN", "tenant administrator role required")
		}

		c.Locals(tenantIDLocalKey, claims.TenantID)
		c.Locals(userIDLocalKey, claims.UserID)
		return c.Next()
	}
}

// TenantIDFromContext returns the verified tenant UUID from Fiber locals.
func TenantIDFromContext(c *fiber.Ctx) (uuid.UUID, bool) {
	id, ok := c.Locals(tenantIDLocalKey).(uuid.UUID)
	return id, ok && id != uuid.Nil
}

// UserIDFromContext returns the verified admin user UUID from Fiber locals.
func UserIDFromContext(c *fiber.Ctx) (uuid.UUID, bool) {
	id, ok := c.Locals(userIDLocalKey).(uuid.UUID)
	return id, ok && id != uuid.Nil
}

func writeJSONError(c *fiber.Ctx, status int, code, message string) error {
	return c.Status(status).JSON(fiber.Map{
		"error":   code,
		"message": message,
	})
}
