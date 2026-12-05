package middleware

import (
	"errors"
	"slices"
	"strings"

	"github.com/gofiber/fiber/v2"
	"github.com/golang-jwt/jwt/v5"
)

type serviceClaims struct {
	AuthorizedServices []string `json:"authorized_services,omitempty"`
	jwt.RegisteredClaims
}

// InternalServiceAuth verifies X-Service-Auth HS256 JWTs for Gateway-to-Control calls.
func InternalServiceAuth(secret string) fiber.Handler {
	key := []byte(secret)
	return func(c *fiber.Ctx) error {
		authHeader := strings.TrimSpace(c.Get("Authorization"))
		if authHeader == "" {
			authHeader = strings.TrimSpace(c.Get("X-Service-Auth"))
		}
		if !strings.HasPrefix(authHeader, "Bearer ") {
			return writeJSONError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing X-Service-Auth bearer token")
		}
		tokenStr := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
		tok, err := jwt.ParseWithClaims(tokenStr, &serviceClaims{}, func(t *jwt.Token) (any, error) {
			if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
				return nil, errors.New("unexpected signing method")
			}
			return key, nil
		})
		if err != nil {
			return writeJSONError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "invalid service token")
		}
		claims, ok := tok.Claims.(*serviceClaims)
		if !ok || !tok.Valid || claims.Subject == "" {
			return writeJSONError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "invalid service claims")
		}
		if len(claims.AuthorizedServices) > 0 && !slices.Contains(claims.AuthorizedServices, "control") && !slices.Contains(claims.AuthorizedServices, "*") {
			return writeJSONError(c, fiber.StatusForbidden, "FORBIDDEN", "service not authorized for control snapshots")
		}
		return c.Next()
	}
}
