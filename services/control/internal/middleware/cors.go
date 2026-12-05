package middleware

import (
	"errors"
	"strings"

	"github.com/gofiber/fiber/v2"
)

// NewCORS builds a Fiber CORS middleware using explicit allowed origins.
// In production, empty origins or wildcard "*" are rejected.
// Preflight OPTIONS requests are handled before authentication.
func NewCORS(allowedOrigins []string, appEnv string) (fiber.Handler, error) {
	isProd := strings.EqualFold(strings.TrimSpace(appEnv), "production")
	exact := make(map[string]struct{}, len(allowedOrigins))
	allowWildcard := false

	for _, raw := range allowedOrigins {
		o := strings.TrimRight(strings.TrimSpace(raw), "/")
		if o == "" {
			continue
		}
		if o == "*" {
			if isProd {
				return nil, errors.New("cors: wildcard '*' origin is forbidden in production")
			}
			allowWildcard = true
			continue
		}
		exact[o] = struct{}{}
	}

	if isProd && len(exact) == 0 {
		return nil, errors.New("cors: explicit CORS_ALLOWED_ORIGINS are required in production")
	}

	return func(c *fiber.Ctx) error {
		origin := strings.TrimRight(strings.TrimSpace(c.Get("Origin")), "/")
		allowed := false
		if origin != "" {
			if _, ok := exact[origin]; ok {
				allowed = true
			} else if allowWildcard && !isProd {
				allowed = true
			}
		}

		if allowed {
			c.Set("Access-Control-Allow-Origin", origin)
			c.Set("Vary", "Origin")
			c.Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
			c.Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
			c.Set("Access-Control-Max-Age", "86400")
		}

		if c.Method() == fiber.MethodOptions {
			if origin != "" && !allowed {
				return c.SendStatus(fiber.StatusForbidden)
			}
			return c.SendStatus(fiber.StatusNoContent)
		}

		return c.Next()
	}, nil
}
