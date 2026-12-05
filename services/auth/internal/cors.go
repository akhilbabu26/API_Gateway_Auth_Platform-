package internal

import "github.com/gofiber/fiber/v2"

// CORS returns a Fiber middleware enforcing strict Cross-Origin Resource Sharing rules.
func CORS(allowedOrigins []string) fiber.Handler {
	allowedMap := make(map[string]bool)
	allowAny := false

	for _, o := range allowedOrigins {
		if o == "*" {
			allowAny = true
		} else {
			allowedMap[o] = true
		}
	}

	return func(c *fiber.Ctx) error {
		origin := c.Get("Origin")
		isAllowed := false

		if allowAny {
			isAllowed = true
		} else if origin != "" && allowedMap[origin] {
			isAllowed = true
		}

		if isAllowed {
			if origin != "" {
				c.Set("Access-Control-Allow-Origin", origin)
			} else if allowAny {
				c.Set("Access-Control-Allow-Origin", "*")
			}
			c.Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
			c.Set("Access-Control-Allow-Headers", "Accept, Authorization, Content-Type, X-CSRF-Token, X-Tenant-ID")
			c.Set("Access-Control-Allow-Credentials", "true")
			c.Set("Access-Control-Max-Age", "86400")
		}

		if c.Method() == fiber.MethodOptions {
			if !isAllowed && origin != "" {
				return c.SendStatus(fiber.StatusForbidden)
			}
			return c.SendStatus(fiber.StatusNoContent)
		}

		return c.Next()
	}
}
