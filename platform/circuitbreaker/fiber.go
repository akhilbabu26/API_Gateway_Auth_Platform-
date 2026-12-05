package circuitbreaker

import "github.com/gofiber/fiber/v2"

// NewFiberMiddleware returns an optional Fiber middleware for route-level circuit breaking.
// If the circuit is open, it halts the request chain immediately and responds with HTTP 503.
// If admitted, it stores the Permit in c.UserContext() so downstream calls can reuse it.
func NewFiberMiddleware(breaker *Breaker) fiber.Handler {
	return func(c *fiber.Ctx) error {
		if breaker == nil {
			return c.Next()
		}

		permit, err := breaker.Allow()
		if err != nil {
			c.Set("X-Circuit-Breaker", "OPEN")
			if retryAfter := retryAfterHeader(breaker); retryAfter != "" {
				c.Set("Retry-After", retryAfter)
			}
			return c.Status(fiber.StatusServiceUnavailable).JSON(errorBody{
				Success: false,
				Error:   "CIRCUIT_BREAKER_OPEN",
				Message: "The upstream service is temporarily unavailable. Please retry after the cooldown period.",
			})
		}

		c.SetUserContext(WithPermit(c.UserContext(), permit))
		return c.Next()
	}
}
