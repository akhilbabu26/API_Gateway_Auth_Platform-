package middleware

import (
	"context"
	"time"

	"github.com/gofiber/fiber/v2"
)

// ConcurrencyLimit bounds concurrent in-flight requests to protect downstream pools.
func ConcurrencyLimit(maxConcurrent int) fiber.Handler {
	if maxConcurrent <= 0 {
		maxConcurrent = 100
	}
	sem := make(chan struct{}, maxConcurrent)

	return func(c *fiber.Ctx) error {
		select {
		case sem <- struct{}{}:
			defer func() { <-sem }()
			return c.Next()
		default:
			c.Set("Retry-After", "1")
			return writeAuthError(c, fiber.StatusTooManyRequests, "CONCURRENCY_LIMIT_EXCEEDED", "service concurrency limit reached; retry shortly")
		}
	}
}

// RequestTimeout enforces a strict per-request context deadline.
func RequestTimeout(timeout time.Duration) fiber.Handler {
	if timeout <= 0 {
		timeout = 250 * time.Millisecond
	}
	return func(c *fiber.Ctx) error {
		ctx, cancel := context.WithTimeout(c.UserContext(), timeout)
		defer cancel()
		c.SetUserContext(ctx)
		return c.Next()
	}
}
