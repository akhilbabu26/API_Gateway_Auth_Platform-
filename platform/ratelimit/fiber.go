package ratelimit

import (
	"strconv"
	"time"

	"github.com/gofiber/fiber/v2"
)

// FiberIdentityFunc can return an authenticated user ID after authentication middleware has run.
// An empty ID falls back to the resolved client IP.
type FiberIdentityFunc func(*fiber.Ctx) (id string, authenticated bool)

// NewFiberMiddleware returns a Fiber rate limiting middleware sharing the same Store, Config,
// Policy, and key-derivation logic as NewMiddleware.
func NewFiberMiddleware(store Store, cfg Config, policy Policy, identity FiberIdentityFunc) (fiber.Handler, error) {
	proxies, err := validateMiddlewareArgs(store, &cfg, policy)
	if err != nil {
		return nil, err
	}

	return func(c *fiber.Ctx) error {
		if !cfg.Enabled {
			return c.Next()
		}

		var id string
		var authenticated bool
		if identity != nil {
			id, authenticated = identity(c)
		}

		resolvedIP := resolveClientIP(c.Context().RemoteAddr().String(), c.Get("X-Forwarded-For"), proxies)
		key := buildRateLimitKey(cfg.KeySecret, policy.Name, resolvedIP, id, authenticated)

		allowed, remaining, retryAfter, err := store.Allow(c.UserContext(), key, policy.Limit, policy.Window)
		if err != nil {
			if cfg.Logger != nil {
				cfg.Logger.Printf("rate limiter backend unavailable (policy=%s)", policy.Name)
			}
			if cfg.FailureMode == FailOpen {
				return c.Next()
			}
			return c.Status(fiber.StatusServiceUnavailable).JSON(errorBody{
				Success: false,
				Error:   "RATE_LIMIT_UNAVAILABLE",
				Message: "Request admission is temporarily unavailable.",
			})
		}

		if remaining < 0 {
			remaining = 0
		}
		c.Set("X-RateLimit-Limit", strconv.Itoa(policy.Limit))
		c.Set("X-RateLimit-Remaining", strconv.Itoa(remaining))
		reset := time.Now().Add(retryAfter)
		c.Set("X-RateLimit-Reset", strconv.FormatInt(reset.Unix(), 10))

		if !allowed {
			c.Set("Retry-After", formatRetryAfterSeconds(retryAfter))
			return c.Status(fiber.StatusTooManyRequests).JSON(errorBody{
				Success: false,
				Error:   "RATE_LIMIT_EXCEEDED",
				Message: "Too many requests. Please try again later.",
			})
		}

		return c.Next()
	}, nil
}
