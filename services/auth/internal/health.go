package internal

import (
	"context"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

// HealthHandler manages liveness and readiness probes.
type HealthHandler struct {
	pool   *pgxpool.Pool
	rdb    *redis.Client
	appEnv string
}

// NewHealthHandler creates a HealthHandler instance.
func NewHealthHandler(pool *pgxpool.Pool, rdb *redis.Client, appEnv string) *HealthHandler {
	return &HealthHandler{
		pool:   pool,
		rdb:    rdb,
		appEnv: appEnv,
	}
}

// Liveness (/healthz) returns 200 if the HTTP process is alive.
func (h *HealthHandler) Liveness(c *fiber.Ctx) error {
	return c.Status(fiber.StatusOK).JSON(fiber.Map{
		"status": "ok",
		"env":    h.appEnv,
	})
}

// Readiness (/readyz) verifies that required backing resources (PostgreSQL, Redis) are operational.
func (h *HealthHandler) Readiness(c *fiber.Ctx) error {
	ctx, cancel := context.WithTimeout(c.UserContext(), 3*time.Second)
	defer cancel()

	if h.pool == nil || h.pool.Ping(ctx) != nil {
		return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{
			"status":   "unavailable",
			"database": "down",
		})
	}

	if h.rdb == nil || h.rdb.Ping(ctx).Err() != nil {
		return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{
			"status": "unavailable",
			"redis":  "down",
		})
	}

	return c.Status(fiber.StatusOK).JSON(fiber.Map{
		"status":   "ready",
		"database": "up",
		"redis":    "up",
	})
}
