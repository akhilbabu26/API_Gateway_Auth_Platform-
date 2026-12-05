package handler

import (
	"context"
	"time"

	"github.com/gofiber/fiber/v2"
)

// DBPinger abstracts database readiness checks for testability.
type DBPinger interface {
	Ping(ctx context.Context) error
}

// RedisPinger abstracts Redis readiness checks for testability.
type RedisPinger interface {
	Ping(ctx context.Context) error
}

// HealthHandler manages /healthz (liveness) and /readyz (readiness) probes.
type HealthHandler struct {
	db          DBPinger
	redis       RedisPinger
	appEnv      string
	strictRedis bool
}

// NewHealthHandler creates a HealthHandler instance.
func NewHealthHandler(db DBPinger, redis RedisPinger, appEnv string, strictRedis bool) *HealthHandler {
	return &HealthHandler{
		db:          db,
		redis:       redis,
		appEnv:      appEnv,
		strictRedis: strictRedis,
	}
}

// Liveness (/healthz) returns 200 OK if the HTTP process is alive.
func (h *HealthHandler) Liveness(c *fiber.Ctx) error {
	return writeJSON(c, fiber.StatusOK, fiber.Map{
		"status":  "ok",
		"service": "risk-engine",
		"env":     h.appEnv,
	})
}

// Readiness (/readyz) verifies PostgreSQL (required) and Redis (degraded or required).
func (h *HealthHandler) Readiness(c *fiber.Ctx) error {
	ctx, cancel := context.WithTimeout(c.UserContext(), 3*time.Second)
	defer cancel()

	if h.db == nil || h.db.Ping(ctx) != nil {
		return writeJSON(c, fiber.StatusServiceUnavailable, fiber.Map{
			"status":   "unavailable",
			"database": "down",
		})
	}

	redisStatus := "up"
	if h.redis == nil || h.redis.Ping(ctx) != nil {
		if h.strictRedis {
			return writeJSON(c, fiber.StatusServiceUnavailable, fiber.Map{
				"status":   "unavailable",
				"database": "up",
				"redis":    "down",
			})
		}
		redisStatus = "degraded"
	}

	overall := "ready"
	if redisStatus == "degraded" {
		overall = "degraded"
	}

	return writeJSON(c, fiber.StatusOK, fiber.Map{
		"status":   overall,
		"database": "up",
		"redis":    redisStatus,
	})
}
