package handler

import (
	"context"
	"time"

	"github.com/gofiber/fiber/v2"
)

type DBPinger interface {
	Ping(ctx context.Context) error
}

type HealthHandler struct {
	db     DBPinger
	appEnv string
}

func NewHealthHandler(db DBPinger, appEnv string) *HealthHandler {
	return &HealthHandler{db: db, appEnv: appEnv}
}

func (h *HealthHandler) Liveness(c *fiber.Ctx) error {
	return writeJSON(c, fiber.StatusOK, fiber.Map{
		"status":  "ok",
		"service": "control-api",
		"env":     h.appEnv,
	})
}

func (h *HealthHandler) Readiness(c *fiber.Ctx) error {
	ctx, cancel := context.WithTimeout(c.UserContext(), 3*time.Second)
	defer cancel()
	if h.db == nil || h.db.Ping(ctx) != nil {
		return writeJSON(c, fiber.StatusServiceUnavailable, fiber.Map{"status": "unavailable", "database": "down"})
	}
	return writeJSON(c, fiber.StatusOK, fiber.Map{"status": "ready", "database": "up"})
}
