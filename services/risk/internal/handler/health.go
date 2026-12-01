package handler

import (
	"context"
	"net/http"
	"time"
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
func (h *HealthHandler) Liveness(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status":  "ok",
		"service": "risk-engine",
		"env":     h.appEnv,
	})
}

// Readiness (/readyz) verifies PostgreSQL (required) and Redis (degraded or required).
func (h *HealthHandler) Readiness(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	if h.db == nil || h.db.Ping(ctx) != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"status":   "unavailable",
			"database": "down",
		})
		return
	}

	redisStatus := "up"
	if h.redis == nil || h.redis.Ping(ctx) != nil {
		if h.strictRedis {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{
				"status":   "unavailable",
				"database": "up",
				"redis":    "down",
			})
			return
		}
		redisStatus = "degraded"
	}

	overall := "ready"
	if redisStatus == "degraded" {
		overall = "degraded"
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"status":   overall,
		"database": "up",
		"redis":    redisStatus,
	})
}
