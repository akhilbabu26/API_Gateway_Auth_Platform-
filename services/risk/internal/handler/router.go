package handler

import (
	"time"

	riskmw "risk/internal/middleware"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"
)

// RouterConfig holds handlers and middleware dependencies for the HTTP router.
type RouterConfig struct {
	Health             *HealthHandler
	Device             *DeviceHandler
	Telemetry          *TelemetryHandler
	Rule               *RuleHandler
	Policy             *PolicyHandler
	Risk               *RiskHandler
	Metrics            *riskmw.Metrics
	ServiceAuth        *riskmw.ServiceAuthenticator
	MaxConcurrentEvals int
	EvalTimeout        time.Duration
}

// NewRouter constructs the Chi HTTP router for the Device Risk Engine.
func NewRouter(cfg RouterConfig) chi.Router {
	r := chi.NewRouter()
	r.Use(chimw.RequestID)
	r.Use(chimw.RealIP)
	r.Use(chimw.Recoverer)
	if cfg.Metrics != nil {
		r.Use(cfg.Metrics.HTTPMiddleware)
		r.Handle("/metrics", cfg.Metrics.Handler())
	}

	r.Get("/healthz", cfg.Health.Liveness)
	r.Get("/readyz", cfg.Health.Readiness)

	if cfg.ServiceAuth != nil {
		r.Route("/v1", func(r chi.Router) {
			r.Use(riskmw.RequestTimeout(cfg.EvalTimeout))
			r.Use(riskmw.ConcurrencyLimit(cfg.MaxConcurrentEvals))
			r.Use(cfg.ServiceAuth.Middleware)

			if cfg.Device != nil {
				r.Post("/devices/register", cfg.Device.Register)
				r.Get("/devices/{deviceId}", cfg.Device.GetByID)
			}
			if cfg.Telemetry != nil {
				r.Post("/telemetry", cfg.Telemetry.Ingest)
			}
			if cfg.Rule != nil {
				r.Post("/rules", cfg.Rule.Create)
				r.Get("/rules", cfg.Rule.List)
				r.Put("/rules/{code}", cfg.Rule.PublishNewVersion)
				r.Patch("/rules/{code}/status", cfg.Rule.SetStatus)
			}
			if cfg.Policy != nil {
				r.Put("/policies", cfg.Policy.Publish)
				r.Get("/policies", cfg.Policy.List)
			}
			if cfg.Risk != nil {
				r.Post("/risk/evaluate", cfg.Risk.Evaluate)
				r.Get("/devices/{deviceId}/assessments", cfg.Risk.History)
			}
		})
	}

	return r
}
