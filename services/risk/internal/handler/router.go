package handler

import (
	"time"

	riskmw "risk/internal/middleware"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/recover"
	"github.com/gofiber/fiber/v2/middleware/requestid"
)

// RouterConfig holds handlers and middleware dependencies for the Fiber router.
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

// NewRouter constructs the Fiber application for the Device Risk Engine.
func NewRouter(cfg RouterConfig) *fiber.App {
	app := fiber.New(fiber.Config{
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
		IdleTimeout:  60 * time.Second,
		BodyLimit:    1 << 20, // 1 MiB ceiling; per-endpoint strict decoders enforce smaller limits
	})

	app.Use(requestid.New())
	app.Use(recover.New())
	if cfg.Metrics != nil {
		app.Use(cfg.Metrics.HTTPMiddleware)
		app.Get("/metrics", cfg.Metrics.FiberHandler())
	}

	app.Get("/healthz", cfg.Health.Liveness)
	app.Get("/readyz", cfg.Health.Readiness)

	if cfg.ServiceAuth != nil {
		v1 := app.Group("/v1",
			riskmw.RequestTimeout(cfg.EvalTimeout),
			riskmw.ConcurrencyLimit(cfg.MaxConcurrentEvals),
			cfg.ServiceAuth.Middleware,
		)

		if cfg.Device != nil {
			v1.Post("/devices/register", cfg.Device.Register)
			v1.Get("/devices/:deviceId", cfg.Device.GetByID)
		}
		if cfg.Telemetry != nil {
			v1.Post("/telemetry", cfg.Telemetry.Ingest)
		}
		if cfg.Rule != nil {
			v1.Post("/rules", cfg.Rule.Create)
			v1.Get("/rules", cfg.Rule.List)
			v1.Put("/rules/:code", cfg.Rule.PublishNewVersion)
			v1.Patch("/rules/:code/status", cfg.Rule.SetStatus)
		}
		if cfg.Policy != nil {
			v1.Put("/policies", cfg.Policy.Publish)
			v1.Get("/policies", cfg.Policy.List)
		}
		if cfg.Risk != nil {
			v1.Post("/risk/evaluate", cfg.Risk.Evaluate)
			v1.Get("/devices/:deviceId/assessments", cfg.Risk.History)
		}
	}

	return app
}
