package handler

import (
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/recover"
	"github.com/gofiber/fiber/v2/middleware/requestid"
)

// NewRouter constructs the Fiber HTTP router for the Control API.
func NewRouter(
	health *HealthHandler,
	ctrl *ControlHandler,
	internalH *InternalHandler,
	adminAuth fiber.Handler,
	serviceAuth fiber.Handler,
	corsMW ...fiber.Handler,
) *fiber.App {
	return NewRouterWithAdmin(health, ctrl, internalH, nil, adminAuth, nil, serviceAuth, corsMW...)
}

// NewRouterWithAdmin constructs the Fiber HTTP router for Control API and optional Platform Super Admin routes.
func NewRouterWithAdmin(
	health *HealthHandler,
	ctrl *ControlHandler,
	internalH *InternalHandler,
	adminH *AdminHandler,
	adminAuth fiber.Handler,
	superAdminAuth fiber.Handler,
	serviceAuth fiber.Handler,
	corsMW ...fiber.Handler,
) *fiber.App {
	app := fiber.New(fiber.Config{
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
		IdleTimeout:  60 * time.Second,
		BodyLimit:    1 << 20, // 1 MiB ceiling; decodeStrict enforces 64 KiB
	})

	app.Use(requestid.New())
	app.Use(recover.New())
	for _, mw := range corsMW {
		if mw != nil {
			app.Use(mw)
		}
	}

	app.Get("/healthz", health.Liveness)
	app.Get("/readyz", health.Readiness)

	if internalH != nil && serviceAuth != nil {
		internal := app.Group("/internal/v1", serviceAuth)
		internal.Get("/tenants/:tenantId/snapshot", internalH.GetTenantSnapshot)
		internal.Get("/resolve", internalH.ResolveTenant)
		internal.Post("/resolve/api-key", internalH.ResolveAPIKey)
	}

	if adminH != nil && superAdminAuth != nil {
		platformAdmin := app.Group("/v1/admin", superAdminAuth)
		platformAdmin.Get("/overview", adminH.GetOverview)
		platformAdmin.Get("/users", adminH.ListUsers)
		platformAdmin.Get("/users/:id", adminH.GetUser)
		platformAdmin.Patch("/users/:id/status", adminH.UpdateUserStatus)
		platformAdmin.Put("/users/:id/roles", adminH.UpdateUserRoles)
		platformAdmin.Get("/tenants", adminH.ListTenants)
		platformAdmin.Get("/tenants/:id", adminH.GetTenant)
		platformAdmin.Get("/projects", adminH.ListProjects)
		platformAdmin.Get("/projects/:id", adminH.GetProject)
		platformAdmin.Get("/health", adminH.GetSystemHealth)
		platformAdmin.All("/*", func(c *fiber.Ctx) error {
			return writeError(c, fiber.StatusNotFound, "NOT_FOUND", "admin endpoint not found")
		})
	}

	v1 := app.Group("/v1", adminAuth)

	v1.Post("/upstreams", ctrl.CreateUpstream)
	v1.Get("/upstreams", ctrl.ListUpstreams)
	v1.Put("/upstreams/:id", ctrl.UpdateUpstream)
	v1.Delete("/upstreams/:id", ctrl.DeleteUpstream)

	v1.Post("/upstreams/:id/targets", ctrl.AddTarget)
	v1.Get("/upstreams/:id/targets", ctrl.ListTargets)
	v1.Patch("/upstreams/:id/targets/:tid", ctrl.UpdateTarget)
	v1.Delete("/upstreams/:id/targets/:tid", ctrl.DeleteTarget)

	v1.Post("/routes", ctrl.CreateRoute)
	v1.Get("/routes", ctrl.ListRoutes)
	v1.Put("/routes/:id", ctrl.UpdateRoute)
	v1.Delete("/routes/:id", ctrl.DeleteRoute)
	v1.Patch("/routes/:id/risk", ctrl.SetRouteRisk)
	v1.Patch("/routes/:id/status", ctrl.SetRouteStatus)
	v1.Put("/routes/:id/rate-limit", ctrl.UpsertRateLimit)
	v1.Get("/routes/:id/versions", ctrl.ListRouteVersions)
	v1.Post("/routes/:id/rollback/:version", ctrl.RollbackRoute)

	v1.Post("/domains", ctrl.CreateDomain)
	v1.Get("/domains", ctrl.ListDomains)
	v1.Post("/domains/:id/verify", ctrl.VerifyDomain)

	v1.Post("/api-keys", ctrl.CreateAPIKey)
	v1.Get("/api-keys", ctrl.ListAPIKeys)
	v1.Delete("/api-keys/:id", ctrl.RevokeAPIKey)

	v1.Get("/audit-logs", ctrl.ListAuditLogs)

	return app
}
