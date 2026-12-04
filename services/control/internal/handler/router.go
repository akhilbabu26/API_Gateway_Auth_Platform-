package handler

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"
)

// NewRouter constructs the Chi HTTP router for the Control API.
func NewRouter(
	health *HealthHandler,
	ctrl *ControlHandler,
	internalH *InternalHandler,
	adminAuth func(http.Handler) http.Handler,
	serviceAuth func(http.Handler) http.Handler,
	corsMW ...func(http.Handler) http.Handler,
) chi.Router {
	r := chi.NewRouter()
	r.Use(chimw.RequestID)
	r.Use(chimw.RealIP)
	r.Use(chimw.Recoverer)
	for _, mw := range corsMW {
		if mw != nil {
			r.Use(mw)
		}
	}

	r.Get("/healthz", health.Liveness)
	r.Get("/readyz", health.Readiness)

	if internalH != nil && serviceAuth != nil {
		r.Route("/internal/v1", func(r chi.Router) {
			r.Use(serviceAuth)
			r.Get("/tenants/{tenantId}/snapshot", internalH.GetTenantSnapshot)
			r.Get("/resolve", internalH.ResolveTenant)
		})
	}

	r.Route("/v1", func(r chi.Router) {
		r.Use(adminAuth)

		r.Post("/upstreams", ctrl.CreateUpstream)
		r.Get("/upstreams", ctrl.ListUpstreams)
		r.Put("/upstreams/{id}", ctrl.UpdateUpstream)
		r.Delete("/upstreams/{id}", ctrl.DeleteUpstream)

		r.Post("/upstreams/{id}/targets", ctrl.AddTarget)
		r.Get("/upstreams/{id}/targets", ctrl.ListTargets)
		r.Patch("/upstreams/{id}/targets/{tid}", ctrl.UpdateTarget)
		r.Delete("/upstreams/{id}/targets/{tid}", ctrl.DeleteTarget)

		r.Post("/routes", ctrl.CreateRoute)
		r.Get("/routes", ctrl.ListRoutes)
		r.Put("/routes/{id}", ctrl.UpdateRoute)
		r.Delete("/routes/{id}", ctrl.DeleteRoute)
		r.Patch("/routes/{id}/risk", ctrl.SetRouteRisk)
		r.Patch("/routes/{id}/status", ctrl.SetRouteStatus)
		r.Put("/routes/{id}/rate-limit", ctrl.UpsertRateLimit)
		r.Get("/routes/{id}/versions", ctrl.ListRouteVersions)
		r.Post("/routes/{id}/rollback/{version}", ctrl.RollbackRoute)

		r.Post("/domains", ctrl.CreateDomain)
		r.Get("/domains", ctrl.ListDomains)
		r.Post("/domains/{id}/verify", ctrl.VerifyDomain)

		r.Post("/api-keys", ctrl.CreateAPIKey)
		r.Get("/api-keys", ctrl.ListAPIKeys)
		r.Delete("/api-keys/{id}", ctrl.RevokeAPIKey)

		r.Get("/audit-logs", ctrl.ListAuditLogs)
	})

	return r
}
