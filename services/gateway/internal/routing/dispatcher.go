package routing

import (
	"context"
	"gateway/internal/auth"
	"platform/jwt"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

type routeContextKey struct{}

// RouteContext carries resolved tenant, snapshot, and matched route metadata across Gateway middlewares.
type RouteContext struct {
	TenantID uuid.UUID
	Snapshot *TenantSnapshot
	Match    *MatchedRoute
}

// ContextWithRoute stores RouteContext in the request context.
func ContextWithRoute(ctx context.Context, rc *RouteContext) context.Context {
	return context.WithValue(ctx, routeContextKey{}, rc)
}

// RouteFromContext retrieves RouteContext from the request context.
func RouteFromContext(ctx context.Context) (*RouteContext, bool) {
	if ctx == nil {
		return nil, false
	}
	rc, ok := ctx.Value(routeContextKey{}).(*RouteContext)
	return rc, ok && rc != nil
}

// SnapshotProvider abstracts RouteStore.GetSnapshot for testability.
type SnapshotProvider interface {
	GetSnapshot(ctx context.Context, tenantID uuid.UUID) (*TenantSnapshot, error)
}

// DynamicDispatcher performs tenant resolution, snapshot loading, deterministic route matching,
// and per-route authentication (JWT / API key) before handing off to the downstream Fiber handler.
type DynamicDispatcher struct {
	resolver       *TenantResolver
	snapshots      SnapshotProvider
	tokenManager   *jwt.TokenManager
	expectedIssuer string
	next           fiber.Handler
}

func NewDynamicDispatcher(
	resolver *TenantResolver,
	snapshots SnapshotProvider,
	tokenManager *jwt.TokenManager,
	expectedIssuer string,
	next fiber.Handler,
) *DynamicDispatcher {
	return &DynamicDispatcher{
		resolver:       resolver,
		snapshots:      snapshots,
		tokenManager:   tokenManager,
		expectedIssuer: expectedIssuer,
		next:           next,
	}
}

func (d *DynamicDispatcher) Handle(c *fiber.Ctx) error {
	if d.resolver == nil || d.snapshots == nil {
		return writeJSONError(c, fiber.StatusNotFound, "not_found", "route not found")
	}

	tenantID, effectivePath, err := d.resolver.ResolveFiber(c)
	if err != nil || tenantID == uuid.Nil {
		return writeJSONError(c, fiber.StatusNotFound, "not_found", "tenant or route not found")
	}

	snap, err := d.snapshots.GetSnapshot(c.UserContext(), tenantID)
	if err != nil || snap == nil {
		return writeJSONError(c, fiber.StatusServiceUnavailable, "config_unavailable", "tenant routing configuration unavailable")
	}

	matched, ok := MatchRoute(snap, c.Hostname(), c.Method(), effectivePath)
	if !ok {
		return writeJSONError(c, fiber.StatusNotFound, "not_found", "no matching route found")
	}

	apiKeys := make([]auth.APIKeyRecord, 0, len(snap.APIKeys))
	for _, k := range snap.APIKeys {
		apiKeys = append(apiKeys, auth.APIKeyRecord{
			APIKeyID:  k.APIKeyID,
			TenantID:  k.TenantID,
			Name:      k.Name,
			KeyHash:   k.KeyHash,
			Status:    k.Status,
			ExpiresAt: k.ExpiresAt,
		})
	}

	authed, authErr := auth.AuthenticateDynamicRoute(
		c,
		matched.Route.AuthMode,
		tenantID,
		d.tokenManager,
		d.expectedIssuer,
		apiKeys,
	)
	if !authed {
		return authErr
	}

	if allowed, roleErr := auth.CheckAllowedRoles(c, matched.Route.AllowedRoles); !allowed {
		return roleErr
	}

	rc := &RouteContext{
		TenantID: tenantID,
		Snapshot: snap,
		Match:    matched,
	}
	c.SetUserContext(ContextWithRoute(c.UserContext(), rc))

	if d.next == nil {
		return c.Next()
	}
	return d.next(c)
}

func writeJSONError(c *fiber.Ctx, status int, code, message string) error {
	return c.Status(status).JSON(fiber.Map{
		"error":   code,
		"message": message,
	})
}
