package routing

import (
	"context"
	"encoding/json"
	"gateway/internal/auth"
	"net/http"
	"platform/jwt"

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
// and per-route authentication (JWT / API key) before handing off to the downstream handler.
type DynamicDispatcher struct {
	resolver       *TenantResolver
	snapshots      SnapshotProvider
	tokenManager   *jwt.TokenManager
	expectedIssuer string
	next           http.Handler
}

func NewDynamicDispatcher(
	resolver *TenantResolver,
	snapshots SnapshotProvider,
	tokenManager *jwt.TokenManager,
	expectedIssuer string,
	next http.Handler,
) *DynamicDispatcher {
	return &DynamicDispatcher{
		resolver:       resolver,
		snapshots:      snapshots,
		tokenManager:   tokenManager,
		expectedIssuer: expectedIssuer,
		next:           next,
	}
}

func (d *DynamicDispatcher) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if d.resolver == nil || d.snapshots == nil {
		writeJSONError(w, http.StatusNotFound, "not_found", "route not found")
		return
	}

	tenantID, effectivePath, err := d.resolver.ResolveRequest(r)
	if err != nil || tenantID == uuid.Nil {
		writeJSONError(w, http.StatusNotFound, "not_found", "tenant or route not found")
		return
	}

	snap, err := d.snapshots.GetSnapshot(r.Context(), tenantID)
	if err != nil || snap == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "config_unavailable", "tenant routing configuration unavailable")
		return
	}

	matched, ok := MatchRoute(snap, r.Host, r.Method, effectivePath)
	if !ok {
		writeJSONError(w, http.StatusNotFound, "not_found", "no matching route found")
		return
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

	authedReq, ok := auth.AuthenticateDynamicRoute(
		w, r,
		matched.Route.AuthMode,
		tenantID,
		d.tokenManager,
		d.expectedIssuer,
		apiKeys,
	)
	if !ok {
		return
	}

	rc := &RouteContext{
		TenantID: tenantID,
		Snapshot: snap,
		Match:    matched,
	}
	authedReq = authedReq.WithContext(ContextWithRoute(authedReq.Context(), rc))

	if d.next == nil {
		writeJSONError(w, http.StatusNotImplemented, "proxy_not_configured", "dynamic upstream proxy not configured")
		return
	}
	d.next.ServeHTTP(w, authedReq)
}

func writeJSONError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":   code,
		"message": message,
	})
}
