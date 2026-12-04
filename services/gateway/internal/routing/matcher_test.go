package routing

import (
	"testing"

	"github.com/google/uuid"
)

func TestMatchRoute_SpecificityAndParams(t *testing.T) {
	tenantID := uuid.New()
	exactRouteID := uuid.MustParse("11111111-1111-1111-1111-111111111111")
	paramRouteID := uuid.MustParse("22222222-2222-2222-2222-222222222222")
	wildRouteID := uuid.MustParse("33333333-3333-3333-3333-333333333333")
	hostExactRouteID := uuid.MustParse("44444444-4444-4444-4444-444444444444")
	inactiveRouteID := uuid.MustParse("55555555-5555-5555-5555-555555555555")

	snap := &TenantSnapshot{
		TenantID: tenantID,
		Routes: []Route{
			{RouteID: wildRouteID, Host: "*", HTTPMethod: "GET", PathPattern: "/api/users/*", IsActive: true},
			{RouteID: paramRouteID, Host: "*", HTTPMethod: "GET", PathPattern: "/api/users/{id}", IsActive: true},
			{RouteID: exactRouteID, Host: "*", HTTPMethod: "GET", PathPattern: "/api/users/me", IsActive: true},
			{RouteID: hostExactRouteID, Host: "api.acme.test", HTTPMethod: "GET", PathPattern: "/api/users/{id}", IsActive: true},
			{RouteID: inactiveRouteID, Host: "*", HTTPMethod: "GET", PathPattern: "/api/disabled", IsActive: false},
		},
	}

	// 1. Exact path beats parameterized and wildcard on wildcard host.
	m, ok := MatchRoute(snap, "other.test:8080", "GET", "/api/users/me")
	if !ok || m.Route.RouteID != exactRouteID {
		t.Fatalf("expected exact route %s, got ok=%v route=%v", exactRouteID, ok, m)
	}

	// 2. Parameterized route beats wildcard and extracts {id}.
	m, ok = MatchRoute(snap, "other.test", "GET", "/api/users/42")
	if !ok || m.Route.RouteID != paramRouteID || m.PathParams["id"] != "42" {
		t.Fatalf("expected param route %s with id=42, got ok=%v match=%+v", paramRouteID, ok, m)
	}

	// 3. Exact host beats wildcard host.
	m, ok = MatchRoute(snap, "api.acme.test:443", "GET", "/api/users/99")
	if !ok || m.Route.RouteID != hostExactRouteID || m.PathParams["id"] != "99" {
		t.Fatalf("expected host-exact route %s, got ok=%v match=%+v", hostExactRouteID, ok, m)
	}

	// 4. Wildcard matches multi-segment remainder.
	m, ok = MatchRoute(snap, "other.test", "GET", "/api/users/42/profile")
	if !ok || m.Route.RouteID != wildRouteID {
		t.Fatalf("expected wildcard route %s, got ok=%v match=%+v", wildRouteID, ok, m)
	}

	// 5. Inactive route is ignored.
	if _, ok := MatchRoute(snap, "other.test", "GET", "/api/disabled"); ok {
		t.Fatalf("expected inactive route not to match")
	}
}
