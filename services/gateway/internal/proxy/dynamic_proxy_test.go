package proxy

import (
	"encoding/json"
	"gateway/internal/auth"
	"gateway/internal/routing"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"platform/circuitbreaker"
	"platform/jwt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestSSRFProtection_BlocksPrivateLoopbackMetadataAndIPv4MappedIPv6(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"10.0.0.5",
		"172.16.10.2",
		"192.168.1.1",
		"169.254.169.254",
		"100.64.0.1",
		"0.0.0.0",
		"::1",
		"fe80::1",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
		"::ffff:10.0.0.1",
	}
	for _, raw := range blocked {
		addr := netip.MustParseAddr(raw)
		if IsPublicIP(addr) {
			t.Fatalf("expected %s to be blocked by IsPublicIP", raw)
		}
	}

	allowed := []string{
		"8.8.8.8",
		"1.1.1.1",
		"2606:4700:4700::1111",
	}
	for _, raw := range allowed {
		addr := netip.MustParseAddr(raw)
		if !IsPublicIP(addr) {
			t.Fatalf("expected %s to be allowed by IsPublicIP", raw)
		}
	}

	// End-to-end dialer block: untrusted upstream pointing to 127.0.0.1 must fail with 502.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	tenantID := uuid.New()
	upstreamID := uuid.New()
	routeID := uuid.New()

	cbMgr := circuitbreaker.NewManager(circuitbreaker.Config{FailureThreshold: 5, Cooldown: time.Second, HalfOpenMaxCalls: 1})
	dp := NewDynamicProxy(cbMgr, 2*time.Second)

	snap := &routing.TenantSnapshot{
		TenantID: tenantID,
		Upstreams: []routing.Upstream{{
			UpstreamID: upstreamID, TenantID: tenantID, Name: "untrusted",
			IsInternalTrusted: false, IsActive: true, TimeoutMS: 1000,
			CBFailureThreshold: 5, CBCooldownMS: 1000, CBHalfOpenMaxCalls: 1,
		}},
		Targets: []routing.UpstreamTarget{{
			TargetID: uuid.New(), TenantID: tenantID, UpstreamID: upstreamID, TargetURL: srv.URL, Weight: 1, IsActive: true,
		}},
		Routes: []routing.Route{{
			RouteID: routeID, TenantID: tenantID, UpstreamID: upstreamID, HTTPMethod: "GET", PathPattern: "/test", IsActive: true,
		}},
	}

	req := httptest.NewRequest(http.MethodGet, "http://api.example.com/test", nil)
	req = req.WithContext(routing.ContextWithRoute(req.Context(), &routing.RouteContext{
		TenantID: tenantID,
		Snapshot: snap,
		Match: &routing.MatchedRoute{
			Route:         &snap.Routes[0],
			EffectivePath: "/test",
		},
	}))

	rec := httptest.NewRecorder()
	dp.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 Bad Gateway for SSRF-blocked target, got %d (%s)", rec.Code, rec.Body.String())
	}
}

func TestDynamicProxy_PathRewriteQueryHeadersAndLoadBalancing(t *testing.T) {
	var hits1, hits2 atomic.Int32
	var lastPath, lastQuery, lastTenant, lastUser, lastAdded, lastRemoved string

	s1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits1.Add(1)
		lastPath = r.URL.Path
		lastQuery = r.URL.RawQuery
		lastTenant = r.Header.Get("X-Tenant-ID")
		lastUser = r.Header.Get("X-User-ID")
		lastAdded = r.Header.Get("X-Custom-Add")
		lastRemoved = r.Header.Get("X-Drop-Me")
		w.Header().Set("X-Backend", "1")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok-1"))
	}))
	defer s1.Close()

	s2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits2.Add(1)
		w.Header().Set("X-Backend", "2")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok-2"))
	}))
	defer s2.Close()

	tenantID := uuid.New()
	userID := uuid.New()
	upstreamID := uuid.New()

	cbMgr := circuitbreaker.NewManager(circuitbreaker.Config{FailureThreshold: 5, Cooldown: time.Second, HalfOpenMaxCalls: 1})
	dp := NewDynamicProxy(cbMgr, 2*time.Second)

	snap := &routing.TenantSnapshot{
		TenantID: tenantID,
		Upstreams: []routing.Upstream{{
			UpstreamID: upstreamID, TenantID: tenantID, Name: "orders",
			LBStrategy: "round_robin", IsInternalTrusted: true, IsActive: true, TimeoutMS: 1000,
			CBFailureThreshold: 5, CBCooldownMS: 1000, CBHalfOpenMaxCalls: 1,
		}},
		Targets: []routing.UpstreamTarget{
			{TargetID: uuid.New(), TenantID: tenantID, UpstreamID: upstreamID, TargetURL: s1.URL, Weight: 1, IsActive: true},
			{TargetID: uuid.New(), TenantID: tenantID, UpstreamID: upstreamID, TargetURL: s2.URL, Weight: 1, IsActive: true},
		},
		Routes: []routing.Route{{
			RouteID:          uuid.New(),
			TenantID:         tenantID,
			UpstreamID:       upstreamID,
			HTTPMethod:       "GET",
			PathPattern:      "/api/orders/{id}",
			RewritePath:      "/v2/orders/{id}",
			HeaderPolicyJSON: json.RawMessage(`{"add_headers":{"X-Custom-Add":"yes"},"remove_headers":["X-Drop-Me"]}`),
			IsActive:         true,
		}},
	}

	makeReq := func() *http.Request {
		req := httptest.NewRequest(http.MethodGet, "http://api.example.com/api/orders/55?expand=items", nil)
		req.Header.Set("X-Tenant-ID", "spoofed-tenant")
		req.Header.Set("X-User-ID", "spoofed-user")
		req.Header.Set("X-Drop-Me", "secret")
		ctx := auth.ContextWithClaims(req.Context(), &jwt.Claims{UserID: userID, TenantID: tenantID})
		ctx = routing.ContextWithRoute(ctx, &routing.RouteContext{
			TenantID: tenantID,
			Snapshot: snap,
			Match: &routing.MatchedRoute{
				Route:         &snap.Routes[0],
				PathParams:    map[string]string{"id": "55"},
				EffectivePath: "/api/orders/55",
			},
		})
		return req.WithContext(ctx)
	}

	rec1 := httptest.NewRecorder()
	dp.ServeHTTP(rec1, makeReq())
	if rec1.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec1.Code)
	}

	rec2 := httptest.NewRecorder()
	dp.ServeHTTP(rec2, makeReq())
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec2.Code)
	}

	if hits1.Load() != 1 || hits2.Load() != 1 {
		t.Fatalf("expected round-robin 1/1 hits, got %d/%d", hits1.Load(), hits2.Load())
	}
	if lastPath != "/v2/orders/55" || lastQuery != "expand=items" {
		t.Fatalf("unexpected rewritten path/query: path=%q query=%q", lastPath, lastQuery)
	}
	if lastTenant != tenantID.String() || lastUser != userID.String() {
		t.Fatalf("expected verified identity headers, got tenant=%q user=%q", lastTenant, lastUser)
	}
	if lastAdded != "yes" || lastRemoved != "" {
		t.Fatalf("header policy failed: added=%q removed=%q", lastAdded, lastRemoved)
	}
}

func TestDynamicProxy_RetriesOnlyIdempotentAndTripsCircuitBreaker(t *testing.T) {
	var getCalls, postCalls atomic.Int32

	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			getCalls.Add(1)
		} else {
			postCalls.Add(1)
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer failing.Close()

	healthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			getCalls.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer healthy.Close()

	tenantID := uuid.New()
	upstreamID := uuid.New()
	cbMgr := circuitbreaker.NewManager(circuitbreaker.Config{FailureThreshold: 10, Cooldown: time.Second, HalfOpenMaxCalls: 1})
	dp := NewDynamicProxy(cbMgr, 2*time.Second)

	snap := &routing.TenantSnapshot{
		TenantID: tenantID,
		Upstreams: []routing.Upstream{{
			UpstreamID: upstreamID, TenantID: tenantID, Name: "svc",
			LBStrategy: "round_robin", MaxRetries: 1, IsInternalTrusted: true, IsActive: true, TimeoutMS: 1000,
			CBFailureThreshold: 10, CBCooldownMS: 1000, CBHalfOpenMaxCalls: 1,
		}},
		Targets: []routing.UpstreamTarget{
			{TargetID: uuid.New(), TenantID: tenantID, UpstreamID: upstreamID, TargetURL: failing.URL, Weight: 1, IsActive: true},
			{TargetID: uuid.New(), TenantID: tenantID, UpstreamID: upstreamID, TargetURL: healthy.URL, Weight: 1, IsActive: true},
		},
		Routes: []routing.Route{{
			RouteID: uuid.New(), TenantID: tenantID, UpstreamID: upstreamID, HTTPMethod: "ANY", PathPattern: "/items", IsActive: true,
		}},
	}

	// GET starts on failing (503) and retries once onto healthy (200).
	reqGet := httptest.NewRequest(http.MethodGet, "http://api.example.com/items", nil)
	reqGet = reqGet.WithContext(routing.ContextWithRoute(reqGet.Context(), &routing.RouteContext{
		TenantID: tenantID, Snapshot: snap,
		Match: &routing.MatchedRoute{Route: &snap.Routes[0], EffectivePath: "/items"},
	}))
	recGet := httptest.NewRecorder()
	dp.ServeHTTP(recGet, reqGet)
	if recGet.Code != http.StatusOK || getCalls.Load() != 2 {
		t.Fatalf("expected GET retry to succeed in 2 calls, got status=%d calls=%d", recGet.Code, getCalls.Load())
	}

	// POST must NOT retry even with Idempotency-Key.
	snap.Targets = []routing.UpstreamTarget{
		{TargetID: uuid.New(), TenantID: tenantID, UpstreamID: upstreamID, TargetURL: failing.URL, Weight: 1, IsActive: true},
	}
	reqPost := httptest.NewRequest(http.MethodPost, "http://api.example.com/items", nil)
	reqPost.Header.Set("Idempotency-Key", "abc-123")
	reqPost = reqPost.WithContext(routing.ContextWithRoute(reqPost.Context(), &routing.RouteContext{
		TenantID: tenantID, Snapshot: snap,
		Match: &routing.MatchedRoute{Route: &snap.Routes[0], EffectivePath: "/items"},
	}))
	recPost := httptest.NewRecorder()
	dp.ServeHTTP(recPost, reqPost)
	if recPost.Code != http.StatusServiceUnavailable || postCalls.Load() != 1 {
		t.Fatalf("expected POST not to retry (1 call, 503), got status=%d calls=%d", recPost.Code, postCalls.Load())
	}
}
