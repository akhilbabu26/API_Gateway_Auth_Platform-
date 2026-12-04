package proxy

import (
	"context"
	"gateway/internal/routing"
	"net/http"
	"net/http/httptest"
	"platform/circuitbreaker"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestHealthChecker_StatesRecoveryTimeoutAndSSRF(t *testing.T) {
	var healthyStatus atomic.Int32
	healthyStatus.Store(http.StatusOK)

	srvDynamic := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(int(healthyStatus.Load()))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srvDynamic.Close()

	srvRedirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data", http.StatusFound)
	}))
	defer srvRedirect.Close()

	srvSlow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(120 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer srvSlow.Close()

	srvClosed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	closedURL := srvClosed.URL
	srvClosed.Close()

	tenantID := uuid.New()
	upTrusted := uuid.New()
	upUntrusted := uuid.New()

	tHealthy := uuid.New()
	tRedirect := uuid.New()
	tSlow := uuid.New()
	tClosed := uuid.New()
	tSSRF := uuid.New()

	snap := &routing.TenantSnapshot{
		TenantID: tenantID,
		Upstreams: []routing.Upstream{
			{UpstreamID: upTrusted, TenantID: tenantID, HealthCheckPath: "/healthz", IsInternalTrusted: true, IsActive: true},
			{UpstreamID: upUntrusted, TenantID: tenantID, HealthCheckPath: "/healthz", IsInternalTrusted: false, IsActive: true},
		},
		Targets: []routing.UpstreamTarget{
			{TargetID: tHealthy, TenantID: tenantID, UpstreamID: upTrusted, TargetURL: srvDynamic.URL, IsActive: true},
			{TargetID: tRedirect, TenantID: tenantID, UpstreamID: upTrusted, TargetURL: srvRedirect.URL, IsActive: true},
			{TargetID: tSlow, TenantID: tenantID, UpstreamID: upTrusted, TargetURL: srvSlow.URL, IsActive: true},
			{TargetID: tClosed, TenantID: tenantID, UpstreamID: upTrusted, TargetURL: closedURL, IsActive: true},
			{TargetID: tSSRF, TenantID: tenantID, UpstreamID: upUntrusted, TargetURL: srvDynamic.URL, IsActive: true},
		},
	}

	hc := NewHealthChecker(HealthCheckConfig{
		Interval:       50 * time.Millisecond,
		Timeout:        40 * time.Millisecond,
		MaxConcurrency: 4,
	}, func() []*routing.TenantSnapshot { return []*routing.TenantSnapshot{snap} })

	// Pass 1: healthy=200, redirect=302(unhealthy), slow=timeout(unhealthy), closed=err(unhealthy), ssrf=blocked(unhealthy).
	hc.RunOnce(context.Background())

	if !hc.IsHealthy(tHealthy) {
		t.Fatalf("expected healthy target to be healthy")
	}
	if hc.IsHealthy(tRedirect) {
		t.Fatalf("expected 302 redirect target to be marked unhealthy without following redirect")
	}
	if hc.IsHealthy(tSlow) {
		t.Fatalf("expected timed-out target to be marked unhealthy")
	}
	if hc.IsHealthy(tClosed) {
		t.Fatalf("expected connection-refused target to be marked unhealthy")
	}
	if hc.IsHealthy(tSSRF) {
		t.Fatalf("expected untrusted 127.0.0.1 target to be blocked by SSRF dialer and marked unhealthy")
	}

	// Pass 2: dynamic target returns 503 -> becomes unhealthy.
	healthyStatus.Store(http.StatusServiceUnavailable)
	hc.RunOnce(context.Background())
	if hc.IsHealthy(tHealthy) {
		t.Fatalf("expected target returning 503 to be marked unhealthy")
	}

	// Pass 3: dynamic target recovers to 200 -> automatically restored.
	healthyStatus.Store(http.StatusOK)
	hc.RunOnce(context.Background())
	if !hc.IsHealthy(tHealthy) {
		t.Fatalf("expected recovered target returning 200 to be restored as healthy")
	}
}

func TestHealthChecker_MixedHealthAllUnhealthyAndShutdown(t *testing.T) {
	var hitsHealthy atomic.Int32
	var healthyCode atomic.Int32
	healthyCode.Store(http.StatusOK)

	srvA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(int(healthyCode.Load()))
			return
		}
		hitsHealthy.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("healthy-a"))
	}))
	defer srvA.Close()

	var hitsUnhealthy atomic.Int32
	srvB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		hitsUnhealthy.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srvB.Close()

	tenantID := uuid.New()
	upstreamID := uuid.New()
	routeID := uuid.New()
	tA := uuid.New()
	tB := uuid.New()

	snap := &routing.TenantSnapshot{
		TenantID: tenantID,
		Upstreams: []routing.Upstream{{
			UpstreamID: upstreamID, TenantID: tenantID, Name: "svc", LBStrategy: "weighted_round_robin",
			TimeoutMS: 1000, CBFailureThreshold: 2, CBCooldownMS: 5000, CBHalfOpenMaxCalls: 1,
			HealthCheckPath: "/healthz", IsInternalTrusted: true, IsActive: true,
		}},
		Targets: []routing.UpstreamTarget{
			{TargetID: tA, TenantID: tenantID, UpstreamID: upstreamID, TargetURL: srvA.URL, Weight: 1, IsActive: true},
			{TargetID: tB, TenantID: tenantID, UpstreamID: upstreamID, TargetURL: srvB.URL, Weight: 5, IsActive: true},
		},
		Routes: []routing.Route{{
			RouteID: routeID, TenantID: tenantID, UpstreamID: upstreamID, HTTPMethod: "GET", PathPattern: "/items", IsActive: true,
		}},
	}

	hc := NewHealthChecker(HealthCheckConfig{
		Interval:       20 * time.Millisecond,
		Timeout:        500 * time.Millisecond,
		MaxConcurrency: 2,
	}, func() []*routing.TenantSnapshot { return []*routing.TenantSnapshot{snap} })

	// Start background loop and wait for initial probe pass.
	ctx, cancel := context.WithCancel(context.Background())
	hc.Start(ctx)
	time.Sleep(60 * time.Millisecond)

	cbMgr := circuitbreaker.NewManager(circuitbreaker.Config{FailureThreshold: 2, Cooldown: time.Second, HalfOpenMaxCalls: 1})
	dp := NewDynamicProxy(cbMgr, time.Second, WithHealthChecker(hc))

	makeReq := func() *http.Request {
		req := httptest.NewRequest(http.MethodGet, "http://api.example.com/items", nil)
		return req.WithContext(routing.ContextWithRoute(req.Context(), &routing.RouteContext{
			TenantID: tenantID, Snapshot: snap,
			Match: &routing.MatchedRoute{Route: &snap.Routes[0], EffectivePath: "/items"},
		}))
	}

	// Mixed health: all 4 requests must go exclusively to healthy srvA, never to unhealthy srvB.
	for i := 0; i < 4; i++ {
		rec := httptest.NewRecorder()
		dp.ServeHTTP(rec, makeReq())
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d expected 200, got %d", i+1, rec.Code)
		}
	}
	if hitsHealthy.Load() != 4 || hitsUnhealthy.Load() != 0 {
		t.Fatalf("expected 4 hits on healthy target and 0 on unhealthy, got %d/%d", hitsHealthy.Load(), hitsUnhealthy.Load())
	}

	// All targets unhealthy: srvA flips to 503 on /healthz -> DynamicProxy returns 503 without tripping circuit breaker.
	healthyCode.Store(http.StatusServiceUnavailable)
	time.Sleep(60 * time.Millisecond)

	recAllDown := httptest.NewRecorder()
	dp.ServeHTTP(recAllDown, makeReq())
	if recAllDown.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when all targets are unhealthy, got %d", recAllDown.Code)
	}

	// Verify shutdown cleans up goroutines cleanly.
	cancel()
	done := make(chan struct{})
	go func() {
		hc.Stop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatalf("HealthChecker.Stop() timed out waiting for goroutines")
	}
}
