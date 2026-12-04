package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"gateway/internal/config"
	gwmiddleware "gateway/internal/middleware"
	"gateway/internal/proxy"
	"gateway/internal/riskclient"
	"gateway/internal/routing"
	"net/http"
	"net/http/httptest"
	"platform/circuitbreaker"
	"platform/jwt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

type e2eDirectory struct {
	hosts map[string]uuid.UUID
	slugs map[string]uuid.UUID
}

func (d *e2eDirectory) ResolveTenant(_ context.Context, host, slug string) (uuid.UUID, error) {
	if host != "" {
		if id, ok := d.hosts[host]; ok {
			return id, nil
		}
	}
	if slug != "" {
		if id, ok := d.slugs[slug]; ok {
			return id, nil
		}
	}
	return uuid.Nil, errors.New("not found")
}

type e2eSnapshots struct {
	snaps map[uuid.UUID]*routing.TenantSnapshot
}

func (s *e2eSnapshots) GetSnapshot(_ context.Context, tenantID uuid.UUID) (*routing.TenantSnapshot, error) {
	if snap, ok := s.snaps[tenantID]; ok {
		return snap, nil
	}
	return nil, errors.New("not found")
}

type e2eRateStore struct {
	counts map[string]int
}

func (s *e2eRateStore) Allow(_ context.Context, key string, limit int, window time.Duration) (bool, int, time.Duration, error) {
	if s.counts == nil {
		s.counts = make(map[string]int)
	}
	s.counts[key]++
	if s.counts[key] > limit {
		return false, 0, window, nil
	}
	return true, limit - s.counts[key], window, nil
}

type e2eRiskEval struct {
	calls  atomic.Int32
	action string
	err    error
}

func (r *e2eRiskEval) Evaluate(_ context.Context, _ uuid.UUID, _, _ string, _ riskclient.EvaluateRequest) (*riskclient.EvaluateResponse, error) {
	r.calls.Add(1)
	if r.err != nil {
		return nil, r.err
	}
	var resp riskclient.EvaluateResponse
	resp.Assessment.AssessmentID = uuid.New()
	resp.Assessment.DeviceID = uuid.MustParse("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
	resp.Assessment.RiskTier = "LOW"
	resp.Decision.Action = r.action
	return &resp, nil
}

func TestPhase8_DynamicGatewayE2E_RegressionSecurityMultiTenantAndResilience(t *testing.T) {
	// 1. Platform Auth upstream (must remain isolated and working).
	authBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Upstream", "platform-auth")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("auth:" + r.URL.Path))
	}))
	defer authBackend.Close()

	// 2. Tenant A trusted upstream backend.
	var tenantAHits atomic.Int32
	var sawTenantHdr, sawUserHdr, sawDeviceHdr, sawTierHdr, sawPath string
	tenantABackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tenantAHits.Add(1)
		sawTenantHdr = r.Header.Get("X-Tenant-ID")
		sawUserHdr = r.Header.Get("X-User-ID")
		sawDeviceHdr = r.Header.Get("X-Device-ID")
		sawTierHdr = r.Header.Get("X-Risk-Tier")
		sawPath = r.URL.Path
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("tenant-a-ok"))
	}))
	defer tenantABackend.Close()

	// 3. Tenant B trusted upstream backend.
	tenantBBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("tenant-b:" + r.URL.Path + ":" + r.Header.Get("X-Tenant-ID")))
	}))
	defer tenantBBackend.Close()

	tenantA := uuid.New()
	tenantB := uuid.New()
	userA := uuid.New()

	rawAPIKeyB := "gw_live_tenant_b_secret"
	sum := sha256.Sum256([]byte(rawAPIKeyB))
	hashB := hex.EncodeToString(sum[:])

	upA := uuid.New()
	upUntrusted := uuid.New()
	upB := uuid.New()

	rtPayID := uuid.New()
	rtPubID := uuid.New()
	rtSSRFID := uuid.New()
	rtBOrdersID := uuid.New()

	snapA := &routing.TenantSnapshot{
		TenantID:      tenantA,
		ConfigVersion: 1,
		Upstreams: []routing.Upstream{
			{
				UpstreamID: upA, TenantID: tenantA, Name: "svc-a", LBStrategy: "round_robin",
				TimeoutMS: 2000, CBFailureThreshold: 5, CBCooldownMS: 5000, CBHalfOpenMaxCalls: 1,
				IsInternalTrusted: true, IsActive: true,
			},
			{
				UpstreamID: upUntrusted, TenantID: tenantA, Name: "ssrf-target", LBStrategy: "round_robin",
				TimeoutMS: 2000, CBFailureThreshold: 5, CBCooldownMS: 5000, CBHalfOpenMaxCalls: 1,
				IsInternalTrusted: false, IsActive: true,
			},
		},
		Targets: []routing.UpstreamTarget{
			{TargetID: uuid.New(), TenantID: tenantA, UpstreamID: upA, TargetURL: tenantABackend.URL, Weight: 1, IsActive: true},
			{TargetID: uuid.New(), TenantID: tenantA, UpstreamID: upUntrusted, TargetURL: tenantABackend.URL, Weight: 1, IsActive: true},
		},
		Routes: []routing.Route{
			{
				RouteID: rtPayID, TenantID: tenantA, UpstreamID: upA,
				Host: "acme.example.com", HTTPMethod: "POST", PathPattern: "/api/payments",
				AuthMode: "jwt", RiskEnabled: true, RiskFailMode: "closed", IsActive: true,
			},
			{
				RouteID: rtPubID, TenantID: tenantA, UpstreamID: upA,
				Host: "acme.example.com", HTTPMethod: "GET", PathPattern: "/api/products",
				AuthMode: "none", RiskEnabled: false, IsActive: true,
			},
			{
				RouteID: rtSSRFID, TenantID: tenantA, UpstreamID: upUntrusted,
				Host: "acme.example.com", HTTPMethod: "GET", PathPattern: "/api/ssrf",
				AuthMode: "none", RiskEnabled: false, IsActive: true,
			},
		},
		RateLimits: []routing.RouteRateLimit{
			{RouteID: rtPubID, TenantID: tenantA, Enabled: true, RequestsPerWindow: 2, WindowSeconds: 60, KeyStrategy: "ip", FailureMode: "closed"},
		},
	}

	snapB := &routing.TenantSnapshot{
		TenantID:      tenantB,
		ConfigVersion: 1,
		Upstreams: []routing.Upstream{{
			UpstreamID: upB, TenantID: tenantB, Name: "svc-b", LBStrategy: "round_robin",
			TimeoutMS: 2000, CBFailureThreshold: 5, CBCooldownMS: 5000, CBHalfOpenMaxCalls: 1,
			IsInternalTrusted: true, IsActive: true,
		}},
		Targets: []routing.UpstreamTarget{
			{TargetID: uuid.New(), TenantID: tenantB, UpstreamID: upB, TargetURL: tenantBBackend.URL, Weight: 1, IsActive: true},
		},
		Routes: []routing.Route{{
			RouteID: rtBOrdersID, TenantID: tenantB, UpstreamID: upB,
			Host: "*", HTTPMethod: "GET", PathPattern: "/orders/{id}", RewritePath: "/internal/orders/{id}",
			AuthMode: "api_key", RiskEnabled: false, IsActive: true,
		}},
		APIKeys: []routing.APIKey{
			{APIKeyID: uuid.New(), TenantID: tenantB, Name: "b-key", KeyHash: hashB, Status: "ACTIVE"},
		},
	}

	tm := jwt.NewTokenManager("super-secret-production-grade-hmac-key-256bit", "apigateway-auth-service", 15*time.Minute, time.Hour)
	cbMgr := circuitbreaker.NewManager(circuitbreaker.Config{FailureThreshold: 5, Cooldown: 5 * time.Second, HalfOpenMaxCalls: 1})
	riskEval := &e2eRiskEval{action: "ALLOW"}
	rateStore := &e2eRateStore{}

	dynProxy := proxy.NewDynamicProxy(cbMgr, 2*time.Second)
	dynRL := gwmiddleware.DynamicRateLimit(gwmiddleware.DynamicRateLimitConfig{
		Store: rateStore, KeySecret: "super-secret-production-grade-hmac-key-256bit",
	})
	dynRG := gwmiddleware.DynamicRiskGuard(riskEval, 200*time.Millisecond)
	dir := &e2eDirectory{
		hosts: map[string]uuid.UUID{"acme.example.com": tenantA},
		slugs: map[string]uuid.UUID{"beta": tenantB},
	}
	snaps := &e2eSnapshots{snaps: map[uuid.UUID]*routing.TenantSnapshot{tenantA: snapA, tenantB: snapB}}
	resolver := routing.NewTenantResolver(dir, tm, "apigateway-auth-service", time.Minute)
	dispatcher := routing.NewDynamicDispatcher(resolver, snaps, tm, "apigateway-auth-service", dynRL(dynRG(dynProxy)))

	cfg := &config.Config{
		AppEnv:             "test",
		Port:               "0",
		AuthServiceURL:     authBackend.URL,
		ReadTimeout:        5 * time.Second,
		WriteTimeout:       5 * time.Second,
		IdleTimeout:        5 * time.Second,
		ShutdownTimeout:    5 * time.Second,
		CBFailureThreshold: 5,
		CBCooldown:         5 * time.Second,
		CBHalfOpenMaxCalls: 1,
		JWTSecret:          "super-secret-production-grade-hmac-key-256bit",
		JWTIssuer:          "apigateway-auth-service",
	}

	srv, err := NewServer(cfg,
		WithTokenManager(tm),
		WithCircuitBreakerManager(cbMgr),
		WithDynamicHandler(dispatcher),
	)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	router := srv.Router()

	// A. Regression: /healthz and /api/v1/auth/login stay on platform routes.
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://acme.example.com/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for /healthz, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://acme.example.com/api/v1/auth/login", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "auth:/auth/login" {
		t.Fatalf("expected platform auth proxy, got %d (%q)", rec.Code, rec.Body.String())
	}

	// B. Per-route RiskGuard disabled (/api/products) + Rate Limit (2 req/window -> 3rd returns 429).
	for i := 0; i < 2; i++ {
		rec = httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://acme.example.com/api/products", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("product req %d expected 200, got %d", i+1, rec.Code)
		}
	}
	if riskEval.calls.Load() != 0 {
		t.Fatalf("expected 0 risk calls for risk_enabled=false route, got %d", riskEval.calls.Load())
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://acme.example.com/api/products", nil))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on 3rd request, got %d", rec.Code)
	}

	// C. Cross-tenant isolation: Tenant B's JWT rejected with 403 on Tenant A's route.
	tokB, _ := tm.GenerateAccessToken(uuid.New(), tenantB, "member", nil)
	reqCross := httptest.NewRequest(http.MethodPost, "http://acme.example.com/api/payments", nil)
	reqCross.Header.Set("Authorization", "Bearer "+tokB)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, reqCross)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-tenant JWT, got %d", rec.Code)
	}

	// D. Tenant A JWT + RiskGuard ALLOW + spoofed header stripping.
	tokA, _ := tm.GenerateAccessToken(userA, tenantA, "member", nil)
	reqPay := httptest.NewRequest(http.MethodPost, "http://acme.example.com/api/payments", nil)
	reqPay.Header.Set("Authorization", "Bearer "+tokA)
	reqPay.Header.Set("X-Tenant-ID", tenantB.String())
	reqPay.Header.Set("X-User-ID", uuid.NewString())
	reqPay.Header.Set("X-Risk-Tier", "SPOOFED")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, reqPay)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for Tenant A payment, got %d (%s)", rec.Code, rec.Body.String())
	}
	if sawTenantHdr != tenantA.String() || sawUserHdr != userA.String() || sawTierHdr != "LOW" || sawDeviceHdr != "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" || sawPath != "/api/payments" {
		t.Fatalf("unexpected verified headers: tenant=%s user=%s dev=%s tier=%s path=%s", sawTenantHdr, sawUserHdr, sawDeviceHdr, sawTierHdr, sawPath)
	}

	// E. Fail-closed RiskGuard outage returns 503 without calling upstream.
	hitsBefore := tenantAHits.Load()
	riskEval.err = errors.New("risk engine down")
	reqFail := httptest.NewRequest(http.MethodPost, "http://acme.example.com/api/payments", nil)
	reqFail.Header.Set("Authorization", "Bearer "+tokA)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, reqFail)
	if rec.Code != http.StatusServiceUnavailable || tenantAHits.Load() != hitsBefore {
		t.Fatalf("expected 503 and no upstream call on fail-closed outage, got %d", rec.Code)
	}

	// F. Tenant B via /t/beta/orders/42 with API key and RewritePath.
	reqB := httptest.NewRequest(http.MethodGet, "http://gateway.local/t/beta/orders/42", nil)
	reqB.Header.Set("X-API-Key", rawAPIKeyB)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, reqB)
	if rec.Code != http.StatusOK || rec.Body.String() != "tenant-b:/internal/orders/42:"+tenantB.String() {
		t.Fatalf("unexpected Tenant B response: %d %q", rec.Code, rec.Body.String())
	}

	// G. SSRF protection blocks untrusted upstream targeting 127.0.0.1.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://acme.example.com/api/ssrf", nil))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 SSRF block for untrusted 127.0.0.1 target, got %d", rec.Code)
	}
}
