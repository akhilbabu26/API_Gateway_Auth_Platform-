package middleware

import (
	"context"
	"errors"
	"gateway/internal/auth"
	"gateway/internal/riskclient"
	"gateway/internal/routing"
	"net/http"
	"net/http/httptest"
	"platform/jwt"
	"testing"
	"time"

	"github.com/google/uuid"
)

type memRateStore struct {
	counts map[string]int
	err    error
}

func (m *memRateStore) Allow(_ context.Context, key string, limit int, window time.Duration) (bool, int, time.Duration, error) {
	if m.err != nil {
		return false, 0, 0, m.err
	}
	if m.counts == nil {
		m.counts = make(map[string]int)
	}
	m.counts[key]++
	used := m.counts[key]
	if used > limit {
		return false, 0, window, nil
	}
	return true, limit - used, window, nil
}

type stubRiskEval struct {
	calls     int
	lastRoute string
	resp      *riskclient.EvaluateResponse
	err       error
}

func (s *stubRiskEval) Evaluate(_ context.Context, _ uuid.UUID, _, _ string, req riskclient.EvaluateRequest) (*riskclient.EvaluateResponse, error) {
	s.calls++
	s.lastRoute = req.Route
	return s.resp, s.err
}

func TestDynamicRateLimit_PerRoutePoliciesAndFailureMode(t *testing.T) {
	tenantID := uuid.New()
	userID := uuid.New()
	limitedRouteID := uuid.New()
	unlimitedRouteID := uuid.New()

	store := &memRateStore{}
	mw := DynamicRateLimit(DynamicRateLimitConfig{
		Store:     store,
		KeySecret: "test-hmac-secret-32-chars-minimum",
	})

	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	snap := &routing.TenantSnapshot{
		TenantID: tenantID,
		Routes: []routing.Route{
			{RouteID: limitedRouteID, TenantID: tenantID, HTTPMethod: "GET", PathPattern: "/limited", IsActive: true},
			{RouteID: unlimitedRouteID, TenantID: tenantID, HTTPMethod: "GET", PathPattern: "/unlimited", IsActive: true},
		},
		RateLimits: []routing.RouteRateLimit{
			{RouteID: limitedRouteID, TenantID: tenantID, Enabled: true, RequestsPerWindow: 2, WindowSeconds: 60, KeyStrategy: "user", FailureMode: "closed"},
		},
	}

	makeReq := func(rt *routing.Route) *http.Request {
		req := httptest.NewRequest(http.MethodGet, "http://api.example.com"+rt.PathPattern, nil)
		ctx := auth.ContextWithClaims(req.Context(), &jwt.Claims{UserID: userID, TenantID: tenantID})
		ctx = routing.ContextWithRoute(ctx, &routing.RouteContext{
			TenantID: tenantID,
			Snapshot: snap,
			Match:    &routing.MatchedRoute{Route: rt, EffectivePath: rt.PathPattern},
		})
		return req.WithContext(ctx)
	}

	// First 2 requests allowed.
	for i := 0; i < 2; i++ {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, makeReq(&snap.Routes[0]))
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d expected 200, got %d", i+1, rec.Code)
		}
	}

	// 3rd request hits 429.
	rec3 := httptest.NewRecorder()
	handler.ServeHTTP(rec3, makeReq(&snap.Routes[0]))
	if rec3.Code != http.StatusTooManyRequests || rec3.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", rec3.Code)
	}

	// Unlimited route is unaffected.
	recUnlim := httptest.NewRecorder()
	handler.ServeHTTP(recUnlim, makeReq(&snap.Routes[1]))
	if recUnlim.Code != http.StatusOK {
		t.Fatalf("expected 200 for unlimited route, got %d", recUnlim.Code)
	}

	// Backend error with failure_mode=closed returns 503.
	store.err = errors.New("redis down")
	recErr := httptest.NewRecorder()
	handler.ServeHTTP(recErr, makeReq(&snap.Routes[0]))
	if recErr.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on closed failure_mode, got %d", recErr.Code)
	}
}

func TestDynamicRiskGuard_PerRouteActivationAndFailModes(t *testing.T) {
	tenantID := uuid.New()
	deviceID := uuid.New()

	resp := &riskclient.EvaluateResponse{}
	resp.Assessment.AssessmentID = uuid.New()
	resp.Assessment.DeviceID = deviceID
	resp.Assessment.RiskTier = "LOW"
	resp.Decision.Action = "ALLOW"
	eval := &stubRiskEval{resp: resp}

	mw := DynamicRiskGuard(eval, 200*time.Millisecond)
	var sawDeviceID, sawTier string
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ra, ok := RiskAssessmentFromContext(r.Context()); ok {
			sawDeviceID = ra.DeviceID
			sawTier = ra.RiskTier
		}
		w.WriteHeader(http.StatusOK)
	}))

	run := func(rt routing.Route) *httptest.ResponseRecorder {
		sawDeviceID, sawTier = "", ""
		req := httptest.NewRequest(http.MethodPost, "http://api.example.com"+rt.PathPattern, nil)
		req = req.WithContext(routing.ContextWithRoute(req.Context(), &routing.RouteContext{
			TenantID: tenantID,
			Match:    &routing.MatchedRoute{Route: &rt, EffectivePath: rt.PathPattern},
		}))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// 1. RiskEnabled=false skips Risk Engine completely.
	rec := run(routing.Route{RouteID: uuid.New(), PathPattern: "/products", RiskEnabled: false})
	if rec.Code != http.StatusOK || eval.calls != 0 {
		t.Fatalf("expected RiskEnabled=false to skip evaluation, got status=%d calls=%d", rec.Code, eval.calls)
	}

	// 2. RiskEnabled=true with ALLOW populates RiskAssessmentContext and passes normalized PathPattern.
	reqParam := httptest.NewRequest(http.MethodPost, "http://api.example.com/orders/42", nil)
	rtParam := routing.Route{RouteID: uuid.New(), PathPattern: "/orders/{id}", RiskEnabled: true, RiskFailMode: "open"}
	reqParam = reqParam.WithContext(routing.ContextWithRoute(reqParam.Context(), &routing.RouteContext{
		TenantID: tenantID,
		Match:    &routing.MatchedRoute{Route: &rtParam, EffectivePath: "/orders/42"},
	}))
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqParam)
	if rec.Code != http.StatusOK || eval.calls != 1 || sawDeviceID != deviceID.String() || sawTier != "LOW" || eval.lastRoute != "/orders/{id}" {
		t.Fatalf("expected ALLOW with normalized route /orders/{id}, got status=%d calls=%d route=%q dev=%s tier=%s", rec.Code, eval.calls, eval.lastRoute, sawDeviceID, sawTier)
	}

	// 3. RiskEnabled=true with BLOCK returns 403.
	eval.resp.Decision.Action = "BLOCK"
	rec = run(routing.Route{RouteID: uuid.New(), PathPattern: "/payments", RiskEnabled: true, RiskFailMode: "open"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for BLOCK, got %d", rec.Code)
	}

	// 4. Risk engine error + fail_mode=open bypasses with header.
	eval.err = errors.New("timeout")
	rec = run(routing.Route{RouteID: uuid.New(), PathPattern: "/login", RiskEnabled: true, RiskFailMode: "open"})
	if rec.Code != http.StatusOK || rec.Header().Get("X-Risk-Bypassed") != "true" {
		t.Fatalf("expected fail-open 200 with X-Risk-Bypassed, got %d", rec.Code)
	}

	// 5. Risk engine error + fail_mode=closed returns 503.
	rec = run(routing.Route{RouteID: uuid.New(), PathPattern: "/reset", RiskEnabled: true, RiskFailMode: "closed"})
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected fail-closed 503, got %d", rec.Code)
	}
}
