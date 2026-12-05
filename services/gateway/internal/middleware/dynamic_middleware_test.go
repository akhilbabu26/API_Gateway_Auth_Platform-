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

	"github.com/gofiber/fiber/v2"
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

	var activeRoute *routing.Route
	app := fiber.New()
	app.Use(func(c *fiber.Ctx) error {
		ctx := auth.ContextWithClaims(c.UserContext(), &jwt.Claims{UserID: userID, TenantID: tenantID})
		ctx = routing.ContextWithRoute(ctx, &routing.RouteContext{
			TenantID: tenantID,
			Snapshot: snap,
			Match:    &routing.MatchedRoute{Route: activeRoute, EffectivePath: activeRoute.PathPattern},
		})
		c.SetUserContext(ctx)
		return c.Next()
	}, mw, func(c *fiber.Ctx) error {
		return c.SendStatus(fiber.StatusOK)
	})

	doReq := func(rt *routing.Route) (int, http.Header) {
		activeRoute = rt
		resp, err := app.Test(httptest.NewRequest(http.MethodGet, "http://api.example.com"+rt.PathPattern, nil), -1)
		if err != nil {
			t.Fatalf("app.Test failed: %v", err)
		}
		defer resp.Body.Close()
		return resp.StatusCode, resp.Header
	}

	// First 2 requests allowed.
	for i := 0; i < 2; i++ {
		if code, _ := doReq(&snap.Routes[0]); code != http.StatusOK {
			t.Fatalf("request %d expected 200, got %d", i+1, code)
		}
	}

	// 3rd request hits 429.
	if code, hdr := doReq(&snap.Routes[0]); code != http.StatusTooManyRequests || hdr.Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", code)
	}

	// Unlimited route is unaffected.
	if code, _ := doReq(&snap.Routes[1]); code != http.StatusOK {
		t.Fatalf("expected 200 for unlimited route, got %d", code)
	}

	// Backend error with failure_mode=closed returns 503.
	store.err = errors.New("redis down")
	if code, _ := doReq(&snap.Routes[0]); code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on closed failure_mode, got %d", code)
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
	var activeRoute routing.Route
	var activeEffPath string

	app := fiber.New()
	app.Use(func(c *fiber.Ctx) error {
		rtCopy := activeRoute
		c.SetUserContext(routing.ContextWithRoute(c.UserContext(), &routing.RouteContext{
			TenantID: tenantID,
			Match:    &routing.MatchedRoute{Route: &rtCopy, EffectivePath: activeEffPath},
		}))
		return c.Next()
	}, mw, func(c *fiber.Ctx) error {
		if ra, ok := RiskAssessmentFromContext(c.UserContext()); ok {
			sawDeviceID = ra.DeviceID
			sawTier = ra.RiskTier
		}
		return c.SendStatus(fiber.StatusOK)
	})

	run := func(rt routing.Route, reqPath string) (int, http.Header) {
		sawDeviceID, sawTier = "", ""
		activeRoute = rt
		activeEffPath = reqPath
		r, err := app.Test(httptest.NewRequest(http.MethodPost, "http://api.example.com"+reqPath, nil), -1)
		if err != nil {
			t.Fatalf("app.Test failed: %v", err)
		}
		defer r.Body.Close()
		return r.StatusCode, r.Header
	}

	// 1. RiskEnabled=false skips Risk Engine completely.
	if code, _ := run(routing.Route{RouteID: uuid.New(), PathPattern: "/products", RiskEnabled: false}, "/products"); code != http.StatusOK || eval.calls != 0 {
		t.Fatalf("expected RiskEnabled=false to skip evaluation, got status=%d calls=%d", code, eval.calls)
	}

	// 2. RiskEnabled=true with ALLOW populates RiskAssessmentContext and passes normalized PathPattern.
	if code, _ := run(routing.Route{RouteID: uuid.New(), PathPattern: "/orders/{id}", RiskEnabled: true, RiskFailMode: "open"}, "/orders/42"); code != http.StatusOK || eval.calls != 1 || sawDeviceID != deviceID.String() || sawTier != "LOW" || eval.lastRoute != "/orders/{id}" {
		t.Fatalf("expected ALLOW with normalized route /orders/{id}, got status=%d calls=%d route=%q dev=%s tier=%s", code, eval.calls, eval.lastRoute, sawDeviceID, sawTier)
	}

	// 3. RiskEnabled=true with BLOCK returns 403.
	eval.resp.Decision.Action = "BLOCK"
	if code, _ := run(routing.Route{RouteID: uuid.New(), PathPattern: "/payments", RiskEnabled: true, RiskFailMode: "open"}, "/payments"); code != http.StatusForbidden {
		t.Fatalf("expected 403 for BLOCK, got %d", code)
	}

	// 4. Risk engine error + fail_mode=open bypasses with header.
	eval.err = errors.New("timeout")
	if code, hdr := run(routing.Route{RouteID: uuid.New(), PathPattern: "/login", RiskEnabled: true, RiskFailMode: "open"}, "/login"); code != http.StatusOK || hdr.Get("X-Risk-Bypassed") != "true" {
		t.Fatalf("expected fail-open 200 with X-Risk-Bypassed, got %d", code)
	}

	// 5. Risk engine error + fail_mode=closed returns 503.
	if code, _ := run(routing.Route{RouteID: uuid.New(), PathPattern: "/reset", RiskEnabled: true, RiskFailMode: "closed"}, "/reset"); code != http.StatusServiceUnavailable {
		t.Fatalf("expected fail-closed 503, got %d", code)
	}
}
