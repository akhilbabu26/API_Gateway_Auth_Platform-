package middleware

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"gateway/internal/riskclient"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

type stubRiskEvaluator struct {
	action string
	tier   string
	err    error
}

func (s *stubRiskEvaluator) Evaluate(_ context.Context, _ uuid.UUID, _, _ string, _ riskclient.EvaluateRequest) (*riskclient.EvaluateResponse, error) {
	if s.err != nil {
		return nil, s.err
	}
	var resp riskclient.EvaluateResponse
	resp.Assessment.AssessmentID = uuid.New()
	resp.Assessment.DeviceID = uuid.New()
	resp.Assessment.RiskTier = s.tier
	resp.Decision.DecisionID = uuid.New()
	resp.Decision.Action = s.action
	return &resp, nil
}

func TestRiskGuard_EnforcementAndResilience(t *testing.T) {
	tenantID := uuid.New()
	cfg := RiskGuardConfig{
		EvalTimeout: 200 * time.Millisecond,
		FailClosedRoutes: map[string]bool{
			"POST /auth/reset-password": true,
		},
	}

	t.Run("ALLOW forwards to upstream with X-Device-ID and X-Risk-Tier", func(t *testing.T) {
		var upstreamCalled atomic.Bool
		app := fiber.New()
		app.Post("/auth/login", RiskGuard(&stubRiskEvaluator{action: "ALLOW", tier: "LOW"}, cfg), func(c *fiber.Ctx) error {
			upstreamCalled.Store(true)
			if c.Get("X-Device-ID") == "" || c.Get("X-Risk-Tier") != "LOW" {
				t.Errorf("expected injected risk headers, got device=%q tier=%q", c.Get("X-Device-ID"), c.Get("X-Risk-Tier"))
			}
			return c.SendStatus(fiber.StatusOK)
		})

		req := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
		req.Header.Set("X-Tenant-ID", tenantID.String())
		resp, err := app.Test(req, -1)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK || !upstreamCalled.Load() {
			t.Fatalf("expected 200 and upstream call, got %d (called=%v)", resp.StatusCode, upstreamCalled.Load())
		}
	})

	t.Run("CHALLENGE returns 403 without calling upstream", func(t *testing.T) {
		var upstreamCalled atomic.Bool
		app := fiber.New()
		app.Post("/auth/login", RiskGuard(&stubRiskEvaluator{action: "CHALLENGE", tier: "MEDIUM"}, cfg), func(c *fiber.Ctx) error {
			upstreamCalled.Store(true)
			return c.SendStatus(fiber.StatusOK)
		})

		req := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
		req.Header.Set("X-Tenant-ID", tenantID.String())
		resp, err := app.Test(req, -1)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusForbidden || upstreamCalled.Load() {
			t.Fatalf("expected 403 and no upstream call, got %d", resp.StatusCode)
		}
	})

	t.Run("BLOCK returns 403 without calling upstream", func(t *testing.T) {
		var upstreamCalled atomic.Bool
		app := fiber.New()
		app.Post("/auth/login", RiskGuard(&stubRiskEvaluator{action: "BLOCK", tier: "HIGH"}, cfg), func(c *fiber.Ctx) error {
			upstreamCalled.Store(true)
			return c.SendStatus(fiber.StatusOK)
		})

		req := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
		req.Header.Set("X-Tenant-ID", tenantID.String())
		resp, err := app.Test(req, -1)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusForbidden || upstreamCalled.Load() {
			t.Fatalf("expected 403 and no upstream call, got %d", resp.StatusCode)
		}
	})

	t.Run("Fail-closed route returns 503 on Risk Engine outage", func(t *testing.T) {
		app := fiber.New()
		app.Post("/auth/reset-password", RiskGuard(&stubRiskEvaluator{err: errors.New("timeout")}, cfg), func(c *fiber.Ctx) error {
			t.Fatal("upstream must not be called on fail-closed outage")
			return nil
		})

		req := httptest.NewRequest(http.MethodPost, "/auth/reset-password", nil)
		req.Header.Set("X-Tenant-ID", tenantID.String())
		resp, err := app.Test(req, -1)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 on fail-closed route, got %d", resp.StatusCode)
		}
	})

	t.Run("Fail-open route forwards with X-Risk-Bypassed on Risk Engine outage", func(t *testing.T) {
		var upstreamCalled atomic.Bool
		app := fiber.New()
		app.Post("/auth/login", RiskGuard(&stubRiskEvaluator{err: errors.New("timeout")}, cfg), func(c *fiber.Ctx) error {
			upstreamCalled.Store(true)
			return c.SendStatus(fiber.StatusOK)
		})

		req := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
		req.Header.Set("X-Tenant-ID", tenantID.String())
		resp, err := app.Test(req, -1)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK || !upstreamCalled.Load() || resp.Header.Get("X-Risk-Bypassed") != "true" {
			t.Fatalf("expected fail-open 200 with X-Risk-Bypassed=true, got %d", resp.StatusCode)
		}
	})

	t.Run("Missing X-Tenant-ID passes through for user-level auth without blocking", func(t *testing.T) {
		var upstreamCalled atomic.Bool
		app := fiber.New()
		app.Post("/auth/register", RiskGuard(&stubRiskEvaluator{action: "BLOCK", tier: "HIGH"}, cfg), func(c *fiber.Ctx) error {
			upstreamCalled.Store(true)
			return c.SendStatus(fiber.StatusCreated)
		})

		req := httptest.NewRequest(http.MethodPost, "/auth/register", nil)
		resp, err := app.Test(req, -1)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusCreated || !upstreamCalled.Load() {
			t.Fatalf("expected 201 and upstream call without X-Tenant-ID, got %d (called=%v)", resp.StatusCode, upstreamCalled.Load())
		}
	})

	t.Run("Malformed non-empty X-Tenant-ID returns 400 INVALID_TENANT_ID", func(t *testing.T) {
		var upstreamCalled atomic.Bool
		app := fiber.New()
		app.Post("/auth/register", RiskGuard(&stubRiskEvaluator{action: "ALLOW", tier: "LOW"}, cfg), func(c *fiber.Ctx) error {
			upstreamCalled.Store(true)
			return c.SendStatus(fiber.StatusCreated)
		})

		req := httptest.NewRequest(http.MethodPost, "/auth/register", nil)
		req.Header.Set("X-Tenant-ID", "not-a-uuid")
		resp, err := app.Test(req, -1)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusBadRequest || upstreamCalled.Load() {
			t.Fatalf("expected 400 without upstream call, got %d", resp.StatusCode)
		}
	})
}
