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
		upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			upstreamCalled.Store(true)
			if r.Header.Get("X-Device-ID") == "" || r.Header.Get("X-Risk-Tier") != "LOW" {
				t.Errorf("expected injected risk headers, got device=%q tier=%q", r.Header.Get("X-Device-ID"), r.Header.Get("X-Risk-Tier"))
			}
			w.WriteHeader(http.StatusOK)
		})

		h := RiskGuard(&stubRiskEvaluator{action: "ALLOW", tier: "LOW"}, cfg)(upstream)
		req := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
		req.Header.Set("X-Tenant-ID", tenantID.String())
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK || !upstreamCalled.Load() {
			t.Fatalf("expected 200 and upstream call, got %d (called=%v)", rec.Code, upstreamCalled.Load())
		}
	})

	t.Run("CHALLENGE returns 403 without calling upstream", func(t *testing.T) {
		var upstreamCalled atomic.Bool
		upstream := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			upstreamCalled.Store(true)
		})

		h := RiskGuard(&stubRiskEvaluator{action: "CHALLENGE", tier: "MEDIUM"}, cfg)(upstream)
		req := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
		req.Header.Set("X-Tenant-ID", tenantID.String())
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden || upstreamCalled.Load() {
			t.Fatalf("expected 403 and no upstream call, got %d", rec.Code)
		}
	})

	t.Run("BLOCK returns 403 without calling upstream", func(t *testing.T) {
		var upstreamCalled atomic.Bool
		upstream := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			upstreamCalled.Store(true)
		})

		h := RiskGuard(&stubRiskEvaluator{action: "BLOCK", tier: "HIGH"}, cfg)(upstream)
		req := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
		req.Header.Set("X-Tenant-ID", tenantID.String())
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden || upstreamCalled.Load() {
			t.Fatalf("expected 403 and no upstream call, got %d", rec.Code)
		}
	})

	t.Run("Fail-closed route returns 503 on Risk Engine outage", func(t *testing.T) {
		upstream := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			t.Fatal("upstream must not be called on fail-closed outage")
		})

		h := RiskGuard(&stubRiskEvaluator{err: errors.New("timeout")}, cfg)(upstream)
		req := httptest.NewRequest(http.MethodPost, "/auth/reset-password", nil)
		req.Header.Set("X-Tenant-ID", tenantID.String())
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 on fail-closed route, got %d", rec.Code)
		}
	})

	t.Run("Fail-open route forwards with X-Risk-Bypassed on Risk Engine outage", func(t *testing.T) {
		var upstreamCalled atomic.Bool
		upstream := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			upstreamCalled.Store(true)
			w.WriteHeader(http.StatusOK)
		})

		h := RiskGuard(&stubRiskEvaluator{err: errors.New("timeout")}, cfg)(upstream)
		req := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
		req.Header.Set("X-Tenant-ID", tenantID.String())
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK || !upstreamCalled.Load() || rec.Header().Get("X-Risk-Bypassed") != "true" {
			t.Fatalf("expected fail-open 200 with X-Risk-Bypassed=true, got %d", rec.Code)
		}
	})
}
