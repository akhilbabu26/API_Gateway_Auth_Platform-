package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"gateway/internal/config"
	"gateway/internal/riskclient"

	"github.com/google/uuid"
)

type stubRiskEval struct {
	action string
	tier   string
}

func (s *stubRiskEval) Evaluate(_ context.Context, _ uuid.UUID, _, _ string, _ riskclient.EvaluateRequest) (*riskclient.EvaluateResponse, error) {
	var resp riskclient.EvaluateResponse
	resp.Assessment.AssessmentID = uuid.New()
	resp.Assessment.DeviceID = uuid.New()
	resp.Assessment.RiskTier = s.tier
	resp.Decision.DecisionID = uuid.New()
	resp.Decision.Action = s.action
	return &resp, nil
}

func TestServer_WithRiskEvaluator(t *testing.T) {
	var upstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		if r.Header.Get("X-Device-ID") == "" || r.Header.Get("X-Risk-Tier") != "LOW" {
			t.Errorf("expected risk headers injected, got device=%q tier=%q", r.Header.Get("X-Device-ID"), r.Header.Get("X-Risk-Tier"))
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	cfg := &config.Config{
		AppEnv:             "test",
		Port:               "8080",
		AuthServiceURL:     upstream.URL,
		ReadTimeout:        5 * time.Second,
		WriteTimeout:       5 * time.Second,
		IdleTimeout:        10 * time.Second,
		ShutdownTimeout:    5 * time.Second,
		CBFailureThreshold: 3,
		CBCooldown:         5 * time.Second,
		CBHalfOpenMaxCalls: 1,
		JWTSecret:          "test-jwt-secret-key-at-least-32-chars",
		JWTIssuer:          "test-issuer",
		RiskEvalTimeout:    200 * time.Millisecond,
	}

	// 1. ALLOW passes through to upstream /api/v1/auth/login -> /auth/login
	srvAllow, err := NewServer(cfg, WithRiskEvaluator(&stubRiskEval{action: "ALLOW", tier: "LOW"}))
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	req1 := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
	req1.Header.Set("X-Tenant-ID", uuid.NewString())
	rec1 := httptest.NewRecorder()
	srvAllow.Router().ServeHTTP(rec1, req1)

	if rec1.Code != http.StatusOK || upstreamHits.Load() != 1 {
		t.Fatalf("expected 200 and 1 upstream hit, got %d (hits=%d)", rec1.Code, upstreamHits.Load())
	}

	// 2. BLOCK rejects with 403 before reaching upstream
	srvBlock, err := NewServer(cfg, WithRiskEvaluator(&stubRiskEval{action: "BLOCK", tier: "HIGH"}))
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	req2 := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
	req2.Header.Set("X-Tenant-ID", uuid.NewString())
	rec2 := httptest.NewRecorder()
	srvBlock.Router().ServeHTTP(rec2, req2)

	if rec2.Code != http.StatusForbidden || upstreamHits.Load() != 1 {
		t.Fatalf("expected 403 and no new upstream hit, got %d (hits=%d)", rec2.Code, upstreamHits.Load())
	}
}
