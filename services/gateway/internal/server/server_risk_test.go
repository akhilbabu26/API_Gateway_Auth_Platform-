package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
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
	rec1 := doRouterTest(t, srvAllow.Router(), req1)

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
	rec2 := doRouterTest(t, srvBlock.Router(), req2)

	if rec2.Code != http.StatusForbidden || upstreamHits.Load() != 1 {
		t.Fatalf("expected 403 and no new upstream hit, got %d (hits=%d)", rec2.Code, upstreamHits.Load())
	}

	// 3. Developer registration via Gateway from Vite origin (http://localhost:5173) works WITHOUT X-Tenant-ID
	preReq := httptest.NewRequest(http.MethodOptions, "/auth/register", nil)
	preReq.Header.Set("Origin", "http://localhost:5173")
	preReq.Header.Set("Access-Control-Request-Method", "POST")
	preReq.Header.Set("Access-Control-Request-Headers", "content-type")
	preRec := doRouterTest(t, srvAllow.Router(), preReq)
	if preRec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 for CORS preflight, got %d", preRec.Code)
	}
	if got := preRec.Header().Get("Access-Control-Allow-Origin"); got != "http://localhost:5173" {
		t.Fatalf("expected Access-Control-Allow-Origin http://localhost:5173, got %q", got)
	}

	var regHits atomic.Int32
	regUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		regHits.Add(1)
		if r.URL.Path != "/auth/register" {
			t.Errorf("expected path /auth/register, got %q", r.URL.Path)
		}
		if r.Header.Get("X-Tenant-ID") != "" {
			t.Errorf("expected no X-Tenant-ID header, got %q", r.Header.Get("X-Tenant-ID"))
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"message":"verification code sent to your email"}`))
	}))
	defer regUpstream.Close()

	cfgReg := *cfg
	cfgReg.AuthServiceURL = regUpstream.URL
	srvReg, err := NewServer(&cfgReg, WithRiskEvaluator(&stubRiskEval{action: "ALLOW", tier: "LOW"}))
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	regReq := httptest.NewRequest(http.MethodPost, "/auth/register", strings.NewReader(`{"name":"Dev User","email":"dev@example.com","password":"Str0ngPass123!"}`))
	regReq.Header.Set("Origin", "http://localhost:5173")
	regReq.Header.Set("Content-Type", "application/json")
	regRec := doRouterTest(t, srvReg.Router(), regReq)

	if regRec.Code != http.StatusCreated || regHits.Load() != 1 {
		t.Fatalf("expected 201 and 1 upstream hit for /auth/register without X-Tenant-ID, got %d (hits=%d, body=%s)", regRec.Code, regHits.Load(), regRec.Body.String())
	}
	if got := regRec.Header().Get("Access-Control-Allow-Origin"); got != "http://localhost:5173" {
		t.Fatalf("expected Access-Control-Allow-Origin http://localhost:5173 on POST response, got %q", got)
	}
}
