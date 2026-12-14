package server

import (
	"context"
	"encoding/json"
	"gateway/internal/auth"
	"gateway/internal/config"
	"gateway/internal/proxy"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"platform/circuitbreaker"
	"platform/jwt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/requestid"
	"github.com/google/uuid"
	"github.com/valyala/fasthttp"
)

func doRouterTest(t *testing.T, app *fiber.App, req *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	if req.RemoteAddr != "" {
		if tcpAddr, err := net.ResolveTCPAddr("tcp", req.RemoteAddr); err == nil {
			var fctx fasthttp.RequestCtx
			fctx.Init(&fasthttp.Request{}, tcpAddr, nil)
			fctx.Request.Header.SetMethod(req.Method)
			fctx.Request.SetRequestURI(req.URL.RequestURI())
			if req.Host != "" {
				fctx.Request.SetHost(req.Host)
			}
			for k, vals := range req.Header {
				for _, v := range vals {
					fctx.Request.Header.Add(k, v)
				}
			}
			if req.Body != nil {
				bodyBytes, _ := io.ReadAll(req.Body)
				fctx.Request.SetBody(bodyBytes)
			}
			app.Handler()(&fctx)

			rec := httptest.NewRecorder()
			fctx.Response.Header.VisitAll(func(k, v []byte) {
				rec.Header().Add(string(k), string(v))
			})
			rec.Code = fctx.Response.StatusCode()
			_, _ = rec.Body.Write(fctx.Response.Body())
			return rec
		}
	}

	resp, err := app.Test(req, -1)
	if err != nil {
		t.Fatalf("app.Test failed: %v", err)
	}
	defer resp.Body.Close()
	rec := httptest.NewRecorder()
	for k, vals := range resp.Header {
		for _, v := range vals {
			rec.Header().Add(k, v)
		}
	}
	rec.Code = resp.StatusCode
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	_, _ = rec.Body.Write(body)
	return rec
}

func TestHealthEndpoints(t *testing.T) {
	cfg := &config.Config{
		AppEnv:             "test",
		Port:               "8080",
		AuthServiceURL:     "http://localhost:8081",
		ReadTimeout:        5 * time.Second,
		WriteTimeout:       5 * time.Second,
		IdleTimeout:        10 * time.Second,
		CBFailureThreshold: 5,
		CBCooldown:         30 * time.Second,
		CBHalfOpenMaxCalls: 2,
	}

	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("failed to create server: %v", err)
	}

	t.Run("GET /healthz returns 200 UP", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		rec := doRouterTest(t, srv.Router(), req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
		}

		var resp HealthResponse
		if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
			t.Fatalf("failed to decode json body: %v", err)
		}

		if resp.Status != "UP" {
			t.Errorf("Status = %q, want UP", resp.Status)
		}
		if resp.Service != "api-gateway" {
			t.Errorf("Service = %q, want api-gateway", resp.Service)
		}
		if resp.Environment != "test" {
			t.Errorf("Environment = %q, want test", resp.Environment)
		}
	})

	t.Run("GET /readyz returns 200 READY", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
		rec := doRouterTest(t, srv.Router(), req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
		}

		var resp HealthResponse
		if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
			t.Fatalf("failed to decode json body: %v", err)
		}

		if resp.Status != "READY" {
			t.Errorf("Status = %q, want READY", resp.Status)
		}
	})

	t.Run("RequestID middleware sets response header and propagates context", func(t *testing.T) {
		var capturedContextReqID string
		// Handler does NOT manually set the response header; it only observes the context
		srv.Router().Get("/test-request-id", func(c *fiber.Ctx) error {
			capturedContextReqID, _ = c.Locals(requestid.ConfigDefault.ContextKey).(string)
			return c.SendStatus(fiber.StatusOK)
		})

		req := httptest.NewRequest(http.MethodGet, "/test-request-id", nil)
		rec := doRouterTest(t, srv.Router(), req)

		// 1. Verify downstream handler received the generated RequestID in context
		if capturedContextReqID == "" {
			t.Error("expected downstream handler to receive non-empty RequestID in context")
		}

		// 2. Verify middleware automatically populated X-Request-Id response header
		responseHeaderReqID := rec.Header().Get("X-Request-Id")
		if responseHeaderReqID == "" {
			t.Error("expected X-Request-Id response header to be set by middleware")
		}

		// 3. Verify response header matches the context ID
		if responseHeaderReqID != capturedContextReqID {
			t.Errorf("response header %q != context %q", responseHeaderReqID, capturedContextReqID)
		}
	})

	t.Run("RequestID middleware preserves and echoes incoming client X-Request-Id", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		req.Header.Set("X-Request-Id", "client-trace-abc-123")
		rec := doRouterTest(t, srv.Router(), req)

		if got := rec.Header().Get("X-Request-Id"); got != "client-trace-abc-123" {
			t.Errorf("expected echoed X-Request-Id = %q, got %q", "client-trace-abc-123", got)
		}
	})

	t.Run("Unknown route returns 404", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/nonexistent", nil)
		rec := doRouterTest(t, srv.Router(), req)

		if rec.Code != http.StatusNotFound {
			t.Fatalf("status = %d, want %d", rec.Code, http.StatusNotFound)
		}
	})
}

func TestServerReverseProxyRouting(t *testing.T) {
	var (
		receivedPath   string
		receivedMethod string
		receivedBody   string
	)

	// Mock Auth Service upstream
	mockAuthService := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedPath = r.URL.Path
		receivedMethod = r.Method
		b, _ := io.ReadAll(r.Body)
		receivedBody = string(b)

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"message":"auth successful"}`))
	}))
	defer mockAuthService.Close()

	cfg := &config.Config{
		AppEnv:             "test",
		Port:               "8080",
		AuthServiceURL:     mockAuthService.URL,
		ReadTimeout:        5 * time.Second,
		WriteTimeout:       5 * time.Second,
		IdleTimeout:        10 * time.Second,
		CBFailureThreshold: 5,
		CBCooldown:         30 * time.Second,
		CBHalfOpenMaxCalls: 2,
	}

	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("failed to create server: %v", err)
	}

	t.Run("Route /auth/login forwards to upstream /auth/login", func(t *testing.T) {
		body := `{"email":"user@test.com","password":"secret"}`
		req := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Tenant-ID", "e68cecb7-4f93-41bb-b0db-6a68579df201")
		rec := doRouterTest(t, srv.Router(), req)

		if rec.Code != http.StatusOK {
			t.Fatalf("Status = %d, want 200", rec.Code)
		}
		if receivedPath != "/auth/login" {
			t.Errorf("Upstream path = %q, want /auth/login", receivedPath)
		}
		if receivedMethod != http.MethodPost {
			t.Errorf("Upstream method = %q, want POST", receivedMethod)
		}
		if receivedBody != body {
			t.Errorf("Upstream body = %q, want %q", receivedBody, body)
		}
		// Confirm X-Request-Id is present in response
		if rec.Header().Get("X-Request-Id") == "" {
			t.Error("Expected X-Request-Id header on response")
		}
	})

	t.Run("Route /api/v1/auth/register strips /api/v1 and forwards to upstream /auth/register", func(t *testing.T) {
		body := `{"email":"new@test.com","password":"secret"}`
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/register", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := doRouterTest(t, srv.Router(), req)

		if rec.Code != http.StatusOK {
			t.Fatalf("Status = %d, want 200", rec.Code)
		}
		if receivedPath != "/auth/register" {
			t.Errorf("Upstream path = %q, want /auth/register (prefix /api/v1 must be stripped)", receivedPath)
		}
		if receivedMethod != http.MethodPost {
			t.Errorf("Upstream method = %q, want POST", receivedMethod)
		}
	})

	t.Run("Route /api/v1/authenticate does not match auth proxy and returns 404", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/authenticate", nil)
		rec := doRouterTest(t, srv.Router(), req)

		if rec.Code != http.StatusNotFound {
			t.Fatalf("Status = %d, want 404 Not Found for non-matching route", rec.Code)
		}
	})

	t.Run("Route /auth bare path forwards to upstream /auth", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/auth", nil)
		rec := doRouterTest(t, srv.Router(), req)

		if rec.Code != http.StatusOK {
			t.Fatalf("Status = %d, want 200", rec.Code)
		}
		if receivedPath != "/auth" {
			t.Errorf("Upstream path = %q, want /auth", receivedPath)
		}
	})

	t.Run("Route /api/v1/auth bare path forwards to upstream /auth", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/auth", nil)
		rec := doRouterTest(t, srv.Router(), req)

		if rec.Code != http.StatusOK {
			t.Fatalf("Status = %d, want 200", rec.Code)
		}
		if receivedPath != "/auth" {
			t.Errorf("Upstream path = %q, want /auth", receivedPath)
		}
	})

	t.Run("Health endpoints remain local to gateway and do not hit upstream", func(t *testing.T) {
		receivedPath = ""
		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		rec := doRouterTest(t, srv.Router(), req)

		if rec.Code != http.StatusOK {
			t.Fatalf("Status = %d, want 200", rec.Code)
		}
		if receivedPath != "" {
			t.Errorf("Expected healthz to NOT hit upstream, but upstream received path %q", receivedPath)
		}
	})
}

// mockClock implements circuitbreaker.Clock for deterministic time manipulation in tests.
type mockClock struct {
	sync.Mutex
	now time.Time
}

func newMockClock(initial time.Time) *mockClock {
	return &mockClock{now: initial}
}

func (m *mockClock) Now() time.Time {
	m.Lock()
	defer m.Unlock()
	return m.now
}

func (m *mockClock) Advance(d time.Duration) {
	m.Lock()
	defer m.Unlock()
	m.now = m.now.Add(d)
}

func TestServerCircuitBreakerIntegration(t *testing.T) {
	var (
		upstreamHits   int
		upstreamStatus int
	)

	mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits++
		w.WriteHeader(upstreamStatus)
		_, _ = w.Write([]byte(`{"upstream":"response"}`))
	}))
	defer mockServer.Close()

	clock := newMockClock(time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC))

	cbCfg := circuitbreaker.Config{
		FailureThreshold: 3,
		Cooldown:         10 * time.Second,
		HalfOpenMaxCalls: 2,
		Clock:            clock,
	}
	cbManager := circuitbreaker.NewManager(cbCfg)

	cfg := &config.Config{
		AppEnv:             "test",
		Port:               "8080",
		AuthServiceURL:     mockServer.URL,
		ReadTimeout:        5 * time.Second,
		WriteTimeout:       5 * time.Second,
		IdleTimeout:        10 * time.Second,
		CBFailureThreshold: 3,
		CBCooldown:         10 * time.Second,
		CBHalfOpenMaxCalls: 2,
	}

	srv, err := NewServer(cfg, WithCircuitBreakerManager(cbManager))
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	authBreaker, err := cbManager.GetOrCreate("auth-service")
	if err != nil {
		t.Fatalf("failed to retrieve auth breaker: %v", err)
	}

	// 1. Initial State is CLOSED - requests succeed
	upstreamStatus = http.StatusOK
	rec := doRouterTest(t, srv.Router(), httptest.NewRequest(http.MethodGet, "/auth/test", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("initial request status = %d, want 200", rec.Code)
	}
	if authBreaker.State() != circuitbreaker.StateClosed {
		t.Fatalf("expected breaker to be CLOSED, got %s", authBreaker.State())
	}

	// 2. Simulate 3 consecutive 500 errors to trip the circuit breaker
	upstreamStatus = http.StatusInternalServerError
	for i := 0; i < 3; i++ {
		rec = doRouterTest(t, srv.Router(), httptest.NewRequest(http.MethodGet, "/auth/test", nil))
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("failure request #%d status = %d, want 500", i+1, rec.Code)
		}
	}

	// 3. Breaker is now OPEN
	if authBreaker.State() != circuitbreaker.StateOpen {
		t.Fatalf("expected breaker to be OPEN after 3 failures, got %s", authBreaker.State())
	}

	// 4. In OPEN state: request is rejected with HTTP 503 without contacting upstream
	hitsBeforeOpenCheck := upstreamHits
	rec = doRouterTest(t, srv.Router(), httptest.NewRequest(http.MethodGet, "/auth/test", nil))

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected status 503 Service Unavailable when OPEN, got %d", rec.Code)
	}
	if upstreamHits != hitsBeforeOpenCheck {
		t.Errorf("upstream was contacted while breaker was OPEN (hits: %d, expected %d)", upstreamHits, hitsBeforeOpenCheck)
	}

	var errResp proxy.ErrorResponse
	if err := json.NewDecoder(rec.Body).Decode(&errResp); err != nil {
		t.Fatalf("failed to decode 503 JSON error: %v", err)
	}
	if errResp.Error != "Service Unavailable" {
		t.Errorf("expected Error = %q, got %q", "Service Unavailable", errResp.Error)
	}

	// 5. Shared state check: Verify prefixed route /api/v1/auth/test is ALSO rejected with 503
	rec = doRouterTest(t, srv.Router(), httptest.NewRequest(http.MethodGet, "/api/v1/auth/test", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected /api/v1/auth route to share breaker state and return 503, got %d", rec.Code)
	}

	// 6. Advance clock to expire cooldown -> state becomes HALF-OPEN
	clock.Advance(11 * time.Second)

	// In HALF-OPEN state, allow up to HalfOpenMaxCalls (2) trial calls.
	// Test successful trial: upstream returns 200 OK.
	upstreamStatus = http.StatusOK
	rec = doRouterTest(t, srv.Router(), httptest.NewRequest(http.MethodGet, "/auth/test", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("trial request status = %d, want 200", rec.Code)
	}

	// Breaker should now be CLOSED again
	if authBreaker.State() != circuitbreaker.StateClosed {
		t.Fatalf("expected breaker to close after successful trial, got %s", authBreaker.State())
	}

	// 7. Test failed trial in HALF-OPEN reopening breaker:
	// Trip breaker again
	upstreamStatus = http.StatusBadGateway // 502 counts as failure
	for i := 0; i < 3; i++ {
		rec = doRouterTest(t, srv.Router(), httptest.NewRequest(http.MethodGet, "/auth/test", nil))
	}
	if authBreaker.State() != circuitbreaker.StateOpen {
		t.Fatalf("expected breaker to be OPEN, got %s", authBreaker.State())
	}

	// Advance clock past cooldown
	clock.Advance(11 * time.Second)

	// Next trial fails (500)
	upstreamStatus = http.StatusInternalServerError
	rec = doRouterTest(t, srv.Router(), httptest.NewRequest(http.MethodGet, "/auth/test", nil))

	// Should immediately reopen
	if authBreaker.State() != circuitbreaker.StateOpen {
		t.Fatalf("expected breaker to reopen after failed trial, got %s", authBreaker.State())
	}

	// Subsequent request rejected with 503
	rec = doRouterTest(t, srv.Router(), httptest.NewRequest(http.MethodGet, "/auth/test", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 after breaker reopened, got %d", rec.Code)
	}
}

func TestServerCircuitBreakerConcurrentSafety(t *testing.T) {
	mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer mockServer.Close()

	cfg := &config.Config{
		AppEnv:             "test",
		Port:               "8080",
		AuthServiceURL:     mockServer.URL,
		ReadTimeout:        5 * time.Second,
		WriteTimeout:       5 * time.Second,
		IdleTimeout:        10 * time.Second,
		CBFailureThreshold: 5,
		CBCooldown:         10 * time.Second,
		CBHalfOpenMaxCalls: 2,
	}

	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	const concurrency = 25
	var wg sync.WaitGroup
	wg.Add(concurrency)

	for i := 0; i < concurrency; i++ {
		go func(id int) {
			defer wg.Done()
			path := "/auth/login"
			if id%2 == 0 {
				path = "/api/v1/auth/register"
			}
			req := httptest.NewRequest(http.MethodGet, path, nil)
			rec := doRouterTest(t, srv.Router(), req)

			if rec.Code != http.StatusOK {
				t.Errorf("concurrent request failed: status = %d", rec.Code)
			}
		}(i)
	}

	wg.Wait()
}

// fakeRateLimitStore implements platform/ratelimit.Store for deterministic in-memory testing.
type fakeRateLimitStore struct {
	sync.Mutex
	limits    map[string]int
	maxLimit  int
	failError error
}

func newFakeRateLimitStore(maxLimit int) *fakeRateLimitStore {
	return &fakeRateLimitStore{
		limits:   make(map[string]int),
		maxLimit: maxLimit,
	}
}

func (f *fakeRateLimitStore) Allow(_ context.Context, key string, limit int, _ time.Duration) (bool, int, time.Duration, error) {
	f.Lock()
	defer f.Unlock()

	if f.failError != nil {
		return false, 0, 0, f.failError
	}

	count := f.limits[key]
	if count >= limit {
		return false, 0, 5 * time.Second, nil
	}

	f.limits[key] = count + 1
	remaining := limit - (count + 1)
	return true, remaining, 5 * time.Second, nil
}

func TestServerRateLimiterIntegration(t *testing.T) {
	var upstreamHits int
	mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits++
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"upstream":"auth-ok"}`))
	}))
	defer mockServer.Close()

	fakeStore := newFakeRateLimitStore(2) // Allow 2 requests per window

	cfg := &config.Config{
		AppEnv:               "test",
		Port:                 "8080",
		AuthServiceURL:       mockServer.URL,
		ReadTimeout:          5 * time.Second,
		WriteTimeout:         5 * time.Second,
		IdleTimeout:          10 * time.Second,
		CBFailureThreshold:   5,
		CBCooldown:           30 * time.Second,
		CBHalfOpenMaxCalls:   2,
		RateLimitEnabled:     true,
		RedisURL:             "redis://localhost:6379/0",
		RateLimitRequests:    2,
		RateLimitWindow:      1 * time.Minute,
		RateLimitFailureMode: "open",
		RateLimitKeySecret:   "this-is-a-valid-32-char-secret-key-1234",
		TrustedProxies:       []string{"10.0.0.0/8"},
	}

	srv, err := NewServer(cfg, WithRateLimitStore(fakeStore))
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	t.Run("Requests within quota are allowed and return rate limit headers", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
		req.RemoteAddr = "192.0.2.1:1234"
		rec := doRouterTest(t, srv.Router(), req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if rec.Header().Get("X-RateLimit-Limit") != "2" {
			t.Errorf("X-RateLimit-Limit = %q, want 2", rec.Header().Get("X-RateLimit-Limit"))
		}
		if rec.Header().Get("X-RateLimit-Remaining") != "1" {
			t.Errorf("X-RateLimit-Remaining = %q, want 1", rec.Header().Get("X-RateLimit-Remaining"))
		}
		if rec.Header().Get("X-RateLimit-Reset") == "" {
			t.Error("expected X-RateLimit-Reset header to be present")
		}
	})

	t.Run("Requests exceeding quota receive HTTP 429 and do not hit upstream", func(t *testing.T) {
		// Second request consumes the remaining quota
		req2 := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
		req2.RemoteAddr = "192.0.2.1:1234"
		rec2 := doRouterTest(t, srv.Router(), req2)
		if rec2.Code != http.StatusOK {
			t.Fatalf("request 2 status = %d, want 200", rec2.Code)
		}

		hitsBeforeRejection := upstreamHits

		// Third request exceeds quota
		req3 := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
		req3.RemoteAddr = "192.0.2.1:1234"
		rec3 := doRouterTest(t, srv.Router(), req3)

		if rec3.Code != http.StatusTooManyRequests {
			t.Fatalf("request 3 status = %d, want 429 Too Many Requests", rec3.Code)
		}
		if rec3.Header().Get("Retry-After") == "" {
			t.Error("expected Retry-After header on 429 response")
		}
		if rec3.Header().Get("X-RateLimit-Remaining") != "0" {
			t.Errorf("X-RateLimit-Remaining = %q, want 0", rec3.Header().Get("X-RateLimit-Remaining"))
		}
		if !strings.Contains(rec3.Body.String(), "RATE_LIMIT_EXCEEDED") {
			t.Errorf("body missing RATE_LIMIT_EXCEEDED: %s", rec3.Body.String())
		}
		// Confirm upstream was not contacted for the rejected request
		if upstreamHits != hitsBeforeRejection {
			t.Errorf("upstream hits increased during rate-limit rejection: got %d, want %d", upstreamHits, hitsBeforeRejection)
		}
	})

	t.Run("Different IP addresses have independent quotas", func(t *testing.T) {
		// Peer 192.0.2.2 has not made requests yet, so it should be allowed
		req := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
		req.RemoteAddr = "192.0.2.2:5678"
		rec := doRouterTest(t, srv.Router(), req)

		if rec.Code != http.StatusOK {
			t.Fatalf("different IP status = %d, want 200", rec.Code)
		}
		if rec.Header().Get("X-RateLimit-Remaining") != "1" {
			t.Errorf("expected peer 192.0.2.2 remaining quota = 1, got %s", rec.Header().Get("X-RateLimit-Remaining"))
		}
	})

	t.Run("Untrusted peers cannot spoof their IP using X-Forwarded-For", func(t *testing.T) {
		// Peer 192.0.2.1 is already exhausted. If it tries to spoof X-Forwarded-For: 203.0.113.50,
		// the limiter must ignore it because 192.0.2.1 is NOT in TrustedProxies (10.0.0.0/8).
		req := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
		req.RemoteAddr = "192.0.2.1:1234"
		req.Header.Set("X-Forwarded-For", "203.0.113.50")
		rec := doRouterTest(t, srv.Router(), req)

		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("untrusted spoofed peer status = %d, want 429 Too Many Requests", rec.Code)
		}
	})

	t.Run("Trusted proxy peers resolve client IP from X-Forwarded-For", func(t *testing.T) {
		// Peer 10.0.0.5 is trusted (matches 10.0.0.0/8). It forwards client 198.51.100.99.
		req := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
		req.RemoteAddr = "10.0.0.5:4321"
		req.Header.Set("X-Forwarded-For", "198.51.100.99")
		rec := doRouterTest(t, srv.Router(), req)

		if rec.Code != http.StatusOK {
			t.Fatalf("trusted proxy status = %d, want 200", rec.Code)
		}
	})

	t.Run("Both /auth and /api/v1/auth share the same global IP policy", func(t *testing.T) {
		// Use fresh IP 192.0.2.50. It consumes 2 calls across both routes.
		req1 := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
		req1.RemoteAddr = "192.0.2.50:9999"
		rec1 := doRouterTest(t, srv.Router(), req1)
		if rec1.Code != http.StatusOK {
			t.Fatalf("call 1 status = %d, want 200", rec1.Code)
		}

		req2 := httptest.NewRequest(http.MethodPost, "/api/v1/auth/register", nil)
		req2.RemoteAddr = "192.0.2.50:9999"
		rec2 := doRouterTest(t, srv.Router(), req2)
		if rec2.Code != http.StatusOK {
			t.Fatalf("call 2 status = %d, want 200", rec2.Code)
		}

		// Third call on either route must be rejected
		req3 := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
		req3.RemoteAddr = "192.0.2.50:9999"
		rec3 := doRouterTest(t, srv.Router(), req3)

		if rec3.Code != http.StatusTooManyRequests {
			t.Fatalf("call 3 status = %d, want 429", rec3.Code)
		}
	})

	t.Run("Health endpoints /healthz and /readyz bypass rate limiting", func(t *testing.T) {
		// Exhausted IP 192.0.2.1 hits health checks
		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		req.RemoteAddr = "192.0.2.1:1234"
		rec := doRouterTest(t, srv.Router(), req)

		if rec.Code != http.StatusOK {
			t.Fatalf("/healthz status = %d, want 200", rec.Code)
		}
		// Confirm health endpoints do not carry rate limit headers
		if rec.Header().Get("X-RateLimit-Limit") != "" {
			t.Error("expected /healthz to NOT have X-RateLimit-Limit header")
		}

		reqReady := httptest.NewRequest(http.MethodGet, "/readyz", nil)
		reqReady.RemoteAddr = "192.0.2.1:1234"
		recReady := doRouterTest(t, srv.Router(), reqReady)

		if recReady.Code != http.StatusOK {
			t.Fatalf("/readyz status = %d, want 200", recReady.Code)
		}
	})

	t.Run("FailOpen allows traffic when store encounters an error", func(t *testing.T) {
		fakeStore.Lock()
		fakeStore.failError = io.ErrUnexpectedEOF // simulate network error
		fakeStore.Unlock()

		req := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
		req.RemoteAddr = "192.0.2.99:1111"
		rec := doRouterTest(t, srv.Router(), req)

		// Under FailOpen, the request must continue to upstream and return 200 OK
		if rec.Code != http.StatusOK {
			t.Fatalf("FailOpen status = %d, want 200", rec.Code)
		}

		fakeStore.Lock()
		fakeStore.failError = nil
		fakeStore.Unlock()
	})

	t.Run("FailClosed returns HTTP 503 when store encounters an error", func(t *testing.T) {
		cfgClosed := *cfg
		cfgClosed.RateLimitFailureMode = "closed"

		srvClosed, err := NewServer(&cfgClosed, WithRateLimitStore(fakeStore))
		if err != nil {
			t.Fatalf("failed to create FailClosed server: %v", err)
		}

		fakeStore.Lock()
		fakeStore.failError = io.ErrUnexpectedEOF
		fakeStore.Unlock()

		req := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
		req.RemoteAddr = "192.0.2.99:2222"
		rec := doRouterTest(t, srvClosed.Router(), req)

		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("FailClosed status = %d, want 503 Service Unavailable", rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "RATE_LIMIT_UNAVAILABLE") {
			t.Errorf("expected RATE_LIMIT_UNAVAILABLE in body: %s", rec.Body.String())
		}

		fakeStore.Lock()
		fakeStore.failError = nil
		fakeStore.Unlock()
	})
}

func TestServerJWTAuthentication(t *testing.T) {
	var receivedUpstreamHeaders http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedUpstreamHeaders = r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"upstream":"ok"}`))
	}))
	defer upstream.Close()

	cfg := &config.Config{
		AppEnv:             "test",
		Port:               "8080",
		AuthServiceURL:     upstream.URL,
		ReadTimeout:        5 * time.Second,
		WriteTimeout:       5 * time.Second,
		IdleTimeout:        10 * time.Second,
		CBFailureThreshold: 5,
		CBCooldown:         30 * time.Second,
		CBHalfOpenMaxCalls: 2,
		RateLimitEnabled:   false,
		JWTSecret:          "server-test-jwt-secret-minimum-32-characters!",
		JWTIssuer:          "server-test-issuer",
	}

	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("failed to create server: %v", err)
	}

	tm := srv.TokenManager()
	if tm == nil {
		t.Fatal("expected srv.TokenManager() to be non-nil")
	}

	// 1. Verify Public routes do NOT require JWT authentication
	t.Run("public routes accessible without JWT", func(t *testing.T) {
		publicPaths := []string{
			"/healthz",
			"/readyz",
			"/auth/login",
			"/api/v1/auth/login",
			"/auth/register",
			"/api/v1/auth/refresh",
		}

		for _, path := range publicPaths {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			rec := doRouterTest(t, srv.Router(), req)

			if rec.Code != http.StatusOK {
				t.Errorf("Path %s returned status %d, want 200 OK without JWT", path, rec.Code)
			}
			if val := receivedUpstreamHeaders.Get("X-User-ID"); val != "" {
				t.Errorf("expected no X-User-ID on unauthenticated request, got %q", val)
			}
		}
	})

	// 2. Mount a protected subroute group using srv.JWTAuthMiddleware()
	var (
		capturedClaimsInProtectedHandler *jwt.Claims
		protectedHandlerInvoked          bool
	)

	srv.Router().Get("/api/v1/protected/profile", srv.JWTAuthMiddleware(), func(c *fiber.Ctx) error {
		protectedHandlerInvoked = true
		claims, _ := auth.ClaimsFromContext(c.UserContext())
		capturedClaimsInProtectedHandler = claims
		return c.SendStatus(fiber.StatusOK)
	})

	t.Run("protected route rejects request without token", func(t *testing.T) {
		protectedHandlerInvoked = false
		req := httptest.NewRequest(http.MethodGet, "/api/v1/protected/profile", nil)
		rec := doRouterTest(t, srv.Router(), req)

		if protectedHandlerInvoked {
			t.Error("protected handler should not have been invoked")
		}
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401 Unauthorized", rec.Code)
		}
	})

	t.Run("protected route rejects invalid token", func(t *testing.T) {
		protectedHandlerInvoked = false
		req := httptest.NewRequest(http.MethodGet, "/api/v1/protected/profile", nil)
		req.Header.Set("Authorization", "Bearer invalid.jwt.token")
		rec := doRouterTest(t, srv.Router(), req)

		if protectedHandlerInvoked {
			t.Error("protected handler should not have been invoked")
		}
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401 Unauthorized", rec.Code)
		}
	})

	t.Run("protected route accepts valid token and populates context", func(t *testing.T) {
		protectedHandlerInvoked = false
		userID := uuid.New()
		tenantID := uuid.New()
		email := "tester@domain.com"
		roles := []string{"analyst"}

		tokenStr, err := tm.GenerateAccessToken(userID, tenantID, email, roles)
		if err != nil {
			t.Fatalf("failed to generate access token: %v", err)
		}

		req := httptest.NewRequest(http.MethodGet, "/api/v1/protected/profile", nil)
		req.Header.Set("Authorization", "Bearer "+tokenStr)
		rec := doRouterTest(t, srv.Router(), req)

		if !protectedHandlerInvoked {
			t.Error("expected protected handler to be invoked")
		}
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 OK", rec.Code)
		}
		if capturedClaimsInProtectedHandler == nil {
			t.Fatal("expected claims in handler context to be non-nil")
		}
		if capturedClaimsInProtectedHandler.UserID != userID {
			t.Errorf("UserID = %v, want %v", capturedClaimsInProtectedHandler.UserID, userID)
		}
		if capturedClaimsInProtectedHandler.TenantID != tenantID {
			t.Errorf("TenantID = %v, want %v", capturedClaimsInProtectedHandler.TenantID, tenantID)
		}
	})
}

func TestTenantAndAuthGatewayRouting(t *testing.T) {
	var (
		receivedPath    string
		receivedHeaders http.Header
	)
	mockAuth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedPath = r.URL.Path
		receivedHeaders = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	defer mockAuth.Close()

	cfg := &config.Config{
		Port:               "8080",
		AppEnv:             "test",
		AuthServiceURL:     mockAuth.URL,
		JWTSecret:          "super-secret-gateway-test-key-32chars!!",
		JWTIssuer:          "test-issuer",
		ReadTimeout:        5 * time.Second,
		WriteTimeout:       5 * time.Second,
		IdleTimeout:        10 * time.Second,
		CBFailureThreshold: 5,
		CBCooldown:         30 * time.Second,
		CBHalfOpenMaxCalls: 2,
	}

	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	tm := jwt.NewTokenManager(cfg.JWTSecret, cfg.JWTIssuer, 15*time.Minute, time.Hour)

	t.Run("POST /tenants/register is public and strips spoofed identity headers", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/tenants/register", nil)
		req.Header.Set("X-Tenant-ID", "spoofed-tenant")
		req.Header.Set("X-User-ID", "spoofed-user")
		req.Header.Set("X-User-Roles", "admin")
		rec := doRouterTest(t, srv.Router(), req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if receivedPath != "/tenants/register" {
			t.Errorf("upstream path = %q, want /tenants/register", receivedPath)
		}
		for _, hdr := range []string{"X-Tenant-ID", "X-User-ID", "X-User-Roles"} {
			if got := receivedHeaders.Get(hdr); got != "" {
				t.Errorf("expected %s to be stripped on /tenants/register, got %q", hdr, got)
			}
		}
	})

	t.Run("POST /api/v1/auth/login preserves client X-Tenant-ID while stripping other identity headers", func(t *testing.T) {
		clientTenantID := uuid.New().String()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
		req.Header.Set("X-Tenant-ID", clientTenantID)
		req.Header.Set("X-User-ID", "spoofed-user")
		req.Header.Set("X-User-Roles", "admin")
		rec := doRouterTest(t, srv.Router(), req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if receivedPath != "/auth/login" {
			t.Errorf("upstream path = %q, want /auth/login", receivedPath)
		}
		if got := receivedHeaders.Get("X-Tenant-ID"); got != clientTenantID {
			t.Errorf("X-Tenant-ID = %q, want %q", got, clientTenantID)
		}
		if got := receivedHeaders.Get("X-User-ID"); got != "" {
			t.Errorf("expected X-User-ID stripped, got %q", got)
		}
		if got := receivedHeaders.Get("X-User-Roles"); got != "" {
			t.Errorf("expected X-User-Roles stripped, got %q", got)
		}
	})

	t.Run("GET /tenants/me requires valid JWT", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/tenants/me", nil)
		rec := doRouterTest(t, srv.Router(), req)

		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401 Unauthorized", rec.Code)
		}
	})

	t.Run("GET /tenants/me injects verified JWT identity headers and overrides spoofed X-Tenant-ID", func(t *testing.T) {
		userID := uuid.New()
		tenantID := uuid.New()
		token, err := tm.GenerateAccessToken(userID, tenantID, "owner@acme.com", []string{"admin"})
		if err != nil {
			t.Fatalf("GenerateAccessToken failed: %v", err)
		}

		req := httptest.NewRequest(http.MethodGet, "/tenants/me", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("X-Tenant-ID", "spoofed-tenant-id")
		req.Header.Set("X-User-Roles", "superadmin")
		rec := doRouterTest(t, srv.Router(), req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if receivedPath != "/tenants/me" {
			t.Errorf("upstream path = %q, want /tenants/me", receivedPath)
		}
		if got := receivedHeaders.Get("X-Tenant-ID"); got != tenantID.String() {
			t.Errorf("X-Tenant-ID = %q, want %q", got, tenantID.String())
		}
		if got := receivedHeaders.Get("X-User-ID"); got != userID.String() {
			t.Errorf("X-User-ID = %q, want %q", got, userID.String())
		}
		if got := receivedHeaders.Get("X-User-Roles"); got != "admin" {
			t.Errorf("X-User-Roles = %q, want admin", got)
		}
	})
}

func TestPlatformProxyRoutes_ProjectsAndControl(t *testing.T) {
	var projectsPath, controlPath string
	projectsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		projectsPath = r.URL.Path
		w.WriteHeader(http.StatusOK)
	}))
	defer projectsSrv.Close()

	controlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		controlPath = r.URL.Path
		w.WriteHeader(http.StatusOK)
	}))
	defer controlSrv.Close()

	authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer authSrv.Close()

	cfg := &config.Config{
		AppEnv:             "test",
		AuthServiceURL:     authSrv.URL,
		ProjectsServiceURL: projectsSrv.URL,
		ControlServiceURL:  controlSrv.URL,
		ReadTimeout:        2 * time.Second,
		WriteTimeout:       2 * time.Second,
		IdleTimeout:        5 * time.Second,
		CBFailureThreshold: 3,
		CBCooldown:         5 * time.Second,
		CBHalfOpenMaxCalls: 1,
		JWTSecret:          "test-secret-must-be-at-least-32-bytes-long!!",
		JWTIssuer:          "test-api-gateway",
	}

	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	rec := doRouterTest(t, srv.Router(), httptest.NewRequest(http.MethodGet, "/api/v1/projects", nil))
	if rec.Code != http.StatusOK || projectsPath != "/api/v1/projects" {
		t.Fatalf("projects proxy: status=%d path=%q, want 200 /api/v1/projects", rec.Code, projectsPath)
	}

	rec = doRouterTest(t, srv.Router(), httptest.NewRequest(http.MethodGet, "/v1/upstreams", nil))
	if rec.Code != http.StatusOK || controlPath != "/v1/upstreams" {
		t.Fatalf("control proxy: status=%d path=%q, want 200 /v1/upstreams", rec.Code, controlPath)
	}
}

func TestServer_AdminRouteEdgeAuthorization(t *testing.T) {
	var controlHits int
	controlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		controlHits++
		if r.URL.Path != "/v1/admin/overview" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer controlSrv.Close()

	authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer authSrv.Close()

	cfg := &config.Config{
		AppEnv:             "test",
		AuthServiceURL:     authSrv.URL,
		ControlServiceURL:  controlSrv.URL,
		ReadTimeout:        2 * time.Second,
		WriteTimeout:       2 * time.Second,
		IdleTimeout:        5 * time.Second,
		CBFailureThreshold: 3,
		CBCooldown:         5 * time.Second,
		CBHalfOpenMaxCalls: 1,
		JWTSecret:          "test-secret-must-be-at-least-32-bytes-long!!",
		JWTIssuer:          "test-api-gateway",
	}

	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	userTok, _ := srv.TokenManager().GenerateUserAccessToken(uuid.New(), "user@example.com", []string{"user"})
	adminTok, _ := srv.TokenManager().GenerateUserAccessToken(uuid.New(), "admin@example.com", []string{"admin"})

	// 1. Missing token -> 401 before reaching control service
	unauthRec := doRouterTest(t, srv.Router(), httptest.NewRequest(http.MethodGet, "/v1/admin/overview", nil))
	if unauthRec.Code != http.StatusUnauthorized || controlHits != 0 {
		t.Fatalf("unauth /v1/admin/overview: code=%d hits=%d, want 401 and 0", unauthRec.Code, controlHits)
	}

	// 2. Ordinary user -> 403 before reaching control service
	userReq := httptest.NewRequest(http.MethodGet, "/v1/admin/overview", nil)
	userReq.Header.Set("Authorization", "Bearer "+userTok)
	userRec := doRouterTest(t, srv.Router(), userReq)
	if userRec.Code != http.StatusForbidden || controlHits != 0 {
		t.Fatalf("user /v1/admin/overview: code=%d hits=%d, want 403 and 0", userRec.Code, controlHits)
	}

	// 3. Super admin -> forwarded to control service (200)
	adminReq := httptest.NewRequest(http.MethodGet, "/v1/admin/overview", nil)
	adminReq.Header.Set("Authorization", "Bearer "+adminTok)
	adminRec := doRouterTest(t, srv.Router(), adminReq)
	if adminRec.Code != http.StatusOK || controlHits != 1 {
		t.Fatalf("admin /v1/admin/overview: code=%d hits=%d, want 200 and 1", adminRec.Code, controlHits)
	}
}
