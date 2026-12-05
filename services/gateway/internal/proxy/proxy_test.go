package proxy

import (
	"context"
	"encoding/json"
	"gateway/internal/auth"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"platform/jwt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestProxyForwardingAndPreservation(t *testing.T) {
	var (
		receivedMethod string
		receivedPath   string
		receivedQuery  string
		receivedBody   string
		receivedHeader http.Header
	)

	// Mock upstream service
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedMethod = r.Method
		receivedPath = r.URL.Path
		receivedQuery = r.URL.RawQuery
		receivedHeader = r.Header.Clone()

		bodyBytes, _ := io.ReadAll(r.Body)
		receivedBody = string(bodyBytes)

		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Upstream-Custom", "active")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"status":"created","id":"user-123"}`))
	}))
	defer upstream.Close()

	upstreamURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatalf("failed to parse upstream URL: %v", err)
	}

	rp, err := NewReverseProxy(ProxyConfig{
		TargetURL: upstreamURL,
	})
	if err != nil {
		t.Fatalf("NewReverseProxy failed: %v", err)
	}

	// Create incoming client request
	reqBody := `{"email":"test@example.com","password":"secretpassword"}`
	req := httptest.NewRequest(http.MethodPost, "/auth/register?role=admin&tag=new%20user", strings.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Custom-Client-Trace", "trace-client-123")
	req.Header.Set("X-Request-Id", "trace-req-999")

	rec := httptest.NewRecorder()
	rp.ServeHTTP(rec, req)

	// Assert upstream received proper request details
	if receivedMethod != http.MethodPost {
		t.Errorf("Upstream received method = %q, want %q", receivedMethod, http.MethodPost)
	}
	if receivedPath != "/auth/register" {
		t.Errorf("Upstream received path = %q, want %q", receivedPath, "/auth/register")
	}
	if receivedQuery != "role=admin&tag=new%20user" {
		t.Errorf("Upstream received query = %q, want %q", receivedQuery, "role=admin&tag=new%20user")
	}
	if receivedBody != reqBody {
		t.Errorf("Upstream received body = %q, want %q", receivedBody, reqBody)
	}
	if receivedHeader.Get("X-Custom-Client-Trace") != "trace-client-123" {
		t.Errorf("Upstream X-Custom-Client-Trace = %q, want %q", receivedHeader.Get("X-Custom-Client-Trace"), "trace-client-123")
	}
	if receivedHeader.Get("X-Request-Id") != "trace-req-999" {
		t.Errorf("Upstream X-Request-Id = %q, want %q", receivedHeader.Get("X-Request-Id"), "trace-req-999")
	}

	// Verify X-Forwarded-* headers were populated safely by SetXForwarded()
	if receivedHeader.Get("X-Forwarded-For") == "" {
		t.Errorf("Expected X-Forwarded-For to be set on upstream request")
	}

	// Assert client received upstream's response
	if rec.Code != http.StatusCreated {
		t.Errorf("Client received status = %d, want %d", rec.Code, http.StatusCreated)
	}
	if rec.Header().Get("X-Upstream-Custom") != "active" {
		t.Errorf("Client received X-Upstream-Custom = %q, want %q", rec.Header().Get("X-Upstream-Custom"), "active")
	}
	expectedClientBody := `{"status":"created","id":"user-123"}`
	if strings.TrimSpace(rec.Body.String()) != expectedClientBody {
		t.Errorf("Client received body = %q, want %q", rec.Body.String(), expectedClientBody)
	}
}

func TestPathRewritingMappings(t *testing.T) {
	tests := []struct {
		name          string
		stripPrefix   string
		incomingPath  string
		expectedPath  string
		incomingQuery string
	}{
		{
			name:          "Direct /auth/login without stripping",
			stripPrefix:   "",
			incomingPath:  "/auth/login",
			expectedPath:  "/auth/login",
			incomingQuery: "redirect=%2Fdashboard",
		},
		{
			name:          "Direct /auth/register without stripping",
			stripPrefix:   "",
			incomingPath:  "/auth/register",
			expectedPath:  "/auth/register",
			incomingQuery: "",
		},
		{
			name:          "Prefixed /api/v1/auth/login rewritten to /auth/login",
			stripPrefix:   "/api/v1",
			incomingPath:  "/api/v1/auth/login",
			expectedPath:  "/auth/login",
			incomingQuery: "param=123",
		},
		{
			name:          "Prefixed /api/v1/auth/register rewritten to /auth/register",
			stripPrefix:   "/api/v1",
			incomingPath:  "/api/v1/auth/register",
			expectedPath:  "/auth/register",
			incomingQuery: "",
		},
		{
			name:          "Bare path /auth without subpath",
			stripPrefix:   "",
			incomingPath:  "/auth",
			expectedPath:  "/auth",
			incomingQuery: "",
		},
		{
			name:          "Bare path /api/v1/auth stripped to /auth",
			stripPrefix:   "/api/v1",
			incomingPath:  "/api/v1/auth",
			expectedPath:  "/auth",
			incomingQuery: "",
		},
		{
			name:          "Encoded path segments containing %2F are preserved",
			stripPrefix:   "/api/v1",
			incomingPath:  "/api/v1/auth/verify/token%2Fabc",
			expectedPath:  "/auth/verify/token%2Fabc",
			incomingQuery: "mode=deep%20check",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var recordedPath string
			var recordedRawPath string
			var recordedQuery string

			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				recordedPath = r.URL.Path
				recordedRawPath = r.URL.RawPath
				recordedQuery = r.URL.RawQuery
				w.WriteHeader(http.StatusOK)
			}))
			defer upstream.Close()

			upstreamURL, err := url.Parse(upstream.URL)
			if err != nil {
				t.Fatalf("failed to parse upstream URL: %v", err)
			}

			rp, err := NewReverseProxy(ProxyConfig{
				TargetURL:         upstreamURL,
				PathPrefixToStrip: tc.stripPrefix,
			})
			if err != nil {
				t.Fatalf("NewReverseProxy failed: %v", err)
			}

			targetURL := tc.incomingPath
			if tc.incomingQuery != "" {
				targetURL += "?" + tc.incomingQuery
			}
			req := httptest.NewRequest(http.MethodGet, targetURL, nil)
			rec := httptest.NewRecorder()

			rp.ServeHTTP(rec, req)

			// If path contained encoded segments (%2F), RawPath must match expectedPath
			effectivePath := recordedPath
			if recordedRawPath != "" {
				effectivePath = recordedRawPath
			}

			if effectivePath != tc.expectedPath {
				t.Errorf("Path rewrite failed: got %q (raw: %q), want %q", recordedPath, recordedRawPath, tc.expectedPath)
			}
			if recordedQuery != tc.incomingQuery {
				t.Errorf("Query preservation failed: got %q, want %q", recordedQuery, tc.incomingQuery)
			}
			if rec.Code != http.StatusOK {
				t.Errorf("Expected 200 OK, got %d", rec.Code)
			}
		})
	}
}

func TestProxyPreservesUpstreamCookiesAndHeaders(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{
			Name:     "session_id",
			Value:    "sess-xyz-987",
			Path:     "/",
			HttpOnly: true,
			Secure:   true,
		})
		w.Header().Set("X-Custom-Business-Header", "active-val")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"success":true}`))
	}))
	defer upstream.Close()

	upstreamURL, _ := url.Parse(upstream.URL)
	rp, err := NewReverseProxy(ProxyConfig{
		TargetURL: upstreamURL,
	})
	if err != nil {
		t.Fatalf("NewReverseProxy failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/auth/session", nil)
	rec := httptest.NewRecorder()

	rp.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rec.Code)
	}
	if rec.Header().Get("X-Custom-Business-Header") != "active-val" {
		t.Errorf("X-Custom-Business-Header = %q, want active-val", rec.Header().Get("X-Custom-Business-Header"))
	}
	setCookie := rec.Header().Get("Set-Cookie")
	if !strings.Contains(setCookie, "session_id=sess-xyz-987") {
		t.Errorf("Set-Cookie header missing or altered: got %q", setCookie)
	}
}

func TestProxyGuaranteesGatewayRequestIDPrecedence(t *testing.T) {
	// Upstream tries to send a malicious or mismatched X-Request-Id response header
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Request-Id", "spoofed-upstream-request-id")
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	upstreamURL, _ := url.Parse(upstream.URL)
	rp, err := NewReverseProxy(ProxyConfig{
		TargetURL: upstreamURL,
	})
	if err != nil {
		t.Fatalf("NewReverseProxy failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/auth/test", nil)
	// Inject Gateway context RequestID using Chi middleware
	req = req.WithContext(ContextWithRequestID(req.Context(), "gateway-authoritative-id-456"))
	rec := httptest.NewRecorder()

	rp.ServeHTTP(rec, req)

	finalReqID := rec.Header().Get("X-Request-Id")
	if finalReqID != "gateway-authoritative-id-456" {
		t.Errorf("Gateway X-Request-Id was overwritten by upstream: got %q, want gateway-authoritative-id-456", finalReqID)
	}
}

func TestProxyErrorHandlingConnectionRefused(t *testing.T) {
	// Point to an address where no server is listening
	unreachableURL, err := url.Parse("http://127.0.0.1:54321")
	if err != nil {
		t.Fatalf("failed to parse URL: %v", err)
	}

	rp, err := NewReverseProxy(ProxyConfig{
		TargetURL: unreachableURL,
	})
	if err != nil {
		t.Fatalf("NewReverseProxy failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	rec := httptest.NewRecorder()

	rp.ServeHTTP(rec, req)

	// Should return 502 Bad Gateway with standard JSON error
	if rec.Code != http.StatusBadGateway {
		t.Errorf("Status = %d, want %d", rec.Code, http.StatusBadGateway)
	}

	var errResp ErrorResponse
	if err := json.NewDecoder(rec.Body).Decode(&errResp); err != nil {
		t.Fatalf("failed to parse json error response: %v", err)
	}

	if errResp.Error != "Bad Gateway" {
		t.Errorf("Error field = %q, want Bad Gateway", errResp.Error)
	}
	if !strings.Contains(errResp.Message, "unavailable") {
		t.Errorf("Message field = %q, want unavailable explanation", errResp.Message)
	}
}

func TestProxyErrorHandlingUpstreamTimeout(t *testing.T) {
	// Upstream deliberately takes longer than responseHeaderTimeout
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(150 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	upstreamURL, _ := url.Parse(upstream.URL)

	rp, err := NewReverseProxy(ProxyConfig{
		TargetURL:             upstreamURL,
		ResponseHeaderTimeout: 50 * time.Millisecond, // very tight timeout
	})
	if err != nil {
		t.Fatalf("NewReverseProxy failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	rec := httptest.NewRecorder()

	rp.ServeHTTP(rec, req)

	// Should return 504 Gateway Timeout
	if rec.Code != http.StatusGatewayTimeout {
		t.Errorf("Status = %d, want %d", rec.Code, http.StatusGatewayTimeout)
	}

	var errResp ErrorResponse
	if err := json.NewDecoder(rec.Body).Decode(&errResp); err != nil {
		t.Fatalf("failed to parse json error response: %v", err)
	}

	if errResp.Error != "Gateway Timeout" {
		t.Errorf("Error field = %q, want Gateway Timeout", errResp.Error)
	}
	if !strings.Contains(errResp.Message, "timed out") {
		t.Errorf("Message field = %q, want timeout explanation", errResp.Message)
	}
}

func TestClientCancellationHandling(t *testing.T) {
	upstreamHit := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(upstreamHit)
		time.Sleep(100 * time.Millisecond)
	}))
	defer upstream.Close()

	upstreamURL, _ := url.Parse(upstream.URL)
	rp, err := NewReverseProxy(ProxyConfig{
		TargetURL: upstreamURL,
	})
	if err != nil {
		t.Fatalf("NewReverseProxy failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest(http.MethodGet, "/auth/login", nil).WithContext(ctx)
	rec := httptest.NewRecorder()

	go func() {
		<-upstreamHit
		cancel() // Cancel request in-flight
	}()

	rp.ServeHTTP(rec, req)

	// When client cancels, error handler must avoid writing 502/504 response body
	if rec.Code == http.StatusBadGateway || rec.Code == http.StatusGatewayTimeout {
		t.Errorf("ErrorHandler wrote %d on client canceled context", rec.Code)
	}
}

func TestProxyIdentityHeaderSanitizationAndInjection(t *testing.T) {
	var receivedHeaders http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedHeaders = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	upstreamURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatalf("failed to parse upstream URL: %v", err)
	}

	rp, err := NewReverseProxy(ProxyConfig{
		TargetURL: upstreamURL,
	})
	if err != nil {
		t.Fatalf("NewReverseProxy failed: %v", err)
	}

	t.Run("unauthenticated request strips client-supplied identity headers", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/public/resource", nil)
		// Attacker attempts to spoof downstream identity headers directly
		req.Header.Set("X-User-ID", "attacker-user-id")
		req.Header.Set("X-Tenant-ID", "attacker-tenant-id")
		req.Header.Set("X-User-Email", "attacker@evil.com")
		req.Header.Set("X-User-Roles", "superadmin")

		rec := httptest.NewRecorder()
		rp.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}

		if val := receivedHeaders.Get("X-User-ID"); val != "" {
			t.Errorf("expected X-User-ID to be stripped, got %q", val)
		}
		if val := receivedHeaders.Get("X-Tenant-ID"); val != "" {
			t.Errorf("expected X-Tenant-ID to be stripped, got %q", val)
		}
		if val := receivedHeaders.Get("X-User-Email"); val != "" {
			t.Errorf("expected X-User-Email to be stripped, got %q", val)
		}
		if val := receivedHeaders.Get("X-User-Roles"); val != "" {
			t.Errorf("expected X-User-Roles to be stripped, got %q", val)
		}
	})

	t.Run("authenticated request injects verified claims and overrides spoofed headers", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/protected/resource", nil)
		// Attacker attempts to spoof different headers
		req.Header.Set("X-User-ID", "spoofed-user-id")
		req.Header.Set("X-Tenant-ID", "spoofed-tenant-id")
		req.Header.Set("X-User-Email", "spoofed@evil.com")
		req.Header.Set("X-User-Roles", "spoofed-admin")

		// Attach genuine authenticated claims to context
		genuineUserID := uuid.New()
		genuineTenantID := uuid.New()
		genuineClaims := &jwt.Claims{
			UserID:   genuineUserID,
			TenantID: genuineTenantID,
			Email:    "genuine.user@enterprise.com",
			Roles:    []string{"operator", "viewer"},
		}
		req = req.WithContext(auth.ContextWithClaims(req.Context(), genuineClaims))

		rec := httptest.NewRecorder()
		rp.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}

		if val := receivedHeaders.Get("X-User-ID"); val != genuineUserID.String() {
			t.Errorf("X-User-ID = %q, want %q", val, genuineUserID.String())
		}
		if val := receivedHeaders.Get("X-Tenant-ID"); val != genuineTenantID.String() {
			t.Errorf("X-Tenant-ID = %q, want %q", val, genuineTenantID.String())
		}
		if val := receivedHeaders.Get("X-User-Email"); val != "genuine.user@enterprise.com" {
			t.Errorf("X-User-Email = %q, want genuine.user@enterprise.com", val)
		}
		if val := receivedHeaders.Get("X-User-Roles"); val != "operator,viewer" {
			t.Errorf("X-User-Roles = %q, want operator,viewer", val)
		}
	})
}

func TestPreserveClientTenantHeader(t *testing.T) {
	var receivedHeaders http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedHeaders = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	targetURL, _ := url.Parse(upstream.URL)
	rp, err := NewReverseProxy(ProxyConfig{
		TargetURL:                  targetURL,
		PreserveClientTenantHeader: true,
	})
	if err != nil {
		t.Fatalf("NewReverseProxy failed: %v", err)
	}

	t.Run("preserves client X-Tenant-ID on unauthenticated request while stripping other identity headers", func(t *testing.T) {
		clientTenantID := uuid.New().String()
		req := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
		req.Header.Set("X-Tenant-ID", clientTenantID)
		req.Header.Set("X-User-ID", "spoofed-user")
		req.Header.Set("X-User-Email", "spoofed@evil.com")
		req.Header.Set("X-User-Roles", "admin")

		rec := httptest.NewRecorder()
		rp.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if got := receivedHeaders.Get("X-Tenant-ID"); got != clientTenantID {
			t.Errorf("X-Tenant-ID = %q, want %q", got, clientTenantID)
		}
		for _, hdr := range []string{"X-User-ID", "X-User-Email", "X-User-Roles"} {
			if got := receivedHeaders.Get(hdr); got != "" {
				t.Errorf("expected %s to be stripped, got %q", hdr, got)
			}
		}
	})

	t.Run("authenticated JWT claims override client X-Tenant-ID", func(t *testing.T) {
		genuineUserID := uuid.New()
		genuineTenantID := uuid.New()
		req := httptest.NewRequest(http.MethodGet, "/tenants/me", nil)
		req.Header.Set("X-Tenant-ID", "spoofed-tenant")
		req = req.WithContext(auth.ContextWithClaims(req.Context(), &jwt.Claims{
			UserID:   genuineUserID,
			TenantID: genuineTenantID,
			Email:    "owner@acme.com",
			Roles:    []string{"admin"},
		}))

		rec := httptest.NewRecorder()
		rp.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if got := receivedHeaders.Get("X-Tenant-ID"); got != genuineTenantID.String() {
			t.Errorf("X-Tenant-ID = %q, want %q", got, genuineTenantID.String())
		}
	})
}
