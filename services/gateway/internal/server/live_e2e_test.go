//go:build e2e

package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"platform/jwt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func TestLiveCompose_CrossServiceE2E(t *testing.T) {
	gwURL := strings.TrimRight(envOr("E2E_GATEWAY_URL", "http://127.0.0.1:8080"), "/")
	authURL := strings.TrimRight(envOr("E2E_AUTH_URL", "http://127.0.0.1:8081"), "/")
	riskURL := strings.TrimRight(envOr("E2E_RISK_URL", "http://127.0.0.1:8082"), "/")
	ctrlURL := strings.TrimRight(envOr("E2E_CONTROL_URL", "http://127.0.0.1:8083"), "/")

	jwtSecret := envOr("JWT_SECRET", "super-secret-production-grade-hmac-key-256bit")
	jwtIssuer := envOr("JWT_ISSUER", "apigateway-auth-service")
	defaultTenantID := uuid.MustParse("a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11")

	client := &http.Client{Timeout: 5 * time.Second}

	// 1. Verify all 4 live services are healthy and ready.
	for name, base := range map[string]string{
		"gateway": gwURL, "auth": authURL, "risk": riskURL, "control": ctrlURL,
	} {
		resp, err := client.Get(base + "/healthz")
		if err != nil {
			t.Fatalf("%s /healthz unreachable at %s: %v", name, base, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s /healthz expected 200, got %d", name, resp.StatusCode)
		}
	}

	// 2. Gateway -> Auth Service -> PostgreSQL/Redis + RiskGuard (register & login).
	email := fmt.Sprintf("e2e-%s@example.com", uuid.NewString()[:8])
	regBody, _ := json.Marshal(map[string]any{
		"tenant_id": defaultTenantID.String(),
		"email":     email,
		"password":  "Str0ngP@ssword!2026",
	})
	regReq, _ := http.NewRequest(http.MethodPost, gwURL+"/api/v1/auth/register", bytes.NewReader(regBody))
	regReq.Header.Set("Content-Type", "application/json")
	regReq.Header.Set("X-Tenant-ID", defaultTenantID.String())
	regResp, err := client.Do(regReq)
	if err != nil {
		t.Fatalf("Gateway register request failed: %v", err)
	}
	_ = regResp.Body.Close()
	if regResp.StatusCode != http.StatusCreated && regResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 201/200 on register, got %d", regResp.StatusCode)
	}

	loginReq, _ := http.NewRequest(http.MethodPost, gwURL+"/api/v1/auth/login", bytes.NewReader(regBody))
	loginReq.Header.Set("Content-Type", "application/json")
	loginReq.Header.Set("X-Tenant-ID", defaultTenantID.String())
	loginResp, err := client.Do(loginReq)
	if err != nil {
		t.Fatalf("Gateway login request failed: %v", err)
	}
	var loginPayload struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.NewDecoder(loginResp.Body).Decode(&loginPayload)
	_ = loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK || loginPayload.AccessToken == "" {
		t.Fatalf("expected 200 with access_token on login, got status=%d", loginResp.StatusCode)
	}

	// 3. Control API rejects unauthenticated (401) and non-admin member JWT (403).
	unauthResp, err := client.Get(ctrlURL + "/v1/routes")
	if err != nil {
		t.Fatalf("Control /v1/routes failed: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated Control API call, got %d", unauthResp.StatusCode)
	}

	memberReq, _ := http.NewRequest(http.MethodGet, ctrlURL+"/v1/routes", nil)
	memberReq.Header.Set("Authorization", "Bearer "+loginPayload.AccessToken)
	memberResp, err := client.Do(memberReq)
	if err != nil {
		t.Fatalf("Control member call failed: %v", err)
	}
	_ = memberResp.Body.Close()
	if memberResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin JWT on Control API, got %d", memberResp.StatusCode)
	}

	// 4. Admin JWT creates upstream, target (127.0.0.1 SSRF test), route, and toggles RiskGuard.
	tm := jwt.NewTokenManager(jwtSecret, jwtIssuer, 15*time.Minute, time.Hour)
	adminTok, err := tm.GenerateAccessToken(uuid.New(), defaultTenantID, "admin@e2e.local", []string{"admin"})
	if err != nil {
		t.Fatalf("GenerateAccessToken: %v", err)
	}

	doCtrl := func(method, path string, body any) (*http.Response, map[string]any) {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req, _ := http.NewRequest(method, ctrlURL+path, rdr)
		req.Header.Set("Authorization", "Bearer "+adminTok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("Control %s %s failed: %v", method, path, err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp, out
	}

	upResp, upData := doCtrl(http.MethodPost, "/v1/upstreams", map[string]any{
		"name":       "e2e-ssrf-up-" + uuid.NewString()[:8],
		"timeout_ms": 1000,
	})
	if upResp.StatusCode != http.StatusCreated {
		t.Fatalf("CreateUpstream expected 201, got %d (%v)", upResp.StatusCode, upData)
	}
	upstreamID := upData["upstream_id"].(string)
	t.Cleanup(func() {
		_, _ = doCtrl(http.MethodDelete, "/v1/upstreams/"+upstreamID, nil)
	})

	tgtResp, tgtData := doCtrl(http.MethodPost, "/v1/upstreams/"+upstreamID+"/targets", map[string]any{
		"target_url": "http://127.0.0.1:8081",
		"weight":     1,
	})
	if tgtResp.StatusCode != http.StatusCreated {
		t.Fatalf("AddTarget expected 201, got %d (%v)", tgtResp.StatusCode, tgtData)
	}

	routePath := "/e2e-" + uuid.NewString()[:8]
	rtResp, rtData := doCtrl(http.MethodPost, "/v1/routes", map[string]any{
		"upstream_id":  upstreamID,
		"name":         "e2e-route",
		"host":         "*",
		"http_method":  "GET",
		"path_pattern": routePath,
		"auth_mode":    "jwt",
		"risk_enabled": false,
	})
	if rtResp.StatusCode != http.StatusCreated {
		t.Fatalf("CreateRoute expected 201, got %d (%v)", rtResp.StatusCode, rtData)
	}
	routeID := rtData["route_id"].(string)
	t.Cleanup(func() {
		_, _ = doCtrl(http.MethodDelete, "/v1/routes/"+routeID, nil)
	})

	riskResp, _ := doCtrl(http.MethodPatch, "/v1/routes/"+routeID+"/risk", map[string]any{
		"risk_enabled":   true,
		"risk_fail_mode": "open",
	})
	if riskResp.StatusCode != http.StatusOK {
		t.Fatalf("SetRouteRisk expected 200, got %d", riskResp.StatusCode)
	}

	// 5. Verify Gateway picks up the dynamic route via Redis/Control and blocks untrusted 127.0.0.1 via SSRF policy (502).
	deadline := time.Now().Add(5 * time.Second)
	var lastStatus int
	for time.Now().Before(deadline) {
		gwReq, _ := http.NewRequest(http.MethodGet, gwURL+routePath, nil)
		gwReq.Header.Set("Authorization", "Bearer "+loginPayload.AccessToken)
		gwResp, err := client.Do(gwReq)
		if err == nil {
			lastStatus = gwResp.StatusCode
			_ = gwResp.Body.Close()
			if lastStatus == http.StatusBadGateway {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("expected Gateway to pick up dynamic route and enforce SSRF block (502), last status=%d", lastStatus)
}
