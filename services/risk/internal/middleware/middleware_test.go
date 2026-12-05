package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

const testServiceSecret = "test-service-auth-secret-over-32-chars-long"

func mintTestServiceToken(t *testing.T, secret, sub, tid string, authorizedTenants []string, exp time.Time) string {
	t.Helper()
	claims := ServiceClaims{
		AuthorizedTenants: authorizedTenants,
		TenantID:          tid,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   sub,
			ExpiresAt: jwt.NewNumericDate(exp),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := tok.SignedString([]byte(secret))
	if err != nil {
		t.Fatalf("failed to sign test token: %v", err)
	}
	return signed
}

func TestServiceAuthenticator_Middleware(t *testing.T) {
	auth := NewServiceAuthenticator(testServiceSecret)
	tenantA := uuid.New()
	tenantB := uuid.New()

	app := fiber.New()
	app.Post("/v1/devices/register", auth.Middleware, func(c *fiber.Ctx) error {
		gotTenant, ok := TenantIDFromContext(c)
		if !ok || gotTenant != tenantA {
			t.Fatalf("expected tenant %s in context, got %s (ok=%v)", tenantA, gotTenant, ok)
		}
		return c.SendStatus(fiber.StatusOK)
	})

	t.Run("missing X-Tenant-ID returns 400", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/devices/register", nil)
		resp, err := app.Test(req, -1)
		if err != nil {
			t.Fatalf("app.Test failed: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", resp.StatusCode)
		}
	})

	t.Run("invalid X-Tenant-ID returns 400", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/devices/register", nil)
		req.Header.Set("X-Tenant-ID", "not-a-uuid")
		resp, err := app.Test(req, -1)
		if err != nil {
			t.Fatalf("app.Test failed: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", resp.StatusCode)
		}
	})

	t.Run("missing X-Service-Auth returns 401", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/devices/register", nil)
		req.Header.Set("X-Tenant-ID", tenantA.String())
		resp, err := app.Test(req, -1)
		if err != nil {
			t.Fatalf("app.Test failed: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", resp.StatusCode)
		}
	})

	t.Run("expired token returns 401", func(t *testing.T) {
		tok := mintTestServiceToken(t, testServiceSecret, "api-gateway", tenantA.String(), nil, time.Now().Add(-1*time.Minute))
		req := httptest.NewRequest(http.MethodPost, "/v1/devices/register", nil)
		req.Header.Set("X-Tenant-ID", tenantA.String())
		req.Header.Set("X-Service-Auth", "Bearer "+tok)
		resp, err := app.Test(req, -1)
		if err != nil {
			t.Fatalf("app.Test failed: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", resp.StatusCode)
		}
	})

	t.Run("token authorized for different tenant returns 403", func(t *testing.T) {
		tok := mintTestServiceToken(t, testServiceSecret, "api-gateway", tenantB.String(), nil, time.Now().Add(5*time.Minute))
		req := httptest.NewRequest(http.MethodPost, "/v1/devices/register", nil)
		req.Header.Set("X-Tenant-ID", tenantA.String())
		req.Header.Set("X-Service-Auth", "Bearer "+tok)
		resp, err := app.Test(req, -1)
		if err != nil {
			t.Fatalf("app.Test failed: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403, got %d", resp.StatusCode)
		}
	})

	t.Run("token bound to matching tenant succeeds", func(t *testing.T) {
		tok := mintTestServiceToken(t, testServiceSecret, "api-gateway", tenantA.String(), nil, time.Now().Add(5*time.Minute))
		req := httptest.NewRequest(http.MethodPost, "/v1/devices/register", nil)
		req.Header.Set("X-Tenant-ID", tenantA.String())
		req.Header.Set("X-Service-Auth", "Bearer "+tok)
		resp, err := app.Test(req, -1)
		if err != nil {
			t.Fatalf("app.Test failed: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %d", resp.StatusCode)
		}
	})

	t.Run("gateway wildcard token succeeds", func(t *testing.T) {
		tok := mintTestServiceToken(t, testServiceSecret, "api-gateway", "", []string{"*"}, time.Now().Add(5*time.Minute))
		req := httptest.NewRequest(http.MethodPost, "/v1/devices/register", nil)
		req.Header.Set("X-Tenant-ID", tenantA.String())
		req.Header.Set("X-Service-Auth", "Bearer "+tok)
		resp, err := app.Test(req, -1)
		if err != nil {
			t.Fatalf("app.Test failed: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %d", resp.StatusCode)
		}
	})
}

func TestConcurrencyLimit(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})

	app := fiber.New()
	app.Post("/v1/devices/register", ConcurrencyLimit(1), func(c *fiber.Ctx) error {
		close(started)
		<-release
		return c.SendStatus(fiber.StatusOK)
	})

	done := make(chan int, 1)
	go func() {
		req := httptest.NewRequest(http.MethodPost, "/v1/devices/register", nil)
		resp, err := app.Test(req, -1)
		if err != nil {
			done <- 0
			return
		}
		defer resp.Body.Close()
		done <- resp.StatusCode
	}()

	<-started

	// Second concurrent request exceeds limit of 1 -> 429
	req2 := httptest.NewRequest(http.MethodPost, "/v1/devices/register", nil)
	resp2, err := app.Test(req2, -1)
	if err != nil {
		t.Fatalf("app.Test failed: %v", err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", resp2.StatusCode)
	}
	if resp2.Header.Get("Retry-After") != "1" {
		t.Errorf("expected Retry-After: 1 header")
	}

	close(release)
	if code := <-done; code != http.StatusOK {
		t.Fatalf("expected first request to return 200, got %d", code)
	}
}

func TestRequestTimeout(t *testing.T) {
	app := fiber.New()
	app.Get("/slow", RequestTimeout(20*time.Millisecond), func(c *fiber.Ctx) error {
		select {
		case <-c.UserContext().Done():
			return c.SendStatus(fiber.StatusGatewayTimeout)
		case <-time.After(200 * time.Millisecond):
			return c.SendStatus(fiber.StatusOK)
		}
	})

	resp, err := app.Test(httptest.NewRequest(http.MethodGet, "/slow", nil), -1)
	if err != nil {
		t.Fatalf("app.Test failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusGatewayTimeout {
		t.Fatalf("expected 504 on context timeout, got %d", resp.StatusCode)
	}
}
