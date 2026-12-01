package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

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

	okHandler := auth.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotTenant, ok := TenantIDFromContext(r.Context())
		if !ok || gotTenant != tenantA {
			t.Fatalf("expected tenant %s in context, got %s (ok=%v)", tenantA, gotTenant, ok)
		}
		w.WriteHeader(http.StatusOK)
	}))

	t.Run("missing X-Tenant-ID returns 400", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/devices/register", nil)
		rec := httptest.NewRecorder()
		okHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", rec.Code)
		}
	})

	t.Run("invalid X-Tenant-ID returns 400", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/devices/register", nil)
		req.Header.Set("X-Tenant-ID", "not-a-uuid")
		rec := httptest.NewRecorder()
		okHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", rec.Code)
		}
	})

	t.Run("missing X-Service-Auth returns 401", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/devices/register", nil)
		req.Header.Set("X-Tenant-ID", tenantA.String())
		rec := httptest.NewRecorder()
		okHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", rec.Code)
		}
	})

	t.Run("expired token returns 401", func(t *testing.T) {
		tok := mintTestServiceToken(t, testServiceSecret, "api-gateway", tenantA.String(), nil, time.Now().Add(-1*time.Minute))
		req := httptest.NewRequest(http.MethodPost, "/v1/devices/register", nil)
		req.Header.Set("X-Tenant-ID", tenantA.String())
		req.Header.Set("X-Service-Auth", "Bearer "+tok)
		rec := httptest.NewRecorder()
		okHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", rec.Code)
		}
	})

	t.Run("token authorized for different tenant returns 403", func(t *testing.T) {
		tok := mintTestServiceToken(t, testServiceSecret, "api-gateway", tenantB.String(), nil, time.Now().Add(5*time.Minute))
		req := httptest.NewRequest(http.MethodPost, "/v1/devices/register", nil)
		req.Header.Set("X-Tenant-ID", tenantA.String())
		req.Header.Set("X-Service-Auth", "Bearer "+tok)
		rec := httptest.NewRecorder()
		okHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403, got %d", rec.Code)
		}
	})

	t.Run("token bound to matching tenant succeeds", func(t *testing.T) {
		tok := mintTestServiceToken(t, testServiceSecret, "api-gateway", tenantA.String(), nil, time.Now().Add(5*time.Minute))
		req := httptest.NewRequest(http.MethodPost, "/v1/devices/register", nil)
		req.Header.Set("X-Tenant-ID", tenantA.String())
		req.Header.Set("X-Service-Auth", "Bearer "+tok)
		rec := httptest.NewRecorder()
		okHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
	})

	t.Run("gateway wildcard token succeeds", func(t *testing.T) {
		tok := mintTestServiceToken(t, testServiceSecret, "api-gateway", "", []string{"*"}, time.Now().Add(5*time.Minute))
		req := httptest.NewRequest(http.MethodPost, "/v1/devices/register", nil)
		req.Header.Set("X-Tenant-ID", tenantA.String())
		req.Header.Set("X-Service-Auth", "Bearer "+tok)
		rec := httptest.NewRecorder()
		okHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
	})
}

func TestConcurrencyLimit(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})

	h := ConcurrencyLimit(1)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		w.WriteHeader(http.StatusOK)
	}))

	done := make(chan int, 1)
	go func() {
		req := httptest.NewRequest(http.MethodPost, "/v1/devices/register", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		done <- rec.Code
	}()

	<-started

	// Second concurrent request exceeds limit of 1 -> 429
	req2 := httptest.NewRequest(http.MethodPost, "/v1/devices/register", nil)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", rec2.Code)
	}
	if rec2.Header().Get("Retry-After") != "1" {
		t.Errorf("expected Retry-After: 1 header")
	}

	close(release)
	if code := <-done; code != http.StatusOK {
		t.Fatalf("expected first request to return 200, got %d", code)
	}
}
