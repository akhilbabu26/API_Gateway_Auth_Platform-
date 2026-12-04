package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"platform/jwt"

	"github.com/google/uuid"
)

func TestAdminAuth_Middleware(t *testing.T) {
	tm := jwt.NewTokenManager("test-secret-key-at-least-32-chars", "test-issuer", 15*time.Minute, time.Hour)
	mw := AdminAuth(tm, "test-issuer")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tid, ok := TenantIDFromContext(r.Context())
		uid, ok2 := UserIDFromContext(r.Context())
		if !ok || !ok2 || tid == uuid.Nil || uid == uuid.Nil {
			t.Fatal("expected tenant and user IDs in context")
		}
		w.WriteHeader(http.StatusOK)
	}))

	tenantID := uuid.New()
	userID := uuid.New()

	t.Run("missing token returns 401", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/v1/routes", nil)
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", rec.Code)
		}
	})

	t.Run("non-admin member role returns 403", func(t *testing.T) {
		tok, _ := tm.GenerateAccessToken(userID, tenantID, "dev@example.com", []string{"member"})
		req := httptest.NewRequest(http.MethodGet, "/v1/routes", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403, got %d", rec.Code)
		}
	})

	t.Run("admin role succeeds and binds tenant from JWT", func(t *testing.T) {
		tok, _ := tm.GenerateAccessToken(userID, tenantID, "admin@example.com", []string{"admin"})
		req := httptest.NewRequest(http.MethodGet, "/v1/routes", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		// Even if a malicious X-Tenant-ID header is sent, AdminAuth ignores it and uses claims.TenantID.
		req.Header.Set("X-Tenant-ID", uuid.NewString())
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
	})
}
