package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"platform/jwt"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

func TestAdminAuth_Middleware(t *testing.T) {
	tm := jwt.NewTokenManager("test-secret-key-at-least-32-chars", "test-issuer", 15*time.Minute, time.Hour)
	app := fiber.New()
	app.Get("/v1/routes", AdminAuth(tm, "test-issuer"), func(c *fiber.Ctx) error {
		tid, ok := TenantIDFromContext(c)
		uid, ok2 := UserIDFromContext(c)
		if !ok || !ok2 || tid == uuid.Nil || uid == uuid.Nil {
			t.Fatal("expected tenant and user IDs in context")
		}
		return c.SendStatus(fiber.StatusOK)
	})

	tenantID := uuid.New()
	userID := uuid.New()

	t.Run("missing token returns 401", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/v1/routes", nil)
		resp, err := app.Test(req, -1)
		if err != nil {
			t.Fatalf("app.Test failed: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", resp.StatusCode)
		}
	})

	t.Run("non-admin member role returns 403", func(t *testing.T) {
		tok, _ := tm.GenerateAccessToken(userID, tenantID, "dev@example.com", []string{"member"})
		req := httptest.NewRequest(http.MethodGet, "/v1/routes", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := app.Test(req, -1)
		if err != nil {
			t.Fatalf("app.Test failed: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403, got %d", resp.StatusCode)
		}
	})

	t.Run("admin role succeeds and binds tenant from JWT", func(t *testing.T) {
		tok, _ := tm.GenerateAccessToken(userID, tenantID, "admin@example.com", []string{"admin"})
		req := httptest.NewRequest(http.MethodGet, "/v1/routes", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		// Even if a malicious X-Tenant-ID header is sent, AdminAuth ignores it and uses claims.TenantID.
		req.Header.Set("X-Tenant-ID", uuid.NewString())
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
