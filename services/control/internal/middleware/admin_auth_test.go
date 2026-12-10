package middleware

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"platform/jwt"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

type fakeMembershipReader struct {
	roles map[string]string // key: projectID:userID
}

func (f *fakeMembershipReader) GetProjectRole(_ context.Context, projectID, userID uuid.UUID) (string, error) {
	role, ok := f.roles[projectID.String()+":"+userID.String()]
	if !ok {
		return "", errors.New("membership not found")
	}
	return role, nil
}

func TestAdminAuth_Middleware(t *testing.T) {
	tm := jwt.NewTokenManager("test-secret-key-at-least-32-chars", "test-issuer", 15*time.Minute, time.Hour)

	projectID := uuid.New()
	ownerID := uuid.New()
	viewerID := uuid.New()
	outsiderID := uuid.New()

	reader := &fakeMembershipReader{
		roles: map[string]string{
			projectID.String() + ":" + ownerID.String():  "OWNER",
			projectID.String() + ":" + viewerID.String(): "VIEWER",
		},
	}

	app := fiber.New()
	mw := AdminAuth(tm, "test-issuer", reader)
	okHandler := func(c *fiber.Ctx) error {
		tid, ok := TenantIDFromContext(c)
		uid, ok2 := UserIDFromContext(c)
		if !ok || !ok2 || tid != projectID || uid == uuid.Nil {
			t.Fatal("expected project/tenant and user IDs in context")
		}
		return c.SendStatus(fiber.StatusOK)
	}
	app.Get("/v1/routes", mw, okHandler)
	app.Post("/v1/routes", mw, okHandler)

	ownerTok, _ := tm.GenerateUserAccessToken(ownerID, "owner@example.com", []string{"user"})
	viewerTok, _ := tm.GenerateUserAccessToken(viewerID, "viewer@example.com", []string{"user"})
	outsiderTok, _ := tm.GenerateUserAccessToken(outsiderID, "outsider@example.com", []string{"user"})

	t.Run("missing token returns 401", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/v1/routes", nil)
		resp, _ := app.Test(req, -1)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", resp.StatusCode)
		}
	})

	t.Run("user-level JWT without X-Project-ID returns 400", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/v1/routes", nil)
		req.Header.Set("Authorization", "Bearer "+ownerTok)
		resp, _ := app.Test(req, -1)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", resp.StatusCode)
		}
	})

	t.Run("non-member returns 403", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/v1/routes", nil)
		req.Header.Set("Authorization", "Bearer "+outsiderTok)
		req.Header.Set("X-Project-ID", projectID.String())
		resp, _ := app.Test(req, -1)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403, got %d", resp.StatusCode)
		}
	})

	t.Run("VIEWER allowed on GET, denied on POST", func(t *testing.T) {
		reqGet := httptest.NewRequest(http.MethodGet, "/v1/routes", nil)
		reqGet.Header.Set("Authorization", "Bearer "+viewerTok)
		reqGet.Header.Set("X-Tenant-ID", projectID.String())
		respGet, _ := app.Test(reqGet, -1)
		defer respGet.Body.Close()
		if respGet.StatusCode != http.StatusOK {
			t.Fatalf("GET expected 200, got %d", respGet.StatusCode)
		}

		reqPost := httptest.NewRequest(http.MethodPost, "/v1/routes", nil)
		reqPost.Header.Set("Authorization", "Bearer "+viewerTok)
		reqPost.Header.Set("X-Tenant-ID", projectID.String())
		respPost, _ := app.Test(reqPost, -1)
		defer respPost.Body.Close()
		if respPost.StatusCode != http.StatusForbidden {
			t.Fatalf("POST expected 403, got %d", respPost.StatusCode)
		}
	})

	t.Run("OWNER allowed on POST", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/routes", nil)
		req.Header.Set("Authorization", "Bearer "+ownerTok)
		req.Header.Set("X-Project-ID", projectID.String())
		resp, _ := app.Test(req, -1)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %d", resp.StatusCode)
		}
	})
}
