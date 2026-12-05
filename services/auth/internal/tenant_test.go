package internal

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/valyala/fasthttp"
	"platform/jwt"
)

func TestTenantSlugValidation(t *testing.T) {
	for _, slug := range []string{"acme", "a1", "north-star-2"} {
		if !tenantSlugPattern.MatchString(slug) {
			t.Errorf("expected slug %q to be valid", slug)
		}
	}
	for _, slug := range []string{"", "AcmE", "-acme", "acme-", "has spaces", "a_b"} {
		if tenantSlugPattern.MatchString(slug) {
			t.Errorf("expected slug %q to be invalid", slug)
		}
	}
}

func TestTenantContextIsRequestScoped(t *testing.T) {
	app := fiber.New()
	c := app.AcquireCtx(&fasthttp.RequestCtx{})
	defer app.ReleaseCtx(c)

	if _, ok := TenantIDFromContext(c); ok {
		t.Fatal("TenantIDFromContext() unexpectedly found identity in empty context")
	}

	id := uuid.New()
	c.Locals(tenantLocalKey, id)
	got, ok := TenantIDFromContext(c)
	if !ok || got != id {
		t.Fatalf("TenantIDFromContext() = (%v, %v), want (%v, true)", got, ok, id)
	}
}

func TestTenantAdminAuthorization(t *testing.T) {
	if isTenantAdmin(nil) {
		t.Fatal("nil claims must not authorize tenant administration")
	}
	for _, tc := range []struct {
		roles []string
		want  bool
	}{{[]string{"member"}, false}, {[]string{"admin"}, true}, {[]string{"member", "admin"}, true}} {
		if got := isTenantAdmin(&jwt.Claims{Roles: tc.roles}); got != tc.want {
			t.Errorf("isTenantAdmin(%v) = %v, want %v", tc.roles, got, tc.want)
		}
	}
}

func TestAuthFiberCORSAndTenantHeader(t *testing.T) {
	app := fiber.New()
	app.Use(CORS([]string{"http://localhost:5173"}))
	app.Post("/auth/login", func(c *fiber.Ctx) error {
		tid, err := extractTenantID(c)
		if err != nil {
			return writeError(c, fiber.StatusBadRequest, err.Error())
		}
		return writeJSON(c, fiber.StatusOK, fiber.Map{"tenant_id": tid.String()})
	})

	// 1. Disallowed CORS preflight returns 403
	pre := httptest.NewRequest(http.MethodOptions, "/auth/login", nil)
	pre.Header.Set("Origin", "https://evil.example.com")
	respPre, err := app.Test(pre, -1)
	if err != nil {
		t.Fatal(err)
	}
	respPre.Body.Close()
	if respPre.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed origin preflight, got %d", respPre.StatusCode)
	}

	// 2. Missing X-Tenant-ID returns 400
	reqNoTid := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
	respNoTid, err := app.Test(reqNoTid, -1)
	if err != nil {
		t.Fatal(err)
	}
	respNoTid.Body.Close()
	if respNoTid.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing X-Tenant-ID, got %d", respNoTid.StatusCode)
	}

	// 3. Valid X-Tenant-ID succeeds
	reqOK := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
	reqOK.Header.Set("X-Tenant-ID", uuid.NewString())
	respOK, err := app.Test(reqOK, -1)
	if err != nil {
		t.Fatal(err)
	}
	respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for valid X-Tenant-ID, got %d", respOK.StatusCode)
	}
}
