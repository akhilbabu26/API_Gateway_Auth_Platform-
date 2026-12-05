package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gofiber/fiber/v2"
)

func TestNewCORS_ProductionRejectsWildcardAndEmpty(t *testing.T) {
	if _, err := NewCORS([]string{"*"}, "production"); err == nil {
		t.Fatalf("expected error for wildcard '*' in production")
	}
	if _, err := NewCORS(nil, "production"); err == nil {
		t.Fatalf("expected error for empty origins in production")
	}
	if _, err := NewCORS([]string{"https://dashboard.example.com"}, "production"); err != nil {
		t.Fatalf("unexpected error for explicit origin in production: %v", err)
	}
}

func TestNewCORS_PreflightAndOriginEnforcement(t *testing.T) {
	mw, err := NewCORS([]string{"https://dashboard.example.com/"}, "production")
	if err != nil {
		t.Fatalf("NewCORS: %v", err)
	}

	nextCalled := false
	app := fiber.New()
	app.Use(mw)
	app.All("/v1/routes", func(c *fiber.Ctx) error {
		nextCalled = true
		return c.SendStatus(fiber.StatusOK)
	})

	// 1. Allowed origin preflight OPTIONS succeeds with 204 without calling next (before auth).
	reqPre := httptest.NewRequest(http.MethodOptions, "/v1/routes", nil)
	reqPre.Header.Set("Origin", "https://dashboard.example.com")
	respPre, err := app.Test(reqPre, -1)
	if err != nil {
		t.Fatalf("app.Test preflight failed: %v", err)
	}
	defer respPre.Body.Close()
	if respPre.StatusCode != http.StatusNoContent || nextCalled {
		t.Fatalf("expected 204 and next not called on preflight, got %d nextCalled=%v", respPre.StatusCode, nextCalled)
	}
	if got := respPre.Header.Get("Access-Control-Allow-Origin"); got != "https://dashboard.example.com" {
		t.Fatalf("expected Access-Control-Allow-Origin header, got %q", got)
	}

	// 2. Disallowed origin preflight OPTIONS is rejected with 403 and no Allow-Origin header.
	reqBad := httptest.NewRequest(http.MethodOptions, "/v1/routes", nil)
	reqBad.Header.Set("Origin", "https://evil.example.com")
	respBad, err := app.Test(reqBad, -1)
	if err != nil {
		t.Fatalf("app.Test disallowed preflight failed: %v", err)
	}
	defer respBad.Body.Close()
	if respBad.StatusCode != http.StatusForbidden || respBad.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("expected 403 and empty Allow-Origin for disallowed origin, got %d", respBad.StatusCode)
	}

	// 3. Normal GET with allowed origin forwards to next with CORS headers.
	reqGet := httptest.NewRequest(http.MethodGet, "/v1/routes", nil)
	reqGet.Header.Set("Origin", "https://dashboard.example.com")
	respGet, err := app.Test(reqGet, -1)
	if err != nil {
		t.Fatalf("app.Test GET failed: %v", err)
	}
	defer respGet.Body.Close()
	if respGet.StatusCode != http.StatusOK || !nextCalled || respGet.Header.Get("Access-Control-Allow-Origin") != "https://dashboard.example.com" {
		t.Fatalf("expected 200 with CORS header, got %d", respGet.StatusCode)
	}
}
