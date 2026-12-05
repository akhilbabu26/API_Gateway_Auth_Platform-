package routing

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"gateway/internal/auth"
	"net/http"
	"net/http/httptest"
	"platform/jwt"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

type stubDirectory struct {
	hosts map[string]uuid.UUID
	slugs map[string]uuid.UUID
}

func (s *stubDirectory) ResolveTenant(_ context.Context, host, slug string) (uuid.UUID, error) {
	if host != "" {
		if id, ok := s.hosts[host]; ok {
			return id, nil
		}
	}
	if slug != "" {
		if id, ok := s.slugs[slug]; ok {
			return id, nil
		}
	}
	return uuid.Nil, errors.New("not found")
}

type stubSnapshots struct {
	snaps map[uuid.UUID]*TenantSnapshot
}

func (s *stubSnapshots) GetSnapshot(_ context.Context, tenantID uuid.UUID) (*TenantSnapshot, error) {
	if snap, ok := s.snaps[tenantID]; ok {
		return snap, nil
	}
	return nil, errors.New("snapshot not found")
}

func TestTenantResolver_NeverTrustsXTenantID(t *testing.T) {
	tenantA := uuid.New()
	tenantB := uuid.New()
	tm := jwt.NewTokenManager("super-secret-production-grade-hmac-key-256bit", "apigateway-auth-service", 15*time.Minute, time.Hour)
	dir := &stubDirectory{
		hosts: map[string]uuid.UUID{"acme.example.com": tenantA},
		slugs: map[string]uuid.UUID{"beta": tenantB},
	}
	resolver := NewTenantResolver(dir, tm, "apigateway-auth-service", time.Minute)

	// Spoofed X-Tenant-ID alone must NOT resolve a tenant.
	if _, _, err := resolver.Resolve(context.Background(), "unknown.local", "/orders", ""); !errors.Is(err, ErrTenantNotResolved) {
		t.Fatalf("expected ErrTenantNotResolved for spoofed host, got %v", err)
	}

	// Host resolution succeeds.
	tid, effPath, err := resolver.Resolve(context.Background(), "acme.example.com:8080", "/orders", "")
	if err != nil || tid != tenantA || effPath != "/orders" {
		t.Fatalf("host resolve failed: tid=%s path=%s err=%v", tid, effPath, err)
	}

	// Slug resolution succeeds and strips /t/{slug}.
	tid, effPath, err = resolver.Resolve(context.Background(), "gateway.local", "/t/beta/orders/123", "")
	if err != nil || tid != tenantB || effPath != "/orders/123" {
		t.Fatalf("slug resolve failed: tid=%s path=%s err=%v", tid, effPath, err)
	}

	// Verified JWT fallback succeeds.
	tok, err := tm.GenerateAccessToken(uuid.New(), tenantA, "member", nil)
	if err != nil {
		t.Fatalf("GenerateAccessToken: %v", err)
	}
	tid, effPath, err = resolver.Resolve(context.Background(), "gateway.local", "/orders", "Bearer "+tok)
	if err != nil || tid != tenantA || effPath != "/orders" {
		t.Fatalf("JWT resolve failed: tid=%s path=%s err=%v", tid, effPath, err)
	}
}

func TestDynamicDispatcher_AuthModesAndCrossTenantIsolation(t *testing.T) {
	tenantA := uuid.New()
	tenantB := uuid.New()
	tm := jwt.NewTokenManager("super-secret-production-grade-hmac-key-256bit", "apigateway-auth-service", 15*time.Minute, time.Hour)

	rawAPIKey := "gw_live_secret_api_key_12345"
	sum := sha256.Sum256([]byte(rawAPIKey))
	keyHash := hex.EncodeToString(sum[:])

	snapA := &TenantSnapshot{
		TenantID: tenantA,
		Routes: []Route{
			{RouteID: uuid.New(), TenantID: tenantA, HTTPMethod: "GET", PathPattern: "/public", AuthMode: "none", IsActive: true},
			{RouteID: uuid.New(), TenantID: tenantA, HTTPMethod: "GET", PathPattern: "/jwt-only", AuthMode: "jwt", IsActive: true},
			{RouteID: uuid.New(), TenantID: tenantA, HTTPMethod: "GET", PathPattern: "/key-only", AuthMode: "api_key", IsActive: true},
			{RouteID: uuid.New(), TenantID: tenantA, HTTPMethod: "GET", PathPattern: "/either/{id}", AuthMode: "jwt_or_api_key", IsActive: true},
		},
		APIKeys: []APIKey{
			{APIKeyID: uuid.New(), TenantID: tenantA, Name: "ci-key", KeyHash: keyHash, Status: "ACTIVE"},
		},
	}

	dir := &stubDirectory{
		hosts: map[string]uuid.UUID{"acme.example.com": tenantA},
		slugs: map[string]uuid.UUID{"acme": tenantA},
	}
	snaps := &stubSnapshots{snaps: map[uuid.UUID]*TenantSnapshot{tenantA: snapA}}
	resolver := NewTenantResolver(dir, tm, "apigateway-auth-service", time.Minute)

	var lastCtx *RouteContext
	next := func(c *fiber.Ctx) error {
		rc, ok := RouteFromContext(c.UserContext())
		if !ok {
			t.Fatalf("expected RouteContext in request context")
		}
		lastCtx = rc
		return c.SendStatus(fiber.StatusOK)
	}

	dispatcher := NewDynamicDispatcher(resolver, snaps, tm, "apigateway-auth-service", nil)
	app := fiber.New()
	app.Use(dispatcher.Handle, next)

	doReq := func(req *http.Request) int {
		t.Helper()
		resp, err := app.Test(req, -1)
		if err != nil {
			t.Fatalf("app.Test failed: %v", err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}

	// 1. AuthMode "none" succeeds without credentials.
	if code := doReq(httptest.NewRequest(http.MethodGet, "http://acme.example.com/public", nil)); code != http.StatusOK {
		t.Fatalf("expected 200 for public route, got %d", code)
	}

	// 2. AuthMode "jwt" rejects missing token with 401.
	if code := doReq(httptest.NewRequest(http.MethodGet, "http://acme.example.com/jwt-only", nil)); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing JWT, got %d", code)
	}

	// 3. AuthMode "jwt" rejects Tenant B's valid JWT on Tenant A's host with 403 Forbidden.
	tokB, _ := tm.GenerateAccessToken(uuid.New(), tenantB, "member", nil)
	reqCross := httptest.NewRequest(http.MethodGet, "http://acme.example.com/jwt-only", nil)
	reqCross.Header.Set("Authorization", "Bearer "+tokB)
	if code := doReq(reqCross); code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-tenant JWT, got %d", code)
	}

	// 4. AuthMode "jwt" accepts Tenant A's valid JWT.
	tokA, _ := tm.GenerateAccessToken(uuid.New(), tenantA, "member", nil)
	reqJWT := httptest.NewRequest(http.MethodGet, "http://acme.example.com/jwt-only", nil)
	reqJWT.Header.Set("Authorization", "Bearer "+tokA)
	if code := doReq(reqJWT); code != http.StatusOK {
		t.Fatalf("expected 200 for valid tenant JWT, got %d", code)
	}

	// 5. AuthMode "api_key" accepts valid X-API-Key.
	reqKey := httptest.NewRequest(http.MethodGet, "http://acme.example.com/key-only", nil)
	reqKey.Header.Set("X-API-Key", rawAPIKey)
	if code := doReq(reqKey); code != http.StatusOK {
		t.Fatalf("expected 200 for valid API key, got %d", code)
	}

	// 6. AuthMode "jwt_or_api_key" via /t/acme/either/77 with Authorization: ApiKey ...
	reqEither := httptest.NewRequest(http.MethodGet, "http://gateway.local/t/acme/either/77", nil)
	reqEither.Header.Set("Authorization", "ApiKey "+rawAPIKey)
	if code := doReq(reqEither); code != http.StatusOK {
		t.Fatalf("expected 200 for jwt_or_api_key with ApiKey, got %d", code)
	}
	if lastCtx == nil || lastCtx.Match.PathParams["id"] != "77" {
		t.Fatalf("expected path param id=77 in RouteContext, got %+v", lastCtx)
	}
	_ = auth.APIKeyPrincipal{}
}
