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
	req := httptest.NewRequest(http.MethodGet, "http://unknown.local/orders", nil)
	req.Header.Set("X-Tenant-ID", tenantA.String())
	if _, _, err := resolver.ResolveRequest(req); !errors.Is(err, ErrTenantNotResolved) {
		t.Fatalf("expected ErrTenantNotResolved for spoofed X-Tenant-ID, got %v", err)
	}

	// Host resolution succeeds.
	reqHost := httptest.NewRequest(http.MethodGet, "http://acme.example.com:8080/orders", nil)
	tid, effPath, err := resolver.ResolveRequest(reqHost)
	if err != nil || tid != tenantA || effPath != "/orders" {
		t.Fatalf("host resolve failed: tid=%s path=%s err=%v", tid, effPath, err)
	}

	// Slug resolution succeeds and strips /t/{slug}.
	reqSlug := httptest.NewRequest(http.MethodGet, "http://gateway.local/t/beta/orders/123", nil)
	tid, effPath, err = resolver.ResolveRequest(reqSlug)
	if err != nil || tid != tenantB || effPath != "/orders/123" {
		t.Fatalf("slug resolve failed: tid=%s path=%s err=%v", tid, effPath, err)
	}

	// Verified JWT fallback succeeds.
	tok, err := tm.GenerateAccessToken(uuid.New(), tenantA, "member", nil)
	if err != nil {
		t.Fatalf("GenerateAccessToken: %v", err)
	}
	reqJWT := httptest.NewRequest(http.MethodGet, "http://gateway.local/orders", nil)
	reqJWT.Header.Set("Authorization", "Bearer "+tok)
	tid, effPath, err = resolver.ResolveRequest(reqJWT)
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
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc, ok := RouteFromContext(r.Context())
		if !ok {
			t.Fatalf("expected RouteContext in request context")
		}
		lastCtx = rc
		w.WriteHeader(http.StatusOK)
	})

	dispatcher := NewDynamicDispatcher(resolver, snaps, tm, "apigateway-auth-service", next)

	// 1. AuthMode "none" succeeds without credentials.
	rec := httptest.NewRecorder()
	dispatcher.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://acme.example.com/public", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for public route, got %d", rec.Code)
	}

	// 2. AuthMode "jwt" rejects missing token with 401.
	rec = httptest.NewRecorder()
	dispatcher.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://acme.example.com/jwt-only", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing JWT, got %d", rec.Code)
	}

	// 3. AuthMode "jwt" rejects Tenant B's valid JWT on Tenant A's host with 403 Forbidden.
	tokB, _ := tm.GenerateAccessToken(uuid.New(), tenantB, "member", nil)
	reqCross := httptest.NewRequest(http.MethodGet, "http://acme.example.com/jwt-only", nil)
	reqCross.Header.Set("Authorization", "Bearer "+tokB)
	rec = httptest.NewRecorder()
	dispatcher.ServeHTTP(rec, reqCross)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-tenant JWT, got %d", rec.Code)
	}

	// 4. AuthMode "jwt" accepts Tenant A's valid JWT.
	tokA, _ := tm.GenerateAccessToken(uuid.New(), tenantA, "member", nil)
	reqJWT := httptest.NewRequest(http.MethodGet, "http://acme.example.com/jwt-only", nil)
	reqJWT.Header.Set("Authorization", "Bearer "+tokA)
	rec = httptest.NewRecorder()
	dispatcher.ServeHTTP(rec, reqJWT)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid tenant JWT, got %d", rec.Code)
	}

	// 5. AuthMode "api_key" accepts valid X-API-Key.
	reqKey := httptest.NewRequest(http.MethodGet, "http://acme.example.com/key-only", nil)
	reqKey.Header.Set("X-API-Key", rawAPIKey)
	rec = httptest.NewRecorder()
	dispatcher.ServeHTTP(rec, reqKey)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid API key, got %d", rec.Code)
	}

	// 6. AuthMode "jwt_or_api_key" via /t/acme/either/77 with Authorization: ApiKey ...
	reqEither := httptest.NewRequest(http.MethodGet, "http://gateway.local/t/acme/either/77", nil)
	reqEither.Header.Set("Authorization", "ApiKey "+rawAPIKey)
	rec = httptest.NewRecorder()
	dispatcher.ServeHTTP(rec, reqEither)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for jwt_or_api_key with ApiKey, got %d", rec.Code)
	}
	if lastCtx == nil || lastCtx.Match.PathParams["id"] != "77" {
		t.Fatalf("expected path param id=77 in RouteContext, got %+v", lastCtx)
	}
	_ = auth.APIKeyPrincipal{}
}
