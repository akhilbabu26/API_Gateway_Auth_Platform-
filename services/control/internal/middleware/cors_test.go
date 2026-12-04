package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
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
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusOK)
	}))

	// 1. Allowed origin preflight OPTIONS succeeds with 204 without calling next (before auth).
	reqPre := httptest.NewRequest(http.MethodOptions, "/v1/routes", nil)
	reqPre.Header.Set("Origin", "https://dashboard.example.com")
	recPre := httptest.NewRecorder()
	handler.ServeHTTP(recPre, reqPre)
	if recPre.Code != http.StatusNoContent || nextCalled {
		t.Fatalf("expected 204 and next not called on preflight, got %d nextCalled=%v", recPre.Code, nextCalled)
	}
	if got := recPre.Header().Get("Access-Control-Allow-Origin"); got != "https://dashboard.example.com" {
		t.Fatalf("expected Access-Control-Allow-Origin header, got %q", got)
	}

	// 2. Disallowed origin preflight OPTIONS is rejected with 403 and no Allow-Origin header.
	reqBad := httptest.NewRequest(http.MethodOptions, "/v1/routes", nil)
	reqBad.Header.Set("Origin", "https://evil.example.com")
	recBad := httptest.NewRecorder()
	handler.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusForbidden || recBad.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("expected 403 and empty Allow-Origin for disallowed origin, got %d", recBad.Code)
	}

	// 3. Normal GET with allowed origin forwards to next with CORS headers.
	reqGet := httptest.NewRequest(http.MethodGet, "/v1/routes", nil)
	reqGet.Header.Set("Origin", "https://dashboard.example.com")
	recGet := httptest.NewRecorder()
	handler.ServeHTTP(recGet, reqGet)
	if recGet.Code != http.StatusOK || !nextCalled || recGet.Header().Get("Access-Control-Allow-Origin") != "https://dashboard.example.com" {
		t.Fatalf("expected 200 with CORS header, got %d", recGet.Code)
	}
}
