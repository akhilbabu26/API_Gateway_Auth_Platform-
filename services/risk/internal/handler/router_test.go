package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

type stubPinger struct {
	err error
}

func (s stubPinger) Ping(_ context.Context) error {
	return s.err
}

func TestHealthRoutes(t *testing.T) {
	t.Run("liveness returns 200 OK", func(t *testing.T) {
		h := NewHealthHandler(stubPinger{}, stubPinger{}, "development", false)
		r := NewRouter(RouterConfig{Health: h})

		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		var body map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("invalid json response: %v", err)
		}
		if body["status"] != "ok" || body["service"] != "risk-engine" {
			t.Errorf("unexpected body: %v", body)
		}
	})

	t.Run("readiness returns 503 when postgres is down", func(t *testing.T) {
		h := NewHealthHandler(stubPinger{err: errors.New("db down")}, stubPinger{}, "development", false)
		r := NewRouter(RouterConfig{Health: h})

		req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)

		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503, got %d", rec.Code)
		}
	})

	t.Run("readiness returns 200 degraded when redis is down in non-strict mode", func(t *testing.T) {
		h := NewHealthHandler(stubPinger{}, stubPinger{err: errors.New("redis down")}, "production", false)
		r := NewRouter(RouterConfig{Health: h})

		req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		var body map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("invalid json response: %v", err)
		}
		if body["status"] != "degraded" || body["redis"] != "degraded" {
			t.Errorf("unexpected body: %v", body)
		}
	})

	t.Run("readiness returns 503 when redis is down in strict mode", func(t *testing.T) {
		h := NewHealthHandler(stubPinger{}, stubPinger{err: errors.New("redis down")}, "production", true)
		r := NewRouter(RouterConfig{Health: h})

		req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)

		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503, got %d", rec.Code)
		}
	})
}
