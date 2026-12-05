package handler

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gofiber/fiber/v2"
)

type stubPinger struct {
	err error
}

func (s stubPinger) Ping(_ context.Context) error {
	return s.err
}

func mustTestRequest(t *testing.T, app *fiber.App, req *http.Request) (int, http.Header, []byte) {
	t.Helper()
	resp, err := app.Test(req, -1)
	if err != nil {
		t.Fatalf("app.Test failed: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	return resp.StatusCode, resp.Header, body
}

func TestHealthRoutes(t *testing.T) {
	t.Run("liveness returns 200 OK", func(t *testing.T) {
		h := NewHealthHandler(stubPinger{}, stubPinger{}, "development", false)
		app := NewRouter(RouterConfig{Health: h})

		code, _, bodyBytes := mustTestRequest(t, app, httptest.NewRequest(http.MethodGet, "/healthz", nil))
		if code != http.StatusOK {
			t.Fatalf("expected 200, got %d", code)
		}
		var body map[string]string
		if err := json.Unmarshal(bodyBytes, &body); err != nil {
			t.Fatalf("invalid json response: %v", err)
		}
		if body["status"] != "ok" || body["service"] != "risk-engine" {
			t.Errorf("unexpected body: %v", body)
		}
	})

	t.Run("readiness returns 503 when postgres is down", func(t *testing.T) {
		h := NewHealthHandler(stubPinger{err: errors.New("db down")}, stubPinger{}, "development", false)
		app := NewRouter(RouterConfig{Health: h})

		code, _, _ := mustTestRequest(t, app, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		if code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503, got %d", code)
		}
	})

	t.Run("readiness returns 200 degraded when redis is down in non-strict mode", func(t *testing.T) {
		h := NewHealthHandler(stubPinger{}, stubPinger{err: errors.New("redis down")}, "production", false)
		app := NewRouter(RouterConfig{Health: h})

		code, _, bodyBytes := mustTestRequest(t, app, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		if code != http.StatusOK {
			t.Fatalf("expected 200, got %d", code)
		}
		var body map[string]string
		if err := json.Unmarshal(bodyBytes, &body); err != nil {
			t.Fatalf("invalid json response: %v", err)
		}
		if body["status"] != "degraded" || body["redis"] != "degraded" {
			t.Errorf("unexpected body: %v", body)
		}
	})

	t.Run("readiness returns 503 when redis is down in strict mode", func(t *testing.T) {
		h := NewHealthHandler(stubPinger{}, stubPinger{err: errors.New("redis down")}, "production", true)
		app := NewRouter(RouterConfig{Health: h})

		code, _, _ := mustTestRequest(t, app, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		if code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503, got %d", code)
		}
	})
}
