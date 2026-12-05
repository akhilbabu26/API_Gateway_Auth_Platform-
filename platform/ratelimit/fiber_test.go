package ratelimit

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
)

func TestFiberMiddlewareReturns429WithRateHeaders(t *testing.T) {
	store := &fakeStore{allowed: false, remaining: 0, retry: 1500 * time.Millisecond}
	mw, err := NewFiberMiddleware(store, Config{Enabled: true, KeySecret: "test-key"}, Policy{Name: "global", Limit: 1, Window: time.Minute}, nil)
	if err != nil {
		t.Fatal(err)
	}

	app := fiber.New()
	app.Get("/", mw, func(c *fiber.Ctx) error {
		return c.SendStatus(fiber.StatusNoContent)
	})

	resp, err := app.Test(httptest.NewRequest(http.MethodGet, "/", nil), -1)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", resp.StatusCode)
	}
	for name, want := range map[string]string{
		"X-RateLimit-Limit":     "1",
		"X-RateLimit-Remaining": "0",
		"Retry-After":           "2",
	} {
		if got := resp.Header.Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), `"error":"RATE_LIMIT_EXCEEDED"`) {
		t.Fatalf("unexpected body: %s", string(body))
	}
}

func TestFiberMiddlewareFailOpenAndFailClosed(t *testing.T) {
	store := &fakeStore{err: errors.New("redis down")}

	t.Run("fail closed returns 503", func(t *testing.T) {
		mw, err := NewFiberMiddleware(store, Config{Enabled: true, FailureMode: FailClosed, KeySecret: "test-key"}, Policy{Name: "auth", Limit: 5, Window: time.Minute}, nil)
		if err != nil {
			t.Fatal(err)
		}
		app := fiber.New()
		app.Get("/", mw, func(c *fiber.Ctx) error { return c.SendStatus(fiber.StatusOK) })

		resp, err := app.Test(httptest.NewRequest(http.MethodGet, "/", nil), -1)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503", resp.StatusCode)
		}
	})

	t.Run("fail open allows request", func(t *testing.T) {
		mw, err := NewFiberMiddleware(store, Config{Enabled: true, FailureMode: FailOpen, KeySecret: "test-key"}, Policy{Name: "auth", Limit: 5, Window: time.Minute}, nil)
		if err != nil {
			t.Fatal(err)
		}
		app := fiber.New()
		app.Get("/", mw, func(c *fiber.Ctx) error { return c.SendStatus(fiber.StatusNoContent) })

		resp, err := app.Test(httptest.NewRequest(http.MethodGet, "/", nil), -1)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("status = %d, want 204", resp.StatusCode)
		}
	})
}

func TestFiberMiddlewareUsesIdentityKeyWhenAuthenticated(t *testing.T) {
	store := &fakeStore{allowed: true, remaining: 4, retry: time.Minute}
	mw, err := NewFiberMiddleware(
		store,
		Config{Enabled: true, KeySecret: "test-key"},
		Policy{Name: "api", Limit: 5, Window: time.Minute},
		func(c *fiber.Ctx) (string, bool) {
			uid := c.Get("X-User-ID")
			return uid, uid != ""
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	app := fiber.New()
	app.Get("/", mw, func(c *fiber.Ctx) error { return c.SendStatus(fiber.StatusOK) })

	req1 := httptest.NewRequest(http.MethodGet, "/", nil)
	req1.Header.Set("X-User-ID", "user-123")
	resp1, err := app.Test(req1, -1)
	if err != nil {
		t.Fatal(err)
	}
	resp1.Body.Close()

	req2 := httptest.NewRequest(http.MethodGet, "/", nil)
	resp2, err := app.Test(req2, -1)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()

	if len(store.keys) != 2 || store.keys[0] == store.keys[1] {
		t.Fatalf("expected distinct keys for authenticated user vs IP fallback, got %v", store.keys)
	}
}
