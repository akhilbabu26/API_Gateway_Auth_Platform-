package circuitbreaker

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
)

func TestFiberMiddleware(t *testing.T) {
	clock := newMockClock(time.Now())
	breaker := New(Config{
		FailureThreshold: 1,
		Cooldown:         10 * time.Second,
		HalfOpenMaxCalls: 1,
		Clock:            clock,
	})

	app := fiber.New()
	app.Get("/test", NewFiberMiddleware(breaker), func(c *fiber.Ctx) error {
		permit, ok := PermitFromContext(c.UserContext())
		if !ok {
			t.Fatal("expected permit in c.UserContext()")
		}
		if c.Query("fail") == "1" {
			permit.Failure()
			return c.SendStatus(fiber.StatusInternalServerError)
		}
		permit.Success()
		return c.SendStatus(fiber.StatusOK)
	})

	// 1. Admitted request fails -> trips breaker to OPEN
	resp1, err := app.Test(httptest.NewRequest(http.MethodGet, "/test?fail=1", nil), -1)
	if err != nil {
		t.Fatal(err)
	}
	resp1.Body.Close()
	if resp1.StatusCode != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", resp1.StatusCode)
	}

	// 2. Subsequent request while OPEN -> 503 with headers
	resp2, err := app.Test(httptest.NewRequest(http.MethodGet, "/test", nil), -1)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", resp2.StatusCode)
	}
	if got := resp2.Header.Get("X-Circuit-Breaker"); got != "OPEN" {
		t.Errorf("X-Circuit-Breaker = %q, want OPEN", got)
	}
	if got := resp2.Header.Get("Retry-After"); got != "10" {
		t.Errorf("Retry-After = %q, want 10", got)
	}
	body, _ := io.ReadAll(resp2.Body)
	if !strings.Contains(string(body), `"error":"CIRCUIT_BREAKER_OPEN"`) {
		t.Fatalf("unexpected body: %s", string(body))
	}

	// 3. Advance clock past cooldown -> HALF-OPEN trial succeeds -> CLOSED
	clock.Advance(11 * time.Second)
	resp3, err := app.Test(httptest.NewRequest(http.MethodGet, "/test", nil), -1)
	if err != nil {
		t.Fatal(err)
	}
	resp3.Body.Close()
	if resp3.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp3.StatusCode)
	}
	if breaker.State() != StateClosed {
		t.Errorf("state = %v, want CLOSED", breaker.State())
	}
}
