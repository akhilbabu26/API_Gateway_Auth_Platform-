package middleware

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net"
	"strings"
	"time"

	"gateway/internal/riskclient"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

// RiskEvaluator abstracts the Risk Engine client for testability.
type RiskEvaluator interface {
	Evaluate(ctx context.Context, tenantID uuid.UUID, clientIP, idempotencyKey string, req riskclient.EvaluateRequest) (*riskclient.EvaluateResponse, error)
}

// RiskGuardConfig configures route-level fail-open vs fail-closed enforcement.
type RiskGuardConfig struct {
	FailClosedRoutes map[string]bool // key: "METHOD /path"
	EvalTimeout      time.Duration
}

// RiskGuard intercepts sensitive requests, evaluates device risk, and enforces ALLOW/CHALLENGE/BLOCK.
func RiskGuard(client RiskEvaluator, cfg RiskGuardConfig) fiber.Handler {
	if cfg.EvalTimeout <= 0 {
		cfg.EvalTimeout = 200 * time.Millisecond
	}

	return func(c *fiber.Ctx) error {
		rawTenant := strings.TrimSpace(c.Get("X-Tenant-ID"))
		if rawTenant == "" {
			return c.Next()
		}
		tenantID, err := uuid.Parse(rawTenant)
		if err != nil || tenantID == uuid.Nil {
			return writeJSONError(c, fiber.StatusBadRequest, "INVALID_TENANT_ID", "X-Tenant-ID must be a valid UUID")
		}

		telemetry := extractTelemetry(c)
		var deviceID *uuid.UUID
		if rawDev := strings.TrimSpace(c.Get("X-Device-ID")); rawDev != "" {
			if parsed, perr := uuid.Parse(rawDev); perr == nil && parsed != uuid.Nil {
				deviceID = &parsed
			}
		}

		idemKey := strings.TrimSpace(c.Get("Idempotency-Key"))
		if idemKey == "" {
			idemKey = uuid.NewString()
		}

		evalCtx, cancel := context.WithTimeout(c.UserContext(), cfg.EvalTimeout)
		defer cancel()

		resp, err := client.Evaluate(evalCtx, tenantID, extractClientIP(c), idemKey, riskclient.EvaluateRequest{
			DeviceID:   deviceID,
			Route:      c.Path(),
			HTTPMethod: c.Method(),
			Telemetry:  telemetry,
		})
		if err != nil {
			routeKey := strings.ToUpper(c.Method()) + " " + c.Path()
			if cfg.FailClosedRoutes[routeKey] {
				slog.Error("risk engine unavailable on fail-closed route", "route", routeKey, "error", err)
				return writeJSONError(c, fiber.StatusServiceUnavailable, "RISK_UNAVAILABLE", "security risk verification is currently unavailable")
			}
			slog.Warn("risk engine unavailable; failing open", "route", routeKey, "error", err)
			c.Set("X-Risk-Bypassed", "true")
			return c.Next()
		}

		switch resp.Decision.Action {
		case "ALLOW":
			c.Request().Header.Set("X-Device-ID", resp.Assessment.DeviceID.String())
			c.Request().Header.Set("X-Risk-Tier", resp.Assessment.RiskTier)
			return c.Next()
		case "CHALLENGE":
			return writeJSON(c, fiber.StatusForbidden, fiber.Map{
				"error":          "CHALLENGE_REQUIRED",
				"challenge_type": "otp",
				"device_id":      resp.Assessment.DeviceID,
				"assessment_id":  resp.Assessment.AssessmentID,
				"message":        "additional verification required",
			})
		case "BLOCK":
			return writeJSONError(c, fiber.StatusForbidden, "RISK_BLOCKED", "request blocked by device risk policy")
		default:
			return writeJSONError(c, fiber.StatusServiceUnavailable, "INVALID_RISK_DECISION", "unexpected risk decision")
		}
	}
}

func extractTelemetry(c *fiber.Ctx) riskclient.TelemetryPayload {
	if encoded := strings.TrimSpace(c.Get("X-Device-Telemetry")); encoded != "" {
		if raw, err := base64.StdEncoding.DecodeString(encoded); err == nil {
			var p riskclient.TelemetryPayload
			if json.Unmarshal(raw, &p) == nil && strings.TrimSpace(p.FingerprintSeed) != "" {
				return p
			}
		}
	}

	ua := c.Get("User-Agent")
	seed := strings.TrimSpace(c.Get("X-Device-Fingerprint"))
	if seed == "" {
		seed = strings.TrimSpace(ua)
	}
	if seed == "" {
		seed = "anonymous-client"
	}

	return riskclient.TelemetryPayload{
		FingerprintSeed: seed,
		BrowserFamily:   ua,
	}
}

func extractClientIP(c *fiber.Ctx) string {
	if xff := strings.TrimSpace(c.Get("X-Forwarded-For")); xff != "" {
		return strings.TrimSpace(strings.Split(xff, ",")[0])
	}
	remoteAddr := c.Context().RemoteAddr().String()
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		return host
	}
	return remoteAddr
}

func writeJSONError(c *fiber.Ctx, status int, code, message string) error {
	return writeJSON(c, status, fiber.Map{
		"error":   code,
		"message": message,
	})
}

func writeJSON(c *fiber.Ctx, status int, payload any) error {
	return c.Status(status).JSON(payload)
}
