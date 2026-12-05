package middleware

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"gateway/internal/riskclient"
	"gateway/internal/routing"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

type riskContextKey struct{}

// RiskAssessmentContext holds verified RiskGuard output for downstream proxy header injection.
type RiskAssessmentContext struct {
	DeviceID string
	RiskTier string
}

// ContextWithRiskAssessment attaches verified RiskGuard assessment metadata to the context.
func ContextWithRiskAssessment(ctx context.Context, ra *RiskAssessmentContext) context.Context {
	return context.WithValue(ctx, riskContextKey{}, ra)
}

// RiskAssessmentFromContext retrieves verified RiskGuard assessment metadata from the context.
func RiskAssessmentFromContext(ctx context.Context) (*RiskAssessmentContext, bool) {
	if ctx == nil {
		return nil, false
	}
	ra, ok := ctx.Value(riskContextKey{}).(*RiskAssessmentContext)
	return ra, ok && ra != nil
}

// DynamicRiskGuard evaluates device risk only when the matched route has RiskEnabled == true,
// honoring per-route RiskFailMode ("open" vs "closed") and verified RouteContext.TenantID.
func DynamicRiskGuard(client RiskEvaluator, evalTimeout time.Duration) fiber.Handler {
	if evalTimeout <= 0 {
		evalTimeout = 200 * time.Millisecond
	}

	return func(c *fiber.Ctx) error {
		rc, ok := routing.RouteFromContext(c.UserContext())
		if !ok || rc.Match == nil || rc.Match.Route == nil {
			return c.Next()
		}

		rt := rc.Match.Route
		if !rt.RiskEnabled {
			return c.Next()
		}

		failClosed := strings.EqualFold(strings.TrimSpace(rt.RiskFailMode), "closed")
		if client == nil {
			if failClosed {
				return writeJSONError(c, fiber.StatusServiceUnavailable, "RISK_UNAVAILABLE", "security risk verification is currently unavailable")
			}
			c.Set("X-Risk-Bypassed", "true")
			return c.Next()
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

		evalCtx, cancel := context.WithTimeout(c.UserContext(), evalTimeout)
		defer cancel()

		routePattern := strings.TrimSpace(rt.PathPattern)
		if routePattern == "" {
			routePattern = rc.Match.EffectivePath
		}

		resp, err := client.Evaluate(evalCtx, rc.TenantID, extractClientIP(c), idemKey, riskclient.EvaluateRequest{
			DeviceID:   deviceID,
			Route:      routePattern,
			HTTPMethod: c.Method(),
			Telemetry:  telemetry,
		})
		if err != nil {
			if failClosed {
				slog.Error("risk engine unavailable on fail-closed dynamic route", "route_id", rt.RouteID, "error", err)
				return writeJSONError(c, fiber.StatusServiceUnavailable, "RISK_UNAVAILABLE", "security risk verification is currently unavailable")
			}
			slog.Warn("risk engine unavailable; failing open on dynamic route", "route_id", rt.RouteID, "error", err)
			c.Set("X-Risk-Bypassed", "true")
			return c.Next()
		}

		switch resp.Decision.Action {
		case "ALLOW":
			ra := &RiskAssessmentContext{
				DeviceID: resp.Assessment.DeviceID.String(),
				RiskTier: resp.Assessment.RiskTier,
			}
			c.SetUserContext(ContextWithRiskAssessment(c.UserContext(), ra))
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
