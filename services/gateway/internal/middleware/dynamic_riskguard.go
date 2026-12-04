package middleware

import (
	"context"
	"gateway/internal/riskclient"
	"gateway/internal/routing"
	"log/slog"
	"net/http"
	"strings"
	"time"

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
func DynamicRiskGuard(client RiskEvaluator, evalTimeout time.Duration) func(http.Handler) http.Handler {
	if evalTimeout <= 0 {
		evalTimeout = 200 * time.Millisecond
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rc, ok := routing.RouteFromContext(r.Context())
			if !ok || rc.Match == nil || rc.Match.Route == nil {
				next.ServeHTTP(w, r)
				return
			}

			rt := rc.Match.Route
			if !rt.RiskEnabled {
				next.ServeHTTP(w, r)
				return
			}

			failClosed := strings.EqualFold(strings.TrimSpace(rt.RiskFailMode), "closed")
			if client == nil {
				if failClosed {
					writeJSONError(w, http.StatusServiceUnavailable, "RISK_UNAVAILABLE", "security risk verification is currently unavailable")
					return
				}
				w.Header().Set("X-Risk-Bypassed", "true")
				next.ServeHTTP(w, r)
				return
			}

			telemetry := extractTelemetry(r)
			var deviceID *uuid.UUID
			if rawDev := strings.TrimSpace(r.Header.Get("X-Device-ID")); rawDev != "" {
				if parsed, perr := uuid.Parse(rawDev); perr == nil && parsed != uuid.Nil {
					deviceID = &parsed
				}
			}

			idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
			if idemKey == "" {
				idemKey = uuid.NewString()
			}

			evalCtx, cancel := context.WithTimeout(r.Context(), evalTimeout)
			defer cancel()

			routePattern := strings.TrimSpace(rt.PathPattern)
			if routePattern == "" {
				routePattern = rc.Match.EffectivePath
			}

			resp, err := client.Evaluate(evalCtx, rc.TenantID, extractClientIP(r), idemKey, riskclient.EvaluateRequest{
				DeviceID:   deviceID,
				Route:      routePattern,
				HTTPMethod: r.Method,
				Telemetry:  telemetry,
			})
			if err != nil {
				if failClosed {
					slog.Error("risk engine unavailable on fail-closed dynamic route", "route_id", rt.RouteID, "error", err)
					writeJSONError(w, http.StatusServiceUnavailable, "RISK_UNAVAILABLE", "security risk verification is currently unavailable")
					return
				}
				slog.Warn("risk engine unavailable; failing open on dynamic route", "route_id", rt.RouteID, "error", err)
				w.Header().Set("X-Risk-Bypassed", "true")
				next.ServeHTTP(w, r)
				return
			}

			switch resp.Decision.Action {
			case "ALLOW":
				ra := &RiskAssessmentContext{
					DeviceID: resp.Assessment.DeviceID.String(),
					RiskTier: resp.Assessment.RiskTier,
				}
				next.ServeHTTP(w, r.WithContext(ContextWithRiskAssessment(r.Context(), ra)))
			case "CHALLENGE":
				writeJSON(w, http.StatusForbidden, map[string]any{
					"error":          "CHALLENGE_REQUIRED",
					"challenge_type": "otp",
					"device_id":      resp.Assessment.DeviceID,
					"assessment_id":  resp.Assessment.AssessmentID,
					"message":        "additional verification required",
				})
			case "BLOCK":
				writeJSONError(w, http.StatusForbidden, "RISK_BLOCKED", "request blocked by device risk policy")
			default:
				writeJSONError(w, http.StatusServiceUnavailable, "INVALID_RISK_DECISION", "unexpected risk decision")
			}
		})
	}
}
