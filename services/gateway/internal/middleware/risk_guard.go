package middleware

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"gateway/internal/riskclient"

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
func RiskGuard(client RiskEvaluator, cfg RiskGuardConfig) func(http.Handler) http.Handler {
	if cfg.EvalTimeout <= 0 {
		cfg.EvalTimeout = 200 * time.Millisecond
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rawTenant := strings.TrimSpace(r.Header.Get("X-Tenant-ID"))
			tenantID, err := uuid.Parse(rawTenant)
			if err != nil || tenantID == uuid.Nil {
				writeJSONError(w, http.StatusBadRequest, "INVALID_TENANT_ID", "X-Tenant-ID must be a valid UUID")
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

			evalCtx, cancel := context.WithTimeout(r.Context(), cfg.EvalTimeout)
			defer cancel()

			resp, err := client.Evaluate(evalCtx, tenantID, extractClientIP(r), idemKey, riskclient.EvaluateRequest{
				DeviceID:   deviceID,
				Route:      r.URL.Path,
				HTTPMethod: r.Method,
				Telemetry:  telemetry,
			})
			if err != nil {
				routeKey := strings.ToUpper(r.Method) + " " + r.URL.Path
				if cfg.FailClosedRoutes[routeKey] {
					slog.Error("risk engine unavailable on fail-closed route", "route", routeKey, "error", err)
					writeJSONError(w, http.StatusServiceUnavailable, "RISK_UNAVAILABLE", "security risk verification is currently unavailable")
					return
				}
				slog.Warn("risk engine unavailable; failing open", "route", routeKey, "error", err)
				w.Header().Set("X-Risk-Bypassed", "true")
				next.ServeHTTP(w, r)
				return
			}

			switch resp.Decision.Action {
			case "ALLOW":
				r.Header.Set("X-Device-ID", resp.Assessment.DeviceID.String())
				r.Header.Set("X-Risk-Tier", resp.Assessment.RiskTier)
				next.ServeHTTP(w, r)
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

func extractTelemetry(r *http.Request) riskclient.TelemetryPayload {
	if encoded := strings.TrimSpace(r.Header.Get("X-Device-Telemetry")); encoded != "" {
		if raw, err := base64.StdEncoding.DecodeString(encoded); err == nil {
			var p riskclient.TelemetryPayload
			if json.Unmarshal(raw, &p) == nil && strings.TrimSpace(p.FingerprintSeed) != "" {
				return p
			}
		}
	}

	seed := strings.TrimSpace(r.Header.Get("X-Device-Fingerprint"))
	if seed == "" {
		seed = strings.TrimSpace(r.UserAgent())
	}
	if seed == "" {
		seed = "anonymous-client"
	}

	return riskclient.TelemetryPayload{
		FingerprintSeed: seed,
		BrowserFamily:   r.UserAgent(),
	}
}

func extractClientIP(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		return strings.TrimSpace(strings.Split(xff, ",")[0])
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

func writeJSONError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]string{
		"error":   code,
		"message": message,
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
