package handler

import (
	"net"
	"net/netip"
	"strings"

	"risk/internal/middleware"
	"risk/internal/service"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

// TelemetryHandler exposes idempotent telemetry ingestion endpoints.
type TelemetryHandler struct {
	svc *service.TelemetryService
}

// NewTelemetryHandler creates a TelemetryHandler.
func NewTelemetryHandler(svc *service.TelemetryService) *TelemetryHandler {
	return &TelemetryHandler{svc: svc}
}

type telemetrySignalsPayload struct {
	FingerprintSeed string `json:"fingerprint_seed"`
	OSFamily        string `json:"os_family"`
	OSVersion       string `json:"os_version"`
	BrowserFamily   string `json:"browser_family"`
	DeviceModel     string `json:"device_model"`
	AppVersion      string `json:"app_version"`
	IsEmulator      bool   `json:"is_emulator"`
	IsRooted        bool   `json:"is_rooted"`
	NetworkType     string `json:"network_type"`
}

type ingestTelemetryRequest struct {
	DeviceID  *uuid.UUID              `json:"device_id,omitempty"`
	UserID    *uuid.UUID              `json:"user_id,omitempty"`
	Telemetry telemetrySignalsPayload `json:"telemetry"`
}

// Ingest handles POST /v1/telemetry.
// client_ip is never accepted from the JSON body; it is extracted from trusted Gateway headers.
func (h *TelemetryHandler) Ingest(c *fiber.Ctx) error {
	tenantID, ok := middleware.TenantIDFromContext(c)
	if !ok {
		return writeError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated tenant context")
	}

	var req ingestTelemetryRequest
	if err := decodeStrictJSON(c, 64*1024, &req); err != nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_JSON", "invalid, unknown-field, or oversized request payload")
	}

	clientIP := extractTrustedClientIP(c)
	idemKey := strings.TrimSpace(c.Get("Idempotency-Key"))

	res, err := h.svc.Ingest(c.UserContext(), tenantID, service.IngestTelemetryInput{
		DeviceID:       req.DeviceID,
		UserID:         req.UserID,
		IdempotencyKey: idemKey,
		ClientIP:       clientIP,
		Signals: service.TelemetrySignalInput{
			FingerprintSeed: req.Telemetry.FingerprintSeed,
			OSFamily:        req.Telemetry.OSFamily,
			OSVersion:       req.Telemetry.OSVersion,
			BrowserFamily:   req.Telemetry.BrowserFamily,
			DeviceModel:     req.Telemetry.DeviceModel,
			AppVersion:      req.Telemetry.AppVersion,
			IsEmulator:      req.Telemetry.IsEmulator,
			IsRooted:        req.Telemetry.IsRooted,
			NetworkType:     req.Telemetry.NetworkType,
		},
	})
	if err != nil {
		return mapServiceError(c, err)
	}

	if res.Replayed {
		c.Set("X-Idempotent-Replay", "true")
	}
	return writeJSON(c, fiber.StatusOK, res)
}

func extractTrustedClientIP(c *fiber.Ctx) *netip.Addr {
	if xff := strings.TrimSpace(c.Get("X-Forwarded-For")); xff != "" {
		first := strings.TrimSpace(strings.Split(xff, ",")[0])
		if addr, err := parseIPOnly(first); err == nil {
			return &addr
		}
	}
	if xri := strings.TrimSpace(c.Get("X-Real-IP")); xri != "" {
		if addr, err := parseIPOnly(xri); err == nil {
			return &addr
		}
	}
	if addr, err := parseIPOnly(c.Context().RemoteAddr().String()); err == nil {
		return &addr
	}
	return nil
}

func parseIPOnly(raw string) (netip.Addr, error) {
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	return netip.ParseAddr(strings.TrimSpace(raw))
}
