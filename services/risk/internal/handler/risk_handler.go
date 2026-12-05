package handler

import (
	"strconv"
	"strings"
	"time"

	"risk/internal/middleware"
	"risk/internal/service"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

// RiskHandler exposes risk evaluation and assessment history endpoints.
type RiskHandler struct {
	svc     *service.RiskService
	metrics *middleware.Metrics
}

// NewRiskHandler creates a RiskHandler.
func NewRiskHandler(svc *service.RiskService, metrics ...*middleware.Metrics) *RiskHandler {
	var m *middleware.Metrics
	if len(metrics) > 0 {
		m = metrics[0]
	}
	return &RiskHandler{svc: svc, metrics: m}
}

type evaluateRiskRequest struct {
	DeviceID   *uuid.UUID              `json:"device_id,omitempty"`
	UserID     *uuid.UUID              `json:"user_id,omitempty"`
	Route      string                  `json:"route"`
	HTTPMethod string                  `json:"http_method"`
	Telemetry  telemetrySignalsPayload `json:"telemetry"`
}

// Evaluate handles POST /v1/risk/evaluate.
func (h *RiskHandler) Evaluate(c *fiber.Ctx) error {
	tenantID, ok := middleware.TenantIDFromContext(c)
	if !ok {
		return writeError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated tenant context")
	}

	var req evaluateRiskRequest
	if err := decodeStrictJSON(c, 64*1024, &req); err != nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_JSON", "invalid, unknown-field, or oversized evaluation payload")
	}

	start := time.Now()
	clientIP := extractTrustedClientIP(c)
	idemKey := strings.TrimSpace(c.Get("Idempotency-Key"))

	resp, replayed, err := h.svc.Evaluate(c.UserContext(), tenantID, service.EvaluateRiskInput{
		DeviceID:       req.DeviceID,
		UserID:         req.UserID,
		HTTPMethod:     req.HTTPMethod,
		Route:          req.Route,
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

	h.metrics.RecordEvaluation(resp, time.Since(start))

	if replayed {
		c.Set("X-Idempotent-Replay", "true")
	}
	if resp.DegradedMode {
		c.Set("X-Risk-Degraded", "true")
	}
	return writeJSON(c, fiber.StatusOK, resp)
}

// History handles GET /v1/devices/:deviceId/assessments.
func (h *RiskHandler) History(c *fiber.Ctx) error {
	tenantID, ok := middleware.TenantIDFromContext(c)
	if !ok {
		return writeError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated tenant context")
	}

	deviceID, err := uuid.Parse(c.Params("deviceId"))
	if err != nil || deviceID == uuid.Nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_DEVICE_ID", "deviceId must be a valid UUID")
	}

	limit, _ := strconv.Atoi(c.Query("limit"))
	offset, _ := strconv.Atoi(c.Query("offset"))

	items, err := h.svc.ListDeviceHistory(c.UserContext(), tenantID, deviceID, limit, offset)
	if err != nil {
		return mapServiceError(c, err)
	}

	return writeJSON(c, fiber.StatusOK, fiber.Map{"assessments": items})
}
