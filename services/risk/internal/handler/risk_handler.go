package handler

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"risk/internal/middleware"
	"risk/internal/service"

	"github.com/go-chi/chi/v5"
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
func (h *RiskHandler) Evaluate(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := middleware.TenantIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated tenant context")
		return
	}

	var req evaluateRiskRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", "invalid, unknown-field, or oversized evaluation payload")
		return
	}

	start := time.Now()
	clientIP := extractTrustedClientIP(r)
	idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))

	resp, replayed, err := h.svc.Evaluate(r.Context(), tenantID, service.EvaluateRiskInput{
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
		mapServiceError(w, err)
		return
	}

	h.metrics.RecordEvaluation(resp, time.Since(start))

	if replayed {
		w.Header().Set("X-Idempotent-Replay", "true")
	}
	if resp.DegradedMode {
		w.Header().Set("X-Risk-Degraded", "true")
	}
	writeJSON(w, http.StatusOK, resp)
}

// History handles GET /v1/devices/{deviceId}/assessments.
func (h *RiskHandler) History(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := middleware.TenantIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated tenant context")
		return
	}

	deviceID, err := uuid.Parse(chi.URLParam(r, "deviceId"))
	if err != nil || deviceID == uuid.Nil {
		writeError(w, http.StatusBadRequest, "INVALID_DEVICE_ID", "deviceId must be a valid UUID")
		return
	}

	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))

	items, err := h.svc.ListDeviceHistory(r.Context(), tenantID, deviceID, limit, offset)
	if err != nil {
		mapServiceError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"assessments": items})
}
