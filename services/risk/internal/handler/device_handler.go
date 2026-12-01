package handler

import (
	"encoding/json"
	"net/http"

	"risk/internal/middleware"
	"risk/internal/service"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

// DeviceHandler exposes device registration and profile retrieval endpoints.
type DeviceHandler struct {
	svc *service.DeviceService
}

// NewDeviceHandler creates a DeviceHandler.
func NewDeviceHandler(svc *service.DeviceService) *DeviceHandler {
	return &DeviceHandler{svc: svc}
}

type registerDeviceRequest struct {
	DeviceID        *uuid.UUID `json:"device_id,omitempty"`
	UserID          *uuid.UUID `json:"user_id,omitempty"`
	FingerprintSeed string     `json:"fingerprint_seed"`
	OSFamily        string     `json:"os_family"`
	OSVersion       string     `json:"os_version"`
	BrowserFamily   string     `json:"browser_family"`
	DeviceModel     string     `json:"device_model"`
}

// Register handles POST /v1/devices/register.
func (h *DeviceHandler) Register(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := middleware.TenantIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated tenant context")
		return
	}

	var req registerDeviceRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", "invalid or oversized request payload")
		return
	}

	res, err := h.svc.RegisterDevice(r.Context(), tenantID, service.RegisterDeviceInput{
		DeviceID:        req.DeviceID,
		UserID:          req.UserID,
		FingerprintSeed: req.FingerprintSeed,
		OSFamily:        req.OSFamily,
		OSVersion:       req.OSVersion,
		BrowserFamily:   req.BrowserFamily,
		DeviceModel:     req.DeviceModel,
	})
	if err != nil {
		mapServiceError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, res)
}

// GetByID handles GET /v1/devices/{deviceId}.
func (h *DeviceHandler) GetByID(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := middleware.TenantIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated tenant context")
		return
	}

	rawDeviceID := chi.URLParam(r, "deviceId")
	deviceID, err := uuid.Parse(rawDeviceID)
	if err != nil || deviceID == uuid.Nil {
		writeError(w, http.StatusBadRequest, "INVALID_DEVICE_ID", "deviceId must be a valid UUID")
		return
	}

	device, err := h.svc.GetDevice(r.Context(), tenantID, deviceID)
	if err != nil {
		mapServiceError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, device)
}
