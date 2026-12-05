package handler

import (
	"risk/internal/middleware"
	"risk/internal/service"

	"github.com/gofiber/fiber/v2"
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
func (h *DeviceHandler) Register(c *fiber.Ctx) error {
	tenantID, ok := middleware.TenantIDFromContext(c)
	if !ok {
		return writeError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated tenant context")
	}

	var req registerDeviceRequest
	if err := decodeStrictJSON(c, 64*1024, &req); err != nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_JSON", "invalid or oversized request payload")
	}

	res, err := h.svc.RegisterDevice(c.UserContext(), tenantID, service.RegisterDeviceInput{
		DeviceID:        req.DeviceID,
		UserID:          req.UserID,
		FingerprintSeed: req.FingerprintSeed,
		OSFamily:        req.OSFamily,
		OSVersion:       req.OSVersion,
		BrowserFamily:   req.BrowserFamily,
		DeviceModel:     req.DeviceModel,
	})
	if err != nil {
		return mapServiceError(c, err)
	}

	return writeJSON(c, fiber.StatusOK, res)
}

// GetByID handles GET /v1/devices/:deviceId.
func (h *DeviceHandler) GetByID(c *fiber.Ctx) error {
	tenantID, ok := middleware.TenantIDFromContext(c)
	if !ok {
		return writeError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated tenant context")
	}

	rawDeviceID := c.Params("deviceId")
	deviceID, err := uuid.Parse(rawDeviceID)
	if err != nil || deviceID == uuid.Nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_DEVICE_ID", "deviceId must be a valid UUID")
	}

	device, err := h.svc.GetDevice(c.UserContext(), tenantID, deviceID)
	if err != nil {
		return mapServiceError(c, err)
	}

	return writeJSON(c, fiber.StatusOK, device)
}
