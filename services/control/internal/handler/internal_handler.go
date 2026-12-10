package handler

import (
	"context"

	"control/internal/model"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

// InternalSnapshotReader abstracts snapshot & tenant resolution queries for Gateway config distribution.
type InternalSnapshotReader interface {
	GetTenantSnapshot(ctx context.Context, tenantID uuid.UUID) (*model.TenantSnapshot, error)
	ResolveTenantByHostOrSlug(ctx context.Context, host, slug string) (uuid.UUID, error)
	ResolveTenantByAPIKeyHash(ctx context.Context, keyHash string) (uuid.UUID, error)
}

// InternalHandler serves authenticated Gateway configuration snapshot & tenant resolution endpoints.
type InternalHandler struct {
	reader InternalSnapshotReader
}

// NewInternalHandler creates an InternalHandler.
func NewInternalHandler(reader InternalSnapshotReader) *InternalHandler {
	return &InternalHandler{reader: reader}
}

func (h *InternalHandler) GetTenantSnapshot(c *fiber.Ctx) error {
	tenantID, err := uuid.Parse(c.Params("tenantId"))
	if err != nil || tenantID == uuid.Nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_TENANT_ID", "invalid tenantId")
	}
	snap, err := h.reader.GetTenantSnapshot(c.UserContext(), tenantID)
	if err != nil {
		return mapErr(c, err)
	}
	return writeJSON(c, fiber.StatusOK, snap)
}

func (h *InternalHandler) ResolveTenant(c *fiber.Ctx) error {
	host := c.Query("host")
	slug := c.Query("slug")
	tid, err := h.reader.ResolveTenantByHostOrSlug(c.UserContext(), host, slug)
	if err != nil {
		return mapErr(c, err)
	}
	return writeJSON(c, fiber.StatusOK, fiber.Map{"tenant_id": tid.String()})
}

func (h *InternalHandler) ResolveAPIKey(c *fiber.Ctx) error {
	var req struct {
		APIKeyHash string `json:"api_key_hash"`
	}
	if err := c.BodyParser(&req); err != nil || len(req.APIKeyHash) != 64 {
		return writeError(c, fiber.StatusBadRequest, "INVALID_API_KEY_HASH", "valid 64-char sha256 api_key_hash required")
	}
	tid, err := h.reader.ResolveTenantByAPIKeyHash(c.UserContext(), req.APIKeyHash)
	if err != nil {
		return mapErr(c, err)
	}
	return writeJSON(c, fiber.StatusOK, fiber.Map{"tenant_id": tid.String()})
}
