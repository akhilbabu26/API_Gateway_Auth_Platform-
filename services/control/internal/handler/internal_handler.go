package handler

import (
	"context"
	"net/http"

	"control/internal/model"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

// InternalSnapshotReader abstracts snapshot & tenant resolution queries for Gateway config distribution.
type InternalSnapshotReader interface {
	GetTenantSnapshot(ctx context.Context, tenantID uuid.UUID) (*model.TenantSnapshot, error)
	ResolveTenantByHostOrSlug(ctx context.Context, host, slug string) (uuid.UUID, error)
}

// InternalHandler serves authenticated Gateway configuration snapshot & tenant resolution endpoints.
type InternalHandler struct {
	reader InternalSnapshotReader
}

// NewInternalHandler creates an InternalHandler.
func NewInternalHandler(reader InternalSnapshotReader) *InternalHandler {
	return &InternalHandler{reader: reader}
}

func (h *InternalHandler) GetTenantSnapshot(w http.ResponseWriter, r *http.Request) {
	tenantID, err := uuid.Parse(chi.URLParam(r, "tenantId"))
	if err != nil || tenantID == uuid.Nil {
		writeError(w, http.StatusBadRequest, "INVALID_TENANT_ID", "invalid tenantId")
		return
	}
	snap, err := h.reader.GetTenantSnapshot(r.Context(), tenantID)
	if err != nil {
		mapErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

func (h *InternalHandler) ResolveTenant(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	slug := r.URL.Query().Get("slug")
	tid, err := h.reader.ResolveTenantByHostOrSlug(r.Context(), host, slug)
	if err != nil {
		mapErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"tenant_id": tid.String()})
}
