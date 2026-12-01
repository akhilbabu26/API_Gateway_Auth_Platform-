package handler

import (
	"encoding/json"
	"net/http"

	"risk/internal/middleware"
	"risk/internal/service"
)

// PolicyHandler exposes admin endpoints for managing threshold-based route policies.
type PolicyHandler struct {
	svc *service.PolicyService
}

// NewPolicyHandler creates a PolicyHandler.
func NewPolicyHandler(svc *service.PolicyService) *PolicyHandler {
	return &PolicyHandler{svc: svc}
}

type upsertPolicyRequest struct {
	HTTPMethod         string `json:"http_method"`
	RoutePattern       string `json:"route_pattern"`
	Priority           int    `json:"priority"`
	ChallengeThreshold int    `json:"challenge_threshold"`
	BlockThreshold     int    `json:"block_threshold"`
	IsEnabled          *bool  `json:"is_enabled,omitempty"`
}

// Publish handles PUT /v1/policies.
func (h *PolicyHandler) Publish(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := middleware.TenantIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated tenant context")
		return
	}

	var req upsertPolicyRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", "invalid or oversized policy payload")
		return
	}

	pol, err := h.svc.PublishPolicy(r.Context(), tenantID, service.UpsertPolicyInput{
		HTTPMethod:         req.HTTPMethod,
		RoutePattern:       req.RoutePattern,
		Priority:           req.Priority,
		ChallengeThreshold: req.ChallengeThreshold,
		BlockThreshold:     req.BlockThreshold,
		IsEnabled:          req.IsEnabled,
	})
	if err != nil {
		mapServiceError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, pol)
}

// List handles GET /v1/policies.
func (h *PolicyHandler) List(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := middleware.TenantIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated tenant context")
		return
	}

	policies, err := h.svc.ListPublishedPolicies(r.Context(), tenantID)
	if err != nil {
		mapServiceError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"policies": policies})
}
