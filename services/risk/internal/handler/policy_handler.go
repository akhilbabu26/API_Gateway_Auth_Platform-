package handler

import (
	"risk/internal/middleware"
	"risk/internal/service"

	"github.com/gofiber/fiber/v2"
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
func (h *PolicyHandler) Publish(c *fiber.Ctx) error {
	tenantID, ok := middleware.TenantIDFromContext(c)
	if !ok {
		return writeError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated tenant context")
	}

	var req upsertPolicyRequest
	if err := decodeStrictJSON(c, 32*1024, &req); err != nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_JSON", "invalid or oversized policy payload")
	}

	pol, err := h.svc.PublishPolicy(c.UserContext(), tenantID, service.UpsertPolicyInput{
		HTTPMethod:         req.HTTPMethod,
		RoutePattern:       req.RoutePattern,
		Priority:           req.Priority,
		ChallengeThreshold: req.ChallengeThreshold,
		BlockThreshold:     req.BlockThreshold,
		IsEnabled:          req.IsEnabled,
	})
	if err != nil {
		return mapServiceError(c, err)
	}

	return writeJSON(c, fiber.StatusOK, pol)
}

// List handles GET /v1/policies.
func (h *PolicyHandler) List(c *fiber.Ctx) error {
	tenantID, ok := middleware.TenantIDFromContext(c)
	if !ok {
		return writeError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated tenant context")
	}

	policies, err := h.svc.ListPublishedPolicies(c.UserContext(), tenantID)
	if err != nil {
		return mapServiceError(c, err)
	}

	return writeJSON(c, fiber.StatusOK, fiber.Map{"policies": policies})
}
