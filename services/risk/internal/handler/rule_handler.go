package handler

import (
	"risk/internal/engine"
	"risk/internal/middleware"
	"risk/internal/service"

	"github.com/gofiber/fiber/v2"
)

// RuleHandler exposes admin endpoints for managing immutably versioned risk rules.
type RuleHandler struct {
	svc *service.RuleService
}

// NewRuleHandler creates a RuleHandler.
func NewRuleHandler(svc *service.RuleService) *RuleHandler {
	return &RuleHandler{svc: svc}
}

type createRuleRequest struct {
	Code      string           `json:"code"`
	Name      string           `json:"name"`
	Priority  int              `json:"priority"`
	Weight    int              `json:"weight"`
	Condition engine.Condition `json:"condition"`
}

type updateRuleRequest struct {
	Name      string           `json:"name"`
	Priority  int              `json:"priority"`
	Weight    int              `json:"weight"`
	Condition engine.Condition `json:"condition"`
}

type setRuleStatusRequest struct {
	IsEnabled bool `json:"is_enabled"`
}

// Create handles POST /v1/rules.
func (h *RuleHandler) Create(c *fiber.Ctx) error {
	tenantID, ok := middleware.TenantIDFromContext(c)
	if !ok {
		return writeError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated tenant context")
	}

	var req createRuleRequest
	if err := decodeStrictJSON(c, 64*1024, &req); err != nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_JSON", "invalid or oversized rule payload")
	}

	rule, err := h.svc.CreateRule(c.UserContext(), tenantID, service.UpsertRuleInput{
		Code:      req.Code,
		Name:      req.Name,
		Priority:  req.Priority,
		Weight:    req.Weight,
		Condition: req.Condition,
	})
	if err != nil {
		return mapServiceError(c, err)
	}

	return writeJSON(c, fiber.StatusCreated, rule)
}

// PublishNewVersion handles PUT /v1/rules/:code.
func (h *RuleHandler) PublishNewVersion(c *fiber.Ctx) error {
	tenantID, ok := middleware.TenantIDFromContext(c)
	if !ok {
		return writeError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated tenant context")
	}

	code := c.Params("code")
	var req updateRuleRequest
	if err := decodeStrictJSON(c, 64*1024, &req); err != nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_JSON", "invalid or oversized rule payload")
	}

	rule, err := h.svc.PublishNewVersion(c.UserContext(), tenantID, service.UpsertRuleInput{
		Code:      code,
		Name:      req.Name,
		Priority:  req.Priority,
		Weight:    req.Weight,
		Condition: req.Condition,
	})
	if err != nil {
		return mapServiceError(c, err)
	}

	return writeJSON(c, fiber.StatusOK, rule)
}

// SetStatus handles PATCH /v1/rules/:code/status.
func (h *RuleHandler) SetStatus(c *fiber.Ctx) error {
	tenantID, ok := middleware.TenantIDFromContext(c)
	if !ok {
		return writeError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated tenant context")
	}

	code := c.Params("code")
	var req setRuleStatusRequest
	if err := decodeStrictJSON(c, 16*1024, &req); err != nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_JSON", "invalid status payload")
	}

	if err := h.svc.SetRuleStatus(c.UserContext(), tenantID, code, req.IsEnabled); err != nil {
		return mapServiceError(c, err)
	}

	return writeJSON(c, fiber.StatusOK, fiber.Map{
		"code":       code,
		"is_enabled": req.IsEnabled,
	})
}

// List handles GET /v1/rules.
func (h *RuleHandler) List(c *fiber.Ctx) error {
	tenantID, ok := middleware.TenantIDFromContext(c)
	if !ok {
		return writeError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated tenant context")
	}

	rules, err := h.svc.ListPublishedRules(c.UserContext(), tenantID)
	if err != nil {
		return mapServiceError(c, err)
	}

	return writeJSON(c, fiber.StatusOK, fiber.Map{"rules": rules})
}
