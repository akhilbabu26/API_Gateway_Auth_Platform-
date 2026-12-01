package handler

import (
	"encoding/json"
	"net/http"

	"risk/internal/engine"
	"risk/internal/middleware"
	"risk/internal/service"

	"github.com/go-chi/chi/v5"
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
func (h *RuleHandler) Create(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := middleware.TenantIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated tenant context")
		return
	}

	var req createRuleRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", "invalid or oversized rule payload")
		return
	}

	rule, err := h.svc.CreateRule(r.Context(), tenantID, service.UpsertRuleInput{
		Code:      req.Code,
		Name:      req.Name,
		Priority:  req.Priority,
		Weight:    req.Weight,
		Condition: req.Condition,
	})
	if err != nil {
		mapServiceError(w, err)
		return
	}

	writeJSON(w, http.StatusCreated, rule)
}

// PublishNewVersion handles PUT /v1/rules/{code}.
func (h *RuleHandler) PublishNewVersion(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := middleware.TenantIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated tenant context")
		return
	}

	code := chi.URLParam(r, "code")
	var req updateRuleRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", "invalid or oversized rule payload")
		return
	}

	rule, err := h.svc.PublishNewVersion(r.Context(), tenantID, service.UpsertRuleInput{
		Code:      code,
		Name:      req.Name,
		Priority:  req.Priority,
		Weight:    req.Weight,
		Condition: req.Condition,
	})
	if err != nil {
		mapServiceError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, rule)
}

// SetStatus handles PATCH /v1/rules/{code}/status.
func (h *RuleHandler) SetStatus(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := middleware.TenantIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated tenant context")
		return
	}

	code := chi.URLParam(r, "code")
	var req setRuleStatusRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", "invalid status payload")
		return
	}

	if err := h.svc.SetRuleStatus(r.Context(), tenantID, code, req.IsEnabled); err != nil {
		mapServiceError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"code":       code,
		"is_enabled": req.IsEnabled,
	})
}

// List handles GET /v1/rules.
func (h *RuleHandler) List(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := middleware.TenantIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated tenant context")
		return
	}

	rules, err := h.svc.ListPublishedRules(r.Context(), tenantID)
	if err != nil {
		mapServiceError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
}
