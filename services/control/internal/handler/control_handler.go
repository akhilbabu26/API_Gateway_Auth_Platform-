package handler

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	platformerrs "platform/errors"
	"control/internal/middleware"
	"control/internal/model"
	"control/internal/service"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

// ControlHandler exposes Control API REST endpoints.
type ControlHandler struct {
	svc *service.ControlService
}

// NewControlHandler creates a ControlHandler.
func NewControlHandler(svc *service.ControlService) *ControlHandler {
	return &ControlHandler{svc: svc}
}

func (h *ControlHandler) CreateUpstream(w http.ResponseWriter, r *http.Request) {
	tenantID, actorID, ok := authIDs(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
		return
	}
	var req struct {
		Name               string `json:"name"`
		LBStrategy         string `json:"lb_strategy"`
		TimeoutMS          int    `json:"timeout_ms"`
		MaxRetries         int    `json:"max_retries"`
		CBFailureThreshold int    `json:"cb_failure_threshold"`
		CBCooldownMS       int    `json:"cb_cooldown_ms"`
		CBHalfOpenMaxCalls int    `json:"cb_half_open_max_calls"`
		HealthCheckPath    string `json:"health_check_path"`
		IsActive           *bool  `json:"is_active"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	active := true
	if req.IsActive != nil {
		active = *req.IsActive
	}
	res, err := h.svc.CreateUpstream(r.Context(), tenantID, actorID, model.Upstream{
		Name: req.Name, LBStrategy: req.LBStrategy, TimeoutMS: req.TimeoutMS, MaxRetries: req.MaxRetries,
		CBFailureThreshold: req.CBFailureThreshold, CBCooldownMS: req.CBCooldownMS,
		CBHalfOpenMaxCalls: req.CBHalfOpenMaxCalls, HealthCheckPath: req.HealthCheckPath, IsActive: active,
	})
	if err != nil {
		mapErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, res)
}

func (h *ControlHandler) ListUpstreams(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := authIDs(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
		return
	}
	items, err := h.svc.ListUpstreams(r.Context(), tenantID)
	if err != nil {
		mapErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"upstreams": items})
}

func (h *ControlHandler) UpdateUpstream(w http.ResponseWriter, r *http.Request) {
	tenantID, actorID, ok := authIDs(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
		return
	}
	upstreamID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil || upstreamID == uuid.Nil {
		writeError(w, http.StatusBadRequest, "INVALID_ID", "invalid upstream id")
		return
	}
	var req struct {
		Name               string `json:"name"`
		LBStrategy         string `json:"lb_strategy"`
		TimeoutMS          int    `json:"timeout_ms"`
		MaxRetries         int    `json:"max_retries"`
		CBFailureThreshold int    `json:"cb_failure_threshold"`
		CBCooldownMS       int    `json:"cb_cooldown_ms"`
		CBHalfOpenMaxCalls int    `json:"cb_half_open_max_calls"`
		HealthCheckPath    string `json:"health_check_path"`
		IsActive           *bool  `json:"is_active"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	active := true
	if req.IsActive != nil {
		active = *req.IsActive
	}
	res, err := h.svc.UpdateUpstream(r.Context(), tenantID, actorID, upstreamID, model.Upstream{
		Name: req.Name, LBStrategy: req.LBStrategy, TimeoutMS: req.TimeoutMS, MaxRetries: req.MaxRetries,
		CBFailureThreshold: req.CBFailureThreshold, CBCooldownMS: req.CBCooldownMS,
		CBHalfOpenMaxCalls: req.CBHalfOpenMaxCalls, HealthCheckPath: req.HealthCheckPath, IsActive: active,
	})
	if err != nil {
		mapErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *ControlHandler) DeleteUpstream(w http.ResponseWriter, r *http.Request) {
	tenantID, actorID, ok := authIDs(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
		return
	}
	upstreamID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil || upstreamID == uuid.Nil {
		writeError(w, http.StatusBadRequest, "INVALID_ID", "invalid upstream id")
		return
	}
	if err := h.svc.DeleteUpstream(r.Context(), tenantID, actorID, upstreamID); err != nil {
		mapErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *ControlHandler) AddTarget(w http.ResponseWriter, r *http.Request) {
	tenantID, actorID, ok := authIDs(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
		return
	}
	upstreamID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil || upstreamID == uuid.Nil {
		writeError(w, http.StatusBadRequest, "INVALID_ID", "invalid upstream id")
		return
	}
	var req struct {
		TargetURL string `json:"target_url"`
		Weight    int    `json:"weight"`
		IsActive  *bool  `json:"is_active"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	active := true
	if req.IsActive != nil {
		active = *req.IsActive
	}
	res, err := h.svc.AddTarget(r.Context(), tenantID, actorID, upstreamID, req.TargetURL, req.Weight, active)
	if err != nil {
		mapErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, res)
}

func (h *ControlHandler) ListTargets(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := authIDs(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
		return
	}
	upstreamID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil || upstreamID == uuid.Nil {
		writeError(w, http.StatusBadRequest, "INVALID_ID", "invalid upstream id")
		return
	}
	items, err := h.svc.ListTargets(r.Context(), tenantID, upstreamID)
	if err != nil {
		mapErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"targets": items})
}

func (h *ControlHandler) UpdateTarget(w http.ResponseWriter, r *http.Request) {
	tenantID, actorID, ok := authIDs(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
		return
	}
	upstreamID, err := uuid.Parse(chi.URLParam(r, "id"))
	targetID, err2 := uuid.Parse(chi.URLParam(r, "tid"))
	if err != nil || err2 != nil || upstreamID == uuid.Nil || targetID == uuid.Nil {
		writeError(w, http.StatusBadRequest, "INVALID_ID", "invalid upstream or target id")
		return
	}
	var req struct {
		Weight   int  `json:"weight"`
		IsActive bool `json:"is_active"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	res, err := h.svc.UpdateTarget(r.Context(), tenantID, actorID, upstreamID, targetID, req.Weight, req.IsActive)
	if err != nil {
		mapErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *ControlHandler) DeleteTarget(w http.ResponseWriter, r *http.Request) {
	tenantID, actorID, ok := authIDs(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
		return
	}
	upstreamID, err := uuid.Parse(chi.URLParam(r, "id"))
	targetID, err2 := uuid.Parse(chi.URLParam(r, "tid"))
	if err != nil || err2 != nil || upstreamID == uuid.Nil || targetID == uuid.Nil {
		writeError(w, http.StatusBadRequest, "INVALID_ID", "invalid upstream or target id")
		return
	}
	if err := h.svc.DeleteTarget(r.Context(), tenantID, actorID, upstreamID, targetID); err != nil {
		mapErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *ControlHandler) CreateRoute(w http.ResponseWriter, r *http.Request) {
	tenantID, actorID, ok := authIDs(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
		return
	}
	var req struct {
		UpstreamID        uuid.UUID       `json:"upstream_id"`
		Name              string          `json:"name"`
		Host              string          `json:"host"`
		HTTPMethod        string          `json:"http_method"`
		PathPattern       string          `json:"path_pattern"`
		StripPrefix       string          `json:"strip_prefix"`
		RewritePath       string          `json:"rewrite_path"`
		AuthMode          string          `json:"auth_mode"`
		RiskEnabled       bool            `json:"risk_enabled"`
		RiskFailMode      string          `json:"risk_fail_mode"`
		TimeoutOverrideMS *int            `json:"timeout_override_ms"`
		HeaderPolicy      json.RawMessage `json:"header_policy"`
		IsActive          *bool           `json:"is_active"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	active := true
	if req.IsActive != nil {
		active = *req.IsActive
	}
	res, err := h.svc.CreateRoute(r.Context(), tenantID, actorID, model.Route{
		UpstreamID: req.UpstreamID, Name: req.Name, Host: req.Host, HTTPMethod: req.HTTPMethod,
		PathPattern: req.PathPattern, StripPrefix: req.StripPrefix, RewritePath: req.RewritePath,
		AuthMode: req.AuthMode, RiskEnabled: req.RiskEnabled, RiskFailMode: req.RiskFailMode,
		TimeoutOverrideMS: req.TimeoutOverrideMS, HeaderPolicyJSON: req.HeaderPolicy, IsActive: active,
	})
	if err != nil {
		mapErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, res)
}

func (h *ControlHandler) ListRoutes(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := authIDs(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
		return
	}
	items, err := h.svc.ListRoutes(r.Context(), tenantID)
	if err != nil {
		mapErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"routes": items})
}

func (h *ControlHandler) UpdateRoute(w http.ResponseWriter, r *http.Request) {
	tenantID, actorID, ok := authIDs(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
		return
	}
	routeID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil || routeID == uuid.Nil {
		writeError(w, http.StatusBadRequest, "INVALID_ID", "invalid route id")
		return
	}
	var req struct {
		UpstreamID        uuid.UUID       `json:"upstream_id"`
		Name              string          `json:"name"`
		Host              string          `json:"host"`
		HTTPMethod        string          `json:"http_method"`
		PathPattern       string          `json:"path_pattern"`
		StripPrefix       string          `json:"strip_prefix"`
		RewritePath       string          `json:"rewrite_path"`
		AuthMode          string          `json:"auth_mode"`
		RiskEnabled       bool            `json:"risk_enabled"`
		RiskFailMode      string          `json:"risk_fail_mode"`
		TimeoutOverrideMS *int            `json:"timeout_override_ms"`
		HeaderPolicy      json.RawMessage `json:"header_policy"`
		IsActive          *bool           `json:"is_active"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	active := true
	if req.IsActive != nil {
		active = *req.IsActive
	}
	res, err := h.svc.UpdateRoute(r.Context(), tenantID, actorID, routeID, model.Route{
		UpstreamID: req.UpstreamID, Name: req.Name, Host: req.Host, HTTPMethod: req.HTTPMethod,
		PathPattern: req.PathPattern, StripPrefix: req.StripPrefix, RewritePath: req.RewritePath,
		AuthMode: req.AuthMode, RiskEnabled: req.RiskEnabled, RiskFailMode: req.RiskFailMode,
		TimeoutOverrideMS: req.TimeoutOverrideMS, HeaderPolicyJSON: req.HeaderPolicy, IsActive: active,
	})
	if err != nil {
		mapErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *ControlHandler) SetRouteRisk(w http.ResponseWriter, r *http.Request) {
	tenantID, actorID, ok := authIDs(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
		return
	}
	routeID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil || routeID == uuid.Nil {
		writeError(w, http.StatusBadRequest, "INVALID_ID", "invalid route id")
		return
	}
	var req struct {
		RiskEnabled  bool   `json:"risk_enabled"`
		RiskFailMode string `json:"risk_fail_mode"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	res, err := h.svc.SetRouteRisk(r.Context(), tenantID, actorID, routeID, req.RiskEnabled, req.RiskFailMode)
	if err != nil {
		mapErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *ControlHandler) SetRouteStatus(w http.ResponseWriter, r *http.Request) {
	tenantID, actorID, ok := authIDs(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
		return
	}
	routeID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil || routeID == uuid.Nil {
		writeError(w, http.StatusBadRequest, "INVALID_ID", "invalid route id")
		return
	}
	var req struct {
		IsActive bool `json:"is_active"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	res, err := h.svc.SetRouteStatus(r.Context(), tenantID, actorID, routeID, req.IsActive)
	if err != nil {
		mapErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *ControlHandler) DeleteRoute(w http.ResponseWriter, r *http.Request) {
	tenantID, actorID, ok := authIDs(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
		return
	}
	routeID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil || routeID == uuid.Nil {
		writeError(w, http.StatusBadRequest, "INVALID_ID", "invalid route id")
		return
	}
	if err := h.svc.DeleteRoute(r.Context(), tenantID, actorID, routeID); err != nil {
		mapErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *ControlHandler) UpsertRateLimit(w http.ResponseWriter, r *http.Request) {
	tenantID, actorID, ok := authIDs(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
		return
	}
	routeID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil || routeID == uuid.Nil {
		writeError(w, http.StatusBadRequest, "INVALID_ID", "invalid route id")
		return
	}
	var req struct {
		Enabled           bool   `json:"enabled"`
		RequestsPerWindow int    `json:"requests_per_window"`
		WindowSeconds     int    `json:"window_seconds"`
		KeyStrategy       string `json:"key_strategy"`
		FailureMode       string `json:"failure_mode"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	res, err := h.svc.UpsertRouteRateLimit(r.Context(), tenantID, actorID, routeID, model.RouteRateLimit{
		Enabled: req.Enabled, RequestsPerWindow: req.RequestsPerWindow, WindowSeconds: req.WindowSeconds,
		KeyStrategy: req.KeyStrategy, FailureMode: req.FailureMode,
	})
	if err != nil {
		mapErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *ControlHandler) ListRouteVersions(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := authIDs(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
		return
	}
	routeID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil || routeID == uuid.Nil {
		writeError(w, http.StatusBadRequest, "INVALID_ID", "invalid route id")
		return
	}
	items, err := h.svc.ListRouteVersions(r.Context(), tenantID, routeID)
	if err != nil {
		mapErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"versions": items})
}

func (h *ControlHandler) RollbackRoute(w http.ResponseWriter, r *http.Request) {
	tenantID, actorID, ok := authIDs(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
		return
	}
	routeID, err := uuid.Parse(chi.URLParam(r, "id"))
	ver, verr := strconv.Atoi(chi.URLParam(r, "version"))
	if err != nil || verr != nil || routeID == uuid.Nil || ver < 1 {
		writeError(w, http.StatusBadRequest, "INVALID_PARAMS", "invalid route id or version")
		return
	}
	res, err := h.svc.RollbackRoute(r.Context(), tenantID, actorID, routeID, ver)
	if err != nil {
		mapErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *ControlHandler) CreateDomain(w http.ResponseWriter, r *http.Request) {
	tenantID, actorID, ok := authIDs(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
		return
	}
	var req struct {
		Hostname string `json:"hostname"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	res, err := h.svc.CreateDomain(r.Context(), tenantID, actorID, req.Hostname)
	if err != nil {
		mapErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, res)
}

func (h *ControlHandler) VerifyDomain(w http.ResponseWriter, r *http.Request) {
	tenantID, actorID, ok := authIDs(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
		return
	}
	domainID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil || domainID == uuid.Nil {
		writeError(w, http.StatusBadRequest, "INVALID_ID", "invalid domain id")
		return
	}
	res, err := h.svc.VerifyDomain(r.Context(), tenantID, actorID, domainID)
	if err != nil {
		mapErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *ControlHandler) ListDomains(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := authIDs(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
		return
	}
	items, err := h.svc.ListDomains(r.Context(), tenantID)
	if err != nil {
		mapErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"domains": items})
}

func (h *ControlHandler) CreateAPIKey(w http.ResponseWriter, r *http.Request) {
	tenantID, actorID, ok := authIDs(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	res, err := h.svc.CreateAPIKey(r.Context(), tenantID, actorID, req.Name)
	if err != nil {
		mapErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, res)
}

func (h *ControlHandler) ListAPIKeys(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := authIDs(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
		return
	}
	items, err := h.svc.ListAPIKeys(r.Context(), tenantID)
	if err != nil {
		mapErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"api_keys": items})
}

func (h *ControlHandler) RevokeAPIKey(w http.ResponseWriter, r *http.Request) {
	tenantID, actorID, ok := authIDs(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
		return
	}
	keyID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil || keyID == uuid.Nil {
		writeError(w, http.StatusBadRequest, "INVALID_ID", "invalid api key id")
		return
	}
	if err := h.svc.RevokeAPIKey(r.Context(), tenantID, actorID, keyID); err != nil {
		mapErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *ControlHandler) ListAuditLogs(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := authIDs(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	items, err := h.svc.ListAuditLogs(r.Context(), tenantID, limit, offset)
	if err != nil {
		mapErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"audit_logs": items})
}

func authIDs(r *http.Request) (uuid.UUID, uuid.UUID, bool) {
	t, ok1 := middleware.TenantIDFromContext(r.Context())
	u, ok2 := middleware.UserIDFromContext(r.Context())
	return t, u, ok1 && ok2
}

func decodeStrict(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", "invalid, unknown-field, or oversized request payload")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]string{"error": code, "message": message})
}

func mapErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, platformerrs.ErrBadRequest):
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
	case errors.Is(err, platformerrs.ErrUnauthorized):
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", err.Error())
	case errors.Is(err, platformerrs.ErrForbidden):
		writeError(w, http.StatusForbidden, "FORBIDDEN", err.Error())
	case errors.Is(err, platformerrs.ErrNotFound):
		writeError(w, http.StatusNotFound, "NOT_FOUND", "resource not found")
	case errors.Is(err, platformerrs.ErrConflict):
		writeError(w, http.StatusConflict, "CONFLICT", err.Error())
	case errors.Is(err, service.ErrValidation):
		writeError(w, http.StatusUnprocessableEntity, "VALIDATION_ERROR", err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "an unexpected internal error occurred")
	}
}
