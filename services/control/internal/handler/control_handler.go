package handler

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"

	"control/internal/middleware"
	"control/internal/model"
	"control/internal/service"
	platformerrs "platform/errors"

	"github.com/gofiber/fiber/v2"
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

func (h *ControlHandler) CreateUpstream(c *fiber.Ctx) error {
	tenantID, actorID, ok := authIDs(c)
	if !ok {
		return writeError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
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
	if err := decodeStrict(c, &req); err != nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_JSON", "invalid, unknown-field, or oversized request payload")
	}
	active := true
	if req.IsActive != nil {
		active = *req.IsActive
	}
	res, err := h.svc.CreateUpstream(c.UserContext(), tenantID, actorID, model.Upstream{
		Name: req.Name, LBStrategy: req.LBStrategy, TimeoutMS: req.TimeoutMS, MaxRetries: req.MaxRetries,
		CBFailureThreshold: req.CBFailureThreshold, CBCooldownMS: req.CBCooldownMS,
		CBHalfOpenMaxCalls: req.CBHalfOpenMaxCalls, HealthCheckPath: req.HealthCheckPath, IsActive: active,
	})
	if err != nil {
		return mapErr(c, err)
	}
	return writeJSON(c, fiber.StatusCreated, res)
}

func (h *ControlHandler) ListUpstreams(c *fiber.Ctx) error {
	tenantID, _, ok := authIDs(c)
	if !ok {
		return writeError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
	}
	items, err := h.svc.ListUpstreams(c.UserContext(), tenantID)
	if err != nil {
		return mapErr(c, err)
	}
	return writeJSON(c, fiber.StatusOK, fiber.Map{"upstreams": items})
}

func (h *ControlHandler) UpdateUpstream(c *fiber.Ctx) error {
	tenantID, actorID, ok := authIDs(c)
	if !ok {
		return writeError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
	}
	upstreamID, err := uuid.Parse(c.Params("id"))
	if err != nil || upstreamID == uuid.Nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_ID", "invalid upstream id")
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
	if err := decodeStrict(c, &req); err != nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_JSON", "invalid, unknown-field, or oversized request payload")
	}
	active := true
	if req.IsActive != nil {
		active = *req.IsActive
	}
	res, err := h.svc.UpdateUpstream(c.UserContext(), tenantID, actorID, upstreamID, model.Upstream{
		Name: req.Name, LBStrategy: req.LBStrategy, TimeoutMS: req.TimeoutMS, MaxRetries: req.MaxRetries,
		CBFailureThreshold: req.CBFailureThreshold, CBCooldownMS: req.CBCooldownMS,
		CBHalfOpenMaxCalls: req.CBHalfOpenMaxCalls, HealthCheckPath: req.HealthCheckPath, IsActive: active,
	})
	if err != nil {
		return mapErr(c, err)
	}
	return writeJSON(c, fiber.StatusOK, res)
}

func (h *ControlHandler) DeleteUpstream(c *fiber.Ctx) error {
	tenantID, actorID, ok := authIDs(c)
	if !ok {
		return writeError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
	}
	upstreamID, err := uuid.Parse(c.Params("id"))
	if err != nil || upstreamID == uuid.Nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_ID", "invalid upstream id")
	}
	if err := h.svc.DeleteUpstream(c.UserContext(), tenantID, actorID, upstreamID); err != nil {
		return mapErr(c, err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}

func (h *ControlHandler) AddTarget(c *fiber.Ctx) error {
	tenantID, actorID, ok := authIDs(c)
	if !ok {
		return writeError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
	}
	upstreamID, err := uuid.Parse(c.Params("id"))
	if err != nil || upstreamID == uuid.Nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_ID", "invalid upstream id")
	}
	var req struct {
		TargetURL string `json:"target_url"`
		Weight    int    `json:"weight"`
		IsActive  *bool  `json:"is_active"`
	}
	if err := decodeStrict(c, &req); err != nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_JSON", "invalid, unknown-field, or oversized request payload")
	}
	active := true
	if req.IsActive != nil {
		active = *req.IsActive
	}
	res, err := h.svc.AddTarget(c.UserContext(), tenantID, actorID, upstreamID, req.TargetURL, req.Weight, active)
	if err != nil {
		return mapErr(c, err)
	}
	return writeJSON(c, fiber.StatusCreated, res)
}

func (h *ControlHandler) ListTargets(c *fiber.Ctx) error {
	tenantID, _, ok := authIDs(c)
	if !ok {
		return writeError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
	}
	upstreamID, err := uuid.Parse(c.Params("id"))
	if err != nil || upstreamID == uuid.Nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_ID", "invalid upstream id")
	}
	items, err := h.svc.ListTargets(c.UserContext(), tenantID, upstreamID)
	if err != nil {
		return mapErr(c, err)
	}
	return writeJSON(c, fiber.StatusOK, fiber.Map{"targets": items})
}

func (h *ControlHandler) UpdateTarget(c *fiber.Ctx) error {
	tenantID, actorID, ok := authIDs(c)
	if !ok {
		return writeError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
	}
	upstreamID, err := uuid.Parse(c.Params("id"))
	targetID, err2 := uuid.Parse(c.Params("tid"))
	if err != nil || err2 != nil || upstreamID == uuid.Nil || targetID == uuid.Nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_ID", "invalid upstream or target id")
	}
	var req struct {
		Weight   int  `json:"weight"`
		IsActive bool `json:"is_active"`
	}
	if err := decodeStrict(c, &req); err != nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_JSON", "invalid, unknown-field, or oversized request payload")
	}
	res, err := h.svc.UpdateTarget(c.UserContext(), tenantID, actorID, upstreamID, targetID, req.Weight, req.IsActive)
	if err != nil {
		return mapErr(c, err)
	}
	return writeJSON(c, fiber.StatusOK, res)
}

func (h *ControlHandler) DeleteTarget(c *fiber.Ctx) error {
	tenantID, actorID, ok := authIDs(c)
	if !ok {
		return writeError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
	}
	upstreamID, err := uuid.Parse(c.Params("id"))
	targetID, err2 := uuid.Parse(c.Params("tid"))
	if err != nil || err2 != nil || upstreamID == uuid.Nil || targetID == uuid.Nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_ID", "invalid upstream or target id")
	}
	if err := h.svc.DeleteTarget(c.UserContext(), tenantID, actorID, upstreamID, targetID); err != nil {
		return mapErr(c, err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}

func (h *ControlHandler) CreateRoute(c *fiber.Ctx) error {
	tenantID, actorID, ok := authIDs(c)
	if !ok {
		return writeError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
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
		AllowedRoles      []string        `json:"allowed_roles"`
		RiskEnabled       bool            `json:"risk_enabled"`
		RiskFailMode      string          `json:"risk_fail_mode"`
		TimeoutOverrideMS *int            `json:"timeout_override_ms"`
		HeaderPolicy      json.RawMessage `json:"header_policy"`
		IsActive          *bool           `json:"is_active"`
	}
	if err := decodeStrict(c, &req); err != nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_JSON", "invalid, unknown-field, or oversized request payload")
	}
	active := true
	if req.IsActive != nil {
		active = *req.IsActive
	}
	res, err := h.svc.CreateRoute(c.UserContext(), tenantID, actorID, model.Route{
		UpstreamID: req.UpstreamID, Name: req.Name, Host: req.Host, HTTPMethod: req.HTTPMethod,
		PathPattern: req.PathPattern, StripPrefix: req.StripPrefix, RewritePath: req.RewritePath,
		AuthMode: req.AuthMode, AllowedRoles: req.AllowedRoles, RiskEnabled: req.RiskEnabled, RiskFailMode: req.RiskFailMode,
		TimeoutOverrideMS: req.TimeoutOverrideMS, HeaderPolicyJSON: req.HeaderPolicy, IsActive: active,
	})
	if err != nil {
		return mapErr(c, err)
	}
	return writeJSON(c, fiber.StatusCreated, res)
}

func (h *ControlHandler) ListRoutes(c *fiber.Ctx) error {
	tenantID, _, ok := authIDs(c)
	if !ok {
		return writeError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
	}
	items, err := h.svc.ListRoutes(c.UserContext(), tenantID)
	if err != nil {
		return mapErr(c, err)
	}
	return writeJSON(c, fiber.StatusOK, fiber.Map{"routes": items})
}

func (h *ControlHandler) UpdateRoute(c *fiber.Ctx) error {
	tenantID, actorID, ok := authIDs(c)
	if !ok {
		return writeError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
	}
	routeID, err := uuid.Parse(c.Params("id"))
	if err != nil || routeID == uuid.Nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_ID", "invalid route id")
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
		AllowedRoles      []string        `json:"allowed_roles"`
		RiskEnabled       bool            `json:"risk_enabled"`
		RiskFailMode      string          `json:"risk_fail_mode"`
		TimeoutOverrideMS *int            `json:"timeout_override_ms"`
		HeaderPolicy      json.RawMessage `json:"header_policy"`
		IsActive          *bool           `json:"is_active"`
	}
	if err := decodeStrict(c, &req); err != nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_JSON", "invalid, unknown-field, or oversized request payload")
	}
	active := true
	if req.IsActive != nil {
		active = *req.IsActive
	}
	res, err := h.svc.UpdateRoute(c.UserContext(), tenantID, actorID, routeID, model.Route{
		UpstreamID: req.UpstreamID, Name: req.Name, Host: req.Host, HTTPMethod: req.HTTPMethod,
		PathPattern: req.PathPattern, StripPrefix: req.StripPrefix, RewritePath: req.RewritePath,
		AuthMode: req.AuthMode, AllowedRoles: req.AllowedRoles, RiskEnabled: req.RiskEnabled, RiskFailMode: req.RiskFailMode,
		TimeoutOverrideMS: req.TimeoutOverrideMS, HeaderPolicyJSON: req.HeaderPolicy, IsActive: active,
	})
	if err != nil {
		return mapErr(c, err)
	}
	return writeJSON(c, fiber.StatusOK, res)
}

func (h *ControlHandler) SetRouteRisk(c *fiber.Ctx) error {
	tenantID, actorID, ok := authIDs(c)
	if !ok {
		return writeError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
	}
	routeID, err := uuid.Parse(c.Params("id"))
	if err != nil || routeID == uuid.Nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_ID", "invalid route id")
	}
	var req struct {
		RiskEnabled  bool   `json:"risk_enabled"`
		RiskFailMode string `json:"risk_fail_mode"`
	}
	if err := decodeStrict(c, &req); err != nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_JSON", "invalid, unknown-field, or oversized request payload")
	}
	res, err := h.svc.SetRouteRisk(c.UserContext(), tenantID, actorID, routeID, req.RiskEnabled, req.RiskFailMode)
	if err != nil {
		return mapErr(c, err)
	}
	return writeJSON(c, fiber.StatusOK, res)
}

func (h *ControlHandler) SetRouteStatus(c *fiber.Ctx) error {
	tenantID, actorID, ok := authIDs(c)
	if !ok {
		return writeError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
	}
	routeID, err := uuid.Parse(c.Params("id"))
	if err != nil || routeID == uuid.Nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_ID", "invalid route id")
	}
	var req struct {
		IsActive bool `json:"is_active"`
	}
	if err := decodeStrict(c, &req); err != nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_JSON", "invalid, unknown-field, or oversized request payload")
	}
	res, err := h.svc.SetRouteStatus(c.UserContext(), tenantID, actorID, routeID, req.IsActive)
	if err != nil {
		return mapErr(c, err)
	}
	return writeJSON(c, fiber.StatusOK, res)
}

func (h *ControlHandler) DeleteRoute(c *fiber.Ctx) error {
	tenantID, actorID, ok := authIDs(c)
	if !ok {
		return writeError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
	}
	routeID, err := uuid.Parse(c.Params("id"))
	if err != nil || routeID == uuid.Nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_ID", "invalid route id")
	}
	if err := h.svc.DeleteRoute(c.UserContext(), tenantID, actorID, routeID); err != nil {
		return mapErr(c, err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}

func (h *ControlHandler) UpsertRateLimit(c *fiber.Ctx) error {
	tenantID, actorID, ok := authIDs(c)
	if !ok {
		return writeError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
	}
	routeID, err := uuid.Parse(c.Params("id"))
	if err != nil || routeID == uuid.Nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_ID", "invalid route id")
	}
	var req struct {
		Enabled           bool   `json:"enabled"`
		RequestsPerWindow int    `json:"requests_per_window"`
		WindowSeconds     int    `json:"window_seconds"`
		KeyStrategy       string `json:"key_strategy"`
		FailureMode       string `json:"failure_mode"`
	}
	if err := decodeStrict(c, &req); err != nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_JSON", "invalid, unknown-field, or oversized request payload")
	}
	res, err := h.svc.UpsertRouteRateLimit(c.UserContext(), tenantID, actorID, routeID, model.RouteRateLimit{
		Enabled: req.Enabled, RequestsPerWindow: req.RequestsPerWindow, WindowSeconds: req.WindowSeconds,
		KeyStrategy: req.KeyStrategy, FailureMode: req.FailureMode,
	})
	if err != nil {
		return mapErr(c, err)
	}
	return writeJSON(c, fiber.StatusOK, res)
}

func (h *ControlHandler) ListRouteVersions(c *fiber.Ctx) error {
	tenantID, _, ok := authIDs(c)
	if !ok {
		return writeError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
	}
	routeID, err := uuid.Parse(c.Params("id"))
	if err != nil || routeID == uuid.Nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_ID", "invalid route id")
	}
	items, err := h.svc.ListRouteVersions(c.UserContext(), tenantID, routeID)
	if err != nil {
		return mapErr(c, err)
	}
	return writeJSON(c, fiber.StatusOK, fiber.Map{"versions": items})
}

func (h *ControlHandler) RollbackRoute(c *fiber.Ctx) error {
	tenantID, actorID, ok := authIDs(c)
	if !ok {
		return writeError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
	}
	routeID, err := uuid.Parse(c.Params("id"))
	ver, verr := strconv.Atoi(c.Params("version"))
	if err != nil || verr != nil || routeID == uuid.Nil || ver < 1 {
		return writeError(c, fiber.StatusBadRequest, "INVALID_PARAMS", "invalid route id or version")
	}
	res, err := h.svc.RollbackRoute(c.UserContext(), tenantID, actorID, routeID, ver)
	if err != nil {
		return mapErr(c, err)
	}
	return writeJSON(c, fiber.StatusOK, res)
}

func (h *ControlHandler) CreateDomain(c *fiber.Ctx) error {
	tenantID, actorID, ok := authIDs(c)
	if !ok {
		return writeError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
	}
	var req struct {
		Hostname string `json:"hostname"`
	}
	if err := decodeStrict(c, &req); err != nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_JSON", "invalid, unknown-field, or oversized request payload")
	}
	res, err := h.svc.CreateDomain(c.UserContext(), tenantID, actorID, req.Hostname)
	if err != nil {
		return mapErr(c, err)
	}
	return writeJSON(c, fiber.StatusCreated, res)
}

func (h *ControlHandler) VerifyDomain(c *fiber.Ctx) error {
	tenantID, actorID, ok := authIDs(c)
	if !ok {
		return writeError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
	}
	domainID, err := uuid.Parse(c.Params("id"))
	if err != nil || domainID == uuid.Nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_ID", "invalid domain id")
	}
	res, err := h.svc.VerifyDomain(c.UserContext(), tenantID, actorID, domainID)
	if err != nil {
		return mapErr(c, err)
	}
	return writeJSON(c, fiber.StatusOK, res)
}

func (h *ControlHandler) ListDomains(c *fiber.Ctx) error {
	tenantID, _, ok := authIDs(c)
	if !ok {
		return writeError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
	}
	items, err := h.svc.ListDomains(c.UserContext(), tenantID)
	if err != nil {
		return mapErr(c, err)
	}
	return writeJSON(c, fiber.StatusOK, fiber.Map{"domains": items})
}

func (h *ControlHandler) CreateAPIKey(c *fiber.Ctx) error {
	tenantID, actorID, ok := authIDs(c)
	if !ok {
		return writeError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
	}
	var req struct {
		Name string `json:"name"`
	}
	if err := decodeStrict(c, &req); err != nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_JSON", "invalid, unknown-field, or oversized request payload")
	}
	res, err := h.svc.CreateAPIKey(c.UserContext(), tenantID, actorID, req.Name)
	if err != nil {
		return mapErr(c, err)
	}
	return writeJSON(c, fiber.StatusCreated, res)
}

func (h *ControlHandler) ListAPIKeys(c *fiber.Ctx) error {
	tenantID, _, ok := authIDs(c)
	if !ok {
		return writeError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
	}
	items, err := h.svc.ListAPIKeys(c.UserContext(), tenantID)
	if err != nil {
		return mapErr(c, err)
	}
	return writeJSON(c, fiber.StatusOK, fiber.Map{"api_keys": items})
}

func (h *ControlHandler) RevokeAPIKey(c *fiber.Ctx) error {
	tenantID, actorID, ok := authIDs(c)
	if !ok {
		return writeError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
	}
	keyID, err := uuid.Parse(c.Params("id"))
	if err != nil || keyID == uuid.Nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_ID", "invalid api key id")
	}
	if err := h.svc.RevokeAPIKey(c.UserContext(), tenantID, actorID, keyID); err != nil {
		return mapErr(c, err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}

func (h *ControlHandler) ListAuditLogs(c *fiber.Ctx) error {
	tenantID, _, ok := authIDs(c)
	if !ok {
		return writeError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated context")
	}
	limit, _ := strconv.Atoi(c.Query("limit"))
	offset, _ := strconv.Atoi(c.Query("offset"))
	items, err := h.svc.ListAuditLogs(c.UserContext(), tenantID, limit, offset)
	if err != nil {
		return mapErr(c, err)
	}
	return writeJSON(c, fiber.StatusOK, fiber.Map{"audit_logs": items})
}

func authIDs(c *fiber.Ctx) (uuid.UUID, uuid.UUID, bool) {
	t, ok1 := middleware.TenantIDFromContext(c)
	u, ok2 := middleware.UserIDFromContext(c)
	return t, u, ok1 && ok2
}

func decodeStrict(c *fiber.Ctx, dst any) error {
	body := c.Body()
	if len(body) > 64*1024 {
		return errors.New("payload too large")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("unexpected trailing JSON content")
	}
	return nil
}

func writeJSON(c *fiber.Ctx, status int, payload any) error {
	return c.Status(status).JSON(payload)
}

func writeError(c *fiber.Ctx, status int, code, message string) error {
	return writeJSON(c, status, fiber.Map{"error": code, "message": message})
}

func mapErr(c *fiber.Ctx, err error) error {
	switch {
	case errors.Is(err, platformerrs.ErrBadRequest):
		return writeError(c, fiber.StatusBadRequest, "BAD_REQUEST", err.Error())
	case errors.Is(err, platformerrs.ErrUnauthorized):
		return writeError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", err.Error())
	case errors.Is(err, platformerrs.ErrForbidden):
		return writeError(c, fiber.StatusForbidden, "FORBIDDEN", err.Error())
	case errors.Is(err, platformerrs.ErrNotFound):
		return writeError(c, fiber.StatusNotFound, "NOT_FOUND", "resource not found")
	case errors.Is(err, platformerrs.ErrConflict):
		return writeError(c, fiber.StatusConflict, "CONFLICT", err.Error())
	case errors.Is(err, service.ErrValidation):
		return writeError(c, fiber.StatusUnprocessableEntity, "VALIDATION_ERROR", err.Error())
	default:
		return writeError(c, fiber.StatusInternalServerError, "INTERNAL_ERROR", "an unexpected internal error occurred")
	}
}
