package handler

import (
	"strconv"

	"control/internal/middleware"
	"control/internal/service"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

// AdminHandler exposes Platform Super Admin endpoints under /v1/admin.
type AdminHandler struct {
	svc *service.AdminService
}

// NewAdminHandler creates an AdminHandler.
func NewAdminHandler(svc *service.AdminService) *AdminHandler {
	return &AdminHandler{svc: svc}
}

func adminActorID(c *fiber.Ctx) (uuid.UUID, bool) {
	return middleware.UserIDFromContext(c)
}

func (h *AdminHandler) GetOverview(c *fiber.Ctx) error {
	res, err := h.svc.GetOverview(c.UserContext())
	if err != nil {
		return mapErr(c, err)
	}
	return writeJSON(c, fiber.StatusOK, res)
}

func (h *AdminHandler) ListUsers(c *fiber.Ctx) error {
	limit, _ := strconv.Atoi(c.Query("limit"))
	offset, _ := strconv.Atoi(c.Query("offset"))
	items, err := h.svc.ListUsers(c.UserContext(), c.Query("search"), limit, offset)
	if err != nil {
		return mapErr(c, err)
	}
	return writeJSON(c, fiber.StatusOK, fiber.Map{"users": items})
}

func (h *AdminHandler) GetUser(c *fiber.Ctx) error {
	userID, err := uuid.Parse(c.Params("id"))
	if err != nil || userID == uuid.Nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_ID", "invalid user id")
	}
	res, err := h.svc.GetUserDetail(c.UserContext(), userID)
	if err != nil {
		return mapErr(c, err)
	}
	return writeJSON(c, fiber.StatusOK, res)
}

func (h *AdminHandler) UpdateUserStatus(c *fiber.Ctx) error {
	actorID, ok := adminActorID(c)
	if !ok {
		return writeError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated admin context")
	}
	userID, err := uuid.Parse(c.Params("id"))
	if err != nil || userID == uuid.Nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_ID", "invalid user id")
	}
	var req struct {
		Status string `json:"status"`
	}
	if err := decodeStrict(c, &req); err != nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_JSON", "invalid, unknown-field, or oversized request payload")
	}
	res, err := h.svc.UpdateUserStatus(c.UserContext(), actorID, userID, req.Status)
	if err != nil {
		return mapErr(c, err)
	}
	return writeJSON(c, fiber.StatusOK, res)
}

func (h *AdminHandler) UpdateUserRoles(c *fiber.Ctx) error {
	actorID, ok := adminActorID(c)
	if !ok {
		return writeError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated admin context")
	}
	userID, err := uuid.Parse(c.Params("id"))
	if err != nil || userID == uuid.Nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_ID", "invalid user id")
	}
	var req struct {
		Roles []string `json:"roles"`
	}
	if err := decodeStrict(c, &req); err != nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_JSON", "invalid, unknown-field, or oversized request payload")
	}
	res, err := h.svc.UpdateUserRoles(c.UserContext(), actorID, userID, req.Roles)
	if err != nil {
		return mapErr(c, err)
	}
	return writeJSON(c, fiber.StatusOK, res)
}

func (h *AdminHandler) ListTenants(c *fiber.Ctx) error {
	limit, _ := strconv.Atoi(c.Query("limit"))
	offset, _ := strconv.Atoi(c.Query("offset"))
	items, err := h.svc.ListTenants(c.UserContext(), c.Query("search"), limit, offset)
	if err != nil {
		return mapErr(c, err)
	}
	return writeJSON(c, fiber.StatusOK, fiber.Map{"tenants": items})
}

func (h *AdminHandler) GetTenant(c *fiber.Ctx) error {
	tenantID, err := uuid.Parse(c.Params("id"))
	if err != nil || tenantID == uuid.Nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_ID", "invalid tenant id")
	}
	res, err := h.svc.GetTenantDetail(c.UserContext(), tenantID)
	if err != nil {
		return mapErr(c, err)
	}
	return writeJSON(c, fiber.StatusOK, res)
}

func (h *AdminHandler) ListProjects(c *fiber.Ctx) error {
	limit, _ := strconv.Atoi(c.Query("limit"))
	offset, _ := strconv.Atoi(c.Query("offset"))
	items, err := h.svc.ListProjects(c.UserContext(), c.Query("search"), limit, offset)
	if err != nil {
		return mapErr(c, err)
	}
	return writeJSON(c, fiber.StatusOK, fiber.Map{"projects": items})
}

func (h *AdminHandler) GetProject(c *fiber.Ctx) error {
	projectID, err := uuid.Parse(c.Params("id"))
	if err != nil || projectID == uuid.Nil {
		return writeError(c, fiber.StatusBadRequest, "INVALID_ID", "invalid project id")
	}
	res, err := h.svc.GetProjectDetail(c.UserContext(), projectID)
	if err != nil {
		return mapErr(c, err)
	}
	return writeJSON(c, fiber.StatusOK, res)
}

func (h *AdminHandler) GetSystemHealth(c *fiber.Ctx) error {
	report := h.svc.GetSystemHealth(c.UserContext())
	return writeJSON(c, fiber.StatusOK, report)
}
