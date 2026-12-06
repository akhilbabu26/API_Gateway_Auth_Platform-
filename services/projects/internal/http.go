package internal

import (
	"errors"
	"strconv"
	"strings"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"platform/jwt"
)

type contextUserKey struct{}
type Handler struct{ service *Service }

func NewHandler(service *Service) *Handler { return &Handler{service: service} }

func Auth(tokenManager *jwt.TokenManager, issuer string) fiber.Handler {
	return func(c *fiber.Ctx) error {
		parts := strings.Fields(c.Get("Authorization"))
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			return fiber.NewError(fiber.StatusUnauthorized, "authentication required")
		}
		claims, err := tokenManager.ValidateAccessToken(parts[1])
		if err != nil || claims.UserID == uuid.Nil || claims.Issuer != issuer {
			return fiber.NewError(fiber.StatusUnauthorized, "invalid access token")
		}
		c.Locals(contextUserKey{}, claims.UserID)
		return c.Next()
	}
}

func (h *Handler) Register(r fiber.Router, auth fiber.Handler) {
	g := r.Group("/api/v1/projects", auth)
	g.Post("/", h.create)
	g.Get("/", h.list)
	g.Get(":projectID", h.get)
	g.Patch(":projectID", h.update)
	g.Delete(":projectID", h.delete)
	g.Get(":projectID/members", h.members)
	g.Post(":projectID/members", h.addMember)
	g.Patch(":projectID/members/:userID", h.updateMember)
	g.Delete(":projectID/members/:userID", h.removeMember)
}

func user(c *fiber.Ctx) (uuid.UUID, error) {
	id, ok := c.Locals(contextUserKey{}).(uuid.UUID)
	if !ok || id == uuid.Nil {
		return uuid.Nil, fiber.NewError(fiber.StatusUnauthorized, "authentication required")
	}
	return id, nil
}
func parseID(value string) (uuid.UUID, error) {
	id, err := uuid.Parse(value)
	if err != nil || id == uuid.Nil {
		return uuid.Nil, fiber.NewError(fiber.StatusBadRequest, "invalid UUID")
	}
	return id, nil
}
func respond(c *fiber.Ctx, status int, data any) error {
	return c.Status(status).JSON(fiber.Map{"data": data, "error": nil})
}

func (h *Handler) create(c *fiber.Ctx) error {
	uid, err := user(c)
	if err != nil {
		return err
	}
	var req struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if err = c.BodyParser(&req); err != nil {
		return fiber.NewError(400, "invalid request body")
	}
	p, err := h.service.Create(c.UserContext(), uid, req.Name, req.Description)
	if err != nil {
		return err
	}
	return respond(c, 201, p)
}
func (h *Handler) list(c *fiber.Ctx) error {
	uid, err := user(c)
	if err != nil {
		return err
	}
	limit := 50
	offset := 0
	if v := c.Query("limit"); v != "" {
		limit, err = strconv.Atoi(v)
		if err != nil || limit < 1 || limit > 100 {
			return fiber.NewError(400, "limit must be between 1 and 100")
		}
	}
	if v := c.Query("offset"); v != "" {
		offset, err = strconv.Atoi(v)
		if err != nil || offset < 0 {
			return fiber.NewError(400, "offset must be non-negative")
		}
	}
	status := c.Query("status")
	if status != "" && status != "ACTIVE" && status != "ARCHIVED" {
		return fiber.NewError(400, "invalid status filter")
	}
	items, err := h.service.List(c.UserContext(), uid, limit, offset, c.Query("search"), status)
	if err != nil {
		return err
	}
	return respond(c, 200, fiber.Map{"items": items, "limit": limit, "offset": offset})
}
func (h *Handler) get(c *fiber.Ctx) error {
	return h.withProjectUser(c, func(id, uid uuid.UUID) error {
		p, err := h.service.Get(c.UserContext(), id, uid)
		if err != nil {
			return err
		}
		return respond(c, 200, p)
	})
}
func (h *Handler) update(c *fiber.Ctx) error {
	return h.withProjectUser(c, func(id, uid uuid.UUID) error {
		var req struct {
			Name        string  `json:"name"`
			Description *string `json:"description"`
			Status      string  `json:"status"`
		}
		if err := c.BodyParser(&req); err != nil {
			return fiber.NewError(400, "invalid request body")
		}
		p, err := h.service.Update(c.UserContext(), id, uid, req.Name, req.Description, req.Status)
		if err != nil {
			return err
		}
		return respond(c, 200, p)
	})
}
func (h *Handler) delete(c *fiber.Ctx) error {
	return h.withProjectUser(c, func(id, uid uuid.UUID) error {
		if err := h.service.Delete(c.UserContext(), id, uid); err != nil {
			return err
		}
		return respond(c, 200, fiber.Map{"deleted": true})
	})
}
func (h *Handler) members(c *fiber.Ctx) error {
	return h.withProjectUser(c, func(id, uid uuid.UUID) error {
		members, err := h.service.Members(c.UserContext(), id, uid)
		if err != nil {
			return err
		}
		return respond(c, 200, members)
	})
}
func (h *Handler) addMember(c *fiber.Ctx) error {
	return h.withProjectUser(c, func(id, uid uuid.UUID) error {
		var req struct {
			UserID string `json:"user_id"`
			Role   Role   `json:"role"`
		}
		if err := c.BodyParser(&req); err != nil {
			return fiber.NewError(400, "invalid request body")
		}
		target, err := parseID(req.UserID)
		if err != nil {
			return err
		}
		m, err := h.service.AddMember(c.UserContext(), id, uid, target, req.Role)
		if err != nil {
			return err
		}
		return respond(c, 201, m)
	})
}
func (h *Handler) updateMember(c *fiber.Ctx) error {
	return h.withMemberUser(c, func(id, actor, target uuid.UUID) error {
		var req struct {
			Role Role `json:"role"`
		}
		if err := c.BodyParser(&req); err != nil {
			return fiber.NewError(400, "invalid request body")
		}
		m, err := h.service.UpdateMember(c.UserContext(), id, actor, target, req.Role)
		if err != nil {
			return err
		}
		return respond(c, 200, m)
	})
}
func (h *Handler) removeMember(c *fiber.Ctx) error {
	return h.withMemberUser(c, func(id, actor, target uuid.UUID) error {
		if err := h.service.RemoveMember(c.UserContext(), id, actor, target); err != nil {
			return err
		}
		return respond(c, 200, fiber.Map{"removed": true})
	})
}

func (h *Handler) withProjectUser(c *fiber.Ctx, fn func(uuid.UUID, uuid.UUID) error) error {
	uid, err := user(c)
	if err != nil {
		return err
	}
	id, err := parseID(c.Params("projectID"))
	if err != nil {
		return err
	}
	return fn(id, uid)
}
func (h *Handler) withMemberUser(c *fiber.Ctx, fn func(uuid.UUID, uuid.UUID, uuid.UUID) error) error {
	return h.withProjectUser(c, func(id, actor uuid.UUID) error {
		target, err := parseID(c.Params("userID"))
		if err != nil {
			return err
		}
		return fn(id, actor, target)
	})
}

func ErrorHandler(c *fiber.Ctx, err error) error {
	status := fiber.StatusInternalServerError
	message := "internal server error"
	var fe *fiber.Error
	if errors.As(err, &fe) {
		status = fe.Code
		message = fe.Message
	} else if errors.Is(err, ErrInvalid) {
		status = 400
		message = err.Error()
	} else if errors.Is(err, ErrForbidden) {
		status = 403
		message = "forbidden"
	} else if errors.Is(err, ErrNotFound) {
		status = 404
		message = "resource not found"
	} else if errors.Is(err, ErrConflict) {
		status = 409
		message = "resource conflict"
	}
	return c.Status(status).JSON(fiber.Map{"data": nil, "error": fiber.Map{"message": message}})
}
