package internal

import (
	"bytes"
	"encoding/json"
	"errors"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

type Handler struct {
	service *Service
}

func NewHandler(service *Service) *Handler {
	return &Handler{service: service}
}

type RegisterRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type VerifyEmailRequest struct {
	Email string `json:"email"`
	Code  string `json:"code"`
}

type ResendVerificationRequest struct {
	Email string `json:"email"`
}

type ForgotPasswordRequest struct {
	Email string `json:"email"`
}

type ResetPasswordRequest struct {
	Email       string `json:"email"`
	Code        string `json:"code"`
	NewPassword string `json:"new_password"`
}

type LoginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type RefreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}

type LogoutRequest struct {
	RefreshToken string `json:"refresh_token"`
}

type GenericResponse struct {
	Message string `json:"message"`
}

type ErrorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message,omitempty"`
}

func writeJSON(c *fiber.Ctx, status int, data interface{}) error {
	return c.Status(status).JSON(data)
}

func writeError(c *fiber.Ctx, status int, errMessage string) error {
	return writeJSON(c, status, ErrorResponse{Error: errMessage})
}

func decodeJSON(c *fiber.Ctx, dst interface{}) error {
	return json.NewDecoder(bytes.NewReader(c.Body())).Decode(dst)
}

func extractTenantID(c *fiber.Ctx) (uuid.UUID, error) {
	raw := c.Get("X-Tenant-ID")
	if raw == "" {
		return uuid.Nil, errors.New("missing X-Tenant-ID header")
	}
	tenantID, err := uuid.Parse(raw)
	if err != nil {
		return uuid.Nil, errors.New("invalid X-Tenant-ID header format: must be UUID")
	}
	return tenantID, nil
}

func (h *Handler) Register(c *fiber.Ctx) error {
	tenantID, err := extractTenantID(c)
	if err != nil {
		return writeError(c, fiber.StatusBadRequest, err.Error())
	}

	var req RegisterRequest
	if err := decodeJSON(c, &req); err != nil {
		return writeError(c, fiber.StatusBadRequest, "invalid request body")
	}

	user, err := h.service.Register(c.UserContext(), tenantID, req.Email, req.Password)
	if err != nil {
		if errors.Is(err, ErrUserAlreadyExists) {
			return writeError(c, fiber.StatusConflict, "user with this email already exists")
		}
		if errors.Is(err, ErrInvalidEmail) || errors.Is(err, ErrPasswordTooShort) {
			return writeError(c, fiber.StatusBadRequest, err.Error())
		}
		if errors.Is(err, ErrTenantNotFound) {
			return writeError(c, fiber.StatusNotFound, "tenant not found")
		}
		return writeError(c, fiber.StatusInternalServerError, "failed to register user")
	}

	return writeJSON(c, fiber.StatusCreated, fiber.Map{
		"user":    user,
		"message": "verification code sent to your email",
	})
}

func (h *Handler) VerifyEmail(c *fiber.Ctx) error {
	tenantID, err := extractTenantID(c)
	if err != nil {
		return writeError(c, fiber.StatusBadRequest, err.Error())
	}

	var req VerifyEmailRequest
	if err := decodeJSON(c, &req); err != nil || req.Email == "" || req.Code == "" {
		return writeError(c, fiber.StatusBadRequest, "invalid request: email and code required")
	}

	tokenPair, err := h.service.VerifyEmail(c.UserContext(), tenantID, req.Email, req.Code)
	if err != nil {
		return writeError(c, fiber.StatusBadRequest, err.Error())
	}

	return writeJSON(c, fiber.StatusOK, tokenPair)
}

func (h *Handler) ResendVerification(c *fiber.Ctx) error {
	tenantID, err := extractTenantID(c)
	if err != nil {
		return writeError(c, fiber.StatusBadRequest, err.Error())
	}

	var req ResendVerificationRequest
	if err := decodeJSON(c, &req); err != nil || req.Email == "" {
		return writeError(c, fiber.StatusBadRequest, "email is required")
	}

	if err := h.service.ResendVerificationCode(c.UserContext(), tenantID, req.Email); err != nil {
		if errors.Is(err, ErrAlreadyVerified) {
			return writeError(c, fiber.StatusBadRequest, err.Error())
		}
		return writeError(c, fiber.StatusInternalServerError, "failed to resend verification code")
	}

	return writeJSON(c, fiber.StatusOK, GenericResponse{Message: "if the account exists and is unverified, a new code has been sent"})
}

func (h *Handler) ForgotPassword(c *fiber.Ctx) error {
	tenantID, err := extractTenantID(c)
	if err != nil {
		return writeError(c, fiber.StatusBadRequest, err.Error())
	}

	var req ForgotPasswordRequest
	if err := decodeJSON(c, &req); err != nil || req.Email == "" {
		return writeError(c, fiber.StatusBadRequest, "email is required")
	}

	_ = h.service.ForgotPassword(c.UserContext(), tenantID, req.Email)
	return writeJSON(c, fiber.StatusOK, GenericResponse{Message: "if an active account exists with that email, a password reset code has been sent"})
}

func (h *Handler) ResetPassword(c *fiber.Ctx) error {
	tenantID, err := extractTenantID(c)
	if err != nil {
		return writeError(c, fiber.StatusBadRequest, err.Error())
	}

	var req ResetPasswordRequest
	if err := decodeJSON(c, &req); err != nil || req.Email == "" || req.Code == "" || req.NewPassword == "" {
		return writeError(c, fiber.StatusBadRequest, "email, code, and new_password are required")
	}

	if err := h.service.ResetPassword(c.UserContext(), tenantID, req.Email, req.Code, req.NewPassword); err != nil {
		return writeError(c, fiber.StatusBadRequest, err.Error())
	}

	return writeJSON(c, fiber.StatusOK, GenericResponse{Message: "password reset successfully; all active sessions revoked"})
}

func (h *Handler) Login(c *fiber.Ctx) error {
	tenantID, err := extractTenantID(c)
	if err != nil {
		return writeError(c, fiber.StatusBadRequest, err.Error())
	}

	var req LoginRequest
	if err := decodeJSON(c, &req); err != nil {
		return writeError(c, fiber.StatusBadRequest, "invalid request body")
	}

	tokenPair, err := h.service.Login(c.UserContext(), tenantID, req.Email, req.Password)
	if err != nil {
		if errors.Is(err, ErrUnverifiedAccount) {
			return writeError(c, fiber.StatusForbidden, "account pending verification: please verify your email first")
		}
		if errors.Is(err, ErrInvalidCredentials) {
			return writeError(c, fiber.StatusUnauthorized, "invalid email or password")
		}
		if errors.Is(err, ErrAccountSuspended) {
			return writeError(c, fiber.StatusForbidden, "account suspended")
		}
		return writeError(c, fiber.StatusInternalServerError, "login failed")
	}

	return writeJSON(c, fiber.StatusOK, tokenPair)
}

func (h *Handler) Refresh(c *fiber.Ctx) error {
	tenantID, err := extractTenantID(c)
	if err != nil {
		return writeError(c, fiber.StatusBadRequest, err.Error())
	}

	var req RefreshRequest
	if err := decodeJSON(c, &req); err != nil || req.RefreshToken == "" {
		return writeError(c, fiber.StatusBadRequest, "missing refresh_token")
	}

	tokenPair, err := h.service.RefreshToken(c.UserContext(), tenantID, req.RefreshToken)
	if err != nil {
		if errors.Is(err, ErrTokenReplayDetected) {
			return writeError(c, fiber.StatusUnauthorized, "token replay detected: all sessions revoked")
		}
		if errors.Is(err, ErrRefreshTokenExpired) || errors.Is(err, ErrInvalidCredentials) {
			return writeError(c, fiber.StatusUnauthorized, "invalid or expired refresh token")
		}
		return writeError(c, fiber.StatusInternalServerError, "failed to refresh token")
	}

	return writeJSON(c, fiber.StatusOK, tokenPair)
}

func (h *Handler) Logout(c *fiber.Ctx) error {
	var req LogoutRequest
	if err := decodeJSON(c, &req); err != nil || req.RefreshToken == "" {
		return writeError(c, fiber.StatusBadRequest, "missing refresh_token")
	}

	if err := h.service.Logout(c.UserContext(), req.RefreshToken); err != nil {
		return writeError(c, fiber.StatusInternalServerError, "failed to logout")
	}

	return c.SendStatus(fiber.StatusNoContent)
}
