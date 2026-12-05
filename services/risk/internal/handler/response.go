package handler

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"

	platformerrs "platform/errors"
	"risk/internal/service"

	"github.com/gofiber/fiber/v2"
)

func writeJSON(c *fiber.Ctx, status int, payload any) error {
	return c.Status(status).JSON(payload)
}

func writeError(c *fiber.Ctx, status int, code, message string) error {
	return writeJSON(c, status, fiber.Map{
		"error":   code,
		"message": message,
	})
}

func decodeStrictJSON(c *fiber.Ctx, maxBytes int, dst any) error {
	body := c.Body()
	if len(body) > maxBytes {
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

func mapServiceError(c *fiber.Ctx, err error) error {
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
	case errors.Is(err, service.ErrIdempotencyMismatch):
		return writeError(c, fiber.StatusConflict, "IDEMPOTENCY_KEY_REUSE_MISMATCH", err.Error())
	case errors.Is(err, service.ErrInvalidRule):
		return writeError(c, fiber.StatusUnprocessableEntity, "INVALID_RULE", err.Error())
	case errors.Is(err, service.ErrInvalidPolicy):
		return writeError(c, fiber.StatusUnprocessableEntity, "INVALID_POLICY", err.Error())
	case errors.Is(err, platformerrs.ErrRateLimitExceeded):
		return writeError(c, fiber.StatusTooManyRequests, "RATE_LIMIT_EXCEEDED", err.Error())
	default:
		return writeError(c, fiber.StatusInternalServerError, "INTERNAL_ERROR", "an unexpected internal error occurred")
	}
}
