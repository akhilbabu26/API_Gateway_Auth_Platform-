package handler

import (
	"encoding/json"
	"errors"
	"net/http"

	platformerrs "platform/errors"
	"risk/internal/service"
)

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]string{
		"error":   code,
		"message": message,
	})
}

func mapServiceError(w http.ResponseWriter, err error) {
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
	case errors.Is(err, service.ErrIdempotencyMismatch):
		writeError(w, http.StatusConflict, "IDEMPOTENCY_KEY_REUSE_MISMATCH", err.Error())
	case errors.Is(err, service.ErrInvalidRule):
		writeError(w, http.StatusUnprocessableEntity, "INVALID_RULE", err.Error())
	case errors.Is(err, service.ErrInvalidPolicy):
		writeError(w, http.StatusUnprocessableEntity, "INVALID_POLICY", err.Error())
	case errors.Is(err, platformerrs.ErrRateLimitExceeded):
		writeError(w, http.StatusTooManyRequests, "RATE_LIMIT_EXCEEDED", err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "an unexpected internal error occurred")
	}
}
