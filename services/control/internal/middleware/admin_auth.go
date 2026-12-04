package middleware

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"

	"platform/jwt"

	"github.com/google/uuid"
)

type contextKey string

const (
	tenantIDKey contextKey = "control_tenant_id"
	userIDKey   contextKey = "control_user_id"
)

// AdminAuth validates Bearer JWTs and enforces tenant-admin role membership.
// Tenant identity is taken strictly from verified JWT claims, never from headers or bodies.
func AdminAuth(tm *jwt.TokenManager, expectedIssuer string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			parts := strings.Fields(strings.TrimSpace(r.Header.Get("Authorization")))
			if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
				writeJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing or malformed bearer token")
				return
			}

			claims, err := tm.ValidateAccessToken(parts[1])
			if err != nil {
				if errors.Is(err, jwt.ErrExpiredToken) {
					writeJSONError(w, http.StatusUnauthorized, "TOKEN_EXPIRED", "access token has expired")
					return
				}
				writeJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "invalid access token")
				return
			}

			if expectedIssuer != "" && claims.Issuer != expectedIssuer {
				writeJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "invalid token issuer")
				return
			}
			if claims.TenantID == uuid.Nil || claims.UserID == uuid.Nil {
				writeJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing tenant or user identity in token")
				return
			}
			if !slices.Contains(claims.Roles, "admin") {
				writeJSONError(w, http.StatusForbidden, "FORBIDDEN", "tenant administrator role required")
				return
			}

			ctx := context.WithValue(r.Context(), tenantIDKey, claims.TenantID)
			ctx = context.WithValue(ctx, userIDKey, claims.UserID)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// TenantIDFromContext returns the verified tenant UUID from JWT claims.
func TenantIDFromContext(ctx context.Context) (uuid.UUID, bool) {
	id, ok := ctx.Value(tenantIDKey).(uuid.UUID)
	return id, ok && id != uuid.Nil
}

// UserIDFromContext returns the verified admin user UUID from JWT claims.
func UserIDFromContext(ctx context.Context) (uuid.UUID, bool) {
	id, ok := ctx.Value(userIDKey).(uuid.UUID)
	return id, ok && id != uuid.Nil
}

func writeJSONError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":   code,
		"message": message,
	})
}
