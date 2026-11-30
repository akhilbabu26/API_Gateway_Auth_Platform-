package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"platform/jwt"
	"strings"

	"github.com/google/uuid"
)

type contextKey struct {
	name string
}

var claimsContextKey = &contextKey{name: "gateway_jwt_claims"}

// ContextWithClaims returns a new context containing the validated JWT claims.
func ContextWithClaims(ctx context.Context, claims *jwt.Claims) context.Context {
	return context.WithValue(ctx, claimsContextKey, claims)
}

// ClaimsFromContext retrieves the validated JWT claims from the request context.
func ClaimsFromContext(ctx context.Context) (*jwt.Claims, bool) {
	if ctx == nil {
		return nil, false
	}
	claims, ok := ctx.Value(claimsContextKey).(*jwt.Claims)
	return claims, ok && claims != nil
}

type errorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

func writeUnauthorized(w http.ResponseWriter, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(errorResponse{
		Error:   "Unauthorized",
		Message: message,
	})
}

// JWTAuth returns an HTTP middleware that extracts and validates a Bearer access token
// using the provided platform/jwt.TokenManager and verifies the expected issuer and required claims.
func JWTAuth(tm *jwt.TokenManager, expectedIssuer string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
			if authHeader == "" {
				writeUnauthorized(w, "missing authorization header")
				return
			}

			parts := strings.SplitN(authHeader, " ", 2)
			if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
				writeUnauthorized(w, "invalid authorization header format: must be 'Bearer <token>'")
				return
			}

			tokenStr := strings.TrimSpace(parts[1])
			if tokenStr == "" {
				writeUnauthorized(w, "token is empty")
				return
			}

			claims, err := tm.ValidateAccessToken(tokenStr)
			if err != nil {
				if errors.Is(err, jwt.ErrExpiredToken) {
					writeUnauthorized(w, "access token has expired")
					return
				}
				writeUnauthorized(w, "invalid or tampered access token")
				return
			}

			// Validate expected issuer defensively
			if expectedIssuer != "" && claims.Issuer != expectedIssuer {
				writeUnauthorized(w, "invalid token issuer")
				return
			}

			// Validate essential identity claims
			if claims.UserID == uuid.Nil {
				writeUnauthorized(w, "invalid token: missing or zero user id")
				return
			}
			if claims.TenantID == uuid.Nil {
				writeUnauthorized(w, "invalid token: missing or zero tenant id")
				return
			}

			// Attach validated claims to request context
			ctx := ContextWithClaims(r.Context(), claims)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}
