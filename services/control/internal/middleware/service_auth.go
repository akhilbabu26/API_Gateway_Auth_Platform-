package middleware

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

type serviceClaims struct {
	AuthorizedServices []string `json:"authorized_services,omitempty"`
	jwt.RegisteredClaims
}

// InternalServiceAuth verifies X-Service-Auth HS256 JWTs for Gateway-to-Control calls.
func InternalServiceAuth(secret string) func(http.Handler) http.Handler {
	key := []byte(secret)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
			if authHeader == "" {
				authHeader = strings.TrimSpace(r.Header.Get("X-Service-Auth"))
			}
			if !strings.HasPrefix(authHeader, "Bearer ") {
				writeJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing X-Service-Auth bearer token")
				return
			}
			tokenStr := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
			tok, err := jwt.ParseWithClaims(tokenStr, &serviceClaims{}, func(t *jwt.Token) (any, error) {
				if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
					return nil, errors.New("unexpected signing method")
				}
				return key, nil
			})
			if err != nil {
				writeJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "invalid service token")
				return
			}
			claims, ok := tok.Claims.(*serviceClaims)
			if !ok || !tok.Valid || claims.Subject == "" {
				writeJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "invalid service claims")
				return
			}
			if len(claims.AuthorizedServices) > 0 && !slices.Contains(claims.AuthorizedServices, "control") && !slices.Contains(claims.AuthorizedServices, "*") {
				writeJSONError(w, http.StatusForbidden, "FORBIDDEN", "service not authorized for control snapshots")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
