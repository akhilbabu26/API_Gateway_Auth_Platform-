package middleware

import (
	"errors"
	"net/http"
	"strings"
)

// NewCORS builds an HTTP CORS middleware using explicit allowed origins.
// In production, empty origins or wildcard "*" are rejected.
// Preflight OPTIONS requests are handled before authentication.
func NewCORS(allowedOrigins []string, appEnv string) (func(http.Handler) http.Handler, error) {
	isProd := strings.EqualFold(strings.TrimSpace(appEnv), "production")
	exact := make(map[string]struct{}, len(allowedOrigins))
	allowWildcard := false

	for _, raw := range allowedOrigins {
		o := strings.TrimRight(strings.TrimSpace(raw), "/")
		if o == "" {
			continue
		}
		if o == "*" {
			if isProd {
				return nil, errors.New("cors: wildcard '*' origin is forbidden in production")
			}
			allowWildcard = true
			continue
		}
		exact[o] = struct{}{}
	}

	if isProd && len(exact) == 0 {
		return nil, errors.New("cors: explicit CORS_ALLOWED_ORIGINS are required in production")
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			origin := strings.TrimRight(strings.TrimSpace(r.Header.Get("Origin")), "/")
			allowed := false
			if origin != "" {
				if _, ok := exact[origin]; ok {
					allowed = true
				} else if allowWildcard && !isProd {
					allowed = true
				}
			}

			if allowed {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Vary", "Origin")
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
				w.Header().Set("Access-Control-Max-Age", "86400")
			}

			if r.Method == http.MethodOptions {
				if origin != "" && !allowed {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				w.WriteHeader(http.StatusNoContent)
				return
			}

			next.ServeHTTP(w, r)
		})
	}, nil
}
