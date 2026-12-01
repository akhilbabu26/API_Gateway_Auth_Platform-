package middleware

import (
	"context"
	"net/http"
	"time"
)

// ConcurrencyLimit bounds concurrent in-flight requests to protect downstream pools.
func ConcurrencyLimit(maxConcurrent int) func(http.Handler) http.Handler {
	if maxConcurrent <= 0 {
		maxConcurrent = 100
	}
	sem := make(chan struct{}, maxConcurrent)

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
				next.ServeHTTP(w, r)
			default:
				w.Header().Set("Retry-After", "1")
				writeAuthError(w, http.StatusTooManyRequests, "CONCURRENCY_LIMIT_EXCEEDED", "service concurrency limit reached; retry shortly")
			}
		})
	}
}

// RequestTimeout enforces a strict per-request context deadline.
func RequestTimeout(timeout time.Duration) func(http.Handler) http.Handler {
	if timeout <= 0 {
		timeout = 250 * time.Millisecond
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx, cancel := context.WithTimeout(r.Context(), timeout)
			defer cancel()
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}
