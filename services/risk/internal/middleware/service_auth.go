package middleware

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

type contextKey string

const (
	tenantIDKey         contextKey = "risk_tenant_id"
	servicePrincipalKey contextKey = "risk_service_principal"
)

// ServiceClaims represents the authenticated Gateway-to-Risk service token payload.
type ServiceClaims struct {
	AuthorizedTenants []string `json:"authorized_tenants,omitempty"`
	TenantID          string   `json:"tid,omitempty"`
	jwt.RegisteredClaims
}

// ServiceAuthenticator verifies X-Service-Auth JWTs and binds them to X-Tenant-ID.
type ServiceAuthenticator struct {
	secret []byte
}

// NewServiceAuthenticator creates a ServiceAuthenticator using the shared HMAC secret.
func NewServiceAuthenticator(secret string) *ServiceAuthenticator {
	return &ServiceAuthenticator{secret: []byte(secret)}
}

// Middleware validates X-Tenant-ID and X-Service-Auth on every protected /v1/* route.
func (a *ServiceAuthenticator) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawTenant := strings.TrimSpace(r.Header.Get("X-Tenant-ID"))
		if rawTenant == "" {
			writeAuthError(w, http.StatusBadRequest, "INVALID_TENANT_ID", "X-Tenant-ID header is required")
			return
		}
		tenantID, err := uuid.Parse(rawTenant)
		if err != nil || tenantID == uuid.Nil {
			writeAuthError(w, http.StatusBadRequest, "INVALID_TENANT_ID", "X-Tenant-ID must be a valid non-nil UUID")
			return
		}

		authHeader := strings.TrimSpace(r.Header.Get("X-Service-Auth"))
		if !strings.HasPrefix(authHeader, "Bearer ") {
			writeAuthError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing or malformed X-Service-Auth bearer token")
			return
		}
		tokenStr := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))

		claims, err := a.verifyToken(tokenStr)
		if err != nil {
			writeAuthError(w, http.StatusUnauthorized, "UNAUTHORIZED", "invalid or expired service authentication token")
			return
		}

		if !isTenantAuthorized(claims, tenantID.String()) {
			writeAuthError(w, http.StatusForbidden, "FORBIDDEN_TENANT", "authenticated service principal is not authorized for this tenant")
			return
		}

		ctx := context.WithValue(r.Context(), tenantIDKey, tenantID)
		ctx = context.WithValue(ctx, servicePrincipalKey, claims.Subject)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (a *ServiceAuthenticator) verifyToken(tokenStr string) (*ServiceClaims, error) {
	token, err := jwt.ParseWithClaims(tokenStr, &ServiceClaims{}, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, errors.New("unexpected signing method")
		}
		return a.secret, nil
	})
	if err != nil {
		return nil, err
	}
	claims, ok := token.Claims.(*ServiceClaims)
	if !ok || !token.Valid || strings.TrimSpace(claims.Subject) == "" {
		return nil, errors.New("invalid service claims")
	}
	return claims, nil
}

func isTenantAuthorized(claims *ServiceClaims, tenantID string) bool {
	if strings.EqualFold(strings.TrimSpace(claims.TenantID), tenantID) {
		return true
	}
	if slices.Contains(claims.AuthorizedTenants, "*") {
		return true
	}
	for _, allowed := range claims.AuthorizedTenants {
		if strings.EqualFold(strings.TrimSpace(allowed), tenantID) {
			return true
		}
	}
	return false
}

// TenantIDFromContext retrieves the authenticated, bound tenant UUID from request context.
func TenantIDFromContext(ctx context.Context) (uuid.UUID, bool) {
	id, ok := ctx.Value(tenantIDKey).(uuid.UUID)
	return id, ok && id != uuid.Nil
}

// ServicePrincipalFromContext retrieves the authenticated caller subject from request context.
func ServicePrincipalFromContext(ctx context.Context) (string, bool) {
	sub, ok := ctx.Value(servicePrincipalKey).(string)
	return sub, ok && sub != ""
}

func writeAuthError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":   code,
		"message": message,
	})
}
