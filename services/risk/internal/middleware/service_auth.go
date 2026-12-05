package middleware

import (
	"errors"
	"slices"
	"strings"

	"github.com/gofiber/fiber/v2"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

const (
	tenantIDLocalKey         = "risk_tenant_id"
	servicePrincipalLocalKey = "risk_service_principal"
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
func (a *ServiceAuthenticator) Middleware(c *fiber.Ctx) error {
	rawTenant := strings.TrimSpace(c.Get("X-Tenant-ID"))
	if rawTenant == "" {
		return writeAuthError(c, fiber.StatusBadRequest, "INVALID_TENANT_ID", "X-Tenant-ID header is required")
	}
	tenantID, err := uuid.Parse(rawTenant)
	if err != nil || tenantID == uuid.Nil {
		return writeAuthError(c, fiber.StatusBadRequest, "INVALID_TENANT_ID", "X-Tenant-ID must be a valid non-nil UUID")
	}

	authHeader := strings.TrimSpace(c.Get("X-Service-Auth"))
	if !strings.HasPrefix(authHeader, "Bearer ") {
		return writeAuthError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing or malformed X-Service-Auth bearer token")
	}
	tokenStr := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))

	claims, err := a.verifyToken(tokenStr)
	if err != nil {
		return writeAuthError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "invalid or expired service authentication token")
	}

	if !isTenantAuthorized(claims, tenantID.String()) {
		return writeAuthError(c, fiber.StatusForbidden, "FORBIDDEN_TENANT", "authenticated service principal is not authorized for this tenant")
	}

	c.Locals(tenantIDLocalKey, tenantID)
	c.Locals(servicePrincipalLocalKey, claims.Subject)
	return c.Next()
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

// TenantIDFromContext retrieves the authenticated, bound tenant UUID from Fiber locals.
func TenantIDFromContext(c *fiber.Ctx) (uuid.UUID, bool) {
	id, ok := c.Locals(tenantIDLocalKey).(uuid.UUID)
	return id, ok && id != uuid.Nil
}

// ServicePrincipalFromContext retrieves the authenticated caller subject from Fiber locals.
func ServicePrincipalFromContext(c *fiber.Ctx) (string, bool) {
	sub, ok := c.Locals(servicePrincipalLocalKey).(string)
	return sub, ok && sub != ""
}

func writeAuthError(c *fiber.Ctx, status int, code, message string) error {
	return c.Status(status).JSON(fiber.Map{
		"error":   code,
		"message": message,
	})
}
