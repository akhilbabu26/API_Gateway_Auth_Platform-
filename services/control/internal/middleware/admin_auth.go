package middleware

import (
	"context"
	"errors"
	"strings"

	"platform/jwt"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	tenantIDLocalKey = "control_tenant_id"
	userIDLocalKey   = "control_user_id"
)

// ProjectMembershipReader resolves a user's role within a project.
type ProjectMembershipReader interface {
	GetProjectRole(ctx context.Context, projectID, userID uuid.UUID) (string, error)
}

// PostgresMembershipReader queries project_memberships and active projects in PostgreSQL.
type PostgresMembershipReader struct {
	pool *pgxpool.Pool
}

// NewPostgresMembershipReader creates a PostgresMembershipReader.
func NewPostgresMembershipReader(pool *pgxpool.Pool) *PostgresMembershipReader {
	return &PostgresMembershipReader{pool: pool}
}

func (r *PostgresMembershipReader) GetProjectRole(ctx context.Context, projectID, userID uuid.UUID) (string, error) {
	var role string
	err := r.pool.QueryRow(ctx, `
		SELECT m.role
		FROM project_memberships m
		JOIN projects p ON p.project_id = m.project_id
		WHERE m.project_id = $1 AND m.user_id = $2 AND p.deleted_at IS NULL AND p.status = 'ACTIVE'`,
		projectID, userID,
	).Scan(&role)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", errors.New("membership not found")
	}
	return role, err
}

func isRoleAllowedForMethod(role, method string) bool {
	r := strings.ToUpper(strings.TrimSpace(role))
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case fiber.MethodGet, fiber.MethodHead, fiber.MethodOptions:
		return r == "OWNER" || r == "ADMIN" || r == "DEVELOPER" || r == "VIEWER"
	default:
		return r == "OWNER" || r == "ADMIN" || r == "DEVELOPER"
	}
}

// GlobalRoleReader verifies whether a user is active and holds a global platform role.
type GlobalRoleReader interface {
	HasGlobalRole(ctx context.Context, userID uuid.UUID, roleName string) (bool, error)
}

// PostgresGlobalRoleReader checks active user status and global roles in PostgreSQL.
type PostgresGlobalRoleReader struct {
	pool *pgxpool.Pool
}

// NewPostgresGlobalRoleReader creates a PostgresGlobalRoleReader.
func NewPostgresGlobalRoleReader(pool *pgxpool.Pool) *PostgresGlobalRoleReader {
	return &PostgresGlobalRoleReader{pool: pool}
}

func (r *PostgresGlobalRoleReader) HasGlobalRole(ctx context.Context, userID uuid.UUID, roleName string) (bool, error) {
	var exists bool
	err := r.pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM users u
			JOIN user_roles ur ON ur.user_id = u.user_id
			JOIN roles ro ON ro.role_id = ur.role_id
			WHERE u.user_id = $1
			  AND u.status = 'ACTIVE'
			  AND ro.tenant_id IS NULL
			  AND LOWER(ro.name) = LOWER($2)
		)`, userID, roleName,
	).Scan(&exists)
	return exists, err
}

func validateBearerClaims(c *fiber.Ctx, tm *jwt.TokenManager, expectedIssuer string) (*jwt.Claims, error) {
	parts := strings.Fields(strings.TrimSpace(c.Get("Authorization")))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return nil, writeJSONError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing or malformed bearer token")
	}

	claims, err := tm.ValidateAccessToken(parts[1])
	if err != nil {
		if errors.Is(err, jwt.ErrExpiredToken) {
			return nil, writeJSONError(c, fiber.StatusUnauthorized, "TOKEN_EXPIRED", "access token has expired")
		}
		return nil, writeJSONError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "invalid access token")
	}

	if expectedIssuer != "" && claims.Issuer != expectedIssuer {
		return nil, writeJSONError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "invalid token issuer")
	}
	if claims.UserID == uuid.Nil {
		return nil, writeJSONError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "missing user identity in token")
	}
	return claims, nil
}

func hasRole(roles []string, target string) bool {
	for _, r := range roles {
		if strings.EqualFold(strings.TrimSpace(r), target) {
			return true
		}
	}
	return false
}

// AdminAuth validates user-level Bearer JWTs, resolves the target project from X-Project-ID / X-Tenant-ID,
// and enforces project membership and role permissions.
func AdminAuth(tm *jwt.TokenManager, expectedIssuer string, membershipReader ...ProjectMembershipReader) fiber.Handler {
	var reader ProjectMembershipReader
	if len(membershipReader) > 0 {
		reader = membershipReader[0]
	}

	return func(c *fiber.Ctx) error {
		claims, err := validateBearerClaims(c, tm, expectedIssuer)
		if claims == nil {
			return err
		}

		rawProjectID := strings.TrimSpace(c.Get("X-Project-ID"))
		if rawProjectID == "" {
			rawProjectID = strings.TrimSpace(c.Get("X-Tenant-ID"))
		}

		var projectID uuid.UUID
		if rawProjectID != "" {
			parsed, err := uuid.Parse(rawProjectID)
			if err != nil || parsed == uuid.Nil {
				return writeJSONError(c, fiber.StatusBadRequest, "INVALID_PROJECT_ID", "invalid X-Project-ID or X-Tenant-ID header")
			}
			projectID = parsed
		} else if claims.TenantID != uuid.Nil {
			projectID = claims.TenantID
		} else {
			return writeJSONError(c, fiber.StatusBadRequest, "MISSING_PROJECT_ID", "X-Project-ID or X-Tenant-ID header is required")
		}

		if reader != nil {
			role, err := reader.GetProjectRole(c.UserContext(), projectID, claims.UserID)
			if err != nil {
				return writeJSONError(c, fiber.StatusForbidden, "FORBIDDEN", "user is not an active member of this project")
			}
			if !isRoleAllowedForMethod(role, c.Method()) {
				return writeJSONError(c, fiber.StatusForbidden, "FORBIDDEN", "insufficient project role permissions")
			}
		}

		c.Locals(tenantIDLocalKey, projectID)
		c.Locals(userIDLocalKey, claims.UserID)
		return c.Next()
	}
}

// SuperAdminAuth enforces Platform Super Admin authorization using global role "admin".
// Ordinary users receive HTTP 403 Forbidden. When a GlobalRoleReader is configured, active status
// and global admin role assignment are re-verified in PostgreSQL.
func SuperAdminAuth(tm *jwt.TokenManager, expectedIssuer string, roleReader ...GlobalRoleReader) fiber.Handler {
	var reader GlobalRoleReader
	if len(roleReader) > 0 {
		reader = roleReader[0]
	}

	return func(c *fiber.Ctx) error {
		claims, err := validateBearerClaims(c, tm, expectedIssuer)
		if claims == nil {
			return err
		}

		if !hasRole(claims.Roles, "admin") {
			return writeJSONError(c, fiber.StatusForbidden, "FORBIDDEN", "platform super admin privileges required")
		}

		if reader != nil {
			ok, rerr := reader.HasGlobalRole(c.UserContext(), claims.UserID, "admin")
			if rerr != nil {
				return writeJSONError(c, fiber.StatusInternalServerError, "INTERNAL_ERROR", "failed to verify platform admin privileges")
			}
			if !ok {
				return writeJSONError(c, fiber.StatusForbidden, "FORBIDDEN", "platform super admin privileges required")
			}
		}

		c.Locals(userIDLocalKey, claims.UserID)
		return c.Next()
	}
}

// TenantIDFromContext returns the verified tenant/project UUID from Fiber locals.
func TenantIDFromContext(c *fiber.Ctx) (uuid.UUID, bool) {
	id, ok := c.Locals(tenantIDLocalKey).(uuid.UUID)
	return id, ok && id != uuid.Nil
}

// UserIDFromContext returns the verified user UUID from Fiber locals.
func UserIDFromContext(c *fiber.Ctx) (uuid.UUID, bool) {
	id, ok := c.Locals(userIDLocalKey).(uuid.UUID)
	return id, ok && id != uuid.Nil
}

func writeJSONError(c *fiber.Ctx, status int, code, message string) error {
	return c.Status(status).JSON(fiber.Map{
		"error":   code,
		"message": message,
	})
}
