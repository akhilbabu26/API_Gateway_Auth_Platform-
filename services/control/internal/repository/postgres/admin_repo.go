package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"control/internal/model"
	platformerrs "platform/errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// AdminRepository implements cross-tenant platform administration queries while preserving RLS on control-plane tables.
type AdminRepository struct {
	pool        *pgxpool.Pool
	controlRepo *ControlRepository
}

// NewAdminRepository creates an AdminRepository backed by pgxpool.
func NewAdminRepository(pool *pgxpool.Pool) *AdminRepository {
	return &AdminRepository{
		pool:        pool,
		controlRepo: NewControlRepository(pool),
	}
}

func (r *AdminRepository) Ping(ctx context.Context) error {
	return r.pool.Ping(ctx)
}

func (r *AdminRepository) GetOverviewCounts(ctx context.Context) (*model.AdminOverview, error) {
	out := &model.AdminOverview{}

	err := r.pool.QueryRow(ctx, `
		SELECT
			COUNT(*) AS total_users,
			COUNT(*) FILTER (WHERE status = 'ACTIVE') AS active_users,
			COUNT(*) FILTER (WHERE status = 'SUSPENDED') AS suspended_users,
			COUNT(*) FILTER (WHERE status = 'PENDING_VERIFICATION') AS pending_users
		FROM users`).Scan(
		&out.TotalUsers, &out.ActiveUsers, &out.SuspendedUsers, &out.PendingUsers,
	)
	if err != nil {
		return nil, fmt.Errorf("admin overview users: %w", err)
	}

	if err := r.pool.QueryRow(ctx, `SELECT COUNT(*) FROM tenants`).Scan(&out.TotalTenants); err != nil {
		return nil, fmt.Errorf("admin overview tenants: %w", err)
	}

	if err := r.pool.QueryRow(ctx, `SELECT COUNT(*) FROM projects WHERE deleted_at IS NULL`).Scan(&out.TotalProjects); err != nil {
		return nil, fmt.Errorf("admin overview projects: %w", err)
	}

	tenantIDs, err := r.listAllTenantIDs(ctx)
	if err != nil {
		return nil, err
	}
	for _, tid := range tenantIDs {
		var rtTotal, rtActive, upTotal int
		if err := WithTenantTx(ctx, r.pool, tid, func(tx pgx.Tx) error {
			if err := tx.QueryRow(ctx, `
				SELECT COUNT(*), COUNT(*) FILTER (WHERE is_active = TRUE)
				FROM routes WHERE tenant_id = $1`, tid).Scan(&rtTotal, &rtActive); err != nil {
				return err
			}
			return tx.QueryRow(ctx, `SELECT COUNT(*) FROM upstreams WHERE tenant_id = $1`, tid).Scan(&upTotal)
		}); err != nil {
			return nil, fmt.Errorf("admin overview tenant %s counts: %w", tid, err)
		}
		out.TotalRoutes += rtTotal
		out.ActiveRoutes += rtActive
		out.TotalUpstreams += upTotal
	}

	return out, nil
}

func (r *AdminRepository) listAllTenantIDs(ctx context.Context) ([]uuid.UUID, error) {
	rows, err := r.pool.Query(ctx, `SELECT tenant_id FROM tenants`)
	if err != nil {
		return nil, fmt.Errorf("list tenant ids: %w", err)
	}
	defer rows.Close()

	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (r *AdminRepository) ListUsers(ctx context.Context, search string, limit, offset int) ([]model.AdminUser, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT
			u.user_id,
			u.name,
			u.email,
			u.status,
			COALESCE(
				ARRAY_AGG(DISTINCT ro.name) FILTER (WHERE ro.name IS NOT NULL AND ro.tenant_id IS NULL),
				ARRAY['user']::text[]
			) AS roles,
			u.created_at,
			u.updated_at
		FROM users u
		LEFT JOIN user_roles ur ON ur.user_id = u.user_id
		LEFT JOIN roles ro ON ro.role_id = ur.role_id AND ro.tenant_id IS NULL
		WHERE ($1 = '' OR u.name ILIKE '%' || $1 || '%' OR u.email ILIKE '%' || $1 || '%')
		GROUP BY u.user_id, u.name, u.email, u.status, u.created_at, u.updated_at
		ORDER BY u.created_at DESC, u.user_id ASC
		LIMIT $2 OFFSET $3`,
		search, limit, offset,
	)
	if err != nil {
		return nil, fmt.Errorf("list users: %w", err)
	}
	defer rows.Close()

	out := make([]model.AdminUser, 0)
	for rows.Next() {
		var u model.AdminUser
		if err := rows.Scan(&u.UserID, &u.Name, &u.Email, &u.Status, &u.Roles, &u.CreatedAt, &u.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (r *AdminRepository) GetUserDetail(ctx context.Context, userID uuid.UUID) (*model.AdminUserDetail, error) {
	var detail model.AdminUserDetail
	err := r.pool.QueryRow(ctx, `
		SELECT
			u.user_id,
			u.name,
			u.email,
			u.status,
			COALESCE(
				ARRAY_AGG(DISTINCT ro.name) FILTER (WHERE ro.name IS NOT NULL AND ro.tenant_id IS NULL),
				ARRAY['user']::text[]
			) AS roles,
			u.created_at,
			u.updated_at
		FROM users u
		LEFT JOIN user_roles ur ON ur.user_id = u.user_id
		LEFT JOIN roles ro ON ro.role_id = ur.role_id AND ro.tenant_id IS NULL
		WHERE u.user_id = $1
		GROUP BY u.user_id, u.name, u.email, u.status, u.created_at, u.updated_at`,
		userID,
	).Scan(&detail.UserID, &detail.Name, &detail.Email, &detail.Status, &detail.Roles, &detail.CreatedAt, &detail.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, platformerrs.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get user detail: %w", err)
	}

	rows, err := r.pool.Query(ctx, `
		SELECT p.project_id, p.name, pm.role, p.status
		FROM project_memberships pm
		JOIN projects p ON p.project_id = pm.project_id
		WHERE pm.user_id = $1 AND p.deleted_at IS NULL
		ORDER BY p.created_at DESC`, userID)
	if err != nil {
		return nil, fmt.Errorf("get user projects: %w", err)
	}
	defer rows.Close()

	detail.Projects = make([]model.AdminUserProject, 0)
	for rows.Next() {
		var p model.AdminUserProject
		if err := rows.Scan(&p.ProjectID, &p.ProjectName, &p.Role, &p.Status); err != nil {
			return nil, err
		}
		detail.Projects = append(detail.Projects, p)
	}
	return &detail, rows.Err()
}

func (r *AdminRepository) UpdateUserStatus(ctx context.Context, userID uuid.UUID, status string) (*model.AdminUser, error) {
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	tag, err := tx.Exec(ctx, `
		UPDATE users
		SET status = $2, token_version = token_version + 1, updated_at = NOW()
		WHERE user_id = $1`, userID, status)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, platformerrs.ErrNotFound
	}

	if status == "SUSPENDED" {
		if _, err := tx.Exec(ctx, `UPDATE refresh_tokens SET is_revoked = TRUE WHERE user_id = $1`, userID); err != nil {
			return nil, err
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}

	detail, err := r.GetUserDetail(ctx, userID)
	if err != nil {
		return nil, err
	}
	return &detail.AdminUser, nil
}

func (r *AdminRepository) UpdateUserRoles(ctx context.Context, userID uuid.UUID, roles []string) (*model.AdminUser, error) {
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var userExists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE user_id = $1)`, userID).Scan(&userExists); err != nil {
		return nil, err
	}
	if !userExists {
		return nil, platformerrs.ErrNotFound
	}

	wantsAdmin := false
	cleanRoles := make([]string, 0, len(roles))
	for _, role := range roles {
		lower := strings.ToLower(strings.TrimSpace(role))
		if lower == "admin" {
			wantsAdmin = true
		}
		cleanRoles = append(cleanRoles, lower)
	}

	if !wantsAdmin {
		var otherActiveAdmins int
		if err := tx.QueryRow(ctx, `
			SELECT COUNT(DISTINCT u.user_id)
			FROM users u
			JOIN user_roles ur ON ur.user_id = u.user_id
			JOIN roles ro ON ro.role_id = ur.role_id
			WHERE u.user_id <> $1
			  AND u.status = 'ACTIVE'
			  AND ro.tenant_id IS NULL
			  AND LOWER(ro.name) = 'admin'`, userID).Scan(&otherActiveAdmins); err != nil {
			return nil, err
		}
		if otherActiveAdmins == 0 {
			return nil, fmt.Errorf("%w: cannot remove admin role from the last active platform admin", platformerrs.ErrConflict)
		}
	}

	roleIDs := make([]uuid.UUID, 0, len(cleanRoles))
	for _, rName := range cleanRoles {
		var roleID uuid.UUID
		err := tx.QueryRow(ctx, `
			SELECT role_id
			FROM roles
			WHERE tenant_id IS NULL AND LOWER(name) = LOWER($1)
			LIMIT 1`, rName).Scan(&roleID)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("%w: unknown global role %q", platformerrs.ErrBadRequest, rName)
		}
		if err != nil {
			return nil, err
		}
		roleIDs = append(roleIDs, roleID)
	}

	if _, err := tx.Exec(ctx, `
		DELETE FROM user_roles
		WHERE user_id = $1
		  AND role_id IN (SELECT role_id FROM roles WHERE tenant_id IS NULL)`, userID); err != nil {
		return nil, err
	}

	for _, roleID := range roleIDs {
		if _, err := tx.Exec(ctx, `
			INSERT INTO user_roles (user_id, role_id)
			VALUES ($1, $2)
			ON CONFLICT (user_id, role_id) DO NOTHING`, userID, roleID); err != nil {
			return nil, err
		}
	}

	if _, err := tx.Exec(ctx, `UPDATE users SET token_version = token_version + 1, updated_at = NOW() WHERE user_id = $1`, userID); err != nil {
		return nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}

	detail, err := r.GetUserDetail(ctx, userID)
	if err != nil {
		return nil, err
	}
	return &detail.AdminUser, nil
}

func (r *AdminRepository) ListTenants(ctx context.Context, search string, limit, offset int) ([]model.AdminTenant, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT
			t.tenant_id,
			t.name,
			COALESCE(t.slug, ''),
			t.status,
			(
				SELECT COUNT(DISTINCT m_uid)
				FROM (
					SELECT pm.user_id AS m_uid
					FROM project_memberships pm
					JOIN projects p ON p.project_id = pm.project_id
					WHERE pm.project_id = t.tenant_id AND p.deleted_at IS NULL
					UNION
					SELECT u.user_id AS m_uid
					FROM users u
					WHERE u.tenant_id = t.tenant_id
				) mems
			) AS member_count,
			(
				SELECT COUNT(*)
				FROM projects p
				WHERE p.project_id = t.tenant_id AND p.deleted_at IS NULL
			) AS project_count,
			t.created_at,
			COALESCE(t.updated_at, t.created_at)
		FROM tenants t
		WHERE ($1 = '' OR t.name ILIKE '%' || $1 || '%' OR COALESCE(t.slug, '') ILIKE '%' || $1 || '%')
		ORDER BY t.created_at DESC, t.tenant_id ASC
		LIMIT $2 OFFSET $3`,
		search, limit, offset,
	)
	if err != nil {
		return nil, fmt.Errorf("list tenants: %w", err)
	}
	defer rows.Close()

	out := make([]model.AdminTenant, 0)
	for rows.Next() {
		var t model.AdminTenant
		if err := rows.Scan(&t.TenantID, &t.Name, &t.Slug, &t.Status, &t.MemberCount, &t.ProjectCount, &t.CreatedAt, &t.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (r *AdminRepository) GetTenantDetail(ctx context.Context, tenantID uuid.UUID) (*model.AdminTenantDetail, error) {
	var detail model.AdminTenantDetail
	err := r.pool.QueryRow(ctx, `
		SELECT
			t.tenant_id,
			t.name,
			COALESCE(t.slug, ''),
			t.status,
			(
				SELECT COUNT(DISTINCT m_uid)
				FROM (
					SELECT pm.user_id AS m_uid
					FROM project_memberships pm
					JOIN projects p ON p.project_id = pm.project_id
					WHERE pm.project_id = t.tenant_id AND p.deleted_at IS NULL
					UNION
					SELECT u.user_id AS m_uid
					FROM users u
					WHERE u.tenant_id = t.tenant_id
				) mems
			) AS member_count,
			(
				SELECT COUNT(*)
				FROM projects p
				WHERE p.project_id = t.tenant_id AND p.deleted_at IS NULL
			) AS project_count,
			t.created_at,
			COALESCE(t.updated_at, t.created_at)
		FROM tenants t
		WHERE t.tenant_id = $1`, tenantID,
	).Scan(
		&detail.TenantID, &detail.Name, &detail.Slug, &detail.Status,
		&detail.MemberCount, &detail.ProjectCount, &detail.CreatedAt, &detail.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, platformerrs.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get tenant detail: %w", err)
	}

	members, err := r.listTenantMembers(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	detail.Members = members

	pRows, err := r.pool.Query(ctx, `
		SELECT project_id, name, description, owner_id, status, created_at, updated_at
		FROM projects
		WHERE project_id = $1 AND deleted_at IS NULL
		ORDER BY created_at DESC`, tenantID)
	if err != nil {
		return nil, fmt.Errorf("get tenant projects: %w", err)
	}
	defer pRows.Close()

	detail.Projects = make([]model.AdminTenantProject, 0)
	for pRows.Next() {
		var p model.AdminTenantProject
		if err := pRows.Scan(&p.ProjectID, &p.Name, &p.Description, &p.OwnerID, &p.Status, &p.CreatedAt, &p.UpdatedAt); err != nil {
			return nil, err
		}
		detail.Projects = append(detail.Projects, p)
	}
	return &detail, pRows.Err()
}

func (r *AdminRepository) listTenantMembers(ctx context.Context, tenantID uuid.UUID) ([]model.AdminTenantMember, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT u.user_id, u.name, u.email, pm.role, u.status, pm.created_at
		FROM project_memberships pm
		JOIN users u ON u.user_id = pm.user_id
		JOIN projects p ON p.project_id = pm.project_id
		WHERE pm.project_id = $1 AND p.deleted_at IS NULL
		UNION
		SELECT u.user_id, u.name, u.email, COALESCE(u.role, 'user'), u.status, u.created_at
		FROM users u
		WHERE u.tenant_id = $1
		  AND NOT EXISTS (
			  SELECT 1 FROM project_memberships pm2
			  WHERE pm2.project_id = $1 AND pm2.user_id = u.user_id
		  )
		ORDER BY 6 ASC`, tenantID)
	if err != nil {
		return nil, fmt.Errorf("list tenant members: %w", err)
	}
	defer rows.Close()

	out := make([]model.AdminTenantMember, 0)
	for rows.Next() {
		var m model.AdminTenantMember
		if err := rows.Scan(&m.UserID, &m.Name, &m.Email, &m.Role, &m.Status, &m.JoinedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (r *AdminRepository) ListProjects(ctx context.Context, search string, limit, offset int) ([]model.AdminProject, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT
			p.project_id,
			p.name,
			p.description,
			p.owner_id,
			COALESCE(u.name, ''),
			COALESCE(u.email, ''),
			COALESCE(t.tenant_id, p.project_id),
			COALESCE(t.name, p.name),
			p.status,
			(SELECT COUNT(*) FROM project_memberships pm WHERE pm.project_id = p.project_id) AS member_count,
			p.created_at,
			p.updated_at
		FROM projects p
		LEFT JOIN users u ON u.user_id = p.owner_id
		LEFT JOIN tenants t ON t.tenant_id = p.project_id
		WHERE p.deleted_at IS NULL
		  AND ($1 = '' OR p.name ILIKE '%' || $1 || '%' OR COALESCE(u.email, '') ILIKE '%' || $1 || '%' OR COALESCE(t.name, '') ILIKE '%' || $1 || '%')
		ORDER BY p.created_at DESC, p.project_id ASC
		LIMIT $2 OFFSET $3`,
		search, limit, offset,
	)
	if err != nil {
		return nil, fmt.Errorf("list projects: %w", err)
	}
	defer rows.Close()

	out := make([]model.AdminProject, 0)
	for rows.Next() {
		var p model.AdminProject
		if err := rows.Scan(
			&p.ProjectID, &p.Name, &p.Description, &p.OwnerID, &p.OwnerName, &p.OwnerEmail,
			&p.TenantID, &p.TenantName, &p.Status, &p.MemberCount, &p.CreatedAt, &p.UpdatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	for i := range out {
		tid := out[i].TenantID
		if err := WithTenantTx(ctx, r.pool, tid, func(tx pgx.Tx) error {
			if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM routes WHERE tenant_id = $1`, tid).Scan(&out[i].RouteCount); err != nil {
				return err
			}
			return tx.QueryRow(ctx, `SELECT COUNT(*) FROM upstreams WHERE tenant_id = $1`, tid).Scan(&out[i].UpstreamCount)
		}); err != nil {
			return nil, fmt.Errorf("project %s counts: %w", tid, err)
		}
	}

	return out, nil
}

func (r *AdminRepository) GetProjectDetail(ctx context.Context, projectID uuid.UUID) (*model.AdminProjectDetail, error) {
	var p model.AdminProjectDetail
	err := r.pool.QueryRow(ctx, `
		SELECT
			p.project_id,
			p.name,
			p.description,
			p.owner_id,
			COALESCE(u.name, ''),
			COALESCE(u.email, ''),
			COALESCE(t.tenant_id, p.project_id),
			COALESCE(t.name, p.name),
			p.status,
			(SELECT COUNT(*) FROM project_memberships pm WHERE pm.project_id = p.project_id) AS member_count,
			p.created_at,
			p.updated_at
		FROM projects p
		LEFT JOIN users u ON u.user_id = p.owner_id
		LEFT JOIN tenants t ON t.tenant_id = p.project_id
		WHERE p.project_id = $1 AND p.deleted_at IS NULL`,
		projectID,
	).Scan(
		&p.ProjectID, &p.Name, &p.Description, &p.OwnerID, &p.OwnerName, &p.OwnerEmail,
		&p.TenantID, &p.TenantName, &p.Status, &p.MemberCount, &p.CreatedAt, &p.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, platformerrs.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get project detail: %w", err)
	}

	members, err := r.listTenantMembers(ctx, projectID)
	if err != nil {
		return nil, err
	}
	p.Members = members

	routes, err := r.controlRepo.ListRoutes(ctx, p.TenantID)
	if err != nil {
		return nil, fmt.Errorf("get project routes: %w", err)
	}
	p.Routes = routes
	p.RouteCount = len(routes)

	upstreams, err := r.controlRepo.ListUpstreams(ctx, p.TenantID)
	if err != nil {
		return nil, fmt.Errorf("get project upstreams: %w", err)
	}
	p.UpstreamCount = len(upstreams)
	p.Upstreams = make([]model.AdminUpstreamDetail, 0, len(upstreams))
	for _, u := range upstreams {
		targets, err := r.controlRepo.ListTargets(ctx, p.TenantID, u.UpstreamID)
		if err != nil {
			return nil, fmt.Errorf("get project upstream %s targets: %w", u.UpstreamID, err)
		}
		p.Upstreams = append(p.Upstreams, model.AdminUpstreamDetail{
			Upstream: u,
			Targets:  targets,
		})
	}

	// Ensure unused time import isn't left behind when timestamps use pgx time.Time indirectly.
	_ = time.Second
	return &p, nil
}
