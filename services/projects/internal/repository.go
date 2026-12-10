package internal

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrNotFound = errors.New("resource not found")
	ErrConflict = errors.New("resource conflict")
)

type Repository interface {
	CreateProject(context.Context, *Project) error
	ListProjects(context.Context, uuid.UUID, int, int, string, string) ([]Project, error)
	GetProject(context.Context, uuid.UUID) (*Project, error)
	UpdateProject(context.Context, uuid.UUID, string, *string, string) (*Project, error)
	DeleteProject(context.Context, uuid.UUID) error
	GetMembership(context.Context, uuid.UUID, uuid.UUID) (*Membership, error)
	ListMembers(context.Context, uuid.UUID) ([]Membership, error)
	AddMember(context.Context, uuid.UUID, uuid.UUID, Role) (*Membership, error)
	UpdateMemberRole(context.Context, uuid.UUID, uuid.UUID, Role) (*Membership, error)
	RemoveMember(context.Context, uuid.UUID, uuid.UUID) error
}

type PostgresRepository struct{ pool *pgxpool.Pool }

func NewPostgresRepository(pool *pgxpool.Pool) *PostgresRepository {
	return &PostgresRepository{pool: pool}
}

func (r *PostgresRepository) CreateProject(ctx context.Context, p *Project) error {
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return fmt.Errorf("begin project creation: %w", err)
	}
	defer tx.Rollback(ctx)
	_, err = tx.Exec(ctx, `INSERT INTO projects(project_id,name,description,owner_id,status) VALUES($1,$2,$3,$4,'ACTIVE')`, p.ID, p.Name, p.Description, p.OwnerID)
	if err != nil {
		return fmt.Errorf("insert project: %w", err)
	}
	_, err = tx.Exec(ctx, `INSERT INTO project_memberships(membership_id,project_id,user_id,role) VALUES($1,$2,$3,'OWNER')`, uuid.New(), p.ID, p.OwnerID)
	if err != nil {
		return fmt.Errorf("insert project owner membership: %w", err)
	}
	// Provision matching 1:1 tenant record so Control Plane resources (upstreams, routes, api_keys)
	// referencing tenants(tenant_id) can be created for this project without FK violations.
	// Omit owner_id because fk_tenants_owner_tenant is a composite FK (tenant_id, owner_id) -> users(tenant_id, user_id)
	// and user-level accounts have users.tenant_id = NULL; ownership is tracked in projects & project_memberships.
	tenantSlug := fmt.Sprintf("proj-%s", p.ID.String()[:12])
	_, err = tx.Exec(ctx, `INSERT INTO tenants(tenant_id,name,slug,status) VALUES($1,$2,$3,'ACTIVE') ON CONFLICT (tenant_id) DO NOTHING`, p.ID, p.Name, tenantSlug)
	if err != nil {
		return fmt.Errorf("provision project tenant: %w", err)
	}
	if err = tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit project creation: %w", err)
	}
	return nil
}

func (r *PostgresRepository) ListProjects(ctx context.Context, user uuid.UUID, limit, offset int, search, status string) ([]Project, error) {
	rows, err := r.pool.Query(ctx, `SELECT p.project_id,p.name,p.description,p.owner_id,p.status,p.created_at,p.updated_at,p.deleted_at
		FROM projects p JOIN project_memberships m ON m.project_id=p.project_id
		WHERE m.user_id=$1 AND p.deleted_at IS NULL AND ($2='' OR p.status=$2) AND ($3='' OR p.name ILIKE '%' || $3 || '%')
		ORDER BY p.created_at DESC,p.project_id LIMIT $4 OFFSET $5`, user, status, search, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("list projects: %w", err)
	}
	defer rows.Close()
	items := make([]Project, 0)
	for rows.Next() {
		var p Project
		if err := rows.Scan(&p.ID, &p.Name, &p.Description, &p.OwnerID, &p.Status, &p.CreatedAt, &p.UpdatedAt, &p.DeletedAt); err != nil {
			return nil, err
		}
		items = append(items, p)
	}
	return items, rows.Err()
}

func (r *PostgresRepository) GetProject(ctx context.Context, id uuid.UUID) (*Project, error) {
	var p Project
	err := r.pool.QueryRow(ctx, `SELECT project_id,name,description,owner_id,status,created_at,updated_at,deleted_at FROM projects WHERE project_id=$1 AND deleted_at IS NULL`, id).Scan(&p.ID, &p.Name, &p.Description, &p.OwnerID, &p.Status, &p.CreatedAt, &p.UpdatedAt, &p.DeletedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func (r *PostgresRepository) UpdateProject(ctx context.Context, id uuid.UUID, name string, description *string, status string) (*Project, error) {
	p, err := r.GetProject(ctx, id)
	if err != nil {
		return nil, err
	}
	if name != "" {
		p.Name = name
	}
	if description != nil {
		p.Description = *description
	}
	if status != "" {
		p.Status = status
	}
	err = r.pool.QueryRow(ctx, `UPDATE projects SET name=$2,description=$3,status=$4,updated_at=NOW() WHERE project_id=$1 AND deleted_at IS NULL RETURNING project_id,name,description,owner_id,status,created_at,updated_at,deleted_at`, id, p.Name, p.Description, p.Status).Scan(&p.ID, &p.Name, &p.Description, &p.OwnerID, &p.Status, &p.CreatedAt, &p.UpdatedAt, &p.DeletedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return p, err
}

func (r *PostgresRepository) DeleteProject(ctx context.Context, id uuid.UUID) error {
	tag, err := r.pool.Exec(ctx, `UPDATE projects SET deleted_at=NOW(),updated_at=NOW() WHERE project_id=$1 AND deleted_at IS NULL`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *PostgresRepository) GetMembership(ctx context.Context, project, user uuid.UUID) (*Membership, error) {
	var m Membership
	err := r.pool.QueryRow(ctx, `SELECT membership_id,project_id,user_id,role,created_at,updated_at FROM project_memberships WHERE project_id=$1 AND user_id=$2`, project, user).Scan(&m.ID, &m.ProjectID, &m.UserID, &m.Role, &m.CreatedAt, &m.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &m, nil
}

func (r *PostgresRepository) ListMembers(ctx context.Context, project uuid.UUID) ([]Membership, error) {
	rows, err := r.pool.Query(ctx, `SELECT membership_id,project_id,user_id,role,created_at,updated_at FROM project_memberships WHERE project_id=$1 ORDER BY created_at`, project)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]Membership, 0)
	for rows.Next() {
		var m Membership
		if err := rows.Scan(&m.ID, &m.ProjectID, &m.UserID, &m.Role, &m.CreatedAt, &m.UpdatedAt); err != nil {
			return nil, err
		}
		items = append(items, m)
	}
	return items, rows.Err()
}

func (r *PostgresRepository) AddMember(ctx context.Context, project, user uuid.UUID, role Role) (*Membership, error) {
	var m Membership
	err := r.pool.QueryRow(ctx, `INSERT INTO project_memberships(membership_id,project_id,user_id,role) SELECT $1,$2,$3,$4 WHERE EXISTS(SELECT 1 FROM projects WHERE project_id=$2 AND deleted_at IS NULL) RETURNING membership_id,project_id,user_id,role,created_at,updated_at`, uuid.New(), project, user, role).Scan(&m.ID, &m.ProjectID, &m.UserID, &m.Role, &m.CreatedAt, &m.UpdatedAt)
	if isUnique(err) {
		return nil, ErrConflict
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &m, nil
}

func (r *PostgresRepository) UpdateMemberRole(ctx context.Context, project, user uuid.UUID, role Role) (*Membership, error) {
	var m Membership
	err := r.pool.QueryRow(ctx, `UPDATE project_memberships SET role=$3,updated_at=NOW() WHERE project_id=$1 AND user_id=$2 RETURNING membership_id,project_id,user_id,role,created_at,updated_at`, project, user, role).Scan(&m.ID, &m.ProjectID, &m.UserID, &m.Role, &m.CreatedAt, &m.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &m, nil
}

func (r *PostgresRepository) RemoveMember(ctx context.Context, project, user uuid.UUID) error {
	tag, err := r.pool.Exec(ctx, `DELETE FROM project_memberships WHERE project_id=$1 AND user_id=$2`, project, user)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func isUnique(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}
