package internal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"platform/jwt"
)

var (
	ErrTenantAlreadyExists = errors.New("tenant already exists")
	ErrInvalidTenant       = errors.New("invalid tenant details")
	ErrTenantForbidden     = errors.New("tenant administrator access required")
	ErrTenantSuspended     = errors.New("tenant is suspended")
)

var tenantSlugPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

type Tenant struct {
	ID        uuid.UUID `json:"tenant_id"`
	Name      string    `json:"name"`
	Slug      string    `json:"slug"`
	OwnerID   uuid.UUID `json:"owner_id"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type TenantRepository struct{ pool *pgxpool.Pool }

func NewTenantRepository(pool *pgxpool.Pool) *TenantRepository { return &TenantRepository{pool: pool} }

// Register atomically creates the tenant, owner, and tenant-admin role assignment.
func (r *TenantRepository) Register(ctx context.Context, name, slug, email, passwordHash string) (*Tenant, *User, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("begin tenant registration: %w", err)
	}
	defer tx.Rollback(ctx)

	tenant := &Tenant{}
	err = tx.QueryRow(ctx, `INSERT INTO tenants(name, slug, status) VALUES($1,$2,'ACTIVE') RETURNING tenant_id,name,slug,status,created_at,updated_at`, name, slug).Scan(&tenant.ID, &tenant.Name, &tenant.Slug, &tenant.Status, &tenant.CreatedAt, &tenant.UpdatedAt)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return nil, nil, ErrTenantAlreadyExists
		}
		return nil, nil, fmt.Errorf("create tenant: %w", err)
	}
	user := &User{}
	err = tx.QueryRow(ctx, `INSERT INTO users(tenant_id,email,password_hash,status,token_version,created_at,updated_at) VALUES($1,$2,$3,'ACTIVE',1,NOW(),NOW()) RETURNING user_id,tenant_id,email,status,token_version,created_at,updated_at`, tenant.ID, email, passwordHash).Scan(&user.ID, &user.TenantID, &user.Email, &user.Status, &user.TokenVersion, &user.CreatedAt, &user.UpdatedAt)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return nil, nil, ErrTenantAlreadyExists
		}
		return nil, nil, fmt.Errorf("create tenant owner: %w", err)
	}
	var roleID uuid.UUID
	err = tx.QueryRow(ctx, `INSERT INTO roles(tenant_id,name) VALUES($1,'admin') RETURNING role_id`, tenant.ID).Scan(&roleID)
	if err != nil {
		return nil, nil, fmt.Errorf("create tenant admin role: %w", err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO user_roles(tenant_id,user_id,role_id) VALUES($1,$2,$3)`, tenant.ID, user.ID, roleID); err != nil {
		return nil, nil, fmt.Errorf("assign tenant admin role: %w", err)
	}
	if _, err = tx.Exec(ctx, `UPDATE tenants SET owner_id=$2 WHERE tenant_id=$1`, tenant.ID, user.ID); err != nil {
		return nil, nil, fmt.Errorf("set tenant owner: %w", err)
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, nil, fmt.Errorf("commit tenant registration: %w", err)
	}
	tenant, err = r.Get(ctx, tenant.ID)
	if err != nil {
		return nil, nil, fmt.Errorf("load registered tenant: %w", err)
	}
	return tenant, user, nil
}

func (r *TenantRepository) Get(ctx context.Context, id uuid.UUID) (*Tenant, error) {
	tenant := &Tenant{}
	err := r.pool.QueryRow(ctx, `SELECT tenant_id,name,slug,owner_id,status,created_at,updated_at FROM tenants WHERE tenant_id=$1`, id).Scan(&tenant.ID, &tenant.Name, &tenant.Slug, &tenant.OwnerID, &tenant.Status, &tenant.CreatedAt, &tenant.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrTenantNotFound
	}
	if err != nil {
		return nil, err
	}
	return tenant, nil
}
func (r *TenantRepository) Update(ctx context.Context, id uuid.UUID, name string) error {
	tag, err := r.pool.Exec(ctx, `UPDATE tenants SET name=$2,updated_at=NOW() WHERE tenant_id=$1`, id, name)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrTenantNotFound
	}
	return nil
}
func (r *TenantRepository) SetStatus(ctx context.Context, id uuid.UUID, status string) error {
	tag, err := r.pool.Exec(ctx, `UPDATE tenants SET status=$2,updated_at=NOW() WHERE tenant_id=$1`, id, status)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrTenantNotFound
	}
	return nil
}
func (r *TenantRepository) Active(ctx context.Context, id uuid.UUID) (bool, error) {
	var active bool
	err := r.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM tenants WHERE tenant_id=$1 AND status='ACTIVE')`, id).Scan(&active)
	return active, err
}

type tenantContextKey struct{}

func TenantIDFromContext(ctx context.Context) (uuid.UUID, bool) {
	id, ok := ctx.Value(tenantContextKey{}).(uuid.UUID)
	return id, ok
}
func TenantIdentity(manager interface {
	ValidateAccessToken(string) (*jwt.Claims, error)
}, repo *TenantRepository) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			parts := strings.Fields(r.Header.Get("Authorization"))
			if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
				writeError(w, http.StatusUnauthorized, "bearer token required")
				return
			}
			claims, err := manager.ValidateAccessToken(parts[1])
			if err != nil || claims.TenantID == uuid.Nil || claims.UserID == uuid.Nil {
				writeError(w, http.StatusUnauthorized, "invalid access token")
				return
			}
			active, err := repo.Active(r.Context(), claims.TenantID)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "failed to validate tenant")
				return
			}
			// Preserve a narrow recovery path for an already-issued tenant admin token.
			// No profile or resource access is granted while suspended.
			statusRecovery := r.Method == http.MethodPatch && strings.HasSuffix(strings.TrimRight(r.URL.Path, "/"), "/status")
			if !active && !statusRecovery {
				writeError(w, http.StatusForbidden, "tenant is inactive")
				return
			}
			ctx := context.WithValue(r.Context(), tenantContextKey{}, claims.TenantID)
			ctx = context.WithValue(ctx, claimsContextKey{}, claims)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

type claimsContextKey struct{}

func ClaimsFromContext(ctx context.Context) (*jwt.Claims, bool) {
	claims, ok := ctx.Value(claimsContextKey{}).(*jwt.Claims)
	return claims, ok
}

type TenantHandler struct {
	repo   *TenantRepository
	hasher interface{ HashPassword(string) (string, error) }
}

func NewTenantHandler(repo *TenantRepository, hasher interface{ HashPassword(string) (string, error) }) *TenantHandler {
	return &TenantHandler{repo: repo, hasher: hasher}
}

type tenantRegisterRequest struct {
	Name          string `json:"name"`
	Slug          string `json:"slug"`
	OwnerEmail    string `json:"owner_email"`
	OwnerPassword string `json:"owner_password"`
}

func (h *TenantHandler) Register(w http.ResponseWriter, r *http.Request) {
	var req tenantRegisterRequest
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req) != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Slug = strings.ToLower(strings.TrimSpace(req.Slug))
	req.OwnerEmail = strings.ToLower(strings.TrimSpace(req.OwnerEmail))
	if len(req.Name) < 2 || len(req.Name) > 100 || !tenantSlugPattern.MatchString(req.Slug) || !emailRegex.MatchString(req.OwnerEmail) || len(req.OwnerPassword) < 8 {
		writeError(w, http.StatusBadRequest, "name, slug, valid owner_email, and owner_password of at least 8 characters are required")
		return
	}
	hash, err := h.hasher.HashPassword(req.OwnerPassword)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to secure owner credentials")
		return
	}
	tenant, user, err := h.repo.Register(r.Context(), req.Name, req.Slug, req.OwnerEmail, hash)
	if errors.Is(err, ErrTenantAlreadyExists) {
		writeError(w, http.StatusConflict, "tenant identifier or owner email is already in use")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "tenant registration failed")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"tenant": tenant, "owner": map[string]any{"user_id": user.ID, "email": user.Email, "status": user.Status}})
}
func (h *TenantHandler) Me(w http.ResponseWriter, r *http.Request) {
	id, _ := TenantIDFromContext(r.Context())
	h.get(w, r, id)
}
func (h *TenantHandler) Get(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid tenant id")
		return
	}
	current, _ := TenantIDFromContext(r.Context())
	if current != id {
		writeError(w, http.StatusNotFound, "tenant not found")
		return
	}
	h.get(w, r, id)
}
func (h *TenantHandler) get(w http.ResponseWriter, r *http.Request, id uuid.UUID) {
	tenant, err := h.repo.Get(r.Context(), id)
	if errors.Is(err, ErrTenantNotFound) {
		writeError(w, http.StatusNotFound, "tenant not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to retrieve tenant")
		return
	}
	writeJSON(w, http.StatusOK, tenant)
}
func (h *TenantHandler) Update(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	if !isTenantAdmin(claims) {
		writeError(w, http.StatusForbidden, "tenant administrator access required")
		return
	}
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	current, _ := TenantIDFromContext(r.Context())
	if err != nil || id != current {
		writeError(w, http.StatusNotFound, "tenant not found")
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req) != nil || len(strings.TrimSpace(req.Name)) < 2 || len(strings.TrimSpace(req.Name)) > 100 {
		writeError(w, http.StatusBadRequest, "valid tenant name is required")
		return
	}
	if err := h.repo.Update(r.Context(), id, strings.TrimSpace(req.Name)); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update tenant")
		return
	}
	h.get(w, r, id)
}
func (h *TenantHandler) Status(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	if !isTenantAdmin(claims) {
		writeError(w, http.StatusForbidden, "tenant administrator access required")
		return
	}
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	current, _ := TenantIDFromContext(r.Context())
	if err != nil || id != current {
		writeError(w, http.StatusNotFound, "tenant not found")
		return
	}
	var req struct {
		Status string `json:"status"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req) != nil || (req.Status != "ACTIVE" && req.Status != "SUSPENDED") {
		writeError(w, http.StatusBadRequest, "status must be ACTIVE or SUSPENDED")
		return
	}
	if err := h.repo.SetStatus(r.Context(), id, req.Status); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update tenant status")
		return
	}
	h.get(w, r, id)
}
func isTenantAdmin(claims *jwt.Claims) bool {
	if claims == nil {
		return false
	}
	for _, role := range claims.Roles {
		if role == "admin" {
			return true
		}
	}
	return false
}
