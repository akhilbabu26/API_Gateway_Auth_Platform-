package service

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"control/internal/model"
	platformerrs "platform/errors"

	"github.com/google/uuid"
)

var (
	validUserStatuses = []string{"ACTIVE", "SUSPENDED"}
	validGlobalRoles  = []string{"user", "admin"}
)

// AdminRepository defines cross-tenant Platform Admin persistence queries.
type AdminRepository interface {
	Ping(ctx context.Context) error
	GetOverviewCounts(ctx context.Context) (*model.AdminOverview, error)
	ListUsers(ctx context.Context, search string, limit, offset int) ([]model.AdminUser, error)
	GetUserDetail(ctx context.Context, userID uuid.UUID) (*model.AdminUserDetail, error)
	UpdateUserStatus(ctx context.Context, userID uuid.UUID, status string) (*model.AdminUser, error)
	UpdateUserRoles(ctx context.Context, userID uuid.UUID, roles []string) (*model.AdminUser, error)
	ListTenants(ctx context.Context, search string, limit, offset int) ([]model.AdminTenant, error)
	GetTenantDetail(ctx context.Context, tenantID uuid.UUID) (*model.AdminTenantDetail, error)
	ListProjects(ctx context.Context, search string, limit, offset int) ([]model.AdminProject, error)
	GetProjectDetail(ctx context.Context, projectID uuid.UUID) (*model.AdminProjectDetail, error)
}

// RedisPinger checks Redis connectivity for system health diagnostics.
type RedisPinger interface {
	Ping(ctx context.Context) error
}

// AdminService coordinates Platform Super Admin operations and health aggregation.
type AdminService struct {
	repo          AdminRepository
	redisPinger   RedisPinger
	healthTargets []model.AdminHealthTarget
	httpClient    *http.Client
}

// NewAdminService constructs an AdminService.
func NewAdminService(repo AdminRepository, redisPinger RedisPinger, targets []model.AdminHealthTarget) *AdminService {
	return &AdminService{
		repo:          repo,
		redisPinger:   redisPinger,
		healthTargets: targets,
		httpClient:    &http.Client{Timeout: 2 * time.Second},
	}
}

func normalizePagination(search string, limit, offset int) (string, int, int) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	return strings.TrimSpace(search), limit, offset
}

func (s *AdminService) GetOverview(ctx context.Context) (*model.AdminOverview, error) {
	overview, err := s.repo.GetOverviewCounts(ctx)
	if err != nil {
		return nil, err
	}
	healthReport := s.GetSystemHealth(ctx)
	overview.OverallHealth = healthReport.OverallStatus
	for _, svc := range healthReport.Services {
		overview.HealthSummary.Total++
		switch svc.Status {
		case "Healthy":
			overview.HealthSummary.Healthy++
		case "Unhealthy":
			overview.HealthSummary.Unhealthy++
		default:
			overview.HealthSummary.Unknown++
		}
	}
	return overview, nil
}

func (s *AdminService) ListUsers(ctx context.Context, search string, limit, offset int) ([]model.AdminUser, error) {
	q, l, o := normalizePagination(search, limit, offset)
	return s.repo.ListUsers(ctx, q, l, o)
}

func (s *AdminService) GetUserDetail(ctx context.Context, userID uuid.UUID) (*model.AdminUserDetail, error) {
	return s.repo.GetUserDetail(ctx, userID)
}

func (s *AdminService) UpdateUserStatus(ctx context.Context, actorID, targetUserID uuid.UUID, status string) (*model.AdminUser, error) {
	cleanStatus := strings.ToUpper(strings.TrimSpace(status))
	if !slices.Contains(validUserStatuses, cleanStatus) {
		return nil, fmt.Errorf("%w: status must be ACTIVE or SUSPENDED", ErrValidation)
	}
	if actorID == targetUserID && cleanStatus == "SUSPENDED" {
		return nil, fmt.Errorf("%w: you cannot suspend your own super admin account", platformerrs.ErrConflict)
	}
	return s.repo.UpdateUserStatus(ctx, targetUserID, cleanStatus)
}

func (s *AdminService) UpdateUserRoles(ctx context.Context, actorID, targetUserID uuid.UUID, roles []string) (*model.AdminUser, error) {
	seen := make(map[string]struct{}, len(roles))
	cleanRoles := make([]string, 0, len(roles))
	hasAdmin := false

	for _, raw := range roles {
		r := strings.ToLower(strings.TrimSpace(raw))
		if r == "" {
			continue
		}
		if !slices.Contains(validGlobalRoles, r) {
			return nil, fmt.Errorf("%w: unsupported global role %q", ErrValidation, r)
		}
		if _, dup := seen[r]; dup {
			continue
		}
		seen[r] = struct{}{}
		cleanRoles = append(cleanRoles, r)
		if r == "admin" {
			hasAdmin = true
		}
	}

	if len(cleanRoles) == 0 {
		return nil, fmt.Errorf("%w: user must retain at least one role", ErrValidation)
	}
	if actorID == targetUserID && !hasAdmin {
		return nil, fmt.Errorf("%w: you cannot revoke your own admin role", platformerrs.ErrConflict)
	}

	return s.repo.UpdateUserRoles(ctx, targetUserID, cleanRoles)
}

func (s *AdminService) ListTenants(ctx context.Context, search string, limit, offset int) ([]model.AdminTenant, error) {
	q, l, o := normalizePagination(search, limit, offset)
	return s.repo.ListTenants(ctx, q, l, o)
}

func (s *AdminService) GetTenantDetail(ctx context.Context, tenantID uuid.UUID) (*model.AdminTenantDetail, error) {
	return s.repo.GetTenantDetail(ctx, tenantID)
}

func (s *AdminService) ListProjects(ctx context.Context, search string, limit, offset int) ([]model.AdminProject, error) {
	q, l, o := normalizePagination(search, limit, offset)
	return s.repo.ListProjects(ctx, q, l, o)
}

func (s *AdminService) GetProjectDetail(ctx context.Context, projectID uuid.UUID) (*model.AdminProjectDetail, error) {
	return s.repo.GetProjectDetail(ctx, projectID)
}

func (s *AdminService) GetSystemHealth(ctx context.Context) model.SystemHealthReport {
	now := time.Now().UTC()

	total := len(s.healthTargets) + 3 // Control Service + PostgreSQL + Redis
	results := make([]model.ServiceHealthItem, total)
	var wg sync.WaitGroup

	for i, target := range s.healthTargets {
		wg.Add(1)
		go func(idx int, t model.AdminHealthTarget) {
			defer wg.Done()
			results[idx] = s.probeHTTPHealth(ctx, t)
		}(i, target)
	}

	baseIdx := len(s.healthTargets)

	// Control Service (in-process)
	wg.Add(1)
	go func() {
		defer wg.Done()
		start := time.Now()
		pCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		err := s.repo.Ping(pCtx)
		lat := time.Since(start).Milliseconds()
		if err != nil {
			results[baseIdx] = model.ServiceHealthItem{
				ID:        "control-service",
				Name:      "Control Service",
				Status:    "Unhealthy",
				LatencyMS: lat,
				Detail:    "database dependency check failed",
				CheckedAt: time.Now().UTC(),
			}
			return
		}
		results[baseIdx] = model.ServiceHealthItem{
			ID:        "control-service",
			Name:      "Control Service",
			Status:    "Healthy",
			LatencyMS: lat,
			Detail:    "responding",
			CheckedAt: time.Now().UTC(),
		}
	}()

	// PostgreSQL
	wg.Add(1)
	go func() {
		defer wg.Done()
		start := time.Now()
		pCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		err := s.repo.Ping(pCtx)
		lat := time.Since(start).Milliseconds()
		if err != nil {
			results[baseIdx+1] = model.ServiceHealthItem{
				ID:        "postgresql",
				Name:      "PostgreSQL",
				Status:    "Unhealthy",
				LatencyMS: lat,
				Detail:    "ping failed",
				CheckedAt: time.Now().UTC(),
			}
			return
		}
		results[baseIdx+1] = model.ServiceHealthItem{
			ID:        "postgresql",
			Name:      "PostgreSQL",
			Status:    "Healthy",
			LatencyMS: lat,
			Detail:    "connection pool ready",
			CheckedAt: time.Now().UTC(),
		}
	}()

	// Redis
	wg.Add(1)
	go func() {
		defer wg.Done()
		if s.redisPinger == nil {
			results[baseIdx+2] = model.ServiceHealthItem{
				ID:        "redis",
				Name:      "Redis",
				Status:    "Unknown",
				Detail:    "redis client not configured",
				CheckedAt: time.Now().UTC(),
			}
			return
		}
		start := time.Now()
		pCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		err := s.redisPinger.Ping(pCtx)
		lat := time.Since(start).Milliseconds()
		if err != nil {
			results[baseIdx+2] = model.ServiceHealthItem{
				ID:        "redis",
				Name:      "Redis",
				Status:    "Unhealthy",
				LatencyMS: lat,
				Detail:    "ping failed",
				CheckedAt: time.Now().UTC(),
			}
			return
		}
		results[baseIdx+2] = model.ServiceHealthItem{
			ID:        "redis",
			Name:      "Redis",
			Status:    "Healthy",
			LatencyMS: lat,
			Detail:    "pong",
			CheckedAt: time.Now().UTC(),
		}
	}()

	wg.Wait()

	overall := "Healthy"
	hasUnknown := false
	for _, item := range results {
		if item.Status == "Unhealthy" {
			overall = "Unhealthy"
			break
		}
		if item.Status == "Unknown" {
			hasUnknown = true
		}
	}
	if overall == "Healthy" && hasUnknown {
		overall = "Unknown"
	}

	return model.SystemHealthReport{
		OverallStatus: overall,
		CheckedAt:     now,
		Services:      results,
	}
}

func (s *AdminService) probeHTTPHealth(ctx context.Context, target model.AdminHealthTarget) model.ServiceHealthItem {
	baseURL := strings.TrimRight(strings.TrimSpace(target.URL), "/")
	if baseURL == "" {
		return model.ServiceHealthItem{
			ID:        target.ID,
			Name:      target.Name,
			Status:    "Unknown",
			Detail:    "service URL not configured",
			CheckedAt: time.Now().UTC(),
		}
	}

	start := time.Now()
	paths := []string{"/readyz", "/healthz"}
	var lastStatus int
	var lastErr error

	for _, path := range paths {
		reqCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, baseURL+path, nil)
		if err != nil {
			cancel()
			lastErr = err
			break
		}
		resp, err := s.httpClient.Do(req)
		cancel()
		if err != nil {
			lastErr = err
			break
		}
		_ = resp.Body.Close()
		lastStatus = resp.StatusCode
		if resp.StatusCode == http.StatusOK {
			return model.ServiceHealthItem{
				ID:        target.ID,
				Name:      target.Name,
				Status:    "Healthy",
				LatencyMS: time.Since(start).Milliseconds(),
				Detail:    fmt.Sprintf("HTTP 200 on %s", path),
				CheckedAt: time.Now().UTC(),
			}
		}
		// Only fall back from /readyz to /healthz if /readyz does not exist on the service.
		if resp.StatusCode != http.StatusNotFound {
			break
		}
	}

	detail := "unreachable"
	if lastStatus > 0 {
		detail = fmt.Sprintf("HTTP %d", lastStatus)
	} else if lastErr != nil {
		detail = "connection failed"
	}
	return model.ServiceHealthItem{
		ID:        target.ID,
		Name:      target.Name,
		Status:    "Unhealthy",
		LatencyMS: time.Since(start).Milliseconds(),
		Detail:    detail,
		CheckedAt: time.Now().UTC(),
	}
}
