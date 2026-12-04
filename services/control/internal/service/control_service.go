package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"

	platformerrs "platform/errors"
	"control/internal/model"

	"github.com/google/uuid"
)

// ErrValidation indicates domain validation failure (HTTP 422).
var ErrValidation = errors.New("validation failed")

// ControlRepository defines tenant-scoped persistence operations for the Control API.
type ControlRepository interface {
	CreateUpstream(ctx context.Context, tenantID, actorID uuid.UUID, u model.Upstream) (*model.Upstream, error)
	ListUpstreams(ctx context.Context, tenantID uuid.UUID) ([]model.Upstream, error)
	UpdateUpstream(ctx context.Context, tenantID, actorID, upstreamID uuid.UUID, u model.Upstream) (*model.Upstream, error)
	DeleteUpstream(ctx context.Context, tenantID, actorID, upstreamID uuid.UUID) error

	AddTarget(ctx context.Context, tenantID, actorID, upstreamID uuid.UUID, targetURL string, weight int, active bool) (*model.UpstreamTarget, error)
	ListTargets(ctx context.Context, tenantID, upstreamID uuid.UUID) ([]model.UpstreamTarget, error)
	UpdateTarget(ctx context.Context, tenantID, actorID, upstreamID, targetID uuid.UUID, weight int, active bool) (*model.UpstreamTarget, error)
	DeleteTarget(ctx context.Context, tenantID, actorID, upstreamID, targetID uuid.UUID) error

	CreateRoute(ctx context.Context, tenantID, actorID uuid.UUID, rt model.Route) (*model.Route, error)
	ListRoutes(ctx context.Context, tenantID uuid.UUID) ([]model.Route, error)
	UpdateRoute(ctx context.Context, tenantID, actorID, routeID uuid.UUID, rt model.Route) (*model.Route, error)
	SetRouteRisk(ctx context.Context, tenantID, actorID, routeID uuid.UUID, enabled bool, failMode string) (*model.Route, error)
	SetRouteStatus(ctx context.Context, tenantID, actorID, routeID uuid.UUID, active bool) (*model.Route, error)
	DeleteRoute(ctx context.Context, tenantID, actorID, routeID uuid.UUID) error

	UpsertRouteRateLimit(ctx context.Context, tenantID, actorID, routeID uuid.UUID, rl model.RouteRateLimit) (*model.RouteRateLimit, error)
	ListRouteVersions(ctx context.Context, tenantID, routeID uuid.UUID) ([]model.RouteVersion, error)
	RollbackRoute(ctx context.Context, tenantID, actorID, routeID uuid.UUID, targetVersion int) (*model.Route, error)

	CreateDomain(ctx context.Context, tenantID, actorID uuid.UUID, hostname, token string) (*model.RouteDomain, error)
	GetDomain(ctx context.Context, tenantID, domainID uuid.UUID) (*model.RouteDomain, error)
	MarkDomainVerified(ctx context.Context, tenantID, actorID, domainID uuid.UUID) (*model.RouteDomain, error)
	ListDomains(ctx context.Context, tenantID uuid.UUID) ([]model.RouteDomain, error)

	CreateAPIKey(ctx context.Context, tenantID, actorID uuid.UUID, name, prefix, keyHash string) (*model.APIKey, error)
	ListAPIKeys(ctx context.Context, tenantID uuid.UUID) ([]model.APIKey, error)
	RevokeAPIKey(ctx context.Context, tenantID, actorID, keyID uuid.UUID) error

	ListAuditLogs(ctx context.Context, tenantID uuid.UUID, limit, offset int) ([]model.RouteAuditLog, error)
}

// ConfigInvalidator notifies Gateway caches when a tenant's config changes (wired in Phase 3).
type ConfigInvalidator interface {
	NotifyTenantConfigChanged(ctx context.Context, tenantID uuid.UUID)
}

// ControlService implements validation, ambiguity checks, and orchestration for Control API.
type ControlService struct {
	repo        ControlRepository
	invalidator ConfigInvalidator
	lookupTXT   func(name string) ([]string, error)
}

// NewControlService creates a ControlService.
func NewControlService(repo ControlRepository, invalidator ConfigInvalidator) *ControlService {
	return &ControlService{
		repo:        repo,
		invalidator: invalidator,
		lookupTXT:   net.LookupTXT,
	}
}

var (
	validLBStrategies = []string{"round_robin", "weighted_round_robin", "least_conn"}
	validHTTPMethods  = []string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "*"}
	validAuthModes    = []string{"public", "jwt", "api_key"}
	validFailModes    = []string{"open", "closed"}
	validKeyStrats    = []string{"ip", "user", "api_key"}
)

func (s *ControlService) CreateUpstream(ctx context.Context, tenantID, actorID uuid.UUID, u model.Upstream) (*model.Upstream, error) {
	if err := normalizeAndValidateUpstream(&u); err != nil {
		return nil, err
	}
	res, err := s.repo.CreateUpstream(ctx, tenantID, actorID, u)
	if err == nil {
		s.notify(ctx, tenantID)
	}
	return res, err
}

func (s *ControlService) ListUpstreams(ctx context.Context, tenantID uuid.UUID) ([]model.Upstream, error) {
	return s.repo.ListUpstreams(ctx, tenantID)
}

func (s *ControlService) UpdateUpstream(ctx context.Context, tenantID, actorID, upstreamID uuid.UUID, u model.Upstream) (*model.Upstream, error) {
	if err := normalizeAndValidateUpstream(&u); err != nil {
		return nil, err
	}
	res, err := s.repo.UpdateUpstream(ctx, tenantID, actorID, upstreamID, u)
	if err == nil {
		s.notify(ctx, tenantID)
	}
	return res, err
}

func (s *ControlService) DeleteUpstream(ctx context.Context, tenantID, actorID, upstreamID uuid.UUID) error {
	err := s.repo.DeleteUpstream(ctx, tenantID, actorID, upstreamID)
	if err == nil {
		s.notify(ctx, tenantID)
	}
	return err
}

func (s *ControlService) AddTarget(ctx context.Context, tenantID, actorID, upstreamID uuid.UUID, targetURL string, weight int, active bool) (*model.UpstreamTarget, error) {
	cleanURL := strings.TrimSpace(targetURL)
	parsed, err := url.Parse(cleanURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, fmt.Errorf("%w: target_url must be a valid http or https URL", ErrValidation)
	}
	if weight <= 0 {
		weight = 100
	}
	if weight > 1000 {
		return nil, fmt.Errorf("%w: weight must be between 1 and 1000", ErrValidation)
	}
	res, err := s.repo.AddTarget(ctx, tenantID, actorID, upstreamID, cleanURL, weight, active)
	if err == nil {
		s.notify(ctx, tenantID)
	}
	return res, err
}

func (s *ControlService) ListTargets(ctx context.Context, tenantID, upstreamID uuid.UUID) ([]model.UpstreamTarget, error) {
	return s.repo.ListTargets(ctx, tenantID, upstreamID)
}

func (s *ControlService) UpdateTarget(ctx context.Context, tenantID, actorID, upstreamID, targetID uuid.UUID, weight int, active bool) (*model.UpstreamTarget, error) {
	if weight < 1 || weight > 1000 {
		return nil, fmt.Errorf("%w: weight must be between 1 and 1000", ErrValidation)
	}
	res, err := s.repo.UpdateTarget(ctx, tenantID, actorID, upstreamID, targetID, weight, active)
	if err == nil {
		s.notify(ctx, tenantID)
	}
	return res, err
}

func (s *ControlService) DeleteTarget(ctx context.Context, tenantID, actorID, upstreamID, targetID uuid.UUID) error {
	err := s.repo.DeleteTarget(ctx, tenantID, actorID, upstreamID, targetID)
	if err == nil {
		s.notify(ctx, tenantID)
	}
	return err
}

func (s *ControlService) CreateRoute(ctx context.Context, tenantID, actorID uuid.UUID, rt model.Route) (*model.Route, error) {
	if err := normalizeAndValidateRoute(&rt); err != nil {
		return nil, err
	}
	if err := s.checkRouteAmbiguity(ctx, tenantID, uuid.Nil, rt); err != nil {
		return nil, err
	}
	res, err := s.repo.CreateRoute(ctx, tenantID, actorID, rt)
	if err == nil {
		s.notify(ctx, tenantID)
	}
	return res, err
}

func (s *ControlService) ListRoutes(ctx context.Context, tenantID uuid.UUID) ([]model.Route, error) {
	return s.repo.ListRoutes(ctx, tenantID)
}

func (s *ControlService) UpdateRoute(ctx context.Context, tenantID, actorID, routeID uuid.UUID, rt model.Route) (*model.Route, error) {
	if err := normalizeAndValidateRoute(&rt); err != nil {
		return nil, err
	}
	if err := s.checkRouteAmbiguity(ctx, tenantID, routeID, rt); err != nil {
		return nil, err
	}
	res, err := s.repo.UpdateRoute(ctx, tenantID, actorID, routeID, rt)
	if err == nil {
		s.notify(ctx, tenantID)
	}
	return res, err
}

func (s *ControlService) SetRouteRisk(ctx context.Context, tenantID, actorID, routeID uuid.UUID, enabled bool, failMode string) (*model.Route, error) {
	fm := strings.ToLower(strings.TrimSpace(failMode))
	if fm == "" {
		fm = "open"
	}
	if !slices.Contains(validFailModes, fm) {
		return nil, fmt.Errorf("%w: risk_fail_mode must be 'open' or 'closed'", ErrValidation)
	}
	res, err := s.repo.SetRouteRisk(ctx, tenantID, actorID, routeID, enabled, fm)
	if err == nil {
		s.notify(ctx, tenantID)
	}
	return res, err
}

func (s *ControlService) SetRouteStatus(ctx context.Context, tenantID, actorID, routeID uuid.UUID, active bool) (*model.Route, error) {
	res, err := s.repo.SetRouteStatus(ctx, tenantID, actorID, routeID, active)
	if err == nil {
		s.notify(ctx, tenantID)
	}
	return res, err
}

func (s *ControlService) DeleteRoute(ctx context.Context, tenantID, actorID, routeID uuid.UUID) error {
	err := s.repo.DeleteRoute(ctx, tenantID, actorID, routeID)
	if err == nil {
		s.notify(ctx, tenantID)
	}
	return err
}

func (s *ControlService) UpsertRouteRateLimit(ctx context.Context, tenantID, actorID, routeID uuid.UUID, rl model.RouteRateLimit) (*model.RouteRateLimit, error) {
	if rl.RequestsPerWindow < 1 {
		return nil, fmt.Errorf("%w: requests_per_window must be >= 1", ErrValidation)
	}
	if rl.WindowSeconds < 1 {
		return nil, fmt.Errorf("%w: window_seconds must be >= 1", ErrValidation)
	}
	rl.KeyStrategy = strings.ToLower(strings.TrimSpace(rl.KeyStrategy))
	if rl.KeyStrategy == "" {
		rl.KeyStrategy = "ip"
	}
	if !slices.Contains(validKeyStrats, rl.KeyStrategy) {
		return nil, fmt.Errorf("%w: key_strategy must be 'ip', 'user', or 'api_key'", ErrValidation)
	}
	rl.FailureMode = strings.ToLower(strings.TrimSpace(rl.FailureMode))
	if rl.FailureMode == "" {
		rl.FailureMode = "closed"
	}
	if !slices.Contains(validFailModes, rl.FailureMode) {
		return nil, fmt.Errorf("%w: failure_mode must be 'open' or 'closed'", ErrValidation)
	}

	res, err := s.repo.UpsertRouteRateLimit(ctx, tenantID, actorID, routeID, rl)
	if err == nil {
		s.notify(ctx, tenantID)
	}
	return res, err
}

func (s *ControlService) ListRouteVersions(ctx context.Context, tenantID, routeID uuid.UUID) ([]model.RouteVersion, error) {
	return s.repo.ListRouteVersions(ctx, tenantID, routeID)
}

func (s *ControlService) RollbackRoute(ctx context.Context, tenantID, actorID, routeID uuid.UUID, version int) (*model.Route, error) {
	if version < 1 {
		return nil, fmt.Errorf("%w: version must be >= 1", ErrValidation)
	}
	res, err := s.repo.RollbackRoute(ctx, tenantID, actorID, routeID, version)
	if err == nil {
		s.notify(ctx, tenantID)
	}
	return res, err
}

func (s *ControlService) CreateDomain(ctx context.Context, tenantID, actorID uuid.UUID, hostname string) (*model.RouteDomain, error) {
	host := strings.ToLower(strings.TrimSpace(hostname))
	if host == "" || strings.ContainsAny(host, " /:") || len(host) > 255 {
		return nil, fmt.Errorf("%w: invalid hostname", ErrValidation)
	}
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	token := "apigw-verify-" + hex.EncodeToString(buf)
	return s.repo.CreateDomain(ctx, tenantID, actorID, host, token)
}

func (s *ControlService) VerifyDomain(ctx context.Context, tenantID, actorID, domainID uuid.UUID) (*model.RouteDomain, error) {
	dom, err := s.repo.GetDomain(ctx, tenantID, domainID)
	if err != nil {
		return nil, err
	}
	records, err := s.lookupTXT("_apigateway-verify." + dom.Hostname)
	if err != nil {
		return nil, fmt.Errorf("%w: DNS TXT lookup failed for _apigateway-verify.%s", ErrValidation, dom.Hostname)
	}
	matched := false
	for _, rec := range records {
		if strings.TrimSpace(rec) == dom.VerificationToken {
			matched = true
			break
		}
	}
	if !matched {
		return nil, fmt.Errorf("%w: verification token not found in DNS TXT records", ErrValidation)
	}
	res, err := s.repo.MarkDomainVerified(ctx, tenantID, actorID, domainID)
	if err == nil {
		s.notify(ctx, tenantID)
	}
	return res, err
}

func (s *ControlService) ListDomains(ctx context.Context, tenantID uuid.UUID) ([]model.RouteDomain, error) {
	return s.repo.ListDomains(ctx, tenantID)
}

func (s *ControlService) CreateAPIKey(ctx context.Context, tenantID, actorID uuid.UUID, name string) (*model.APIKey, error) {
	cleanName := strings.TrimSpace(name)
	if len(cleanName) < 2 || len(cleanName) > 100 {
		return nil, fmt.Errorf("%w: api key name must be 2-100 characters", ErrValidation)
	}
	rawBytes := make([]byte, 32)
	if _, err := rand.Read(rawBytes); err != nil {
		return nil, err
	}
	plaintext := "gw_live_" + base64.RawURLEncoding.EncodeToString(rawBytes)
	prefix := plaintext[:15]
	sum := sha256.Sum256([]byte(plaintext))
	keyHash := hex.EncodeToString(sum[:])

	created, err := s.repo.CreateAPIKey(ctx, tenantID, actorID, cleanName, prefix, keyHash)
	if err != nil {
		return nil, err
	}
	created.PlaintextKey = plaintext
	s.notify(ctx, tenantID)
	return created, nil
}

func (s *ControlService) ListAPIKeys(ctx context.Context, tenantID uuid.UUID) ([]model.APIKey, error) {
	return s.repo.ListAPIKeys(ctx, tenantID)
}

func (s *ControlService) RevokeAPIKey(ctx context.Context, tenantID, actorID, keyID uuid.UUID) error {
	err := s.repo.RevokeAPIKey(ctx, tenantID, actorID, keyID)
	if err == nil {
		s.notify(ctx, tenantID)
	}
	return err
}

func (s *ControlService) ListAuditLogs(ctx context.Context, tenantID uuid.UUID, limit, offset int) ([]model.RouteAuditLog, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	return s.repo.ListAuditLogs(ctx, tenantID, limit, offset)
}

func (s *ControlService) notify(ctx context.Context, tenantID uuid.UUID) {
	if s.invalidator != nil {
		s.invalidator.NotifyTenantConfigChanged(ctx, tenantID)
	}
}

func (s *ControlService) checkRouteAmbiguity(ctx context.Context, tenantID, excludeID uuid.UUID, candidate model.Route) error {
	existing, err := s.repo.ListRoutes(ctx, tenantID)
	if err != nil {
		return err
	}
	candCanon := canonicalizePathPattern(candidate.PathPattern)
	for _, r := range existing {
		if r.RouteID == excludeID {
			continue
		}
		if r.Host == candidate.Host && r.HTTPMethod == candidate.HTTPMethod && canonicalizePathPattern(r.PathPattern) == candCanon {
			return fmt.Errorf("%w: ambiguous route pattern %q conflicts with existing %q", platformerrs.ErrConflict, candidate.PathPattern, r.PathPattern)
		}
	}
	return nil
}

func normalizeAndValidateUpstream(u *model.Upstream) error {
	u.Name = strings.TrimSpace(u.Name)
	if len(u.Name) < 2 || len(u.Name) > 100 {
		return fmt.Errorf("%w: upstream name must be 2-100 characters", ErrValidation)
	}
	u.LBStrategy = strings.ToLower(strings.TrimSpace(u.LBStrategy))
	if u.LBStrategy == "" {
		u.LBStrategy = "round_robin"
	}
	if !slices.Contains(validLBStrategies, u.LBStrategy) {
		return fmt.Errorf("%w: invalid lb_strategy %q", ErrValidation, u.LBStrategy)
	}
	if u.TimeoutMS == 0 {
		u.TimeoutMS = 5000
	}
	if u.TimeoutMS < 50 || u.TimeoutMS > 60000 {
		return fmt.Errorf("%w: timeout_ms must be between 50 and 60000", ErrValidation)
	}
	if u.MaxRetries < 0 || u.MaxRetries > 2 {
		return fmt.Errorf("%w: max_retries must be between 0 and 2", ErrValidation)
	}
	if u.CBFailureThreshold == 0 {
		u.CBFailureThreshold = 5
	}
	if u.CBFailureThreshold < 1 {
		return fmt.Errorf("%w: cb_failure_threshold must be >= 1", ErrValidation)
	}
	if u.CBCooldownMS == 0 {
		u.CBCooldownMS = 30000
	}
	if u.CBCooldownMS < 1000 {
		return fmt.Errorf("%w: cb_cooldown_ms must be >= 1000", ErrValidation)
	}
	if u.CBHalfOpenMaxCalls == 0 {
		u.CBHalfOpenMaxCalls = 2
	}
	if u.CBHalfOpenMaxCalls < 1 {
		return fmt.Errorf("%w: cb_half_open_max_calls must be >= 1", ErrValidation)
	}
	// Never trust developer input to mark an upstream as internal trusted.
	u.IsInternalTrusted = false
	u.HealthCheckPath = strings.TrimSpace(u.HealthCheckPath)
	return nil
}

func normalizeAndValidateRoute(rt *model.Route) error {
	rt.Name = strings.TrimSpace(rt.Name)
	if len(rt.Name) < 2 || len(rt.Name) > 100 {
		return fmt.Errorf("%w: route name must be 2-100 characters", ErrValidation)
	}
	if rt.UpstreamID == uuid.Nil {
		return fmt.Errorf("%w: upstream_id is required", ErrValidation)
	}
	rt.Host = strings.ToLower(strings.TrimSpace(rt.Host))
	if rt.Host == "" {
		rt.Host = "*"
	}
	rt.HTTPMethod = strings.ToUpper(strings.TrimSpace(rt.HTTPMethod))
	if !slices.Contains(validHTTPMethods, rt.HTTPMethod) {
		return fmt.Errorf("%w: invalid http_method %q", ErrValidation, rt.HTTPMethod)
	}
	rt.PathPattern = normalizePathPattern(rt.PathPattern)
	if rt.PathPattern == "" || !strings.HasPrefix(rt.PathPattern, "/") {
		return fmt.Errorf("%w: path_pattern must start with '/'", ErrValidation)
	}
	if isPlatformReservedPath(rt.PathPattern) {
		return fmt.Errorf("%w: path_pattern %q is reserved for platform endpoints", platformerrs.ErrForbidden, rt.PathPattern)
	}
	rt.AuthMode = strings.ToLower(strings.TrimSpace(rt.AuthMode))
	if rt.AuthMode == "" {
		rt.AuthMode = "jwt"
	}
	if !slices.Contains(validAuthModes, rt.AuthMode) {
		return fmt.Errorf("%w: auth_mode must be 'public', 'jwt', or 'api_key'", ErrValidation)
	}
	rt.RiskFailMode = strings.ToLower(strings.TrimSpace(rt.RiskFailMode))
	if rt.RiskFailMode == "" {
		rt.RiskFailMode = "open"
	}
	if !slices.Contains(validFailModes, rt.RiskFailMode) {
		return fmt.Errorf("%w: risk_fail_mode must be 'open' or 'closed'", ErrValidation)
	}
	if rt.TimeoutOverrideMS != nil && (*rt.TimeoutOverrideMS < 50 || *rt.TimeoutOverrideMS > 60000) {
		return fmt.Errorf("%w: timeout_override_ms must be between 50 and 60000", ErrValidation)
	}
	if len(rt.HeaderPolicyJSON) > 0 && !json.Valid(rt.HeaderPolicyJSON) {
		return fmt.Errorf("%w: header_policy must be valid JSON", ErrValidation)
	}
	return nil
}

func normalizePathPattern(p string) string {
	p = strings.TrimSpace(p)
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
	}
	return p
}

func canonicalizePathPattern(p string) string {
	parts := strings.Split(normalizePathPattern(p), "/")
	for i, seg := range parts {
		if strings.HasPrefix(seg, ":") {
			parts[i] = ":"
		}
	}
	return strings.Join(parts, "/")
}

func isPlatformReservedPath(p string) bool {
	lower := strings.ToLower(p)
	reserved := []string{"/healthz", "/readyz", "/metrics", "/auth", "/api/v1/auth", "/tenants"}
	for _, r := range reserved {
		if lower == r || strings.HasPrefix(lower, r+"/") {
			return true
		}
	}
	return false
}
