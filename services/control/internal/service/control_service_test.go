package service

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	platformerrs "platform/errors"
	"control/internal/model"

	"github.com/google/uuid"
)

type memControlRepo struct {
	upstreams  map[uuid.UUID]model.Upstream
	targets    map[uuid.UUID]model.UpstreamTarget
	routes     map[uuid.UUID]model.Route
	rateLimits map[uuid.UUID]model.RouteRateLimit
	versions   map[uuid.UUID][]model.RouteVersion
	domains    map[uuid.UUID]model.RouteDomain
	apiKeys    map[uuid.UUID]model.APIKey
	audits     []model.RouteAuditLog
}

func newMemControlRepo() *memControlRepo {
	return &memControlRepo{
		upstreams:  make(map[uuid.UUID]model.Upstream),
		targets:    make(map[uuid.UUID]model.UpstreamTarget),
		routes:     make(map[uuid.UUID]model.Route),
		rateLimits: make(map[uuid.UUID]model.RouteRateLimit),
		versions:   make(map[uuid.UUID][]model.RouteVersion),
		domains:    make(map[uuid.UUID]model.RouteDomain),
		apiKeys:    make(map[uuid.UUID]model.APIKey),
	}
}

func (m *memControlRepo) CreateUpstream(_ context.Context, tenantID, actorID uuid.UUID, u model.Upstream) (*model.Upstream, error) {
	u.UpstreamID = uuid.New()
	u.TenantID = tenantID
	u.IsInternalTrusted = false
	u.CreatedAt = time.Now().UTC()
	u.UpdatedAt = u.CreatedAt
	m.upstreams[u.UpstreamID] = u
	m.audits = append(m.audits, model.RouteAuditLog{AuditID: uuid.New(), TenantID: tenantID, ActorUserID: &actorID, EntityType: "upstream", EntityID: u.UpstreamID, Action: "CREATE"})
	return &u, nil
}

func (m *memControlRepo) ListUpstreams(_ context.Context, tenantID uuid.UUID) ([]model.Upstream, error) {
	var out []model.Upstream
	for _, u := range m.upstreams {
		if u.TenantID == tenantID {
			out = append(out, u)
		}
	}
	return out, nil
}

func (m *memControlRepo) UpdateUpstream(_ context.Context, tenantID, _ uuid.UUID, upstreamID uuid.UUID, u model.Upstream) (*model.Upstream, error) {
	cur, ok := m.upstreams[upstreamID]
	if !ok || cur.TenantID != tenantID {
		return nil, platformerrs.ErrNotFound
	}
	u.UpstreamID = upstreamID
	u.TenantID = tenantID
	u.IsInternalTrusted = cur.IsInternalTrusted
	m.upstreams[upstreamID] = u
	return &u, nil
}

func (m *memControlRepo) DeleteUpstream(_ context.Context, tenantID, _ uuid.UUID, upstreamID uuid.UUID) error {
	cur, ok := m.upstreams[upstreamID]
	if !ok || cur.TenantID != tenantID {
		return platformerrs.ErrNotFound
	}
	delete(m.upstreams, upstreamID)
	return nil
}

func (m *memControlRepo) AddTarget(_ context.Context, tenantID, _ uuid.UUID, upstreamID uuid.UUID, targetURL string, weight int, active bool) (*model.UpstreamTarget, error) {
	u, ok := m.upstreams[upstreamID]
	if !ok || u.TenantID != tenantID {
		return nil, platformerrs.ErrNotFound
	}
	t := model.UpstreamTarget{TargetID: uuid.New(), TenantID: tenantID, UpstreamID: upstreamID, TargetURL: targetURL, Weight: weight, IsActive: active}
	m.targets[t.TargetID] = t
	return &t, nil
}

func (m *memControlRepo) ListTargets(_ context.Context, tenantID, upstreamID uuid.UUID) ([]model.UpstreamTarget, error) {
	var out []model.UpstreamTarget
	for _, t := range m.targets {
		if t.TenantID == tenantID && t.UpstreamID == upstreamID {
			out = append(out, t)
		}
	}
	return out, nil
}

func (m *memControlRepo) UpdateTarget(_ context.Context, tenantID, _ uuid.UUID, upstreamID, targetID uuid.UUID, weight int, active bool) (*model.UpstreamTarget, error) {
	t, ok := m.targets[targetID]
	if !ok || t.TenantID != tenantID || t.UpstreamID != upstreamID {
		return nil, platformerrs.ErrNotFound
	}
	t.Weight = weight
	t.IsActive = active
	m.targets[targetID] = t
	return &t, nil
}

func (m *memControlRepo) DeleteTarget(_ context.Context, tenantID, _ uuid.UUID, upstreamID, targetID uuid.UUID) error {
	t, ok := m.targets[targetID]
	if !ok || t.TenantID != tenantID || t.UpstreamID != upstreamID {
		return platformerrs.ErrNotFound
	}
	delete(m.targets, targetID)
	return nil
}

func (m *memControlRepo) CreateRoute(_ context.Context, tenantID, actorID uuid.UUID, rt model.Route) (*model.Route, error) {
	rt.RouteID = uuid.New()
	rt.TenantID = tenantID
	rt.ActiveVersion = 1
	rt.CreatedAt = time.Now().UTC()
	rt.UpdatedAt = rt.CreatedAt
	m.routes[rt.RouteID] = rt
	b, _ := json.Marshal(rt)
	m.versions[rt.RouteID] = append(m.versions[rt.RouteID], model.RouteVersion{RouteVersionID: uuid.New(), TenantID: tenantID, RouteID: rt.RouteID, Version: 1, SnapshotJSON: b, CreatedBy: &actorID})
	m.audits = append(m.audits, model.RouteAuditLog{AuditID: uuid.New(), TenantID: tenantID, ActorUserID: &actorID, EntityType: "route", EntityID: rt.RouteID, Action: "CREATE"})
	return &rt, nil
}

func (m *memControlRepo) ListRoutes(_ context.Context, tenantID uuid.UUID) ([]model.Route, error) {
	var out []model.Route
	for _, rt := range m.routes {
		if rt.TenantID == tenantID {
			if rl, ok := m.rateLimits[rt.RouteID]; ok {
				rlCopy := rl
				rt.RateLimit = &rlCopy
			}
			out = append(out, rt)
		}
	}
	return out, nil
}

func (m *memControlRepo) UpdateRoute(_ context.Context, tenantID, actorID, routeID uuid.UUID, rt model.Route) (*model.Route, error) {
	cur, ok := m.routes[routeID]
	if !ok || cur.TenantID != tenantID {
		return nil, platformerrs.ErrNotFound
	}
	rt.RouteID = routeID
	rt.TenantID = tenantID
	rt.ActiveVersion = cur.ActiveVersion + 1
	m.routes[routeID] = rt
	b, _ := json.Marshal(rt)
	m.versions[routeID] = append(m.versions[routeID], model.RouteVersion{RouteVersionID: uuid.New(), TenantID: tenantID, RouteID: routeID, Version: rt.ActiveVersion, SnapshotJSON: b, CreatedBy: &actorID})
	return &rt, nil
}

func (m *memControlRepo) SetRouteRisk(_ context.Context, tenantID, actorID, routeID uuid.UUID, enabled bool, failMode string) (*model.Route, error) {
	cur, ok := m.routes[routeID]
	if !ok || cur.TenantID != tenantID {
		return nil, platformerrs.ErrNotFound
	}
	cur.RiskEnabled = enabled
	cur.RiskFailMode = failMode
	cur.ActiveVersion++
	m.routes[routeID] = cur
	b, _ := json.Marshal(cur)
	m.versions[routeID] = append(m.versions[routeID], model.RouteVersion{RouteVersionID: uuid.New(), TenantID: tenantID, RouteID: routeID, Version: cur.ActiveVersion, SnapshotJSON: b, CreatedBy: &actorID})
	m.audits = append(m.audits, model.RouteAuditLog{AuditID: uuid.New(), TenantID: tenantID, ActorUserID: &actorID, EntityType: "route", EntityID: routeID, Action: "SET_RISK"})
	return &cur, nil
}

func (m *memControlRepo) SetRouteStatus(_ context.Context, tenantID, _ uuid.UUID, routeID uuid.UUID, active bool) (*model.Route, error) {
	cur, ok := m.routes[routeID]
	if !ok || cur.TenantID != tenantID {
		return nil, platformerrs.ErrNotFound
	}
	cur.IsActive = active
	cur.ActiveVersion++
	m.routes[routeID] = cur
	return &cur, nil
}

func (m *memControlRepo) DeleteRoute(_ context.Context, tenantID, _ uuid.UUID, routeID uuid.UUID) error {
	cur, ok := m.routes[routeID]
	if !ok || cur.TenantID != tenantID {
		return platformerrs.ErrNotFound
	}
	delete(m.routes, routeID)
	return nil
}

func (m *memControlRepo) UpsertRouteRateLimit(_ context.Context, tenantID, _ uuid.UUID, routeID uuid.UUID, rl model.RouteRateLimit) (*model.RouteRateLimit, error) {
	cur, ok := m.routes[routeID]
	if !ok || cur.TenantID != tenantID {
		return nil, platformerrs.ErrNotFound
	}
	rl.RouteID = routeID
	rl.TenantID = tenantID
	m.rateLimits[routeID] = rl
	return &rl, nil
}

func (m *memControlRepo) ListRouteVersions(_ context.Context, tenantID, routeID uuid.UUID) ([]model.RouteVersion, error) {
	var out []model.RouteVersion
	for _, v := range m.versions[routeID] {
		if v.TenantID == tenantID {
			out = append(out, v)
		}
	}
	return out, nil
}

func (m *memControlRepo) RollbackRoute(_ context.Context, tenantID, actorID, routeID uuid.UUID, targetVersion int) (*model.Route, error) {
	cur, ok := m.routes[routeID]
	if !ok || cur.TenantID != tenantID {
		return nil, platformerrs.ErrNotFound
	}
	for _, v := range m.versions[routeID] {
		if v.Version == targetVersion {
			var snap model.Route
			_ = json.Unmarshal(v.SnapshotJSON, &snap)
			snap.RouteID = routeID
			snap.TenantID = tenantID
			snap.ActiveVersion = cur.ActiveVersion + 1
			m.routes[routeID] = snap
			b, _ := json.Marshal(snap)
			m.versions[routeID] = append(m.versions[routeID], model.RouteVersion{RouteVersionID: uuid.New(), TenantID: tenantID, RouteID: routeID, Version: snap.ActiveVersion, SnapshotJSON: b, CreatedBy: &actorID})
			return &snap, nil
		}
	}
	return nil, platformerrs.ErrNotFound
}

func (m *memControlRepo) CreateDomain(_ context.Context, tenantID, _ uuid.UUID, hostname, token string) (*model.RouteDomain, error) {
	d := model.RouteDomain{DomainID: uuid.New(), TenantID: tenantID, Hostname: hostname, VerificationToken: token, Status: "PENDING"}
	m.domains[d.DomainID] = d
	return &d, nil
}

func (m *memControlRepo) GetDomain(_ context.Context, tenantID, domainID uuid.UUID) (*model.RouteDomain, error) {
	d, ok := m.domains[domainID]
	if !ok || d.TenantID != tenantID {
		return nil, platformerrs.ErrNotFound
	}
	return &d, nil
}

func (m *memControlRepo) MarkDomainVerified(_ context.Context, tenantID, _ uuid.UUID, domainID uuid.UUID) (*model.RouteDomain, error) {
	d, ok := m.domains[domainID]
	if !ok || d.TenantID != tenantID {
		return nil, platformerrs.ErrNotFound
	}
	d.Status = "VERIFIED"
	now := time.Now().UTC()
	d.VerifiedAt = &now
	m.domains[domainID] = d
	return &d, nil
}

func (m *memControlRepo) ListDomains(_ context.Context, tenantID uuid.UUID) ([]model.RouteDomain, error) {
	var out []model.RouteDomain
	for _, d := range m.domains {
		if d.TenantID == tenantID {
			out = append(out, d)
		}
	}
	return out, nil
}

func (m *memControlRepo) CreateAPIKey(_ context.Context, tenantID, _ uuid.UUID, name, prefix, keyHash string) (*model.APIKey, error) {
	k := model.APIKey{APIKeyID: uuid.New(), TenantID: tenantID, Name: name, KeyPrefix: prefix, KeyHash: keyHash, Status: "ACTIVE"}
	m.apiKeys[k.APIKeyID] = k
	return &k, nil
}

func (m *memControlRepo) ListAPIKeys(_ context.Context, tenantID uuid.UUID) ([]model.APIKey, error) {
	var out []model.APIKey
	for _, k := range m.apiKeys {
		if k.TenantID == tenantID {
			out = append(out, k)
		}
	}
	return out, nil
}

func (m *memControlRepo) RevokeAPIKey(_ context.Context, tenantID, _ uuid.UUID, keyID uuid.UUID) error {
	k, ok := m.apiKeys[keyID]
	if !ok || k.TenantID != tenantID {
		return platformerrs.ErrNotFound
	}
	k.Status = "REVOKED"
	m.apiKeys[keyID] = k
	return nil
}

func (m *memControlRepo) ListAuditLogs(_ context.Context, tenantID uuid.UUID, _, _ int) ([]model.RouteAuditLog, error) {
	var out []model.RouteAuditLog
	for _, a := range m.audits {
		if a.TenantID == tenantID {
			out = append(out, a)
		}
	}
	return out, nil
}

type spyInvalidator struct{ count int }

func (s *spyInvalidator) NotifyTenantConfigChanged(_ context.Context, _ uuid.UUID) { s.count++ }

func TestControlService_RoutesAmbiguityRiskToggleAndRollback(t *testing.T) {
	repo := newMemControlRepo()
	inv := &spyInvalidator{}
	svc := NewControlService(repo, inv)
	tenantA := uuid.New()
	tenantB := uuid.New()
	actorID := uuid.New()

	up, err := svc.CreateUpstream(context.Background(), tenantA, actorID, model.Upstream{
		Name: "orders-svc", IsInternalTrusted: true, // must be forced false
	})
	if err != nil {
		t.Fatalf("CreateUpstream failed: %v", err)
	}
	if up.IsInternalTrusted {
		t.Fatal("developer-created upstream must never be trusted internal")
	}

	// Platform-reserved path rejected
	_, err = svc.CreateRoute(context.Background(), tenantA, actorID, model.Route{
		UpstreamID: up.UpstreamID, Name: "bad-auth", HTTPMethod: "POST", PathPattern: "/auth/login",
	})
	if !errors.Is(err, platformerrs.ErrForbidden) {
		t.Fatalf("expected ErrForbidden on reserved /auth/login path, got %v", err)
	}

	// Create valid route (risk_enabled defaults to false)
	rt, err := svc.CreateRoute(context.Background(), tenantA, actorID, model.Route{
		UpstreamID: up.UpstreamID, Name: "get-order", HTTPMethod: "GET", PathPattern: "/api/orders/:id",
	})
	if err != nil {
		t.Fatalf("CreateRoute failed: %v", err)
	}
	if rt.RiskEnabled {
		t.Fatal("expected RiskEnabled false by default")
	}

	// Ambiguous parameterized route rejected
	_, err = svc.CreateRoute(context.Background(), tenantA, actorID, model.Route{
		UpstreamID: up.UpstreamID, Name: "dup-order", HTTPMethod: "GET", PathPattern: "/api/orders/:orderId",
	})
	if !errors.Is(err, platformerrs.ErrConflict) {
		t.Fatalf("expected ErrConflict for ambiguous route param, got %v", err)
	}

	// Cross-tenant RiskGuard toggle rejected with ErrNotFound
	if _, err := svc.SetRouteRisk(context.Background(), tenantB, actorID, rt.RouteID, true, "closed"); !errors.Is(err, platformerrs.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for cross-tenant SetRouteRisk, got %v", err)
	}

	// Enable RiskGuard (v2) then rollback to v1 (risk_enabled=false)
	rt2, err := svc.SetRouteRisk(context.Background(), tenantA, actorID, rt.RouteID, true, "closed")
	if err != nil || !rt2.RiskEnabled || rt2.ActiveVersion != 2 {
		t.Fatalf("expected v2 with RiskEnabled=true, got %+v err=%v", rt2, err)
	}
	rt3, err := svc.RollbackRoute(context.Background(), tenantA, actorID, rt.RouteID, 1)
	if err != nil || rt3.RiskEnabled || rt3.ActiveVersion != 3 {
		t.Fatalf("expected v3 rolled back to RiskEnabled=false, got %+v err=%v", rt3, err)
	}

	// API Key hashing + Domain TXT verification
	key, err := svc.CreateAPIKey(context.Background(), tenantA, actorID, "ci-key")
	if err != nil || key.PlaintextKey == "" || key.KeyHash == "" || key.KeyHash == key.PlaintextKey {
		t.Fatalf("expected hashed API key with one-time plaintext, got %+v err=%v", key, err)
	}
	dom, err := svc.CreateDomain(context.Background(), tenantA, actorID, "api.acme.com")
	if err != nil {
		t.Fatalf("CreateDomain failed: %v", err)
	}
	svc.lookupTXT = func(name string) ([]string, error) {
		return []string{dom.VerificationToken}, nil
	}
	verified, err := svc.VerifyDomain(context.Background(), tenantA, actorID, dom.DomainID)
	if err != nil || verified.Status != "VERIFIED" {
		t.Fatalf("expected VERIFIED domain, got %+v err=%v", verified, err)
	}
}
