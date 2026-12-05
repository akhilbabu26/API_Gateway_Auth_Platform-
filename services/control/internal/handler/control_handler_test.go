package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	ctrlmw "control/internal/middleware"
	"control/internal/model"
	"control/internal/service"
	platformerrs "platform/errors"
	"platform/jwt"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

type stubRepo struct {
	upstreams map[uuid.UUID]model.Upstream
	routes    map[uuid.UUID]model.Route
	versions  map[uuid.UUID][]model.RouteVersion
	audits    []model.RouteAuditLog
}

func newStubRepo() *stubRepo {
	return &stubRepo{
		upstreams: make(map[uuid.UUID]model.Upstream),
		routes:    make(map[uuid.UUID]model.Route),
		versions:  make(map[uuid.UUID][]model.RouteVersion),
	}
}

func (s *stubRepo) Ping(_ context.Context) error { return nil }
func (s *stubRepo) CreateUpstream(_ context.Context, tenantID, actorID uuid.UUID, u model.Upstream) (*model.Upstream, error) {
	u.UpstreamID = uuid.New()
	u.TenantID = tenantID
	s.upstreams[u.UpstreamID] = u
	s.audits = append(s.audits, model.RouteAuditLog{AuditID: uuid.New(), TenantID: tenantID, ActorUserID: &actorID, EntityType: "upstream", EntityID: u.UpstreamID, Action: "CREATE"})
	return &u, nil
}
func (s *stubRepo) ListUpstreams(_ context.Context, tenantID uuid.UUID) ([]model.Upstream, error) {
	var out []model.Upstream
	for _, u := range s.upstreams {
		if u.TenantID == tenantID {
			out = append(out, u)
		}
	}
	return out, nil
}
func (s *stubRepo) UpdateUpstream(_ context.Context, _, _, _ uuid.UUID, _ model.Upstream) (*model.Upstream, error) {
	return nil, platformerrs.ErrNotFound
}
func (s *stubRepo) DeleteUpstream(_ context.Context, _, _, _ uuid.UUID) error { return nil }
func (s *stubRepo) AddTarget(_ context.Context, tenantID, _ uuid.UUID, upstreamID uuid.UUID, targetURL string, weight int, active bool) (*model.UpstreamTarget, error) {
	return &model.UpstreamTarget{TargetID: uuid.New(), TenantID: tenantID, UpstreamID: upstreamID, TargetURL: targetURL, Weight: weight, IsActive: active}, nil
}
func (s *stubRepo) ListTargets(_ context.Context, _, _ uuid.UUID) ([]model.UpstreamTarget, error) {
	return nil, nil
}
func (s *stubRepo) UpdateTarget(_ context.Context, _, _, _, _ uuid.UUID, _ int, _ bool) (*model.UpstreamTarget, error) {
	return nil, platformerrs.ErrNotFound
}
func (s *stubRepo) DeleteTarget(_ context.Context, _, _, _, _ uuid.UUID) error { return nil }
func (s *stubRepo) CreateRoute(_ context.Context, tenantID, actorID uuid.UUID, rt model.Route) (*model.Route, error) {
	rt.RouteID = uuid.New()
	rt.TenantID = tenantID
	rt.ActiveVersion = 1
	s.routes[rt.RouteID] = rt
	b, _ := json.Marshal(rt)
	s.versions[rt.RouteID] = append(s.versions[rt.RouteID], model.RouteVersion{RouteVersionID: uuid.New(), TenantID: tenantID, RouteID: rt.RouteID, Version: 1, SnapshotJSON: b, CreatedBy: &actorID})
	return &rt, nil
}
func (s *stubRepo) ListRoutes(_ context.Context, tenantID uuid.UUID) ([]model.Route, error) {
	var out []model.Route
	for _, rt := range s.routes {
		if rt.TenantID == tenantID {
			out = append(out, rt)
		}
	}
	return out, nil
}
func (s *stubRepo) UpdateRoute(_ context.Context, _, _, _ uuid.UUID, _ model.Route) (*model.Route, error) {
	return nil, platformerrs.ErrNotFound
}
func (s *stubRepo) SetRouteRisk(_ context.Context, tenantID, _ uuid.UUID, routeID uuid.UUID, enabled bool, failMode string) (*model.Route, error) {
	cur, ok := s.routes[routeID]
	if !ok || cur.TenantID != tenantID {
		return nil, platformerrs.ErrNotFound
	}
	cur.RiskEnabled = enabled
	cur.RiskFailMode = failMode
	cur.ActiveVersion++
	s.routes[routeID] = cur
	return &cur, nil
}
func (s *stubRepo) SetRouteStatus(_ context.Context, _, _, _ uuid.UUID, _ bool) (*model.Route, error) {
	return nil, platformerrs.ErrNotFound
}
func (s *stubRepo) DeleteRoute(_ context.Context, _, _, _ uuid.UUID) error { return nil }
func (s *stubRepo) UpsertRouteRateLimit(_ context.Context, tenantID, _ uuid.UUID, routeID uuid.UUID, rl model.RouteRateLimit) (*model.RouteRateLimit, error) {
	rl.RouteID = routeID
	rl.TenantID = tenantID
	return &rl, nil
}
func (s *stubRepo) ListRouteVersions(_ context.Context, tenantID, routeID uuid.UUID) ([]model.RouteVersion, error) {
	return s.versions[routeID], nil
}
func (s *stubRepo) RollbackRoute(_ context.Context, _, _, _ uuid.UUID, _ int) (*model.Route, error) {
	return nil, platformerrs.ErrNotFound
}
func (s *stubRepo) CreateDomain(_ context.Context, _, _ uuid.UUID, _, _ string) (*model.RouteDomain, error) {
	return nil, nil
}
func (s *stubRepo) GetDomain(_ context.Context, _, _ uuid.UUID) (*model.RouteDomain, error) {
	return nil, platformerrs.ErrNotFound
}
func (s *stubRepo) MarkDomainVerified(_ context.Context, _, _ uuid.UUID, _ uuid.UUID) (*model.RouteDomain, error) {
	return nil, platformerrs.ErrNotFound
}
func (s *stubRepo) ListDomains(_ context.Context, _ uuid.UUID) ([]model.RouteDomain, error) {
	return nil, nil
}
func (s *stubRepo) CreateAPIKey(_ context.Context, _, _ uuid.UUID, _, _, _ string) (*model.APIKey, error) {
	return nil, nil
}
func (s *stubRepo) ListAPIKeys(_ context.Context, _ uuid.UUID) ([]model.APIKey, error) {
	return nil, nil
}
func (s *stubRepo) RevokeAPIKey(_ context.Context, _, _, _ uuid.UUID) error { return nil }
func (s *stubRepo) ListAuditLogs(_ context.Context, tenantID uuid.UUID, _, _ int) ([]model.RouteAuditLog, error) {
	var out []model.RouteAuditLog
	for _, a := range s.audits {
		if a.TenantID == tenantID {
			out = append(out, a)
		}
	}
	return out, nil
}

func mustCtrlTest(t *testing.T, app *fiber.App, req *http.Request) (int, http.Header, []byte) {
	t.Helper()
	resp, err := app.Test(req, -1)
	if err != nil {
		t.Fatalf("app.Test failed: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	return resp.StatusCode, resp.Header, body
}

func TestControlAPIEndpoints(t *testing.T) {
	tm := jwt.NewTokenManager("test-secret-key-at-least-32-chars", "test-issuer", 15*time.Minute, time.Hour)
	repo := newStubRepo()
	svc := service.NewControlService(repo, nil)
	corsMW, _ := ctrlmw.NewCORS([]string{"https://dashboard.example.com"}, "production")
	app := NewRouter(NewHealthHandler(repo, "test"), NewControlHandler(svc), nil, ctrlmw.AdminAuth(tm, "test-issuer"), nil, corsMW)

	// Verify CORS preflight OPTIONS succeeds without Authorization header (runs before AdminAuth).
	preReq := httptest.NewRequest(http.MethodOptions, "/v1/routes", nil)
	preReq.Header.Set("Origin", "https://dashboard.example.com")
	preCode, preHdr, _ := mustCtrlTest(t, app, preReq)
	if preCode != http.StatusNoContent || preHdr.Get("Access-Control-Allow-Origin") != "https://dashboard.example.com" {
		t.Fatalf("expected 204 preflight before auth, got %d", preCode)
	}

	tenantID := uuid.New()
	adminID := uuid.New()
	tok, _ := tm.GenerateAccessToken(adminID, tenantID, "admin@acme.com", []string{"admin"})

	// 1. Create Upstream
	upReq := httptest.NewRequest(http.MethodPost, "/v1/upstreams", bytes.NewReader([]byte(`{"name":"payments-api","lb_strategy":"weighted_round_robin"}`)))
	upReq.Header.Set("Authorization", "Bearer "+tok)
	upCode, _, upBody := mustCtrlTest(t, app, upReq)
	if upCode != http.StatusCreated {
		t.Fatalf("expected 201 on create upstream, got %d: %s", upCode, string(upBody))
	}
	var up model.Upstream
	_ = json.Unmarshal(upBody, &up)

	// 2. Create Route (defaults risk_enabled=false)
	rtReq := httptest.NewRequest(http.MethodPost, "/v1/routes", bytes.NewReader([]byte(`{"upstream_id":"`+up.UpstreamID.String()+`","name":"pay","http_method":"POST","path_pattern":"/api/payments"}`)))
	rtReq.Header.Set("Authorization", "Bearer "+tok)
	rtCode, _, rtBody := mustCtrlTest(t, app, rtReq)
	if rtCode != http.StatusCreated {
		t.Fatalf("expected 201 on create route, got %d: %s", rtCode, string(rtBody))
	}
	var rt model.Route
	_ = json.Unmarshal(rtBody, &rt)

	// 3. Toggle RiskGuard ON
	riskReq := httptest.NewRequest(http.MethodPatch, "/v1/routes/"+rt.RouteID.String()+"/risk", bytes.NewReader([]byte(`{"risk_enabled":true,"risk_fail_mode":"closed"}`)))
	riskReq.Header.Set("Authorization", "Bearer "+tok)
	riskCode, _, riskBody := mustCtrlTest(t, app, riskReq)
	if riskCode != http.StatusOK {
		t.Fatalf("expected 200 on risk toggle, got %d: %s", riskCode, string(riskBody))
	}
	var updated model.Route
	_ = json.Unmarshal(riskBody, &updated)
	if !updated.RiskEnabled || updated.RiskFailMode != "closed" {
		t.Fatalf("expected RiskEnabled=true & closed, got %+v", updated)
	}

	// 4. Unknown JSON field rejected with 400
	badReq := httptest.NewRequest(http.MethodPost, "/v1/upstreams", bytes.NewReader([]byte(`{"name":"x","evil_field":true}`)))
	badReq.Header.Set("Authorization", "Bearer "+tok)
	badCode, _, _ := mustCtrlTest(t, app, badReq)
	if badCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on unknown JSON field, got %d", badCode)
	}
}
