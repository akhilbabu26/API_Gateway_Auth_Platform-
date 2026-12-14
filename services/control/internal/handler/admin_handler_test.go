package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	ctrlmw "control/internal/middleware"
	"control/internal/model"
	"control/internal/service"
	platformerrs "platform/errors"
	"platform/jwt"

	"github.com/google/uuid"
)

type stubAdminRepo struct {
	pingErr       error
	users         map[uuid.UUID]model.AdminUserDetail
	tenants       map[uuid.UUID]model.AdminTenantDetail
	projects      map[uuid.UUID]model.AdminProjectDetail
	overviewRoute int
}

func (s *stubAdminRepo) Ping(_ context.Context) error {
	return s.pingErr
}

func (s *stubAdminRepo) GetOverviewCounts(_ context.Context) (*model.AdminOverview, error) {
	ov := &model.AdminOverview{
		TotalTenants:  len(s.tenants),
		TotalProjects: len(s.projects),
		TotalRoutes:   s.overviewRoute,
		ActiveRoutes:  s.overviewRoute,
	}
	for _, u := range s.users {
		ov.TotalUsers++
		switch u.Status {
		case "ACTIVE":
			ov.ActiveUsers++
		case "SUSPENDED":
			ov.SuspendedUsers++
		case "PENDING_VERIFICATION":
			ov.PendingUsers++
		}
	}
	return ov, nil
}

func (s *stubAdminRepo) ListUsers(_ context.Context, search string, _, _ int) ([]model.AdminUser, error) {
	q := strings.ToLower(strings.TrimSpace(search))
	var out []model.AdminUser
	for _, u := range s.users {
		if q == "" || strings.Contains(strings.ToLower(u.Name), q) || strings.Contains(strings.ToLower(u.Email), q) {
			out = append(out, u.AdminUser)
		}
	}
	return out, nil
}

func (s *stubAdminRepo) GetUserDetail(_ context.Context, userID uuid.UUID) (*model.AdminUserDetail, error) {
	u, ok := s.users[userID]
	if !ok {
		return nil, platformerrs.ErrNotFound
	}
	return &u, nil
}

func (s *stubAdminRepo) UpdateUserStatus(_ context.Context, userID uuid.UUID, status string) (*model.AdminUser, error) {
	u, ok := s.users[userID]
	if !ok {
		return nil, platformerrs.ErrNotFound
	}
	u.Status = status
	s.users[userID] = u
	return &u.AdminUser, nil
}

func (s *stubAdminRepo) UpdateUserRoles(_ context.Context, userID uuid.UUID, roles []string) (*model.AdminUser, error) {
	u, ok := s.users[userID]
	if !ok {
		return nil, platformerrs.ErrNotFound
	}
	u.Roles = roles
	s.users[userID] = u
	return &u.AdminUser, nil
}

func (s *stubAdminRepo) ListTenants(_ context.Context, search string, _, _ int) ([]model.AdminTenant, error) {
	q := strings.ToLower(strings.TrimSpace(search))
	var out []model.AdminTenant
	for _, t := range s.tenants {
		if q == "" || strings.Contains(strings.ToLower(t.Name), q) || strings.Contains(strings.ToLower(t.Slug), q) {
			out = append(out, t.AdminTenant)
		}
	}
	return out, nil
}

func (s *stubAdminRepo) GetTenantDetail(_ context.Context, tenantID uuid.UUID) (*model.AdminTenantDetail, error) {
	t, ok := s.tenants[tenantID]
	if !ok {
		return nil, platformerrs.ErrNotFound
	}
	return &t, nil
}

func (s *stubAdminRepo) ListProjects(_ context.Context, search string, _, _ int) ([]model.AdminProject, error) {
	q := strings.ToLower(strings.TrimSpace(search))
	var out []model.AdminProject
	for _, p := range s.projects {
		if q == "" || strings.Contains(strings.ToLower(p.Name), q) || strings.Contains(strings.ToLower(p.TenantName), q) {
			out = append(out, p.AdminProject)
		}
	}
	return out, nil
}

func (s *stubAdminRepo) GetProjectDetail(_ context.Context, projectID uuid.UUID) (*model.AdminProjectDetail, error) {
	p, ok := s.projects[projectID]
	if !ok {
		return nil, platformerrs.ErrNotFound
	}
	return &p, nil
}

type stubRedisPing struct {
	err error
}

func (r stubRedisPing) Ping(_ context.Context) error { return r.err }

type stubGlobalReader struct {
	admins map[uuid.UUID]bool
}

func (g *stubGlobalReader) HasGlobalRole(_ context.Context, uid uuid.UUID, role string) (bool, error) {
	return role == "admin" && g.admins[uid], nil
}

func TestAdminEndpointsAndAuthorization(t *testing.T) {
	tm := jwt.NewTokenManager("test-secret-key-at-least-32-chars", "test-issuer", 15*time.Minute, time.Hour)

	adminID := uuid.New()
	normalID := uuid.New()
	tenantID := uuid.New()
	projectID := tenantID

	healthySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/readyz" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer healthySrv.Close()

	unhealthySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer unhealthySrv.Close()

	repo := &stubAdminRepo{
		overviewRoute: 3,
		users: map[uuid.UUID]model.AdminUserDetail{
			adminID: {
				AdminUser: model.AdminUser{UserID: adminID, Name: "Super Admin", Email: "admin@platform.local", Status: "ACTIVE", Roles: []string{"admin"}},
			},
			normalID: {
				AdminUser: model.AdminUser{UserID: normalID, Name: "Alice Dev", Email: "alice@example.com", Status: "ACTIVE", Roles: []string{"user"}},
			},
		},
		tenants: map[uuid.UUID]model.AdminTenantDetail{
			tenantID: {
				AdminTenant: model.AdminTenant{TenantID: tenantID, Name: "Acme Corp", Slug: "acme", Status: "ACTIVE", MemberCount: 1, ProjectCount: 1},
				Members:     []model.AdminTenantMember{{UserID: normalID, Name: "Alice Dev", Email: "alice@example.com", Role: "OWNER", Status: "ACTIVE"}},
				Projects:    []model.AdminTenantProject{{ProjectID: projectID, Name: "Acme API", OwnerID: normalID, Status: "ACTIVE"}},
			},
		},
		projects: map[uuid.UUID]model.AdminProjectDetail{
			projectID: {
				AdminProject: model.AdminProject{ProjectID: projectID, Name: "Acme API", OwnerID: normalID, OwnerName: "Alice Dev", OwnerEmail: "alice@example.com", TenantID: tenantID, TenantName: "Acme Corp", Status: "ACTIVE", RouteCount: 1, UpstreamCount: 1, MemberCount: 1},
				Routes:       []model.Route{{RouteID: uuid.New(), Name: "Users", HTTPMethod: "GET", PathPattern: "/users/*", AuthMode: "jwt", IsActive: true}},
			},
		},
	}

	healthTargets := []model.AdminHealthTarget{
		{ID: "api-gateway", Name: "API Gateway", URL: healthySrv.URL},
		{ID: "auth-service", Name: "Auth Service", URL: unhealthySrv.URL},
		{ID: "projects-service", Name: "Projects Service", URL: ""}, // Unknown
	}

	adminSvc := service.NewAdminService(repo, stubRedisPing{err: nil}, healthTargets)
	ctrlRepo := newStubRepo()
	ctrlSvc := service.NewControlService(ctrlRepo, nil)
	corsMW, _ := ctrlmw.NewCORS([]string{"http://localhost:5173"}, "development")

	app := NewRouterWithAdmin(
		NewHealthHandler(ctrlRepo, "test"),
		NewControlHandler(ctrlSvc),
		nil,
		NewAdminHandler(adminSvc),
		ctrlmw.AdminAuth(tm, "test-issuer"),
		ctrlmw.SuperAdminAuth(tm, "test-issuer", &stubGlobalReader{admins: map[uuid.UUID]bool{adminID: true}}),
		nil,
		corsMW,
	)

	adminTok, _ := tm.GenerateUserAccessToken(adminID, "admin@platform.local", []string{"admin"})
	userTok, _ := tm.GenerateUserAccessToken(normalID, "alice@example.com", []string{"user"})

	// 1. Authorization: ordinary user rejected with 403; unauthenticated with 401
	for _, tc := range []struct {
		name string
		path string
		tok  string
		want int
	}{
		{"unauth overview", "/v1/admin/overview", "", http.StatusUnauthorized},
		{"normal user overview", "/v1/admin/overview", userTok, http.StatusForbidden},
		{"normal user users", "/v1/admin/users", userTok, http.StatusForbidden},
		{"normal user tenants", "/v1/admin/tenants", userTok, http.StatusForbidden},
		{"normal user projects", "/v1/admin/projects", userTok, http.StatusForbidden},
		{"normal user health", "/v1/admin/health", userTok, http.StatusForbidden},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		if tc.tok != "" {
			req.Header.Set("Authorization", "Bearer "+tc.tok)
		}
		code, _, body := mustCtrlTest(t, app, req)
		if code != tc.want {
			t.Fatalf("%s: expected %d, got %d (%s)", tc.name, tc.want, code, string(body))
		}
	}

	// 2. Super Admin Overview returns live stats + aggregated health
	ovReq := httptest.NewRequest(http.MethodGet, "/v1/admin/overview", nil)
	ovReq.Header.Set("Authorization", "Bearer "+adminTok)
	ovCode, _, ovBody := mustCtrlTest(t, app, ovReq)
	if ovCode != http.StatusOK {
		t.Fatalf("expected 200 overview, got %d: %s", ovCode, string(ovBody))
	}
	var ov model.AdminOverview
	if err := json.Unmarshal(ovBody, &ov); err != nil {
		t.Fatalf("decode overview: %v", err)
	}
	if ov.TotalUsers != 2 || ov.TotalTenants != 1 || ov.TotalProjects != 1 || ov.TotalRoutes != 3 || ov.OverallHealth != "Unhealthy" {
		t.Fatalf("unexpected overview: %+v", ov)
	}

	// 3. User list search + status update + self-suspend protection + role assignment
	searchReq := httptest.NewRequest(http.MethodGet, "/v1/admin/users?search=alice", nil)
	searchReq.Header.Set("Authorization", "Bearer "+adminTok)
	sCode, _, sBody := mustCtrlTest(t, app, searchReq)
	if sCode != http.StatusOK || !strings.Contains(string(sBody), "alice@example.com") || strings.Contains(string(sBody), "admin@platform.local") {
		t.Fatalf("unexpected filtered user search result (%d): %s", sCode, string(sBody))
	}

	// Suspend Alice succeeds
	suspReq := httptest.NewRequest(http.MethodPatch, "/v1/admin/users/"+normalID.String()+"/status", bytes.NewReader([]byte(`{"status":"SUSPENDED"}`)))
	suspReq.Header.Set("Authorization", "Bearer "+adminTok)
	if code, _, body := mustCtrlTest(t, app, suspReq); code != http.StatusOK || !strings.Contains(string(body), `"SUSPENDED"`) {
		t.Fatalf("expected 200 suspending user, got %d: %s", code, string(body))
	}

	// Self-suspend blocked with 409
	selfSuspReq := httptest.NewRequest(http.MethodPatch, "/v1/admin/users/"+adminID.String()+"/status", bytes.NewReader([]byte(`{"status":"SUSPENDED"}`)))
	selfSuspReq.Header.Set("Authorization", "Bearer "+adminTok)
	if code, _, _ := mustCtrlTest(t, app, selfSuspReq); code != http.StatusConflict {
		t.Fatalf("expected 409 on self-suspend, got %d", code)
	}

	// Assign roles to Alice, reject self admin removal
	roleReq := httptest.NewRequest(http.MethodPut, "/v1/admin/users/"+normalID.String()+"/roles", bytes.NewReader([]byte(`{"roles":["user","admin"]}`)))
	roleReq.Header.Set("Authorization", "Bearer "+adminTok)
	if code, _, body := mustCtrlTest(t, app, roleReq); code != http.StatusOK || !strings.Contains(string(body), `"admin"`) {
		t.Fatalf("expected 200 assigning roles, got %d: %s", code, string(body))
	}

	selfDemoteReq := httptest.NewRequest(http.MethodPut, "/v1/admin/users/"+adminID.String()+"/roles", bytes.NewReader([]byte(`{"roles":["user"]}`)))
	selfDemoteReq.Header.Set("Authorization", "Bearer "+adminTok)
	if code, _, _ := mustCtrlTest(t, app, selfDemoteReq); code != http.StatusConflict {
		t.Fatalf("expected 409 on self admin revocation, got %d", code)
	}

	// 4. Tenant & Project inspection
	tenReq := httptest.NewRequest(http.MethodGet, "/v1/admin/tenants/"+tenantID.String(), nil)
	tenReq.Header.Set("Authorization", "Bearer "+adminTok)
	if code, _, body := mustCtrlTest(t, app, tenReq); code != http.StatusOK || !strings.Contains(string(body), `"Acme Corp"`) {
		t.Fatalf("expected 200 tenant detail, got %d: %s", code, string(body))
	}

	projReq := httptest.NewRequest(http.MethodGet, "/v1/admin/projects/"+projectID.String(), nil)
	projReq.Header.Set("Authorization", "Bearer "+adminTok)
	if code, _, body := mustCtrlTest(t, app, projReq); code != http.StatusOK || !strings.Contains(string(body), `"/users/*"`) {
		t.Fatalf("expected 200 project detail with route, got %d: %s", code, string(body))
	}

	// 5. System Health reports Healthy, Unhealthy, Unknown honestly
	repo.pingErr = errors.New("db down")
	hReq := httptest.NewRequest(http.MethodGet, "/v1/admin/health", nil)
	hReq.Header.Set("Authorization", "Bearer "+adminTok)
	hCode, _, hBody := mustCtrlTest(t, app, hReq)
	if hCode != http.StatusOK {
		t.Fatalf("expected 200 health report, got %d", hCode)
	}
	var report model.SystemHealthReport
	_ = json.Unmarshal(hBody, &report)
	if report.OverallStatus != "Unhealthy" {
		t.Fatalf("expected overall Unhealthy when DB & auth unhealthy, got %q", report.OverallStatus)
	}
	seenStatuses := map[string]bool{}
	for _, svc := range report.Services {
		seenStatuses[svc.Status] = true
	}
	if !seenStatuses["Healthy"] || !seenStatuses["Unhealthy"] || !seenStatuses["Unknown"] {
		t.Fatalf("expected Healthy, Unhealthy, and Unknown statuses, got %+v", report.Services)
	}

	// 6. Existing project routes remain isolated by AdminAuth (require X-Project-ID)
	rtReq := httptest.NewRequest(http.MethodGet, "/v1/routes", nil)
	rtReq.Header.Set("Authorization", "Bearer "+adminTok)
	if code, _, _ := mustCtrlTest(t, app, rtReq); code != http.StatusBadRequest {
		t.Fatalf("expected /v1/routes without X-Project-ID to still require project header (400), got %d", code)
	}

	// 7. Reactivate suspended user & verify User detail does not leak password/OTP fields
	reactReq := httptest.NewRequest(http.MethodPatch, "/v1/admin/users/"+normalID.String()+"/status", bytes.NewReader([]byte(`{"status":"ACTIVE"}`)))
	reactReq.Header.Set("Authorization", "Bearer "+adminTok)
	if code, _, body := mustCtrlTest(t, app, reactReq); code != http.StatusOK || !strings.Contains(string(body), `"ACTIVE"`) {
		t.Fatalf("expected 200 reactivating user, got %d: %s", code, string(body))
	}

	userDetReq := httptest.NewRequest(http.MethodGet, "/v1/admin/users/"+normalID.String(), nil)
	userDetReq.Header.Set("Authorization", "Bearer "+adminTok)
	uCode, _, uBody := mustCtrlTest(t, app, userDetReq)
	if uCode != http.StatusOK || strings.Contains(strings.ToLower(string(uBody)), "password") || strings.Contains(strings.ToLower(string(uBody)), "otp") {
		t.Fatalf("unexpected user detail response (%d): %s", uCode, string(uBody))
	}

	// 8. Invalid UUIDs (400), unknown JSON fields (400), validation errors (422), missing resources (404), unknown admin endpoint (404)
	missingID := uuid.New().String()
	for _, tc := range []struct {
		name   string
		method string
		path   string
		body   string
		want   int
	}{
		{"invalid user uuid", http.MethodGet, "/v1/admin/users/not-a-uuid", "", http.StatusBadRequest},
		{"invalid tenant uuid", http.MethodGet, "/v1/admin/tenants/not-a-uuid", "", http.StatusBadRequest},
		{"invalid project uuid", http.MethodGet, "/v1/admin/projects/not-a-uuid", "", http.StatusBadRequest},
		{"unknown json field on status", http.MethodPatch, "/v1/admin/users/" + normalID.String() + "/status", `{"status":"ACTIVE","extra":true}`, http.StatusBadRequest},
		{"unknown json field on roles", http.MethodPut, "/v1/admin/users/" + normalID.String() + "/roles", `{"roles":["user"],"extra":true}`, http.StatusBadRequest},
		{"invalid status value", http.MethodPatch, "/v1/admin/users/" + normalID.String() + "/status", `{"status":"DELETED"}`, http.StatusUnprocessableEntity},
		{"empty roles slice", http.MethodPut, "/v1/admin/users/" + normalID.String() + "/roles", `{"roles":[]}`, http.StatusUnprocessableEntity},
		{"unsupported role", http.MethodPut, "/v1/admin/users/" + normalID.String() + "/roles", `{"roles":["supergod"]}`, http.StatusUnprocessableEntity},
		{"missing user 404", http.MethodGet, "/v1/admin/users/" + missingID, "", http.StatusNotFound},
		{"missing tenant 404", http.MethodGet, "/v1/admin/tenants/" + missingID, "", http.StatusNotFound},
		{"missing project 404", http.MethodGet, "/v1/admin/projects/" + missingID, "", http.StatusNotFound},
		{"unknown admin route 404", http.MethodGet, "/v1/admin/unknown-resource", "", http.StatusNotFound},
	} {
		var rdr *bytes.Reader
		if tc.body != "" {
			rdr = bytes.NewReader([]byte(tc.body))
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(tc.method, tc.path, rdr)
		req.Header.Set("Authorization", "Bearer "+adminTok)
		code, _, body := mustCtrlTest(t, app, req)
		if code != tc.want {
			t.Fatalf("%s: expected %d, got %d (%s)", tc.name, tc.want, code, string(body))
		}
	}
}
