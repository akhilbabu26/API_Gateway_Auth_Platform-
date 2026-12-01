package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	platformerrs "platform/errors"
	riskmw "risk/internal/middleware"
	"risk/internal/model"
	"risk/internal/service"

	"github.com/google/uuid"
)

type stubRuleRepo struct {
	versions     map[string][]model.PublishedRule
	publications map[string]*model.PublishedRule
}

func newStubRuleRepo() *stubRuleRepo {
	return &stubRuleRepo{
		versions:     make(map[string][]model.PublishedRule),
		publications: make(map[string]*model.PublishedRule),
	}
}

func (s *stubRuleRepo) ListActiveRules(_ context.Context, tenantID uuid.UUID) ([]model.PublishedRule, error) {
	var out []model.PublishedRule
	prefix := tenantID.String() + ":"
	for k, p := range s.publications {
		if len(k) > len(prefix) && k[:len(prefix)] == prefix && p.IsEnabled {
			out = append(out, *p)
		}
	}
	return out, nil
}

func (s *stubRuleRepo) ListPublishedRules(_ context.Context, tenantID uuid.UUID) ([]model.PublishedRule, error) {
	var out []model.PublishedRule
	prefix := tenantID.String() + ":"
	for k, p := range s.publications {
		if len(k) > len(prefix) && k[:len(prefix)] == prefix {
			out = append(out, *p)
		}
	}
	return out, nil
}

func (s *stubRuleRepo) CreateRuleV1(_ context.Context, tenantID uuid.UUID, code, name string, priority, weight int, condJSON []byte) (*model.PublishedRule, error) {
	k := tenantID.String() + ":" + code
	if len(s.versions[k]) > 0 {
		return nil, platformerrs.ErrConflict
	}
	now := time.Now().UTC()
	r := model.PublishedRule{
		RuleVersionID: uuid.New(),
		TenantID:      tenantID,
		Code:          code,
		Name:          name,
		Version:       1,
		Priority:      priority,
		Weight:        weight,
		ConditionJSON: json.RawMessage(condJSON),
		IsEnabled:     true,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	s.versions[k] = append(s.versions[k], r)
	pub := r
	s.publications[k] = &pub
	return &pub, nil
}

func (s *stubRuleRepo) PublishNewVersion(_ context.Context, tenantID uuid.UUID, code, name string, priority, weight int, condJSON []byte) (*model.PublishedRule, error) {
	k := tenantID.String() + ":" + code
	vers := s.versions[k]
	if len(vers) == 0 {
		return nil, platformerrs.ErrNotFound
	}
	now := time.Now().UTC()
	r := model.PublishedRule{
		RuleVersionID: uuid.New(),
		TenantID:      tenantID,
		Code:          code,
		Name:          name,
		Version:       len(vers) + 1,
		Priority:      priority,
		Weight:        weight,
		ConditionJSON: json.RawMessage(condJSON),
		IsEnabled:     true,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	s.versions[k] = append(s.versions[k], r)
	pub := r
	s.publications[k] = &pub
	return &pub, nil
}

func (s *stubRuleRepo) SetRuleEnabled(_ context.Context, tenantID uuid.UUID, code string, enabled bool) error {
	k := tenantID.String() + ":" + code
	p, ok := s.publications[k]
	if !ok {
		return platformerrs.ErrNotFound
	}
	p.IsEnabled = enabled
	return nil
}

func TestRuleEndpoints(t *testing.T) {
	secret := "handler-test-service-secret-32-chars-min"
	tenantID := uuid.New()

	ruleSvc := service.NewRuleService(newStubRuleRepo(), nil)
	r := NewRouter(RouterConfig{
		Health:             NewHealthHandler(stubPinger{}, stubPinger{}, "test", false),
		Rule:               NewRuleHandler(ruleSvc),
		ServiceAuth:        riskmw.NewServiceAuthenticator(secret),
		MaxConcurrentEvals: 10,
		EvalTimeout:        250 * time.Millisecond,
	})
	tok := mintGatewayToken(t, secret, tenantID)

	// 1. Disallowed field returns 422
	badReq := httptest.NewRequest(http.MethodPost, "/v1/rules", bytes.NewReader([]byte(`{
		"code":"BAD_FIELD","name":"Bad","priority":10,"weight":20,
		"condition":{"field":"evil_field","operator":"eq","value":true}
	}`)))
	badReq.Header.Set("X-Tenant-ID", tenantID.String())
	badReq.Header.Set("X-Service-Auth", "Bearer "+tok)
	badRec := httptest.NewRecorder()
	r.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for disallowed field, got %d", badRec.Code)
	}

	// 2. Create rule v1 -> 201
	createReq := httptest.NewRequest(http.MethodPost, "/v1/rules", bytes.NewReader([]byte(`{
		"code":"EMULATOR_CHECK","name":"Emulator Check","priority":10,"weight":45,
		"condition":{"field":"is_emulator","operator":"eq","value":true}
	}`)))
	createReq.Header.Set("X-Tenant-ID", tenantID.String())
	createReq.Header.Set("X-Service-Auth", "Bearer "+tok)
	createRec := httptest.NewRecorder()
	r.ServeHTTP(createRec, createReq)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 on create, got %d: %s", createRec.Code, createRec.Body.String())
	}

	// 3. Publish v2 -> 200
	putReq := httptest.NewRequest(http.MethodPut, "/v1/rules/EMULATOR_CHECK", bytes.NewReader([]byte(`{
		"name":"Emulator Check v2","priority":5,"weight":50,
		"condition":{"field":"is_emulator","operator":"eq","value":true}
	}`)))
	putReq.Header.Set("X-Tenant-ID", tenantID.String())
	putReq.Header.Set("X-Service-Auth", "Bearer "+tok)
	putRec := httptest.NewRecorder()
	r.ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on publish v2, got %d", putRec.Code)
	}

	// 4. Disable -> 200
	patchReq := httptest.NewRequest(http.MethodPatch, "/v1/rules/EMULATOR_CHECK/status", bytes.NewReader([]byte(`{"is_enabled":false}`)))
	patchReq.Header.Set("X-Tenant-ID", tenantID.String())
	patchReq.Header.Set("X-Service-Auth", "Bearer "+tok)
	patchRec := httptest.NewRecorder()
	r.ServeHTTP(patchRec, patchReq)
	if patchRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on status patch, got %d", patchRec.Code)
	}
}
