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
	riskpg "risk/internal/repository/postgres"
	"risk/internal/service"

	"github.com/google/uuid"
)

type stubPolicyRepo struct {
	versions     map[string][]model.PublishedPolicy
	publications map[string]*model.PublishedPolicy
}

func newStubPolicyRepo() *stubPolicyRepo {
	return &stubPolicyRepo{
		versions:     make(map[string][]model.PublishedPolicy),
		publications: make(map[string]*model.PublishedPolicy),
	}
}

func (s *stubPolicyRepo) ListActivePolicies(_ context.Context, tenantID uuid.UUID) ([]model.PublishedPolicy, error) {
	var out []model.PublishedPolicy
	prefix := tenantID.String() + ":"
	for k, p := range s.publications {
		if len(k) > len(prefix) && k[:len(prefix)] == prefix && p.IsEnabled {
			out = append(out, *p)
		}
	}
	return out, nil
}

func (s *stubPolicyRepo) ListPublishedPolicies(_ context.Context, tenantID uuid.UUID) ([]model.PublishedPolicy, error) {
	var out []model.PublishedPolicy
	prefix := tenantID.String() + ":"
	for k, p := range s.publications {
		if len(k) > len(prefix) && k[:len(prefix)] == prefix {
			out = append(out, *p)
		}
	}
	return out, nil
}

func (s *stubPolicyRepo) PublishPolicyVersion(_ context.Context, tenantID uuid.UUID, httpMethod, routePattern string, priority, challengeThreshold, blockThreshold int, isEnabled bool) (*model.PublishedPolicy, error) {
	k := tenantID.String() + ":" + httpMethod + ":" + routePattern
	now := time.Now().UTC()
	p := model.PublishedPolicy{
		PolicyVersionID:    uuid.New(),
		TenantID:           tenantID,
		HTTPMethod:         httpMethod,
		RoutePattern:       routePattern,
		Version:            len(s.versions[k]) + 1,
		Priority:           priority,
		ChallengeThreshold: challengeThreshold,
		BlockThreshold:     blockThreshold,
		IsEnabled:          isEnabled,
		CreatedAt:          now,
		UpdatedAt:          now,
	}
	s.versions[k] = append(s.versions[k], p)
	pub := p
	s.publications[k] = &pub
	return &pub, nil
}

type stubRiskRepo struct {
	byIdem  map[string]struct{ resp *model.EvaluationResponse; hash string }
	history map[uuid.UUID][]model.AssessmentHistoryItem
}

func newStubRiskRepo() *stubRiskRepo {
	return &stubRiskRepo{
		byIdem:  make(map[string]struct{ resp *model.EvaluationResponse; hash string }),
		history: make(map[uuid.UUID][]model.AssessmentHistoryItem),
	}
}

func (s *stubRiskRepo) GetEvaluationByIdempotencyKey(_ context.Context, tenantID uuid.UUID, key string) (*model.EvaluationResponse, string, error) {
	v, ok := s.byIdem[tenantID.String()+":"+key]
	if !ok {
		return nil, "", platformerrs.ErrNotFound
	}
	return v.resp, v.hash, nil
}

func (s *stubRiskRepo) SaveEvaluationTx(_ context.Context, params riskpg.SaveEvaluationParams) (*model.EvaluationResponse, string, bool, error) {
	now := time.Now().UTC()
	triggered := make([]model.TriggeredRuleSummary, 0, len(params.Assessment.TriggeredRules))
	for _, tr := range params.Assessment.TriggeredRules {
		triggered = append(triggered, model.TriggeredRuleSummary{
			RuleVersionID: tr.RuleVersionID,
			Code:          tr.Code,
			Version:       tr.Version,
			Weight:        tr.Weight,
			Reason:        tr.Reason,
		})
	}
	resp := &model.EvaluationResponse{
		Assessment: model.AssessmentSummary{
			AssessmentID:   uuid.New(),
			DeviceID:       params.DeviceID,
			Score:          params.Assessment.Score,
			RiskTier:       params.Assessment.RiskTier,
			TriggeredRules: triggered,
			Explanation:    params.Assessment.Explanation,
			EvaluatedAt:    now,
		},
		Decision: model.DecisionSummary{
			DecisionID:      uuid.New(),
			Action:          params.Decision.Action,
			PolicyVersionID: params.Decision.PolicyVersionID,
			PolicyVersion:   params.Decision.PolicyVersion,
			HTTPMethod:      params.Decision.MatchedMethod,
			RoutePattern:    params.Decision.MatchedPattern,
			Reason:          params.Decision.Reason,
		},
	}
	if params.IdempotencyKey != "" {
		s.byIdem[params.TenantID.String()+":"+params.IdempotencyKey] = struct {
			resp *model.EvaluationResponse
			hash string
		}{resp: resp, hash: params.RequestHash}
	}
	s.history[params.DeviceID] = append(s.history[params.DeviceID], model.AssessmentHistoryItem{
		AssessmentID: resp.Assessment.AssessmentID,
		DeviceID:     params.DeviceID,
		EventID:      params.EventID,
		Score:        resp.Assessment.Score,
		RiskTier:     resp.Assessment.RiskTier,
		DecisionID:   resp.Decision.DecisionID,
		Action:       resp.Decision.Action,
		CreatedAt:    now,
	})
	return resp, params.RequestHash, false, nil
}

func (s *stubRiskRepo) ListAssessmentsForDevice(_ context.Context, _ uuid.UUID, deviceID uuid.UUID, limit, offset int) ([]model.AssessmentHistoryItem, error) {
	items := s.history[deviceID]
	if offset >= len(items) {
		return []model.AssessmentHistoryItem{}, nil
	}
	end := offset + limit
	if end > len(items) {
		end = len(items)
	}
	return items[offset:end], nil
}

func TestPolicyAndRiskEvaluateEndpoints(t *testing.T) {
	secret := "handler-test-service-secret-32-chars-min"
	tenantID := uuid.New()

	devRepo := newStubDeviceRepo()
	devSvc := service.NewDeviceService(devRepo, "handler-test-pepper-32-chars-min")
	telRepo := newStubTelemetryRepo()
	telSvc := service.NewTelemetryService(devSvc, telRepo)
	ruleRepo := newStubRuleRepo()
	ruleSvc := service.NewRuleService(ruleRepo, nil)
	polRepo := newStubPolicyRepo()
	polSvc := service.NewPolicyService(polRepo, nil)
	riskRepo := newStubRiskRepo()
	riskSvc := service.NewRiskService(devSvc, telSvc, ruleRepo, polRepo, riskRepo)

	r := NewRouter(RouterConfig{
		Health:             NewHealthHandler(stubPinger{}, stubPinger{}, "test", false),
		Device:             NewDeviceHandler(devSvc),
		Telemetry:          NewTelemetryHandler(telSvc),
		Rule:               NewRuleHandler(ruleSvc),
		Policy:             NewPolicyHandler(polSvc),
		Risk:               NewRiskHandler(riskSvc),
		ServiceAuth:        riskmw.NewServiceAuthenticator(secret),
		MaxConcurrentEvals: 10,
		EvalTimeout:        250 * time.Millisecond,
	})
	tok := mintGatewayToken(t, secret, tenantID)

	// 1. Invalid policy threshold (block < challenge) -> 422
	badPolReq := httptest.NewRequest(http.MethodPut, "/v1/policies", bytes.NewReader([]byte(`{
		"http_method":"POST","route_pattern":"/v1/auth/login","challenge_threshold":70,"block_threshold":40
	}`)))
	badPolReq.Header.Set("X-Tenant-ID", tenantID.String())
	badPolReq.Header.Set("X-Service-Auth", "Bearer "+tok)
	badPolRec := httptest.NewRecorder()
	r.ServeHTTP(badPolRec, badPolReq)
	if badPolRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for invalid policy thresholds, got %d", badPolRec.Code)
	}

	// 2. Publish valid policy + rule
	polReq := httptest.NewRequest(http.MethodPut, "/v1/policies", bytes.NewReader([]byte(`{
		"http_method":"POST","route_pattern":"/v1/auth/login","priority":10,"challenge_threshold":40,"block_threshold":70
	}`)))
	polReq.Header.Set("X-Tenant-ID", tenantID.String())
	polReq.Header.Set("X-Service-Auth", "Bearer "+tok)
	polRec := httptest.NewRecorder()
	r.ServeHTTP(polRec, polReq)
	if polRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on policy publish, got %d", polRec.Code)
	}

	ruleReq := httptest.NewRequest(http.MethodPost, "/v1/rules", bytes.NewReader([]byte(`{
		"code":"EMULATOR_RULE","name":"Emulator","priority":10,"weight":75,
		"condition":{"field":"is_emulator","operator":"eq","value":true}
	}`)))
	ruleReq.Header.Set("X-Tenant-ID", tenantID.String())
	ruleReq.Header.Set("X-Service-Auth", "Bearer "+tok)
	ruleRec := httptest.NewRecorder()
	r.ServeHTTP(ruleRec, ruleReq)
	if ruleRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 on rule create, got %d", ruleRec.Code)
	}

	// 3. Evaluate risk -> score 75 HIGH, decision BLOCK
	evalBody := []byte(`{"route":"/v1/auth/login","http_method":"POST","telemetry":{"fingerprint_seed":"fp_999","os_family":"Android","is_emulator":true}}`)
	evalReq := httptest.NewRequest(http.MethodPost, "/v1/risk/evaluate", bytes.NewReader(evalBody))
	evalReq.Header.Set("X-Tenant-ID", tenantID.String())
	evalReq.Header.Set("X-Service-Auth", "Bearer "+tok)
	evalReq.Header.Set("X-Forwarded-For", "203.0.113.50")
	evalReq.Header.Set("Idempotency-Key", "http-eval-1")
	evalRec := httptest.NewRecorder()
	r.ServeHTTP(evalRec, evalReq)
	if evalRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on evaluate, got %d: %s", evalRec.Code, evalRec.Body.String())
	}

	var evalResp model.EvaluationResponse
	if err := json.Unmarshal(evalRec.Body.Bytes(), &evalResp); err != nil {
		t.Fatalf("unmarshal eval response: %v", err)
	}
	if evalResp.Assessment.Score != 75 || evalResp.Decision.Action != model.DecisionBlock {
		t.Fatalf("expected score 75 + BLOCK, got %+v", evalResp)
	}

	// 4. Reusing Idempotency-Key with different body -> 409 Conflict
	mismatchBody := []byte(`{"route":"/v1/auth/login","http_method":"POST","telemetry":{"fingerprint_seed":"fp_999","os_family":"Android","is_emulator":false}}`)
	mismatchReq := httptest.NewRequest(http.MethodPost, "/v1/risk/evaluate", bytes.NewReader(mismatchBody))
	mismatchReq.Header.Set("X-Tenant-ID", tenantID.String())
	mismatchReq.Header.Set("X-Service-Auth", "Bearer "+tok)
	mismatchReq.Header.Set("Idempotency-Key", "http-eval-1")
	mismatchRec := httptest.NewRecorder()
	r.ServeHTTP(mismatchRec, mismatchReq)
	if mismatchRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency payload mismatch, got %d", mismatchRec.Code)
	}

	// 5. History endpoint returns 1 item
	histReq := httptest.NewRequest(http.MethodGet, "/v1/devices/"+evalResp.Assessment.DeviceID.String()+"/assessments", nil)
	histReq.Header.Set("X-Tenant-ID", tenantID.String())
	histReq.Header.Set("X-Service-Auth", "Bearer "+tok)
	histRec := httptest.NewRecorder()
	r.ServeHTTP(histRec, histReq)
	if histRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on history, got %d", histRec.Code)
	}
}
