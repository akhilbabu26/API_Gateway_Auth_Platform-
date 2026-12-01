package service

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"testing"
	"time"

	platformerrs "platform/errors"
	"risk/internal/model"
	riskpg "risk/internal/repository/postgres"

	"github.com/google/uuid"
)

type memPolicyRepo struct {
	versions     map[string][]model.PublishedPolicy
	publications map[string]*model.PublishedPolicy
}

func newMemPolicyRepo() *memPolicyRepo {
	return &memPolicyRepo{
		versions:     make(map[string][]model.PublishedPolicy),
		publications: make(map[string]*model.PublishedPolicy),
	}
}

func (m *memPolicyRepo) ListActivePolicies(_ context.Context, tenantID uuid.UUID) ([]model.PublishedPolicy, error) {
	var out []model.PublishedPolicy
	prefix := tenantID.String() + ":"
	for k, p := range m.publications {
		if len(k) > len(prefix) && k[:len(prefix)] == prefix && p.IsEnabled {
			out = append(out, *p)
		}
	}
	return out, nil
}

func (m *memPolicyRepo) ListPublishedPolicies(_ context.Context, tenantID uuid.UUID) ([]model.PublishedPolicy, error) {
	var out []model.PublishedPolicy
	prefix := tenantID.String() + ":"
	for k, p := range m.publications {
		if len(k) > len(prefix) && k[:len(prefix)] == prefix {
			out = append(out, *p)
		}
	}
	return out, nil
}

func (m *memPolicyRepo) PublishPolicyVersion(
	_ context.Context,
	tenantID uuid.UUID,
	httpMethod, routePattern string,
	priority, challengeThreshold, blockThreshold int,
	isEnabled bool,
) (*model.PublishedPolicy, error) {
	k := tenantID.String() + ":" + httpMethod + ":" + routePattern
	now := time.Now().UTC()
	p := model.PublishedPolicy{
		PolicyVersionID:    uuid.New(),
		TenantID:           tenantID,
		HTTPMethod:         httpMethod,
		RoutePattern:       routePattern,
		Version:            len(m.versions[k]) + 1,
		Priority:           priority,
		ChallengeThreshold: challengeThreshold,
		BlockThreshold:     blockThreshold,
		IsEnabled:          isEnabled,
		CreatedAt:          now,
		UpdatedAt:          now,
	}
	m.versions[k] = append(m.versions[k], p)
	pub := p
	m.publications[k] = &pub
	return &pub, nil
}

type memRiskRepo struct {
	byIdem  map[string]storedEval
	history map[uuid.UUID][]model.AssessmentHistoryItem
}

type storedEval struct {
	resp *model.EvaluationResponse
	hash string
}

func newMemRiskRepo() *memRiskRepo {
	return &memRiskRepo{
		byIdem:  make(map[string]storedEval),
		history: make(map[uuid.UUID][]model.AssessmentHistoryItem),
	}
}

func (m *memRiskRepo) GetEvaluationByIdempotencyKey(_ context.Context, tenantID uuid.UUID, key string) (*model.EvaluationResponse, string, error) {
	s, ok := m.byIdem[tenantID.String()+":"+key]
	if !ok {
		return nil, "", platformerrs.ErrNotFound
	}
	return s.resp, s.hash, nil
}

func (m *memRiskRepo) SaveEvaluationTx(_ context.Context, params riskpg.SaveEvaluationParams) (*model.EvaluationResponse, string, bool, error) {
	if params.IdempotencyKey != "" {
		k := params.TenantID.String() + ":" + params.IdempotencyKey
		if existing, ok := m.byIdem[k]; ok {
			return existing.resp, existing.hash, true, nil
		}
	}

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
		m.byIdem[params.TenantID.String()+":"+params.IdempotencyKey] = storedEval{
			resp: resp,
			hash: params.RequestHash,
		}
	}

	m.history[params.DeviceID] = append(m.history[params.DeviceID], model.AssessmentHistoryItem{
		AssessmentID:    resp.Assessment.AssessmentID,
		DeviceID:        params.DeviceID,
		EventID:         params.EventID,
		Score:           resp.Assessment.Score,
		RiskTier:        resp.Assessment.RiskTier,
		Explanation:     resp.Assessment.Explanation,
		CreatedAt:       now,
		DecisionID:      resp.Decision.DecisionID,
		PolicyVersionID: resp.Decision.PolicyVersionID,
		HTTPMethod:      resp.Decision.HTTPMethod,
		RoutePattern:    resp.Decision.RoutePattern,
		Action:          resp.Decision.Action,
		DecisionReason:  resp.Decision.Reason,
	})

	return resp, params.RequestHash, false, nil
}

func (m *memRiskRepo) ListAssessmentsForDevice(_ context.Context, _ uuid.UUID, deviceID uuid.UUID, limit, offset int) ([]model.AssessmentHistoryItem, error) {
	items := m.history[deviceID]
	if offset >= len(items) {
		return []model.AssessmentHistoryItem{}, nil
	}
	end := offset + limit
	if end > len(items) {
		end = len(items)
	}
	return items[offset:end], nil
}

func TestRiskService_EvaluateAndIdempotencyMismatch(t *testing.T) {
	devRepo := newMemDeviceRepo()
	devSvc := NewDeviceService(devRepo, "risk-svc-test-pepper-32-chars-minimum")
	telRepo := newMemTelemetryRepo()
	telSvc := NewTelemetryService(devSvc, telRepo)
	ruleRepo := newMemRuleRepo()
	polRepo := newMemPolicyRepo()
	polSvc := NewPolicyService(polRepo, nil)
	riskRepo := newMemRiskRepo()

	tenantID := uuid.New()
	condBytes, _ := json.Marshal(map[string]any{"field": "is_emulator", "operator": "eq", "value": true})
	if _, err := ruleRepo.CreateRuleV1(context.Background(), tenantID, "EMULATOR", "Emulator", 10, 50, condBytes); err != nil {
		t.Fatalf("CreateRuleV1 failed: %v", err)
	}
	if _, err := polSvc.PublishPolicy(context.Background(), tenantID, UpsertPolicyInput{
		HTTPMethod:         "POST",
		RoutePattern:       "/v1/auth/login",
		Priority:           10,
		ChallengeThreshold: 40,
		BlockThreshold:     70,
	}); err != nil {
		t.Fatalf("PublishPolicy failed: %v", err)
	}

	riskSvc := NewRiskService(devSvc, telSvc, ruleRepo, polRepo, riskRepo)
	ip := netip.MustParseAddr("203.0.113.42")

	in := EvaluateRiskInput{
		HTTPMethod:     "POST",
		Route:          "/v1/auth/login",
		IdempotencyKey: "eval-key-1",
		ClientIP:       &ip,
		Signals: TelemetrySignalInput{
			FingerprintSeed: "fp-eval-1",
			OSFamily:        "Android",
			IsEmulator:      true,
		},
	}

	resp1, replayed1, err := riskSvc.Evaluate(context.Background(), tenantID, in)
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}
	if replayed1 {
		t.Fatal("expected replayed=false on first evaluate")
	}
	if resp1.Assessment.Score != 50 || resp1.Assessment.RiskTier != model.RiskTierMedium {
		t.Fatalf("expected score 50 MEDIUM, got %+v", resp1.Assessment)
	}
	if resp1.Decision.Action != model.DecisionChallenge || resp1.Decision.PolicyVersion != 1 {
		t.Fatalf("expected CHALLENGE from policy v1, got %+v", resp1.Decision)
	}

	// Identical retry -> replayed=true with identical IDs
	resp2, replayed2, err := riskSvc.Evaluate(context.Background(), tenantID, in)
	if err != nil {
		t.Fatalf("duplicate Evaluate failed: %v", err)
	}
	if !replayed2 || resp2.Assessment.AssessmentID != resp1.Assessment.AssessmentID {
		t.Fatalf("expected identical replayed assessment")
	}

	// Reused Idempotency-Key with different payload -> ErrIdempotencyMismatch
	inMismatch := in
	inMismatch.Signals.IsEmulator = false
	if _, _, err := riskSvc.Evaluate(context.Background(), tenantID, inMismatch); !errors.Is(err, ErrIdempotencyMismatch) {
		t.Fatalf("expected ErrIdempotencyMismatch, got %v", err)
	}

	// History retrieval
	hist, err := riskSvc.ListDeviceHistory(context.Background(), tenantID, resp1.Assessment.DeviceID, 20, 0)
	if err != nil || len(hist) != 1 {
		t.Fatalf("expected 1 history item, got len=%d err=%v", len(hist), err)
	}
}
