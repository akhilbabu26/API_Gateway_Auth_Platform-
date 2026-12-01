package service

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	platformerrs "platform/errors"
	"risk/internal/engine"
	"risk/internal/model"

	"github.com/google/uuid"
)

type memRuleRepo struct {
	versions     map[string][]model.PublishedRule
	publications map[string]*model.PublishedRule
}

func newMemRuleRepo() *memRuleRepo {
	return &memRuleRepo{
		versions:     make(map[string][]model.PublishedRule),
		publications: make(map[string]*model.PublishedRule),
	}
}

func (m *memRuleRepo) ListActiveRules(_ context.Context, tenantID uuid.UUID) ([]model.PublishedRule, error) {
	var out []model.PublishedRule
	prefix := tenantID.String() + ":"
	for k, p := range m.publications {
		if len(k) > len(prefix) && k[:len(prefix)] == prefix && p.IsEnabled {
			out = append(out, *p)
		}
	}
	return out, nil
}

func (m *memRuleRepo) ListPublishedRules(_ context.Context, tenantID uuid.UUID) ([]model.PublishedRule, error) {
	var out []model.PublishedRule
	prefix := tenantID.String() + ":"
	for k, p := range m.publications {
		if len(k) > len(prefix) && k[:len(prefix)] == prefix {
			out = append(out, *p)
		}
	}
	return out, nil
}

func (m *memRuleRepo) CreateRuleV1(_ context.Context, tenantID uuid.UUID, code, name string, priority, weight int, condJSON []byte) (*model.PublishedRule, error) {
	k := tenantID.String() + ":" + code
	if len(m.versions[k]) > 0 {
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
	m.versions[k] = append(m.versions[k], r)
	pub := r
	m.publications[k] = &pub
	return &pub, nil
}

func (m *memRuleRepo) PublishNewVersion(_ context.Context, tenantID uuid.UUID, code, name string, priority, weight int, condJSON []byte) (*model.PublishedRule, error) {
	k := tenantID.String() + ":" + code
	vers := m.versions[k]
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
	m.versions[k] = append(m.versions[k], r)
	pub := r
	m.publications[k] = &pub
	return &pub, nil
}

func (m *memRuleRepo) SetRuleEnabled(_ context.Context, tenantID uuid.UUID, code string, enabled bool) error {
	k := tenantID.String() + ":" + code
	p, ok := m.publications[k]
	if !ok {
		return platformerrs.ErrNotFound
	}
	p.IsEnabled = enabled
	p.UpdatedAt = time.Now().UTC()
	return nil
}

type spyRuleInvalidator struct {
	count int
}

func (s *spyRuleInvalidator) InvalidateRules(_ context.Context, _ uuid.UUID) {
	s.count++
}

func TestRuleService_ImmutableVersioningAndValidation(t *testing.T) {
	repo := newMemRuleRepo()
	inv := &spyRuleInvalidator{}
	svc := NewRuleService(repo, inv)
	tenantID := uuid.New()

	// Invalid field rejected with ErrInvalidRule
	_, err := svc.CreateRule(context.Background(), tenantID, UpsertRuleInput{
		Code:      "BAD_RULE",
		Name:      "Bad Rule",
		Weight:    20,
		Condition: engine.Condition{Field: "unknown_field", Operator: model.OpEq, Value: true},
	})
	if !errors.Is(err, ErrInvalidRule) {
		t.Fatalf("expected ErrInvalidRule, got %v", err)
	}

	// Create v1
	v1, err := svc.CreateRule(context.Background(), tenantID, UpsertRuleInput{
		Code:      "emulator_rule",
		Name:      "Emulator v1",
		Priority:  10,
		Weight:    40,
		Condition: engine.Condition{Field: "is_emulator", Operator: model.OpEq, Value: true},
	})
	if err != nil {
		t.Fatalf("CreateRule failed: %v", err)
	}
	if v1.Version != 1 || v1.Code != "EMULATOR_RULE" {
		t.Fatalf("unexpected v1 rule: %+v", v1)
	}

	// Publish v2 -> v1 remains untouched in versions slice
	v2, err := svc.PublishNewVersion(context.Background(), tenantID, UpsertRuleInput{
		Code:      "EMULATOR_RULE",
		Name:      "Emulator v2",
		Priority:  5,
		Weight:    55,
		Condition: engine.Condition{Field: "is_emulator", Operator: model.OpEq, Value: true},
	})
	if err != nil {
		t.Fatalf("PublishNewVersion failed: %v", err)
	}
	if v2.Version != 2 || v2.Weight != 55 {
		t.Fatalf("unexpected v2 rule: %+v", v2)
	}
	storedVersions := repo.versions[tenantID.String()+":EMULATOR_RULE"]
	if len(storedVersions) != 2 || storedVersions[0].Weight != 40 || storedVersions[1].Weight != 55 {
		t.Fatalf("expected immutable v1 (weight 40) + v2 (weight 55), got %+v", storedVersions)
	}

	// Disable via publication pointer
	if err := svc.SetRuleStatus(context.Background(), tenantID, "EMULATOR_RULE", false); err != nil {
		t.Fatalf("SetRuleStatus failed: %v", err)
	}
	if inv.count != 3 {
		t.Errorf("expected 3 cache invalidations, got %d", inv.count)
	}
}
