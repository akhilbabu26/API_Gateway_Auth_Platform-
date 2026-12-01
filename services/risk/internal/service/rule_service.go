package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	platformerrs "platform/errors"
	"risk/internal/engine"
	"risk/internal/model"

	"github.com/google/uuid"
)

// ErrInvalidRule indicates a rule definition failed AST, field allowlist, or bounds validation (HTTP 422).
var ErrInvalidRule = errors.New("invalid rule definition")

var validRuleCodePattern = regexp.MustCompile(`^[A-Z0-9_]{2,64}$`)

// RuleRepository defines tenant-scoped persistence for immutable rule versions and publications.
type RuleRepository interface {
	ListActiveRules(ctx context.Context, tenantID uuid.UUID) ([]model.PublishedRule, error)
	ListPublishedRules(ctx context.Context, tenantID uuid.UUID) ([]model.PublishedRule, error)
	CreateRuleV1(ctx context.Context, tenantID uuid.UUID, code, name string, priority, weight int, condJSON []byte) (*model.PublishedRule, error)
	PublishNewVersion(ctx context.Context, tenantID uuid.UUID, code, name string, priority, weight int, condJSON []byte) (*model.PublishedRule, error)
	SetRuleEnabled(ctx context.Context, tenantID uuid.UUID, code string, enabled bool) error
}

// RuleCacheInvalidator invalidates cached rules when a tenant's rule publication changes.
type RuleCacheInvalidator interface {
	InvalidateRules(ctx context.Context, tenantID uuid.UUID)
}

// UpsertRuleInput captures admin input for creating or publishing a new rule version.
type UpsertRuleInput struct {
	Code      string
	Name      string
	Priority  int
	Weight    int
	Condition engine.Condition
}

// RuleService manages validated, immutably versioned risk rules.
type RuleService struct {
	repo        RuleRepository
	invalidator RuleCacheInvalidator
}

// NewRuleService creates a RuleService.
func NewRuleService(repo RuleRepository, invalidator RuleCacheInvalidator) *RuleService {
	return &RuleService{
		repo:        repo,
		invalidator: invalidator,
	}
}

// CreateRule creates v1 of a rule and publishes it as enabled.
func (s *RuleService) CreateRule(ctx context.Context, tenantID uuid.UUID, in UpsertRuleInput) (*model.PublishedRule, error) {
	code := strings.ToUpper(strings.TrimSpace(in.Code))
	condBytes, name, priority, err := validateRuleInput(code, in)
	if err != nil {
		return nil, err
	}

	active, err := s.repo.ListActiveRules(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if err := engine.ValidateRuleCount(len(active) + 1); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidRule, err)
	}

	created, err := s.repo.CreateRuleV1(ctx, tenantID, code, name, priority, in.Weight, condBytes)
	if err != nil {
		return nil, err
	}
	if s.invalidator != nil {
		s.invalidator.InvalidateRules(ctx, tenantID)
	}
	return created, nil
}

// PublishNewVersion appends an immutable v+1 rule version and updates the publication pointer.
func (s *RuleService) PublishNewVersion(ctx context.Context, tenantID uuid.UUID, in UpsertRuleInput) (*model.PublishedRule, error) {
	code := strings.ToUpper(strings.TrimSpace(in.Code))
	condBytes, name, priority, err := validateRuleInput(code, in)
	if err != nil {
		return nil, err
	}

	updated, err := s.repo.PublishNewVersion(ctx, tenantID, code, name, priority, in.Weight, condBytes)
	if err != nil {
		return nil, err
	}
	if s.invalidator != nil {
		s.invalidator.InvalidateRules(ctx, tenantID)
	}
	return updated, nil
}

// SetRuleStatus toggles the mutable publication pointer without mutating historical rule versions.
func (s *RuleService) SetRuleStatus(ctx context.Context, tenantID uuid.UUID, code string, enabled bool) error {
	normalized := strings.ToUpper(strings.TrimSpace(code))
	if !validRuleCodePattern.MatchString(normalized) {
		return fmt.Errorf("%w: invalid rule code", platformerrs.ErrBadRequest)
	}

	if enabled {
		active, err := s.repo.ListActiveRules(ctx, tenantID)
		if err != nil {
			return err
		}
		alreadyActive := false
		for _, r := range active {
			if r.Code == normalized {
				alreadyActive = true
				break
			}
		}
		if !alreadyActive {
			if err := engine.ValidateRuleCount(len(active) + 1); err != nil {
				return fmt.Errorf("%w: %v", ErrInvalidRule, err)
			}
		}
	}

	if err := s.repo.SetRuleEnabled(ctx, tenantID, normalized, enabled); err != nil {
		return err
	}
	if s.invalidator != nil {
		s.invalidator.InvalidateRules(ctx, tenantID)
	}
	return nil
}

// ListPublishedRules lists all published rules and their current version/status for a tenant.
func (s *RuleService) ListPublishedRules(ctx context.Context, tenantID uuid.UUID) ([]model.PublishedRule, error) {
	return s.repo.ListPublishedRules(ctx, tenantID)
}

func validateRuleInput(code string, in UpsertRuleInput) ([]byte, string, int, error) {
	if !validRuleCodePattern.MatchString(code) {
		return nil, "", 0, fmt.Errorf("%w: code must be 2-64 uppercase alphanumeric or underscore characters", ErrInvalidRule)
	}
	name := strings.TrimSpace(in.Name)
	if name == "" || len(name) > 128 {
		return nil, "", 0, fmt.Errorf("%w: name must be 1-128 characters", ErrInvalidRule)
	}
	if in.Weight < 0 || in.Weight > 100 {
		return nil, "", 0, fmt.Errorf("%w: weight must be between 0 and 100", ErrInvalidRule)
	}
	priority := in.Priority
	if priority <= 0 {
		priority = 100
	}
	if err := engine.ValidateCondition(in.Condition); err != nil {
		return nil, "", 0, fmt.Errorf("%w: %v", ErrInvalidRule, err)
	}
	condBytes, err := json.Marshal(in.Condition)
	if err != nil {
		return nil, "", 0, fmt.Errorf("%w: failed to serialize condition", ErrInvalidRule)
	}
	return condBytes, name, priority, nil
}
