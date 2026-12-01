package service

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"risk/internal/model"

	"github.com/google/uuid"
)

// ErrInvalidPolicy indicates a policy configuration failed validation (HTTP 422).
var ErrInvalidPolicy = errors.New("invalid policy definition")

var validPolicyMethods = []string{"GET", "POST", "PUT", "PATCH", "DELETE", "*"}

// PolicyRepository defines tenant-scoped persistence for immutable policy versions and publications.
type PolicyRepository interface {
	ListActivePolicies(ctx context.Context, tenantID uuid.UUID) ([]model.PublishedPolicy, error)
	ListPublishedPolicies(ctx context.Context, tenantID uuid.UUID) ([]model.PublishedPolicy, error)
	PublishPolicyVersion(ctx context.Context, tenantID uuid.UUID, httpMethod, routePattern string, priority, challengeThreshold, blockThreshold int, isEnabled bool) (*model.PublishedPolicy, error)
}

// PolicyCacheInvalidator invalidates cached policies when a tenant's policy publication changes.
type PolicyCacheInvalidator interface {
	InvalidatePolicies(ctx context.Context, tenantID uuid.UUID)
}

// UpsertPolicyInput captures admin input for publishing a new immutable policy version.
type UpsertPolicyInput struct {
	HTTPMethod         string
	RoutePattern       string
	Priority           int
	ChallengeThreshold int
	BlockThreshold     int
	IsEnabled          *bool
}

// PolicyService manages threshold-based tenant and route policies.
type PolicyService struct {
	repo        PolicyRepository
	invalidator PolicyCacheInvalidator
}

// NewPolicyService creates a PolicyService.
func NewPolicyService(repo PolicyRepository, invalidator PolicyCacheInvalidator) *PolicyService {
	return &PolicyService{
		repo:        repo,
		invalidator: invalidator,
	}
}

// PublishPolicy appends an immutable policy version and updates the publication pointer.
func (s *PolicyService) PublishPolicy(ctx context.Context, tenantID uuid.UUID, in UpsertPolicyInput) (*model.PublishedPolicy, error) {
	method := strings.ToUpper(strings.TrimSpace(in.HTTPMethod))
	if method == "" {
		method = "*"
	}
	if !slices.Contains(validPolicyMethods, method) {
		return nil, fmt.Errorf("%w: unsupported http_method %q", ErrInvalidPolicy, method)
	}

	route := strings.TrimSpace(in.RoutePattern)
	if route == "" || len(route) > 255 || (route != "*" && !strings.HasPrefix(route, "/")) {
		return nil, fmt.Errorf("%w: route_pattern must be '*' or start with '/' (max 255 chars)", ErrInvalidPolicy)
	}

	if in.ChallengeThreshold < 0 || in.ChallengeThreshold > 100 {
		return nil, fmt.Errorf("%w: challenge_threshold must be between 0 and 100", ErrInvalidPolicy)
	}
	if in.BlockThreshold < in.ChallengeThreshold || in.BlockThreshold > 100 {
		return nil, fmt.Errorf("%w: block_threshold must be between challenge_threshold and 100", ErrInvalidPolicy)
	}

	priority := in.Priority
	if priority <= 0 {
		priority = 100
	}
	enabled := true
	if in.IsEnabled != nil {
		enabled = *in.IsEnabled
	}

	pol, err := s.repo.PublishPolicyVersion(ctx, tenantID, method, route, priority, in.ChallengeThreshold, in.BlockThreshold, enabled)
	if err != nil {
		return nil, err
	}
	if s.invalidator != nil {
		s.invalidator.InvalidatePolicies(ctx, tenantID)
	}
	return pol, nil
}

// ListPublishedPolicies returns all published policies for a tenant.
func (s *PolicyService) ListPublishedPolicies(ctx context.Context, tenantID uuid.UUID) ([]model.PublishedPolicy, error) {
	return s.repo.ListPublishedPolicies(ctx, tenantID)
}
