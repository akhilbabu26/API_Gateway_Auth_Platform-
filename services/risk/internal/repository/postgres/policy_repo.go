package postgres

import (
	"context"

	"risk/internal/model"
	"risk/internal/repository/postgres/sqlcgen"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PolicyRepository implements immutable policy versioning and mutable publication pointers.
type PolicyRepository struct {
	pool *pgxpool.Pool
}

// NewPolicyRepository creates a PolicyRepository backed by pgxpool.
func NewPolicyRepository(pool *pgxpool.Pool) *PolicyRepository {
	return &PolicyRepository{pool: pool}
}

func (r *PolicyRepository) ListActivePolicies(ctx context.Context, tenantID uuid.UUID) ([]model.PublishedPolicy, error) {
	var out []model.PublishedPolicy
	err := WithTenantTx(ctx, r.pool, tenantID, func(q *sqlcgen.Queries) error {
		rows, err := q.ListActivePoliciesForTenant(ctx, tenantID)
		if err != nil {
			return err
		}
		out = make([]model.PublishedPolicy, 0, len(rows))
		for _, row := range rows {
			out = append(out, model.PublishedPolicy{
				PolicyVersionID:    row.PolicyVersionID,
				TenantID:           row.TenantID,
				HTTPMethod:         row.HttpMethod,
				RoutePattern:       row.RoutePattern,
				Version:            int(row.Version),
				Priority:           int(row.Priority),
				ChallengeThreshold: int(row.ChallengeThreshold),
				BlockThreshold:     int(row.BlockThreshold),
				IsEnabled:          row.IsEnabled,
				CreatedAt:          row.CreatedAt,
				UpdatedAt:          row.UpdatedAt,
			})
		}
		return nil
	})
	return out, err
}

func (r *PolicyRepository) ListPublishedPolicies(ctx context.Context, tenantID uuid.UUID) ([]model.PublishedPolicy, error) {
	var out []model.PublishedPolicy
	err := WithTenantTx(ctx, r.pool, tenantID, func(q *sqlcgen.Queries) error {
		rows, err := q.ListPublishedPoliciesForTenant(ctx, tenantID)
		if err != nil {
			return err
		}
		out = make([]model.PublishedPolicy, 0, len(rows))
		for _, row := range rows {
			out = append(out, model.PublishedPolicy{
				PolicyVersionID:    row.PolicyVersionID,
				TenantID:           row.TenantID,
				HTTPMethod:         row.HttpMethod,
				RoutePattern:       row.RoutePattern,
				Version:            int(row.Version),
				Priority:           int(row.Priority),
				ChallengeThreshold: int(row.ChallengeThreshold),
				BlockThreshold:     int(row.BlockThreshold),
				IsEnabled:          row.IsEnabled,
				CreatedAt:          row.CreatedAt,
				UpdatedAt:          row.UpdatedAt,
			})
		}
		return nil
	})
	return out, err
}

func (r *PolicyRepository) PublishPolicyVersion(
	ctx context.Context,
	tenantID uuid.UUID,
	httpMethod, routePattern string,
	priority, challengeThreshold, blockThreshold int,
	isEnabled bool,
) (*model.PublishedPolicy, error) {
	var out *model.PublishedPolicy
	err := WithTenantTx(ctx, r.pool, tenantID, func(q *sqlcgen.Queries) error {
		latest, err := q.GetLatestPolicyVersionNumber(ctx, sqlcgen.GetLatestPolicyVersionNumberParams{
			TenantID:     tenantID,
			HttpMethod:   httpMethod,
			RoutePattern: routePattern,
		})
		if err != nil {
			return err
		}

		ver, err := q.InsertPolicyVersion(ctx, sqlcgen.InsertPolicyVersionParams{
			TenantID:           tenantID,
			HttpMethod:         httpMethod,
			RoutePattern:       routePattern,
			Version:            latest + 1,
			Priority:           int16(priority),
			ChallengeThreshold: int16(challengeThreshold),
			BlockThreshold:     int16(blockThreshold),
		})
		if err != nil {
			return err
		}

		if err := q.UpsertPolicyPublication(ctx, sqlcgen.UpsertPolicyPublicationParams{
			TenantID:              tenantID,
			HttpMethod:            httpMethod,
			RoutePattern:          routePattern,
			ActivePolicyVersionID: ver.PolicyVersionID,
			IsEnabled:             isEnabled,
		}); err != nil {
			return err
		}

		out = &model.PublishedPolicy{
			PolicyVersionID:    ver.PolicyVersionID,
			TenantID:           ver.TenantID,
			HTTPMethod:         ver.HttpMethod,
			RoutePattern:       ver.RoutePattern,
			Version:            int(ver.Version),
			Priority:           int(ver.Priority),
			ChallengeThreshold: int(ver.ChallengeThreshold),
			BlockThreshold:     int(ver.BlockThreshold),
			IsEnabled:          isEnabled,
			CreatedAt:          ver.CreatedAt,
			UpdatedAt:          ver.CreatedAt,
		}
		return nil
	})
	return out, err
}
