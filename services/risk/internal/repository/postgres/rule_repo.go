package postgres

import (
	"context"
	"encoding/json"

	platformerrs "platform/errors"
	"risk/internal/model"
	"risk/internal/repository/postgres/sqlcgen"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// RuleRepository implements immutable rule versioning and mutable publication pointers.
type RuleRepository struct {
	pool *pgxpool.Pool
}

// NewRuleRepository creates a RuleRepository backed by pgxpool.
func NewRuleRepository(pool *pgxpool.Pool) *RuleRepository {
	return &RuleRepository{pool: pool}
}

func (r *RuleRepository) ListActiveRules(ctx context.Context, tenantID uuid.UUID) ([]model.PublishedRule, error) {
	var out []model.PublishedRule
	err := WithTenantTx(ctx, r.pool, tenantID, func(q *sqlcgen.Queries) error {
		rows, err := q.ListActiveRulesForTenant(ctx, tenantID)
		if err != nil {
			return err
		}
		out = make([]model.PublishedRule, 0, len(rows))
		for _, row := range rows {
			out = append(out, model.PublishedRule{
				RuleVersionID: row.RuleVersionID,
				TenantID:      row.TenantID,
				Code:          row.Code,
				Name:          row.Name,
				Version:       int(row.Version),
				Priority:      int(row.Priority),
				Weight:        int(row.Weight),
				ConditionJSON: json.RawMessage(row.ConditionJson),
				IsEnabled:     row.IsEnabled,
				CreatedAt:     row.CreatedAt,
				UpdatedAt:     row.UpdatedAt,
			})
		}
		return nil
	})
	return out, err
}

func (r *RuleRepository) ListPublishedRules(ctx context.Context, tenantID uuid.UUID) ([]model.PublishedRule, error) {
	var out []model.PublishedRule
	err := WithTenantTx(ctx, r.pool, tenantID, func(q *sqlcgen.Queries) error {
		rows, err := q.ListPublishedRulesForTenant(ctx, tenantID)
		if err != nil {
			return err
		}
		out = make([]model.PublishedRule, 0, len(rows))
		for _, row := range rows {
			out = append(out, model.PublishedRule{
				RuleVersionID: row.RuleVersionID,
				TenantID:      row.TenantID,
				Code:          row.Code,
				Name:          row.Name,
				Version:       int(row.Version),
				Priority:      int(row.Priority),
				Weight:        int(row.Weight),
				ConditionJSON: json.RawMessage(row.ConditionJson),
				IsEnabled:     row.IsEnabled,
				CreatedAt:     row.CreatedAt,
				UpdatedAt:     row.UpdatedAt,
			})
		}
		return nil
	})
	return out, err
}

func (r *RuleRepository) CreateRuleV1(ctx context.Context, tenantID uuid.UUID, code, name string, priority, weight int, condJSON []byte) (*model.PublishedRule, error) {
	var out *model.PublishedRule
	err := WithTenantTx(ctx, r.pool, tenantID, func(q *sqlcgen.Queries) error {
		latest, err := q.GetLatestRuleVersionNumber(ctx, sqlcgen.GetLatestRuleVersionNumberParams{
			TenantID: tenantID,
			Code:     code,
		})
		if err != nil {
			return err
		}
		if latest > 0 {
			return platformerrs.ErrConflict
		}

		ver, err := q.InsertRuleVersion(ctx, sqlcgen.InsertRuleVersionParams{
			TenantID:      tenantID,
			Code:          code,
			Name:          name,
			Version:       1,
			Priority:      int16(priority),
			Weight:        int16(weight),
			ConditionJson: condJSON,
		})
		if err != nil {
			return err
		}

		if err := q.UpsertRulePublication(ctx, sqlcgen.UpsertRulePublicationParams{
			TenantID:            tenantID,
			Code:                code,
			ActiveRuleVersionID: ver.RuleVersionID,
			IsEnabled:           true,
		}); err != nil {
			return err
		}

		out = &model.PublishedRule{
			RuleVersionID: ver.RuleVersionID,
			TenantID:      ver.TenantID,
			Code:          ver.Code,
			Name:          ver.Name,
			Version:       int(ver.Version),
			Priority:      int(ver.Priority),
			Weight:        int(ver.Weight),
			ConditionJSON: json.RawMessage(ver.ConditionJson),
			IsEnabled:     true,
			CreatedAt:     ver.CreatedAt,
			UpdatedAt:     ver.CreatedAt,
		}
		return nil
	})
	return out, err
}

func (r *RuleRepository) PublishNewVersion(ctx context.Context, tenantID uuid.UUID, code, name string, priority, weight int, condJSON []byte) (*model.PublishedRule, error) {
	var out *model.PublishedRule
	err := WithTenantTx(ctx, r.pool, tenantID, func(q *sqlcgen.Queries) error {
		latest, err := q.GetLatestRuleVersionNumber(ctx, sqlcgen.GetLatestRuleVersionNumberParams{
			TenantID: tenantID,
			Code:     code,
		})
		if err != nil {
			return err
		}
		if latest == 0 {
			return platformerrs.ErrNotFound
		}

		ver, err := q.InsertRuleVersion(ctx, sqlcgen.InsertRuleVersionParams{
			TenantID:      tenantID,
			Code:          code,
			Name:          name,
			Version:       latest + 1,
			Priority:      int16(priority),
			Weight:        int16(weight),
			ConditionJson: condJSON,
		})
		if err != nil {
			return err
		}

		if err := q.UpsertRulePublication(ctx, sqlcgen.UpsertRulePublicationParams{
			TenantID:            tenantID,
			Code:                code,
			ActiveRuleVersionID: ver.RuleVersionID,
			IsEnabled:           true,
		}); err != nil {
			return err
		}

		out = &model.PublishedRule{
			RuleVersionID: ver.RuleVersionID,
			TenantID:      ver.TenantID,
			Code:          ver.Code,
			Name:          ver.Name,
			Version:       int(ver.Version),
			Priority:      int(ver.Priority),
			Weight:        int(ver.Weight),
			ConditionJSON: json.RawMessage(ver.ConditionJson),
			IsEnabled:     true,
			CreatedAt:     ver.CreatedAt,
			UpdatedAt:     ver.CreatedAt,
		}
		return nil
	})
	return out, err
}

func (r *RuleRepository) SetRuleEnabled(ctx context.Context, tenantID uuid.UUID, code string, enabled bool) error {
	return WithTenantTx(ctx, r.pool, tenantID, func(q *sqlcgen.Queries) error {
		rows, err := q.SetRulePublicationEnabled(ctx, sqlcgen.SetRulePublicationEnabledParams{
			TenantID:  tenantID,
			Code:      code,
			IsEnabled: enabled,
		})
		if err != nil {
			return err
		}
		if rows == 0 {
			return platformerrs.ErrNotFound
		}
		return nil
	})
}
