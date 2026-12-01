package postgres

import (
	"context"
	"encoding/json"
	"errors"

	platformerrs "platform/errors"
	"risk/internal/engine"
	"risk/internal/model"
	"risk/internal/repository/postgres/sqlcgen"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

// SaveEvaluationParams holds all outputs of a single risk evaluation to persist atomically.
type SaveEvaluationParams struct {
	TenantID       uuid.UUID
	DeviceID       uuid.UUID
	EventID        uuid.UUID
	IdempotencyKey string
	RequestHash    string
	Assessment     engine.AssessmentOutput
	Decision       engine.DecisionOutput
}

// RiskRepository implements atomic assessment + decision persistence and history queries.
type RiskRepository struct {
	pool *pgxpool.Pool
}

// NewRiskRepository creates a RiskRepository backed by pgxpool.
func NewRiskRepository(pool *pgxpool.Pool) *RiskRepository {
	return &RiskRepository{pool: pool}
}

func (r *RiskRepository) GetEvaluationByIdempotencyKey(ctx context.Context, tenantID uuid.UUID, key string) (*model.EvaluationResponse, string, error) {
	var resp *model.EvaluationResponse
	var reqHash string

	err := WithTenantTx(ctx, r.pool, tenantID, func(q *sqlcgen.Queries) error {
		var err error
		resp, reqHash, err = loadEvaluationByIdemKey(ctx, q, tenantID, key)
		return err
	})
	if err != nil {
		return nil, "", err
	}
	return resp, reqHash, nil
}

func (r *RiskRepository) SaveEvaluationTx(ctx context.Context, params SaveEvaluationParams) (*model.EvaluationResponse, string, bool, error) {
	var resp *model.EvaluationResponse
	var existingHash string
	var replayed bool

	err := WithTenantTx(ctx, r.pool, params.TenantID, func(q *sqlcgen.Queries) error {
		var pgIdem pgtype.Text
		if params.IdempotencyKey != "" {
			pgIdem = pgtype.Text{String: params.IdempotencyKey, Valid: true}
		}

		inserted, err := q.InsertAssessment(ctx, sqlcgen.InsertAssessmentParams{
			TenantID:       params.TenantID,
			DeviceID:       params.DeviceID,
			EventID:        params.EventID,
			IdempotencyKey: pgIdem,
			RequestHash:    params.RequestHash,
			Score:          int16(params.Assessment.Score),
			RiskTier:       string(params.Assessment.RiskTier),
			RuleSetHash:    "",
			Explanation:    params.Assessment.Explanation,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) && params.IdempotencyKey != "" {
				existing, hash, lerr := loadEvaluationByIdemKey(ctx, q, params.TenantID, params.IdempotencyKey)
				if lerr != nil {
					return lerr
				}
				resp = existing
				existingHash = hash
				replayed = true
				return nil
			}
			return err
		}

		triggeredSummaries := make([]model.TriggeredRuleSummary, 0, len(params.Assessment.TriggeredRules))
		for _, tr := range params.Assessment.TriggeredRules {
			detailJSON, merr := json.Marshal(tr.MatchedDetail)
			if merr != nil {
				detailJSON = []byte("{}")
			}
			if err := q.InsertTriggeredRule(ctx, sqlcgen.InsertTriggeredRuleParams{
				AssessmentID:  inserted.AssessmentID,
				TenantID:      params.TenantID,
				RuleVersionID: tr.RuleVersionID,
				RuleCode:      tr.Code,
				RuleVersion:   int32(tr.Version),
				WeightApplied: int16(tr.Weight),
				Reason:        tr.Reason,
				MatchedDetail: detailJSON,
			}); err != nil {
				return err
			}
			triggeredSummaries = append(triggeredSummaries, model.TriggeredRuleSummary{
				RuleVersionID: tr.RuleVersionID,
				Code:          tr.Code,
				Version:       tr.Version,
				Weight:        tr.Weight,
				Reason:        tr.Reason,
			})
		}

		var pgPolicyID pgtype.UUID
		if params.Decision.PolicyVersionID != nil && *params.Decision.PolicyVersionID != uuid.Nil {
			pgPolicyID = pgtype.UUID{Bytes: *params.Decision.PolicyVersionID, Valid: true}
		}

		decRow, err := q.InsertDecision(ctx, sqlcgen.InsertDecisionParams{
			TenantID:        params.TenantID,
			AssessmentID:    inserted.AssessmentID,
			PolicyVersionID: pgPolicyID,
			HttpMethod:      params.Decision.MatchedMethod,
			RoutePattern:    params.Decision.MatchedPattern,
			Decision:        string(params.Decision.Action),
			Reason:          params.Decision.Reason,
		})
		if err != nil {
			return err
		}

		if err := q.UpdateDeviceRiskSummary(ctx, sqlcgen.UpdateDeviceRiskSummaryParams{
			TenantID:        params.TenantID,
			DeviceID:        params.DeviceID,
			LatestRiskScore: int16(params.Assessment.Score),
			LatestRiskTier:  string(params.Assessment.RiskTier),
		}); err != nil {
			return err
		}

		resp = &model.EvaluationResponse{
			Assessment: model.AssessmentSummary{
				AssessmentID:   inserted.AssessmentID,
				DeviceID:       inserted.DeviceID,
				Score:          int(inserted.Score),
				RiskTier:       model.RiskTier(inserted.RiskTier),
				TriggeredRules: triggeredSummaries,
				Explanation:    inserted.Explanation,
				EvaluatedAt:    inserted.CreatedAt,
			},
			Decision: model.DecisionSummary{
				DecisionID:      decRow.DecisionID,
				Action:          model.DecisionAction(decRow.Decision),
				PolicyVersionID: params.Decision.PolicyVersionID,
				PolicyVersion:   params.Decision.PolicyVersion,
				HTTPMethod:      decRow.HttpMethod,
				RoutePattern:    decRow.RoutePattern,
				Reason:          decRow.Reason,
			},
		}
		existingHash = params.RequestHash
		return nil
	})
	if err != nil {
		return nil, "", false, err
	}
	return resp, existingHash, replayed, nil
}

func (r *RiskRepository) ListAssessmentsForDevice(ctx context.Context, tenantID, deviceID uuid.UUID, limit, offset int) ([]model.AssessmentHistoryItem, error) {
	var out []model.AssessmentHistoryItem
	err := WithTenantTx(ctx, r.pool, tenantID, func(q *sqlcgen.Queries) error {
		rows, err := q.ListAssessmentsForDevice(ctx, sqlcgen.ListAssessmentsForDeviceParams{
			TenantID: tenantID,
			DeviceID: deviceID,
			Limit:    int32(limit),
			Offset:   int32(offset),
		})
		if err != nil {
			return err
		}
		out = make([]model.AssessmentHistoryItem, 0, len(rows))
		for _, row := range rows {
			var policyID *uuid.UUID
			if row.PolicyVersionID.Valid {
				id := uuid.UUID(row.PolicyVersionID.Bytes)
				policyID = &id
			}
			var decisionID uuid.UUID
			if row.DecisionID.Valid {
				decisionID = uuid.UUID(row.DecisionID.Bytes)
			}
			out = append(out, model.AssessmentHistoryItem{
				AssessmentID:    row.AssessmentID,
				DeviceID:        row.DeviceID,
				EventID:         row.EventID,
				Score:           int(row.Score),
				RiskTier:        model.RiskTier(row.RiskTier),
				Explanation:     row.Explanation,
				CreatedAt:       row.CreatedAt,
				DecisionID:      decisionID,
				PolicyVersionID: policyID,
				HTTPMethod:      row.HttpMethod.String,
				RoutePattern:    row.RoutePattern.String,
				Action:          model.DecisionAction(row.Decision.String),
				DecisionReason:  row.DecisionReason.String,
			})
		}
		return nil
	})
	return out, err
}

func loadEvaluationByIdemKey(ctx context.Context, q *sqlcgen.Queries, tenantID uuid.UUID, key string) (*model.EvaluationResponse, string, error) {
	a, err := q.GetAssessmentByIdempotencyKey(ctx, sqlcgen.GetAssessmentByIdempotencyKeyParams{
		TenantID:       tenantID,
		IdempotencyKey: pgtype.Text{String: key, Valid: true},
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, "", platformerrs.ErrNotFound
		}
		return nil, "", err
	}

	rules, err := q.ListTriggeredRulesForAssessment(ctx, sqlcgen.ListTriggeredRulesForAssessmentParams{
		TenantID:     tenantID,
		AssessmentID: a.AssessmentID,
	})
	if err != nil {
		return nil, "", err
	}

	dec, err := q.GetDecisionByAssessmentID(ctx, sqlcgen.GetDecisionByAssessmentIDParams{
		TenantID:     tenantID,
		AssessmentID: a.AssessmentID,
	})
	if err != nil {
		return nil, "", err
	}

	triggered := make([]model.TriggeredRuleSummary, 0, len(rules))
	for _, tr := range rules {
		triggered = append(triggered, model.TriggeredRuleSummary{
			RuleVersionID: tr.RuleVersionID,
			Code:          tr.RuleCode,
			Version:       int(tr.RuleVersion),
			Weight:        int(tr.WeightApplied),
			Reason:        tr.Reason,
		})
	}

	var policyID *uuid.UUID
	if dec.PolicyVersionID.Valid {
		id := uuid.UUID(dec.PolicyVersionID.Bytes)
		policyID = &id
	}

	return &model.EvaluationResponse{
		Assessment: model.AssessmentSummary{
			AssessmentID:   a.AssessmentID,
			DeviceID:       a.DeviceID,
			Score:          int(a.Score),
			RiskTier:       model.RiskTier(a.RiskTier),
			TriggeredRules: triggered,
			Explanation:    a.Explanation,
			EvaluatedAt:    a.CreatedAt,
		},
		Decision: model.DecisionSummary{
			DecisionID:      dec.DecisionID,
			Action:          model.DecisionAction(dec.Decision),
			PolicyVersionID: policyID,
			HTTPMethod:      dec.HttpMethod,
			RoutePattern:    dec.RoutePattern,
			Reason:          dec.Reason,
		},
	}, a.RequestHash, nil
}
