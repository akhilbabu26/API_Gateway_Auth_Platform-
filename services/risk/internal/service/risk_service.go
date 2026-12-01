package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	platformerrs "platform/errors"
	"risk/internal/engine"
	"risk/internal/model"
	riskpg "risk/internal/repository/postgres"

	"github.com/google/uuid"
	"golang.org/x/sync/singleflight"
)

// ErrIdempotencyMismatch indicates an Idempotency-Key was reused with a different request payload (HTTP 409).
var ErrIdempotencyMismatch = errors.New("idempotency key reused with a different request payload")

// RiskCache abstracts Redis acceleration and degraded-mode signaling.
type RiskCache interface {
	IsDegraded() bool
	GetIdempotent(ctx context.Context, tenantID uuid.UUID, key string) (*model.EvaluationResponse, string, bool)
	SetIdempotent(ctx context.Context, tenantID uuid.UUID, key, requestHash string, resp *model.EvaluationResponse)
	GetOrLoadActiveRules(ctx context.Context, tenantID uuid.UUID, loader func(context.Context) ([]model.PublishedRule, error)) ([]model.PublishedRule, bool, error)
	GetOrLoadActivePolicies(ctx context.Context, tenantID uuid.UUID, loader func(context.Context) ([]model.PublishedPolicy, error)) ([]model.PublishedPolicy, bool, error)
	SetLatestDeviceEvaluation(ctx context.Context, tenantID, deviceID uuid.UUID, resp *model.EvaluationResponse)
}

// RiskRepository defines durable assessment + decision persistence and audit history queries.
type RiskRepository interface {
	GetEvaluationByIdempotencyKey(ctx context.Context, tenantID uuid.UUID, key string) (*model.EvaluationResponse, string, error)
	SaveEvaluationTx(ctx context.Context, params riskpg.SaveEvaluationParams) (*model.EvaluationResponse, string, bool, error)
	ListAssessmentsForDevice(ctx context.Context, tenantID, deviceID uuid.UUID, limit, offset int) ([]model.AssessmentHistoryItem, error)
}

// EvaluateRiskInput captures a Gateway risk evaluation request.
type EvaluateRiskInput struct {
	DeviceID       *uuid.UUID
	UserID         *uuid.UUID
	HTTPMethod     string
	Route          string
	IdempotencyKey string
	ClientIP       *netip.Addr
	Signals        TelemetrySignalInput
}

// RiskService orchestrates telemetry ingestion, rule evaluation, scoring, policy decisioning, and persistence.
type RiskService struct {
	deviceSvc    *DeviceService
	telemetrySvc *TelemetryService
	ruleRepo     RuleRepository
	policyRepo   PolicyRepository
	riskRepo     RiskRepository
	cache        RiskCache
	evalGroup    singleflight.Group
}

// NewRiskService creates a RiskService (with optional Redis RiskCache).
func NewRiskService(
	deviceSvc *DeviceService,
	telemetrySvc *TelemetryService,
	ruleRepo RuleRepository,
	policyRepo PolicyRepository,
	riskRepo RiskRepository,
	cache ...RiskCache,
) *RiskService {
	var rc RiskCache
	if len(cache) > 0 {
		rc = cache[0]
	}
	return &RiskService{
		deviceSvc:    deviceSvc,
		telemetrySvc: telemetrySvc,
		ruleRepo:     ruleRepo,
		policyRepo:   policyRepo,
		riskRepo:     riskRepo,
		cache:        rc,
	}
}

type evalFlightResult struct {
	resp        *model.EvaluationResponse
	requestHash string
	replayed    bool
}

// Evaluate executes an end-to-end risk assessment and policy decision.
func (s *RiskService) Evaluate(ctx context.Context, tenantID uuid.UUID, in EvaluateRiskInput) (*model.EvaluationResponse, bool, error) {
	idemKey := strings.TrimSpace(in.IdempotencyKey)
	if len(idemKey) > 128 {
		return nil, false, fmt.Errorf("%w: Idempotency-Key exceeds maximum length of 128", platformerrs.ErrBadRequest)
	}

	reqHash := computeEvaluateRequestHash(tenantID, in)

	// 1. Fast Redis idempotency check (acceleration only)
	if idemKey != "" && s.cache != nil {
		if cachedResp, cachedHash, hit := s.cache.GetIdempotent(ctx, tenantID, idemKey); hit {
			if cachedHash != reqHash {
				return nil, false, ErrIdempotencyMismatch
			}
			out := *cachedResp
			out.DegradedMode = s.cache.IsDegraded()
			return &out, true, nil
		}
	}

	// 2. Durable PostgreSQL idempotency check
	if idemKey != "" {
		existing, existingHash, err := s.riskRepo.GetEvaluationByIdempotencyKey(ctx, tenantID, idemKey)
		if err == nil {
			if existingHash != reqHash {
				return nil, false, ErrIdempotencyMismatch
			}
			if s.cache != nil {
				s.cache.SetIdempotent(ctx, tenantID, idemKey, existingHash, existing)
			}
			out := *existing
			if s.cache != nil {
				out.DegradedMode = s.cache.IsDegraded()
			}
			return &out, true, nil
		}
		if !errors.Is(err, platformerrs.ErrNotFound) {
			return nil, false, err
		}
	}

	// 3. Coalesce concurrent in-flight duplicate requests sharing the same Idempotency-Key
	if idemKey != "" {
		flightKey := tenantID.String() + ":" + idemKey
		res, err, shared := s.evalGroup.Do(flightKey, func() (any, error) {
			saved, savedHash, replayed, err := s.evaluateAndPersist(ctx, tenantID, in, idemKey, reqHash)
			if err != nil {
				return nil, err
			}
			return evalFlightResult{
				resp:        saved,
				requestHash: savedHash,
				replayed:    replayed,
			}, nil
		})
		if err != nil {
			return nil, false, err
		}
		fr := res.(evalFlightResult)
		if fr.requestHash != reqHash {
			return nil, false, ErrIdempotencyMismatch
		}
		out := *fr.resp
		return &out, fr.replayed || shared, nil
	}

	saved, _, replayed, err := s.evaluateAndPersist(ctx, tenantID, in, "", reqHash)
	if err != nil {
		return nil, false, err
	}
	return saved, replayed, nil
}

func (s *RiskService) evaluateAndPersist(
	ctx context.Context,
	tenantID uuid.UUID,
	in EvaluateRiskInput,
	idemKey string,
	reqHash string,
) (*model.EvaluationResponse, string, bool, error) {
	// Ingest telemetry & build server-derived EvaluationContext
	telRes, err := s.telemetrySvc.Ingest(ctx, tenantID, IngestTelemetryInput{
		DeviceID:       in.DeviceID,
		UserID:         in.UserID,
		IdempotencyKey: idemKey,
		ClientIP:       in.ClientIP,
		Signals:        in.Signals,
	})
	if err != nil {
		return nil, "", false, err
	}

	degraded := false
	var pubRules []model.PublishedRule
	if s.cache != nil {
		var rDegraded bool
		pubRules, rDegraded, err = s.cache.GetOrLoadActiveRules(ctx, tenantID, func(c context.Context) ([]model.PublishedRule, error) {
			return s.ruleRepo.ListActiveRules(c, tenantID)
		})
		degraded = degraded || rDegraded
	} else {
		pubRules, err = s.ruleRepo.ListActiveRules(ctx, tenantID)
	}
	if err != nil {
		return nil, "", false, err
	}

	activeRules := make([]engine.ActiveRule, 0, len(pubRules))
	for _, pr := range pubRules {
		var cond engine.Condition
		if err := json.Unmarshal(pr.ConditionJSON, &cond); err != nil {
			continue
		}
		activeRules = append(activeRules, engine.ActiveRule{
			RuleVersionID: pr.RuleVersionID,
			Code:          pr.Code,
			Name:          pr.Name,
			Version:       pr.Version,
			Priority:      pr.Priority,
			Weight:        pr.Weight,
			Condition:     cond,
		})
	}

	assessment := engine.Score(telRes.EvalContext, activeRules)

	var pubPolicies []model.PublishedPolicy
	if s.cache != nil {
		var pDegraded bool
		pubPolicies, pDegraded, err = s.cache.GetOrLoadActivePolicies(ctx, tenantID, func(c context.Context) ([]model.PublishedPolicy, error) {
			return s.policyRepo.ListActivePolicies(c, tenantID)
		})
		degraded = degraded || pDegraded
	} else {
		pubPolicies, err = s.policyRepo.ListActivePolicies(ctx, tenantID)
	}
	if err != nil {
		return nil, "", false, err
	}

	activePolicies := make([]engine.ActivePolicy, 0, len(pubPolicies))
	for _, pp := range pubPolicies {
		activePolicies = append(activePolicies, engine.ActivePolicy{
			PolicyVersionID:    pp.PolicyVersionID,
			HTTPMethod:         pp.HTTPMethod,
			RoutePattern:       pp.RoutePattern,
			Version:            pp.Version,
			Priority:           pp.Priority,
			ChallengeThreshold: pp.ChallengeThreshold,
			BlockThreshold:     pp.BlockThreshold,
		})
	}

	decision := engine.Decide(assessment, telRes.Device.Status, in.HTTPMethod, in.Route, activePolicies)

	saved, existingHash, replayed, err := s.riskRepo.SaveEvaluationTx(ctx, riskpg.SaveEvaluationParams{
		TenantID:       tenantID,
		DeviceID:       telRes.Device.DeviceID,
		EventID:        telRes.Event.EventID,
		IdempotencyKey: idemKey,
		RequestHash:    reqHash,
		Assessment:     assessment,
		Decision:       decision,
	})
	if err != nil {
		return nil, "", false, err
	}
	if replayed && existingHash != reqHash {
		return nil, "", false, ErrIdempotencyMismatch
	}

	saved.DegradedMode = degraded
	if s.cache != nil {
		s.cache.SetLatestDeviceEvaluation(ctx, tenantID, telRes.Device.DeviceID, saved)
		if idemKey != "" {
			s.cache.SetIdempotent(ctx, tenantID, idemKey, existingHash, saved)
		}
	}

	return saved, existingHash, replayed, nil
}

// ListDeviceHistory returns paginated assessment & decision history for a tenant's device.
func (s *RiskService) ListDeviceHistory(ctx context.Context, tenantID, deviceID uuid.UUID, limit, offset int) ([]model.AssessmentHistoryItem, error) {
	if _, err := s.deviceSvc.GetDevice(ctx, tenantID, deviceID); err != nil {
		return nil, err
	}
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	if offset < 0 {
		offset = 0
	}
	return s.riskRepo.ListAssessmentsForDevice(ctx, tenantID, deviceID, limit, offset)
}

func computeEvaluateRequestHash(tenantID uuid.UUID, in EvaluateRiskInput) string {
	canonical := struct {
		TenantID uuid.UUID            `json:"tenant_id"`
		DeviceID *uuid.UUID           `json:"device_id,omitempty"`
		UserID   *uuid.UUID           `json:"user_id,omitempty"`
		Method   string               `json:"http_method"`
		Route    string               `json:"route"`
		Signals  TelemetrySignalInput `json:"signals"`
	}{
		TenantID: tenantID,
		DeviceID: in.DeviceID,
		UserID:   in.UserID,
		Method:   strings.ToUpper(strings.TrimSpace(in.HTTPMethod)),
		Route:    strings.TrimSpace(in.Route),
		Signals:  in.Signals,
	}
	b, _ := json.Marshal(canonical)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
