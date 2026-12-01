package service

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"

	"risk/internal/model"
	"risk/internal/repository/cache"
	riskpg "risk/internal/repository/postgres"

	"github.com/google/uuid"
)

type countingRiskRepo struct {
	*memRiskRepo
	saveCalls atomic.Int32
}

func (c *countingRiskRepo) SaveEvaluationTx(ctx context.Context, params riskpg.SaveEvaluationParams) (*model.EvaluationResponse, string, bool, error) {
	c.saveCalls.Add(1)
	return c.memRiskRepo.SaveEvaluationTx(ctx, params)
}

func TestRiskService_ConcurrentIdempotencyAndDegradedRedis(t *testing.T) {
	devRepo := newMemDeviceRepo()
	devSvc := NewDeviceService(devRepo, "concurrent-test-pepper-32-chars-min")
	telRepo := newMemTelemetryRepo()
	telSvc := NewTelemetryService(devSvc, telRepo)
	ruleRepo := newMemRuleRepo()
	polRepo := newMemPolicyRepo()
	polSvc := NewPolicyService(polRepo, nil)
	riskRepo := &countingRiskRepo{memRiskRepo: newMemRiskRepo()}

	tenantID := uuid.New()
	condBytes, _ := json.Marshal(map[string]any{"field": "is_emulator", "operator": "eq", "value": true})
	if _, err := ruleRepo.CreateRuleV1(context.Background(), tenantID, "EMULATOR", "Emulator", 10, 50, condBytes); err != nil {
		t.Fatalf("CreateRuleV1 failed: %v", err)
	}
	if _, err := polSvc.PublishPolicy(context.Background(), tenantID, UpsertPolicyInput{
		HTTPMethod:         "POST",
		RoutePattern:       "/v1/auth/login",
		ChallengeThreshold: 40,
		BlockThreshold:     70,
	}); err != nil {
		t.Fatalf("PublishPolicy failed: %v", err)
	}

	// nil Redis -> degraded mode active, singleflight + PG idempotency protects duplicates
	degradedCache := cache.NewRedisStore(nil)
	riskSvc := NewRiskService(devSvc, telSvc, ruleRepo, polRepo, riskRepo, degradedCache)

	ip := netip.MustParseAddr("203.0.113.99")
	in := EvaluateRiskInput{
		HTTPMethod:     "POST",
		Route:          "/v1/auth/login",
		IdempotencyKey: "concurrent-idem-1",
		ClientIP:       &ip,
		Signals: TelemetrySignalInput{
			FingerprintSeed: "fp-concurrent-1",
			OSFamily:        "Android",
			IsEmulator:      true,
		},
	}

	const workers = 20
	var wg sync.WaitGroup
	results := make([]*model.EvaluationResponse, workers)
	errs := make([]error, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			resp, _, err := riskSvc.Evaluate(context.Background(), tenantID, in)
			results[idx] = resp
			errs[idx] = err
		}(i)
	}
	wg.Wait()

	if riskRepo.saveCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 SaveEvaluationTx call for 20 concurrent duplicates, got %d", riskRepo.saveCalls.Load())
	}

	firstID := results[0].Assessment.AssessmentID
	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			t.Fatalf("worker %d failed: %v", i, errs[i])
		}
		if results[i].Assessment.AssessmentID != firstID {
			t.Fatalf("worker %d got different assessment ID %s != %s", i, results[i].Assessment.AssessmentID, firstID)
		}
		if !results[i].DegradedMode {
			t.Fatalf("worker %d expected DegradedMode=true when Redis is unavailable", i)
		}
	}

	// Mismatched payload with same key still returns ErrIdempotencyMismatch even in degraded mode
	badIn := in
	badIn.Signals.IsEmulator = false
	if _, _, err := riskSvc.Evaluate(context.Background(), tenantID, badIn); !errors.Is(err, ErrIdempotencyMismatch) {
		t.Fatalf("expected ErrIdempotencyMismatch, got %v", err)
	}
}
