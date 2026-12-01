package cache

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"testing"
	"time"

	"risk/internal/model"

	"github.com/google/uuid"
)

func TestCircuitBreaker_Transitions(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	cb := NewCircuitBreaker(3, 15*time.Second)
	cb.nowFn = func() time.Time { return now }

	if !cb.Allow() || cb.IsOpen() {
		t.Fatal("expected closed circuit initially")
	}

	cb.RecordFailure()
	cb.RecordFailure()
	if cb.IsOpen() {
		t.Fatal("expected circuit to stay closed before threshold")
	}

	cb.RecordFailure()
	if !cb.IsOpen() || cb.Allow() {
		t.Fatal("expected circuit to open after 3 failures")
	}

	// Advance past reset timeout -> half-open allows probe
	now = now.Add(16 * time.Second)
	if !cb.Allow() {
		t.Fatal("expected half-open circuit to allow probe after resetTimeout")
	}

	cb.RecordSuccess()
	if cb.IsOpen() || !cb.Allow() {
		t.Fatal("expected circuit to close after probe success")
	}
}

func TestRedisStore_NilClientDegradedFallback(t *testing.T) {
	store := NewRedisStore(nil)
	if !store.IsDegraded() {
		t.Fatal("expected nil client store to report degraded")
	}

	tenantID := uuid.New()
	var calls atomic.Int32
	rules, degraded, err := store.GetOrLoadActiveRules(context.Background(), tenantID, func(_ context.Context) ([]model.PublishedRule, error) {
		calls.Add(1)
		return []model.PublishedRule{{
			RuleVersionID: uuid.New(),
			TenantID:      tenantID,
			Code:          "EMULATOR",
			Version:       1,
			ConditionJSON: json.RawMessage(`{"field":"is_emulator","operator":"eq","value":true}`),
		}}, nil
	})
	if err != nil {
		t.Fatalf("expected fallback load to succeed, got %v", err)
	}
	if !degraded {
		t.Error("expected degraded=true when Redis client is nil")
	}
	if len(rules) != 1 || calls.Load() != 1 {
		t.Errorf("unexpected rules/calls: len=%d calls=%d", len(rules), calls.Load())
	}
}
