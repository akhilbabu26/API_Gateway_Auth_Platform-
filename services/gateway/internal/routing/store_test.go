package routing

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

type stubFetcher struct {
	snap  *TenantSnapshot
	err   error
	calls atomic.Int32
}

func (s *stubFetcher) FetchSnapshot(_ context.Context, _ uuid.UUID) (*TenantSnapshot, error) {
	s.calls.Add(1)
	if s.err != nil {
		return nil, s.err
	}
	return s.snap, nil
}

func (s *stubFetcher) ResolveTenant(_ context.Context, _, _ string) (uuid.UUID, error) {
	return uuid.Nil, errors.New("not found")
}

func (s *stubFetcher) ResolveTenantByAPIKeyHash(_ context.Context, _ string) (uuid.UUID, error) {
	return uuid.Nil, errors.New("not found")
}

func TestRouteStore_L1CacheMonotonicVersionAndOutageFallback(t *testing.T) {
	tenantID := uuid.New()
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

	fetcher := &stubFetcher{
		snap: &TenantSnapshot{
			TenantID:      tenantID,
			ConfigVersion: 2,
			Routes: []Route{
				{RouteID: uuid.New(), TenantID: tenantID, PathPattern: "/api/orders", RiskEnabled: false},
			},
		},
	}

	store := NewRouteStore(nil, fetcher, 30*time.Second)
	store.nowFn = func() time.Time { return now }

	// 1. Initial load from Control API (Redis nil -> degraded L2 bypass)
	snap1, err := store.GetSnapshot(context.Background(), tenantID)
	if err != nil || snap1.ConfigVersion != 2 || snap1.Routes[0].RiskEnabled {
		t.Fatalf("unexpected initial snapshot: %+v err=%v", snap1, err)
	}

	// 2. Second call within L1 TTL hits L1 (0 extra FetchSnapshot calls)
	_, err = store.GetSnapshot(context.Background(), tenantID)
	if err != nil || fetcher.calls.Load() != 1 {
		t.Fatalf("expected L1 cache hit (1 total fetch), got calls=%d err=%v", fetcher.calls.Load(), err)
	}

	// 3. Stale version 1 must not overwrite version 2
	store.storeL1(tenantID, &TenantSnapshot{TenantID: tenantID, ConfigVersion: 1})
	snapAfterStale, _ := store.GetSnapshot(context.Background(), tenantID)
	if snapAfterStale.ConfigVersion != 2 {
		t.Fatalf("expected monotonic version 2 preserved, got %d", snapAfterStale.ConfigVersion)
	}

	// 4. Pub/Sub invalidation for version 3 reloads updated risk_enabled=true
	fetcher.snap = &TenantSnapshot{
		TenantID:      tenantID,
		ConfigVersion: 3,
		Routes: []Route{
			{RouteID: snap1.Routes[0].RouteID, TenantID: tenantID, PathPattern: "/api/orders", RiskEnabled: true},
		},
	}
	store.HandleInvalidationMessage(context.Background(), tenantID.String()+":3")
	snap3, err := store.GetSnapshot(context.Background(), tenantID)
	if err != nil || snap3.ConfigVersion != 3 || !snap3.Routes[0].RiskEnabled {
		t.Fatalf("expected reloaded v3 with RiskEnabled=true, got %+v err=%v", snap3, err)
	}

	// 5. L1 expires AND Control API fails -> serves stale L1 safely instead of failing
	now = now.Add(45 * time.Second)
	fetcher.err = errors.New("control api down")
	snapStale, err := store.GetSnapshot(context.Background(), tenantID)
	if err != nil || snapStale.ConfigVersion != 3 {
		t.Fatalf("expected stale L1 fallback on outage, got %+v err=%v", snapStale, err)
	}
}
