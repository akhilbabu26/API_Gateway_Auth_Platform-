package service

import (
	"context"
	"net/netip"
	"testing"
	"time"

	platformerrs "platform/errors"
	"risk/internal/model"

	"github.com/google/uuid"
)

type memTelemetryRepo struct {
	events []model.TelemetryEvent
	byIdem map[string]*model.TelemetryEvent
}

func newMemTelemetryRepo() *memTelemetryRepo {
	return &memTelemetryRepo{
		byIdem: make(map[string]*model.TelemetryEvent),
	}
}

func (m *memTelemetryRepo) InsertTelemetryEvent(_ context.Context, ev model.TelemetryEvent) (*model.TelemetryEvent, bool, error) {
	if ev.IdempotencyKey != "" {
		k := ev.TenantID.String() + ":" + ev.IdempotencyKey
		if existing, ok := m.byIdem[k]; ok {
			return existing, true, nil
		}
		ev.EventID = uuid.New()
		ev.ReceivedAt = time.Now().UTC()
		m.events = append(m.events, ev)
		stored := ev
		m.byIdem[k] = &stored
		return &stored, false, nil
	}
	ev.EventID = uuid.New()
	ev.ReceivedAt = time.Now().UTC()
	m.events = append(m.events, ev)
	stored := ev
	return &stored, false, nil
}

func (m *memTelemetryRepo) GetLatestTelemetryForDevice(_ context.Context, tenantID, deviceID uuid.UUID) (*model.TelemetryEvent, error) {
	for i := len(m.events) - 1; i >= 0; i-- {
		if m.events[i].TenantID == tenantID && m.events[i].DeviceID == deviceID {
			ev := m.events[i]
			return &ev, nil
		}
	}
	return nil, platformerrs.ErrNotFound
}

func (m *memTelemetryRepo) CountRecentTelemetryForDevice(_ context.Context, tenantID, deviceID uuid.UUID, since time.Time) (int, error) {
	count := 0
	for _, ev := range m.events {
		if ev.TenantID == tenantID && ev.DeviceID == deviceID && !ev.ReceivedAt.Before(since) {
			count++
		}
	}
	return count, nil
}

func (m *memTelemetryRepo) CountDistinctUsersOnDevice(_ context.Context, tenantID, deviceID uuid.UUID, since time.Time) (int, error) {
	users := make(map[uuid.UUID]struct{})
	for _, ev := range m.events {
		if ev.TenantID == tenantID && ev.DeviceID == deviceID && ev.UserID != nil && !ev.ReceivedAt.Before(since) {
			users[*ev.UserID] = struct{}{}
		}
	}
	return len(users), nil
}

func TestTelemetryService_IngestIdempotencyAndSignals(t *testing.T) {
	devRepo := newMemDeviceRepo()
	devSvc := NewDeviceService(devRepo, "telemetry-test-pepper-32-chars-min")
	telRepo := newMemTelemetryRepo()
	telSvc := NewTelemetryService(devSvc, telRepo)

	tenantID := uuid.New()
	ip1 := netip.MustParseAddr("203.0.113.10")
	ip2 := netip.MustParseAddr("198.51.100.25")

	res1, err := telSvc.Ingest(context.Background(), tenantID, IngestTelemetryInput{
		IdempotencyKey: "idem-key-1",
		ClientIP:       &ip1,
		Signals: TelemetrySignalInput{
			FingerprintSeed: "fp-seed-1",
			OSFamily:        "Android",
			AppVersion:      "2.4.1",
			IsEmulator:      true,
			NetworkType:     "WIFI",
		},
	})
	if err != nil {
		t.Fatalf("first Ingest failed: %v", err)
	}
	if res1.Replayed {
		t.Fatal("expected Replayed=false on first ingest")
	}
	if res1.EvalContext.IPChanged == nil || *res1.EvalContext.IPChanged {
		t.Errorf("expected ip_changed=false on first event")
	}

	// Duplicate with same Idempotency-Key returns replayed event
	resDup, err := telSvc.Ingest(context.Background(), tenantID, IngestTelemetryInput{
		IdempotencyKey: "idem-key-1",
		ClientIP:       &ip1,
		Signals: TelemetrySignalInput{
			FingerprintSeed: "fp-seed-1",
			OSFamily:        "Android",
		},
	})
	if err != nil {
		t.Fatalf("duplicate Ingest failed: %v", err)
	}
	if !resDup.Replayed || resDup.Event.EventID != res1.Event.EventID {
		t.Fatalf("expected idempotent replay of event %s", res1.Event.EventID)
	}

	// Second distinct event with changed IP sets ip_changed=true and increments count
	res2, err := telSvc.Ingest(context.Background(), tenantID, IngestTelemetryInput{
		IdempotencyKey: "idem-key-2",
		ClientIP:       &ip2,
		Signals: TelemetrySignalInput{
			FingerprintSeed: "fp-seed-1",
			OSFamily:        "Android",
			NetworkType:     "cellular",
		},
	})
	if err != nil {
		t.Fatalf("second Ingest failed: %v", err)
	}
	if res2.EvalContext.IPChanged == nil || !*res2.EvalContext.IPChanged {
		t.Error("expected ip_changed=true when IP changes")
	}
	if res2.EvalContext.TelemetryCount1h == nil || *res2.EvalContext.TelemetryCount1h != 2 {
		t.Errorf("expected telemetry_count_1h=2, got %v", res2.EvalContext.TelemetryCount1h)
	}
}
