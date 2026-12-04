package cache

import (
	"context"
	"testing"

	"control/internal/model"
	ctrlpg "control/internal/repository/postgres"

	"github.com/google/uuid"
)

type stubSnapshotLoader struct {
	markedPublished int
}

func (s *stubSnapshotLoader) GetTenantSnapshot(_ context.Context, tenantID uuid.UUID) (*model.TenantSnapshot, error) {
	return &model.TenantSnapshot{TenantID: tenantID, ConfigVersion: 1}, nil
}

func (s *stubSnapshotLoader) FetchUnpublishedOutbox(_ context.Context, _ uuid.UUID, _ int) ([]ctrlpg.OutboxEvent, error) {
	return []ctrlpg.OutboxEvent{{OutboxID: uuid.New()}}, nil
}

func (s *stubSnapshotLoader) MarkOutboxPublished(_ context.Context, _, _ uuid.UUID) error {
	s.markedPublished++
	return nil
}

func TestSnapshotKey(t *testing.T) {
	id := uuid.MustParse("11111111-2222-3333-4444-555555555555")
	got := SnapshotKey(id)
	want := "gw:config:11111111-2222-3333-4444-555555555555"
	if got != want {
		t.Fatalf("SnapshotKey() = %q, want %q", got, want)
	}
}

func TestDistributor_FlushTenantOutbox_NilRedis(t *testing.T) {
	loader := &stubSnapshotLoader{}
	d := NewDistributor(nil, loader)
	tenantID := uuid.New()

	// Should safely no-op without panicking or marking outbox events as published.
	d.FlushTenantOutbox(context.Background(), tenantID)
	d.NotifyTenantConfigChanged(context.Background(), tenantID)

	if loader.markedPublished != 0 {
		t.Fatalf("expected 0 outbox events marked published when rdb is nil, got %d", loader.markedPublished)
	}
}
