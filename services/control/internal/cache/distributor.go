package cache

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"control/internal/model"
	ctrlpg "control/internal/repository/postgres"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

const (
	ConfigInvalidateChannel = "gw:config:invalidate"
	snapshotCacheTTL        = 5 * time.Minute
	redisTimeout            = 100 * time.Millisecond
)

// SnapshotLoader loads a tenant's configuration snapshot from PostgreSQL.
type SnapshotLoader interface {
	GetTenantSnapshot(ctx context.Context, tenantID uuid.UUID) (*model.TenantSnapshot, error)
	FetchUnpublishedOutbox(ctx context.Context, tenantID uuid.UUID, limit int) ([]ctrlpg.OutboxEvent, error)
	MarkOutboxPublished(ctx context.Context, tenantID, outboxID uuid.UUID) error
}

// Distributor manages Redis cache refresh, Pub/Sub invalidation, and transactional outbox relay.
type Distributor struct {
	rdb    *redis.Client
	loader SnapshotLoader

	mu            sync.Mutex
	activeTenants map[uuid.UUID]struct{}
	wakeCh        chan uuid.UUID
}

// NewDistributor creates a Distributor (rdb may be nil in degraded/test mode).
func NewDistributor(rdb *redis.Client, loader SnapshotLoader) *Distributor {
	return &Distributor{
		rdb:           rdb,
		loader:        loader,
		activeTenants: make(map[uuid.UUID]struct{}),
		wakeCh:        make(chan uuid.UUID, 64),
	}
}

// NotifyTenantConfigChanged triggers immediate outbox flush & Redis invalidation for a tenant.
func (d *Distributor) NotifyTenantConfigChanged(ctx context.Context, tenantID uuid.UUID) {
	d.mu.Lock()
	d.activeTenants[tenantID] = struct{}{}
	d.mu.Unlock()

	// Best-effort fast invalidation; outbox relay guarantees eventual delivery if Redis is briefly down.
	d.FlushTenantOutbox(ctx, tenantID)

	select {
	case d.wakeCh <- tenantID:
	default:
	}
}

// FlushTenantOutbox publishes any unpublished outbox events for tenantID to Redis + Pub/Sub.
func (d *Distributor) FlushTenantOutbox(ctx context.Context, tenantID uuid.UUID) {
	if d.rdb == nil || d.loader == nil {
		return
	}

	events, err := d.loader.FetchUnpublishedOutbox(ctx, tenantID, 50)
	if err != nil || len(events) == 0 {
		return
	}

	snap, err := d.loader.GetTenantSnapshot(ctx, tenantID)
	if err != nil {
		return
	}
	snapBytes, err := json.Marshal(snap)
	if err != nil {
		return
	}

	opCtx, cancel := context.WithTimeout(ctx, redisTimeout)
	defer cancel()

	key := SnapshotKey(tenantID)
	if err := d.rdb.Set(opCtx, key, snapBytes, snapshotCacheTTL).Err(); err != nil {
		slog.Warn("failed to update gateway config cache in redis", "tenant_id", tenantID, "error", err)
		return
	}

	msg := fmt.Sprintf("%s:%d", tenantID.String(), snap.ConfigVersion)
	if err := d.rdb.Publish(opCtx, ConfigInvalidateChannel, msg).Err(); err != nil {
		slog.Warn("failed to publish gateway config invalidation", "tenant_id", tenantID, "error", err)
		return
	}

	for _, ev := range events {
		_ = d.loader.MarkOutboxPublished(ctx, tenantID, ev.OutboxID)
	}
}

// StartOutboxRelay periodically reconciles unpublished outbox entries for tracked tenants.
func (d *Distributor) StartOutboxRelay(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 2 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case tid := <-d.wakeCh:
			d.FlushTenantOutbox(ctx, tid)
		case <-ticker.C:
			d.mu.Lock()
			tenants := make([]uuid.UUID, 0, len(d.activeTenants))
			for tid := range d.activeTenants {
				tenants = append(tenants, tid)
			}
			d.mu.Unlock()
			for _, tid := range tenants {
				d.FlushTenantOutbox(ctx, tid)
			}
		}
	}
}

// SnapshotKey returns the Redis key storing a tenant's Gateway config snapshot.
func SnapshotKey(tenantID uuid.UUID) string {
	return "gw:config:" + tenantID.String()
}
