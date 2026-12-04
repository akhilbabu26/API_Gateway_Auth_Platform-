//go:build integration

package cache

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"control/internal/model"
	ctrlpg "control/internal/repository/postgres"
	platformpg "platform/postgres"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

func TestDistributor_OutageAndOutboxRelayRecovery_LivePostgresAndRedis(t *testing.T) {
	dbURL := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if dbURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for integration tests")
	}
	redisURL := strings.TrimSpace(os.Getenv("TEST_REDIS_URL"))
	if redisURL == "" {
		redisURL = "redis://127.0.0.1:6379/0"
	}

	if err := ctrlpg.RunMigrations(dbURL); err != nil {
		t.Fatalf("RunMigrations: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	pool, err := platformpg.NewPool(ctx, dbURL)
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	t.Cleanup(pool.Close)

	opts, err := redis.ParseURL(redisURL)
	if err != nil {
		t.Fatalf("redis.ParseURL: %v", err)
	}
	liveRdb := redis.NewClient(opts)
	t.Cleanup(func() { _ = liveRdb.Close() })
	if err := liveRdb.Ping(ctx).Err(); err != nil {
		t.Fatalf("live Redis unavailable at %s: %v", redisURL, err)
	}

	tenantID := uuid.New()
	actorID := uuid.New()
	slug := "test-" + strings.ReplaceAll(tenantID.String()[:12], "-", "")
	if _, err := pool.Exec(ctx,
		`INSERT INTO tenants (tenant_id, name, slug, status) VALUES ($1, $2, $3, 'ACTIVE')`,
		tenantID, "Integration Tenant", slug,
	); err != nil {
		t.Fatalf("insert test tenant: %v", err)
	}
	t.Cleanup(func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer ccancel()
		_, _ = pool.Exec(cctx, `DELETE FROM tenants WHERE tenant_id = $1`, tenantID)
		_ = liveRdb.Del(cctx, SnapshotKey(tenantID)).Err()
	})

	repo := ctrlpg.NewControlRepository(pool)

	// 1. Create an upstream + route in PostgreSQL; this writes to config_outbox atomically.
	up, err := repo.CreateUpstream(ctx, tenantID, actorID, model.Upstream{
		Name: "orders-svc", LBStrategy: "round_robin", TimeoutMS: 2000,
		CBFailureThreshold: 5, CBCooldownMS: 5000, CBHalfOpenMaxCalls: 1, IsActive: true,
	})
	if err != nil {
		t.Fatalf("CreateUpstream: %v", err)
	}
	rt, err := repo.CreateRoute(ctx, tenantID, actorID, model.Route{
		UpstreamID: up.UpstreamID, Name: "orders", Host: "*", HTTPMethod: "GET",
		PathPattern: "/orders", AuthMode: "jwt", RiskEnabled: true, RiskFailMode: "closed", IsActive: true,
	})
	if err != nil {
		t.Fatalf("CreateRoute: %v", err)
	}

	// 2. Simulate Redis outage: Distributor pointing at closed port must NOT mark outbox published.
	downRdb := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1"})
	defer downRdb.Close()
	downDist := NewDistributor(downRdb, repo)
	downDist.NotifyTenantConfigChanged(ctx, tenantID)

	unpublished, err := repo.FetchUnpublishedOutbox(ctx, tenantID, 10)
	if err != nil {
		t.Fatalf("FetchUnpublishedOutbox: %v", err)
	}
	if len(unpublished) == 0 {
		t.Fatalf("expected unpublished outbox events to remain queued during Redis outage")
	}

	// 3. Recovery: StartOutboxRelay with live Redis flushes pending outbox rows to Redis & Postgres.
	liveDist := NewDistributor(liveRdb, repo)
	liveDist.mu.Lock()
	liveDist.activeTenants[tenantID] = struct{}{}
	liveDist.mu.Unlock()

	relayCtx, relayCancel := context.WithCancel(ctx)
	relayDone := make(chan struct{})
	go func() {
		liveDist.StartOutboxRelay(relayCtx, 50*time.Millisecond)
		close(relayDone)
	}()

	deadline := time.Now().Add(5 * time.Second)
	var flushed bool
	for time.Now().Before(deadline) {
		rem, err := repo.FetchUnpublishedOutbox(ctx, tenantID, 10)
		if err == nil && len(rem) == 0 {
			flushed = true
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !flushed {
		t.Fatalf("outbox relay did not flush pending config_outbox records after Redis recovery")
	}

	rawSnap, err := liveRdb.Get(ctx, SnapshotKey(tenantID)).Bytes()
	if err != nil {
		t.Fatalf("expected snapshot in Redis after outbox flush: %v", err)
	}
	var snap model.TenantSnapshot
	if err := json.Unmarshal(rawSnap, &snap); err != nil {
		t.Fatalf("unmarshal Redis snapshot: %v", err)
	}
	if snap.TenantID != tenantID || len(snap.Routes) != 1 || snap.Routes[0].RouteID != rt.RouteID || !snap.Routes[0].RiskEnabled {
		t.Fatalf("unexpected Redis snapshot after recovery: %+v", snap)
	}

	// 4. Verify clean shutdown of StartOutboxRelay.
	relayCancel()
	select {
	case <-relayDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("StartOutboxRelay did not exit cleanly after context cancellation")
	}
}
