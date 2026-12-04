//go:build integration

package routing

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

func openLiveRedisForTest(t *testing.T) *redis.Client {
	t.Helper()
	rawURL := strings.TrimSpace(os.Getenv("TEST_REDIS_URL"))
	if rawURL == "" {
		rawURL = "redis://127.0.0.1:6379/0"
	}
	opts, err := redis.ParseURL(rawURL)
	if err != nil {
		t.Fatalf("invalid TEST_REDIS_URL %q: %v", rawURL, err)
	}
	rdb := redis.NewClient(opts)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := rdb.Ping(ctx).Err(); err != nil {
		_ = rdb.Close()
		t.Fatalf("live Redis unavailable at %s: %v", rawURL, err)
	}
	t.Cleanup(func() { _ = rdb.Close() })
	return rdb
}

func TestRouteStore_LiveRedisMultiInstanceSync(t *testing.T) {
	rdb := openLiveRedisForTest(t)

	tenantA := uuid.New()
	tenantB := uuid.New()
	keyA := "gw:config:" + tenantA.String()
	keyB := "gw:config:" + tenantB.String()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = rdb.Del(ctx, keyA, keyB).Err()
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Seed v1 in Redis for Tenant A and Tenant B.
	snapAv1 := &TenantSnapshot{
		TenantID:      tenantA,
		ConfigVersion: 1,
		Routes: []Route{{
			RouteID: uuid.New(), TenantID: tenantA, HTTPMethod: "GET", PathPattern: "/v1/a", RiskEnabled: false, IsActive: true,
		}},
	}
	snapBv1 := &TenantSnapshot{
		TenantID:      tenantB,
		ConfigVersion: 1,
		Routes: []Route{{
			RouteID: uuid.New(), TenantID: tenantB, HTTPMethod: "GET", PathPattern: "/v1/b", RiskEnabled: true, IsActive: true,
		}},
	}
	bA1, _ := json.Marshal(snapAv1)
	bB1, _ := json.Marshal(snapBv1)
	if err := rdb.Set(ctx, keyA, bA1, time.Minute).Err(); err != nil {
		t.Fatalf("redis Set A v1: %v", err)
	}
	if err := rdb.Set(ctx, keyB, bB1, time.Minute).Err(); err != nil {
		t.Fatalf("redis Set B v1: %v", err)
	}

	gw1 := NewRouteStore(rdb, nil, 5*time.Minute)
	gw2 := NewRouteStore(rdb, nil, 5*time.Minute)

	go gw1.StartInvalidationListener(ctx)
	go gw2.StartInvalidationListener(ctx)

	// Allow Pub/Sub subscriptions to register before publishing invalidations.
	time.Sleep(100 * time.Millisecond)

	// Warm both L1 caches at v1.
	if s1, err := gw1.GetSnapshot(ctx, tenantA); err != nil || s1.ConfigVersion != 1 {
		t.Fatalf("gw1 warm v1 failed: snap=%+v err=%v", s1, err)
	}
	if s2, err := gw2.GetSnapshot(ctx, tenantA); err != nil || s2.ConfigVersion != 1 {
		t.Fatalf("gw2 warm v1 failed: snap=%+v err=%v", s2, err)
	}

	// Publish v2 for Tenant A and broadcast gw:config:invalidate.
	snapAv2 := &TenantSnapshot{
		TenantID:      tenantA,
		ConfigVersion: 2,
		Routes: []Route{{
			RouteID: snapAv1.Routes[0].RouteID, TenantID: tenantA, HTTPMethod: "GET", PathPattern: "/v1/a", RiskEnabled: true, IsActive: true,
		}},
	}
	bA2, _ := json.Marshal(snapAv2)
	if err := rdb.Set(ctx, keyA, bA2, time.Minute).Err(); err != nil {
		t.Fatalf("redis Set A v2: %v", err)
	}
	msg := fmt.Sprintf("%s:%d", tenantA.String(), 2)
	if err := rdb.Publish(ctx, ConfigInvalidateChannel, msg).Err(); err != nil {
		t.Fatalf("redis Publish v2: %v", err)
	}
	// Duplicate and stale invalidations must be safe and never downgrade.
	_ = rdb.Publish(ctx, ConfigInvalidateChannel, msg).Err()
	_ = rdb.Publish(ctx, ConfigInvalidateChannel, fmt.Sprintf("%s:%d", tenantA.String(), 1)).Err()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		s1, e1 := gw1.GetSnapshot(ctx, tenantA)
		s2, e2 := gw2.GetSnapshot(ctx, tenantA)
		if e1 == nil && e2 == nil && s1.ConfigVersion == 2 && s2.ConfigVersion == 2 && s1.Routes[0].RiskEnabled && s2.Routes[0].RiskEnabled {
			// Verify Tenant B remains isolated.
			sB, err := gw2.GetSnapshot(ctx, tenantB)
			if err != nil || sB.TenantID != tenantB || len(sB.Routes) != 1 || sB.Routes[0].PathPattern != "/v1/b" {
				t.Fatalf("tenant B isolation failed: snap=%+v err=%v", sB, err)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("gw1 and gw2 did not converge on ConfigVersion=2 within 3s")
}
