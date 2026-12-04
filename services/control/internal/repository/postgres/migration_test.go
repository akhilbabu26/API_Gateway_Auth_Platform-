package postgres

import (
	"context"
	"os"
	"strings"
	"testing"

	platformpg "platform/postgres"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func TestControlSchemaMigration_EmbeddedStructure(t *testing.T) {
	raw, err := MigrationFS.ReadFile("migration/001_gateway_control_schema.sql")
	if err != nil {
		t.Fatalf("failed to read embedded migration: %v", err)
	}
	sqlText := string(raw)

	requiredTables := []string{
		"upstreams",
		"upstream_targets",
		"routes",
		"route_rate_limits",
		"route_versions",
		"route_domains",
		"api_keys",
		"route_audit_logs",
		"tenant_config_versions",
		"config_outbox",
	}

	for _, tbl := range requiredTables {
		if !strings.Contains(sqlText, "CREATE TABLE IF NOT EXISTS "+tbl) {
			t.Errorf("missing CREATE TABLE for %s", tbl)
		}
		if !strings.Contains(sqlText, "ALTER TABLE "+tbl+" ENABLE ROW LEVEL SECURITY") {
			t.Errorf("missing ENABLE ROW LEVEL SECURITY for %s", tbl)
		}
		if !strings.Contains(sqlText, "ALTER TABLE "+tbl+" FORCE ROW LEVEL SECURITY") {
			t.Errorf("missing FORCE ROW LEVEL SECURITY for %s", tbl)
		}
		if !strings.Contains(sqlText, "DROP TABLE IF EXISTS "+tbl) {
			t.Errorf("missing DROP TABLE in goose Down for %s", tbl)
		}
	}

	if !strings.Contains(sqlText, "risk_enabled        BOOLEAN NOT NULL DEFAULT FALSE") {
		t.Error("routes.risk_enabled must default to FALSE")
	}
	if !strings.Contains(sqlText, "is_internal_trusted   BOOLEAN NOT NULL DEFAULT FALSE") {
		t.Error("upstreams.is_internal_trusted must default to FALSE")
	}
	if strings.Count(sqlText, "WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)") != len(requiredTables) {
		t.Errorf("expected WITH CHECK RLS policy on all %d tables", len(requiredTables))
	}
}

func TestControlSchemaMigration_LivePostgresAndRLS(t *testing.T) {
	dbURL := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping live PostgreSQL migration & RLS test")
	}

	if err := RunMigrations(dbURL); err != nil {
		t.Fatalf("RunMigrations failed: %v", err)
	}

	ctx := context.Background()
	pool, err := platformpg.NewPool(ctx, dbURL)
	if err != nil {
		t.Fatalf("NewPool failed: %v", err)
	}
	defer pool.Close()

	tenantA := uuid.MustParse("a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11")
	tenantB := uuid.New()

	// Verify FORCE ROW LEVEL SECURITY is enabled on all 10 tenant tables.
	for _, tbl := range []string{
		"upstreams", "upstream_targets", "routes", "route_rate_limits",
		"route_versions", "route_domains", "api_keys", "route_audit_logs",
		"tenant_config_versions", "config_outbox",
	} {
		var rls, forceRLS bool
		if err := pool.QueryRow(ctx,
			`SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = $1`,
			tbl,
		).Scan(&rls, &forceRLS); err != nil || !rls || !forceRLS {
			t.Fatalf("table %s missing RLS/FORCE RLS (rls=%v force=%v err=%v)", tbl, rls, forceRLS, err)
		}
	}

	// Insert upstream + route under tenantA; verify risk_enabled defaults to false
	var upID, routeID uuid.UUID
	var riskEnabled bool
	err = WithTenantTx(ctx, pool, tenantA, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx,
			`INSERT INTO upstreams (tenant_id, name) VALUES ($1, $2) RETURNING upstream_id`,
			tenantA, "test-up-"+uuid.NewString()[:8],
		).Scan(&upID); err != nil {
			return err
		}
		return tx.QueryRow(ctx,
			`INSERT INTO routes (tenant_id, upstream_id, name, http_method, path_pattern) VALUES ($1, $2, 'test-route', 'GET', '/api/test-' || $3) RETURNING route_id, risk_enabled`,
			tenantA, upID, uuid.NewString()[:8],
		).Scan(&routeID, &riskEnabled)
	})
	if err != nil {
		t.Fatalf("insert route under tenantA failed: %v", err)
	}
	defer func() {
		_ = WithTenantTx(ctx, pool, tenantA, func(tx pgx.Tx) error {
			_, _ = tx.Exec(ctx, `DELETE FROM routes WHERE route_id = $1`, routeID)
			_, _ = tx.Exec(ctx, `DELETE FROM upstreams WHERE upstream_id = $1`, upID)
			return nil
		})
	}()
	if riskEnabled {
		t.Fatal("expected routes.risk_enabled to default to false")
	}

	// Cross-tenant SELECT must return 0 rows for tenantB
	var visibleCount int
	err = WithTenantTx(ctx, pool, tenantB, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM routes WHERE route_id = $1`, routeID).Scan(&visibleCount)
	})
	if err != nil || visibleCount != 0 {
		t.Fatalf("expected 0 rows visible to tenantB under RLS, got count=%d err=%v", visibleCount, err)
	}

	// Cross-tenant WITH CHECK must reject inserting tenantA's tenant_id while RLS context is tenantB
	err = WithTenantTx(ctx, pool, tenantB, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO upstreams (tenant_id, name) VALUES ($1, 'hijack')`, tenantA)
		return err
	})
	if err == nil {
		t.Fatal("expected RLS WITH CHECK to reject cross-tenant insert")
	}
}
