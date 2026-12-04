package postgres

import (
	"context"
	"os"
	"strings"
	"testing"

	platformpg "platform/postgres"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func withRiskTenantRawTx(ctx context.Context, pool *pgxpool.Pool, tenantID uuid.UUID, fn func(tx pgx.Tx) error) error {
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "SELECT set_config('app.current_tenant_id', $1, true)", tenantID.String()); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func TestRiskSchemaMigration_EmbeddedStructure(t *testing.T) {
	entries, err := MigrationFS.ReadDir("migration")
	if err != nil {
		t.Fatalf("failed to read embedded migrations: %v", err)
	}
	if len(entries) < 3 {
		t.Fatalf("expected at least 3 migration files, got %d", len(entries))
	}

	raw001, err := MigrationFS.ReadFile("migration/001_risk_schema.sql")
	if err != nil {
		t.Fatalf("failed to read 001_risk_schema.sql: %v", err)
	}
	sql001 := string(raw001)

	raw003, err := MigrationFS.ReadFile("migration/003_harden_risk_rls.sql")
	if err != nil {
		t.Fatalf("failed to read 003_harden_risk_rls.sql: %v", err)
	}
	sql003 := string(raw003)

	riskTables := []string{
		"devices",
		"telemetry_events",
		"risk_rule_versions",
		"risk_rule_publications",
		"risk_policy_versions",
		"risk_policy_publications",
		"risk_assessments",
		"assessment_triggered_rules",
		"risk_decisions",
	}

	for _, tbl := range riskTables {
		if !strings.Contains(sql001, "ALTER TABLE "+tbl+" ENABLE ROW LEVEL SECURITY") {
			t.Errorf("001_risk_schema.sql missing ENABLE ROW LEVEL SECURITY for %s", tbl)
		}
		if !strings.Contains(sql001, "ALTER TABLE "+tbl+" FORCE ROW LEVEL SECURITY") {
			t.Errorf("001_risk_schema.sql missing FORCE ROW LEVEL SECURITY for %s", tbl)
		}
		if !strings.Contains(sql003, "ALTER TABLE public."+tbl+" FORCE ROW LEVEL SECURITY") {
			t.Errorf("003_harden_risk_rls.sql missing FORCE ROW LEVEL SECURITY for %s", tbl)
		}
	}

	if strings.Count(sql001, "WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)") != len(riskTables) {
		t.Errorf("001_risk_schema.sql expected WITH CHECK policy on all %d tables", len(riskTables))
	}
	if strings.Count(sql003, "WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)") != len(riskTables) {
		t.Errorf("003_harden_risk_rls.sql expected WITH CHECK policy on all %d tables", len(riskTables))
	}
}

func TestRiskSchemaMigration_LivePostgresAndRLS(t *testing.T) {
	dbURL := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping live Risk PostgreSQL migration & RLS test")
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

	riskTables := []string{
		"devices", "telemetry_events", "risk_rule_versions", "risk_rule_publications",
		"risk_policy_versions", "risk_policy_publications", "risk_assessments",
		"assessment_triggered_rules", "risk_decisions",
	}

	for _, tbl := range riskTables {
		var rls, forceRLS bool
		if err := pool.QueryRow(ctx,
			`SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = $1`,
			tbl,
		).Scan(&rls, &forceRLS); err != nil || !rls || !forceRLS {
			t.Fatalf("table %s missing RLS/FORCE RLS (rls=%v force=%v err=%v)", tbl, rls, forceRLS, err)
		}
	}

	// Verify apigateway_runtime role exists and is non-superuser with NOBYPASSRLS.
	var isSuper, bypassRLS bool
	if err := pool.QueryRow(ctx,
		`SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = 'apigateway_runtime'`,
	).Scan(&isSuper, &bypassRLS); err != nil {
		t.Fatalf("apigateway_runtime role lookup failed: %v", err)
	}
	if isSuper || bypassRLS {
		t.Fatalf("apigateway_runtime must not have superuser or bypassrls (super=%v bypass=%v)", isSuper, bypassRLS)
	}

	tenantA := uuid.MustParse("a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11")
	tenantB := uuid.New()
	fpHash := strings.Repeat("a", 64)
	var deviceID uuid.UUID

	err = withRiskTenantRawTx(ctx, pool, tenantA, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`INSERT INTO devices (tenant_id, client_fingerprint_hash) VALUES ($1, $2) RETURNING device_id`,
			tenantA, fpHash,
		).Scan(&deviceID)
	})
	if err != nil {
		t.Fatalf("insert device under tenantA failed: %v", err)
	}
	defer func() {
		_ = withRiskTenantRawTx(ctx, pool, tenantA, func(tx pgx.Tx) error {
			_, _ = tx.Exec(ctx, `DELETE FROM devices WHERE device_id = $1`, deviceID)
			return nil
		})
	}()

	// Under runtime role with missing tenant context: SELECT=0, INSERT rejected.
	txNoCtx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin txNoCtx: %v", err)
	}
	defer func() { _ = txNoCtx.Rollback(ctx) }()
	if _, err := txNoCtx.Exec(ctx, `SET LOCAL ROLE apigateway_runtime`); err != nil {
		t.Fatalf("SET LOCAL ROLE apigateway_runtime: %v", err)
	}
	var cnt int
	if err := txNoCtx.QueryRow(ctx, `SELECT count(*) FROM devices WHERE device_id = $1`, deviceID).Scan(&cnt); err != nil || cnt != 0 {
		t.Fatalf("expected 0 devices with missing tenant context, got cnt=%d err=%v", cnt, err)
	}
	if _, err := txNoCtx.Exec(ctx, `INSERT INTO devices (tenant_id, client_fingerprint_hash) VALUES ($1, $2)`, tenantA, strings.Repeat("b", 64)); err == nil {
		t.Fatalf("expected INSERT with missing tenant context to fail under RLS")
	}

	// Under runtime role as tenantB: cross-tenant SELECT, INSERT, UPDATE, DELETE all blocked.
	err = withRiskTenantRawTx(ctx, pool, tenantB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET LOCAL ROLE apigateway_runtime`); err != nil {
			return err
		}
		var visible int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM devices WHERE device_id = $1`, deviceID).Scan(&visible); err != nil || visible != 0 {
			t.Fatalf("cross-tenant SELECT leaked row: visible=%d err=%v", visible, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO devices (tenant_id, client_fingerprint_hash) VALUES ($1, $2)`, tenantA, strings.Repeat("c", 64)); err == nil {
			t.Fatalf("expected cross-tenant INSERT to fail under WITH CHECK")
		}
		tagUpd, err := tx.Exec(ctx, `UPDATE devices SET status = 'BLOCKED' WHERE device_id = $1`, deviceID)
		if err == nil && tagUpd.RowsAffected() != 0 {
			t.Fatalf("expected cross-tenant UPDATE to affect 0 rows, got %d", tagUpd.RowsAffected())
		}
		tagDel, err := tx.Exec(ctx, `DELETE FROM devices WHERE device_id = $1`, deviceID)
		if err == nil && tagDel.RowsAffected() != 0 {
			t.Fatalf("expected cross-tenant DELETE to affect 0 rows, got %d", tagDel.RowsAffected())
		}
		return nil
	})
	if err != nil {
		t.Fatalf("tenantB runtime RLS check failed: %v", err)
	}
}
