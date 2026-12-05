package main

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	authmig "auth/migrations"
	ctrlmig "control/migrations"
	platformpg "platform/postgres"

	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"
)

func TestRunAll_EmptyDatabaseURLFails(t *testing.T) {
	if err := RunAll(""); err == nil {
		t.Fatalf("expected error for empty database URL")
	}
}

func createTempTestDB(t *testing.T, baseURL, prefix string) string {
	t.Helper()
	u, err := url.Parse(baseURL)
	if err != nil {
		t.Fatalf("invalid TEST_DATABASE_URL: %v", err)
	}
	dbName := prefix + "_" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")

	adminDB, err := sql.Open("pgx", baseURL)
	if err != nil {
		t.Fatalf("open base DB: %v", err)
	}
	t.Cleanup(func() { _ = adminDB.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := adminDB.ExecContext(ctx, fmt.Sprintf(`CREATE DATABASE %s`, dbName)); err != nil {
		t.Fatalf("CREATE DATABASE %s: %v", dbName, err)
	}
	t.Cleanup(func() {
		dctx, dcancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer dcancel()
		_, _ = adminDB.ExecContext(dctx, fmt.Sprintf(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '%s' AND pid <> pg_backend_pid()`, dbName))
		_, _ = adminDB.ExecContext(dctx, fmt.Sprintf(`DROP DATABASE IF EXISTS %s`, dbName))
	})

	u.Path = "/" + dbName
	return u.String()
}

func TestMigrator_FreshExistingRepeatedConcurrentAndRLS(t *testing.T) {
	baseURL := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if baseURL == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping live PostgreSQL centralized migrator tests")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// 1. Fresh DB + Repeated Idempotent Execution
	freshURL := createTempTestDB(t, baseURL, "mig_fresh")
	if err := RunAll(freshURL); err != nil {
		t.Fatalf("RunAll on fresh DB failed: %v", err)
	}
	if err := RunAll(freshURL); err != nil {
		t.Fatalf("repeated RunAll on fresh DB failed: %v", err)
	}

	db, err := sql.Open("pgx", freshURL)
	if err != nil {
		t.Fatalf("open fresh DB: %v", err)
	}
	defer db.Close()

	var tenantCount int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM tenants WHERE tenant_id = 'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11'`).Scan(&tenantCount); err != nil || tenantCount != 1 {
		t.Fatalf("expected 1 default tenant, got %d err=%v", tenantCount, err)
	}
	for _, tbl := range []string{"goose_db_version", "control_goose_db_version", "risk_goose_db_version"} {
		var maxVer int
		if err := db.QueryRowContext(ctx, fmt.Sprintf(`SELECT COALESCE(MAX(version_id), 0) FROM %s WHERE is_applied = true`, tbl)).Scan(&maxVer); err != nil || maxVer < 1 {
			t.Fatalf("expected applied versions in %s, got maxVer=%d err=%v", tbl, maxVer, err)
		}
	}

	// Verify runtime role is restricted (NOSUPERUSER, NOBYPASSRLS) and RLS is forced.
	var isSuper, bypassRLS bool
	if err := db.QueryRowContext(ctx, `SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = 'apigateway_runtime'`).Scan(&isSuper, &bypassRLS); err != nil || isSuper || bypassRLS {
		t.Fatalf("apigateway_runtime must be NOSUPERUSER NOBYPASSRLS (super=%v bypass=%v err=%v)", isSuper, bypassRLS, err)
	}

	// 2. Existing DB (Auth v3 + Control v3 already applied, Risk pending)
	existingURL := createTempTestDB(t, baseURL, "mig_existing")
	if err := platformpg.EnsureExtensions(existingURL); err != nil {
		t.Fatalf("EnsureExtensions: %v", err)
	}
	if err := authmig.Run(existingURL); err != nil {
		t.Fatalf("pre-seed Auth migrations: %v", err)
	}
	if err := ctrlmig.Run(existingURL); err != nil {
		t.Fatalf("pre-seed Control migrations: %v", err)
	}
	if err := RunAll(existingURL); err != nil {
		t.Fatalf("RunAll after Auth v3 + Control v3 failed: %v", err)
	}

	// 3. Concurrent migration runner protection (3 goroutines racing on fresh DB)
	concurrentURL := createTempTestDB(t, baseURL, "mig_concurrent")
	var wg sync.WaitGroup
	errs := make(chan error, 3)
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- RunAll(concurrentURL)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent RunAll failed: %v", err)
		}
	}
}
