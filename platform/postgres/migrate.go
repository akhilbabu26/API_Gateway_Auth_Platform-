package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"io/fs"
	"sync"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

const migrationAdvisoryLockID int64 = 728391045

var gooseMu sync.Mutex

// EnsureExtensions creates required shared PostgreSQL extensions under the migration advisory lock
// so concurrent services never race on pg_extension_name_index.
func EnsureExtensions(connString string) error {
	return withAdvisoryLock(connString, func(db *sql.DB) error {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if _, err := db.ExecContext(ctx, `CREATE EXTENSION IF NOT EXISTS "pgcrypto";`); err != nil {
			return fmt.Errorf("failed to ensure pgcrypto extension: %w", err)
		}
		return nil
	})
}

// Migrate runs embedded or filesystem SQL migrations using Goose under a PostgreSQL advisory lock.
func Migrate(connString string, migrationFS fs.FS, dir string) error {
	return withAdvisoryLock(connString, func(db *sql.DB) error {
		goose.SetBaseFS(migrationFS)
		if err := goose.SetDialect("postgres"); err != nil {
			return fmt.Errorf("failed to set goose dialect: %w", err)
		}
		if err := goose.Up(db, dir); err != nil {
			return fmt.Errorf("failed to run goose up migrations: %w", err)
		}
		return nil
	})
}

func withAdvisoryLock(connString string, fn func(db *sql.DB) error) error {
	gooseMu.Lock()
	defer gooseMu.Unlock()

	db, err := sql.Open("pgx", connString)
	if err != nil {
		return fmt.Errorf("failed to open database for migration: %w", err)
	}
	defer db.Close()

	// Keep lock acquisition and Goose execution serialized on a single pool connection.
	db.SetMaxOpenConns(1)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := db.PingContext(ctx); err != nil {
		return fmt.Errorf("failed to ping database for migration: %w", err)
	}

	if _, err := db.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, migrationAdvisoryLockID); err != nil {
		return fmt.Errorf("failed to acquire migration advisory lock: %w", err)
	}
	defer func() {
		unlockCtx, ucancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer ucancel()
		_, _ = db.ExecContext(unlockCtx, `SELECT pg_advisory_unlock($1)`, migrationAdvisoryLockID)
	}()

	return fn(db)
}
