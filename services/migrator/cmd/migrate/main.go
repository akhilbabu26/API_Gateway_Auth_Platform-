package main

import (
	"fmt"
	"log/slog"
	"os"
	"strings"

	authmig "auth/migrations"
	ctrlmig "control/migrations"
	platformcfg "platform/config"
	platformpg "platform/postgres"
	riskmig "risk/migrations"
)

// RunAll executes centralized database initialization and service migrations in deterministic order:
// 1. Shared PostgreSQL extensions (pgcrypto)
// 2. Auth migrations (goose_db_version)
// 3. Control migrations (control_goose_db_version)
// 4. Risk migrations (risk_goose_db_version)
func RunAll(dbURL string) error {
	if strings.TrimSpace(dbURL) == "" {
		return fmt.Errorf("migrator: database URL cannot be empty")
	}

	if err := platformpg.EnsureExtensions(dbURL); err != nil {
		return err
	}
	if err := authmig.Run(dbURL); err != nil {
		return err
	}
	if err := ctrlmig.Run(dbURL); err != nil {
		return err
	}
	if err := riskmig.Run(dbURL); err != nil {
		return err
	}
	return nil
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	_ = platformcfg.LoadEnv(".env", "../../.env")

	dbURL := strings.TrimSpace(os.Getenv("MIGRATION_DATABASE_URL"))
	if dbURL == "" {
		dbURL = strings.TrimSpace(os.Getenv("DATABASE_URL"))
	}
	if dbURL == "" {
		logger.Error("fatal: MIGRATION_DATABASE_URL or DATABASE_URL is required")
		os.Exit(1)
	}

	logger.Info("starting centralized database migrations", "order", "extensions -> auth -> control -> risk")
	if err := RunAll(dbURL); err != nil {
		logger.Error("fatal: centralized migration failed", "error", err)
		os.Exit(1)
	}
	logger.Info("all centralized database migrations completed successfully")
}
