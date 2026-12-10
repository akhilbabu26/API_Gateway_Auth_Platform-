package internal

import (
	"embed"
	"fmt"

	"platform/postgres"

	"github.com/pressly/goose/v3"
)

//go:embed migration/*.sql
var migrationFS embed.FS

func RunMigrations(databaseURL string) error {
	goose.SetTableName("projects_goose_db_version")
	if err := postgres.Migrate(databaseURL, migrationFS, "migration"); err != nil {
		return fmt.Errorf("projects migration failed: %w", err)
	}
	return nil
}
