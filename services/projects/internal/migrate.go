package internal

import (
	"embed"
	"fmt"

	"platform/postgres"
)

//go:embed migration/*.sql
var migrationFS embed.FS

func RunMigrations(databaseURL string) error {
	if err := postgres.Migrate(databaseURL, migrationFS, "migration"); err != nil {
		return fmt.Errorf("projects migration failed: %w", err)
	}
	return nil
}
