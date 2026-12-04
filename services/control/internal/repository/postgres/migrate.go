package postgres

import (
	"embed"
	"fmt"

	"platform/postgres"

	"github.com/pressly/goose/v3"
)

//go:embed migration/*.sql
var MigrationFS embed.FS

// RunMigrations executes embedded Goose SQL migrations for the Control API.
func RunMigrations(dbURL string) error {
	goose.SetTableName("control_goose_db_version")
	if err := postgres.Migrate(dbURL, MigrationFS, "migration"); err != nil {
		return fmt.Errorf("control migration failed: %w", err)
	}
	return nil
}
