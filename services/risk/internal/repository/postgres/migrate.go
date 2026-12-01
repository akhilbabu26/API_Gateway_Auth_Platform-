package postgres

import (
	"embed"
	"fmt"

	"platform/postgres"

	"github.com/pressly/goose/v3"
)

//go:embed migration/*.sql
var MigrationFS embed.FS

// RunMigrations executes embedded Goose SQL migrations for the Device Risk Engine.
func RunMigrations(dbURL string) error {
	// Use a dedicated version table so services sharing one PostgreSQL DB do not collide.
	goose.SetTableName("risk_goose_db_version")
	if err := postgres.Migrate(dbURL, MigrationFS, "migration"); err != nil {
		return fmt.Errorf("risk migration failed: %w", err)
	}
	return nil
}
