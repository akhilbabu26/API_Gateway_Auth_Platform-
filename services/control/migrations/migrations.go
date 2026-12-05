package migrations

import ctrlpg "control/internal/repository/postgres"

// Run executes embedded Goose migrations for the Control Service.
func Run(dbURL string) error {
	return ctrlpg.RunMigrations(dbURL)
}
