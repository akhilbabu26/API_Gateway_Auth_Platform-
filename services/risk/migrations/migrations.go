package migrations

import riskpg "risk/internal/repository/postgres"

// Run executes embedded Goose migrations for the Risk Service.
func Run(dbURL string) error {
	return riskpg.RunMigrations(dbURL)
}
