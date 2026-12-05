package migrations

import "auth/internal"

// Run executes embedded Goose migrations for the Auth Service.
func Run(dbURL string) error {
	return internal.RunMigrations(dbURL)
}
