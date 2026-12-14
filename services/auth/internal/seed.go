package internal

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"
	"golang.org/x/crypto/bcrypt"
)

// SeedAccountSpec defines credentials and role for an initial seeded user account.
type SeedAccountSpec struct {
	Name     string
	Email    string
	Password string
	RoleName string
}

// SeedConfig holds the initial admin and default user seed definitions.
type SeedConfig struct {
	Admin       SeedAccountSpec
	DefaultUser SeedAccountSpec
}

// SeedConfigFromEnv reads initial admin and default user credentials from environment variables.
// Passwords are never defaulted to weak hardcoded values.
func SeedConfigFromEnv() SeedConfig {
	adminName := strings.TrimSpace(os.Getenv("ADMIN_NAME"))
	if adminName == "" {
		adminName = "System Administrator"
	}
	userName := strings.TrimSpace(os.Getenv("DEFAULT_USER_NAME"))
	if userName == "" {
		userName = "Default User"
	}

	return SeedConfig{
		Admin: SeedAccountSpec{
			Name:     adminName,
			Email:    strings.TrimSpace(strings.ToLower(os.Getenv("ADMIN_EMAIL"))),
			Password: os.Getenv("ADMIN_PASSWORD"),
			RoleName: "admin",
		},
		DefaultUser: SeedAccountSpec{
			Name:     userName,
			Email:    strings.TrimSpace(strings.ToLower(os.Getenv("DEFAULT_USER_EMAIL"))),
			Password: os.Getenv("DEFAULT_USER_PASSWORD"),
			RoleName: "user",
		},
	}
}

// SeedAccountsFromEnv opens a database connection and runs idempotent account seeding using env config.
func SeedAccountsFromEnv(dbURL string) error {
	db, err := sql.Open("pgx", dbURL)
	if err != nil {
		return fmt.Errorf("auth seed: open database: %w", err)
	}
	defer db.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	return SeedAccounts(ctx, db, SeedConfigFromEnv())
}

// SeedAccounts idempotently seeds the initial admin and default user accounts with bcrypt-hashed passwords.
// Accounts with missing email or password credentials are skipped safely without creating weak defaults.
func SeedAccounts(ctx context.Context, db *sql.DB, cfg SeedConfig) error {
	for _, spec := range []SeedAccountSpec{cfg.Admin, cfg.DefaultUser} {
		if err := seedSingleAccount(ctx, db, spec); err != nil {
			return err
		}
	}
	return nil
}

func seedSingleAccount(ctx context.Context, db *sql.DB, spec SeedAccountSpec) error {
	email := strings.TrimSpace(strings.ToLower(spec.Email))
	password := spec.Password

	label := spec.RoleName
	envHint := "DEFAULT_USER_EMAIL/DEFAULT_USER_PASSWORD"
	if spec.RoleName == "admin" {
		envHint = "ADMIN_EMAIL/ADMIN_PASSWORD"
	} else if spec.RoleName == "user" {
		label = "default user"
	}

	if email == "" || password == "" {
		log.Printf("auth seed: skipping %s account seeding (%s not set)", label, envHint)
		return nil
	}
	if !emailRegex.MatchString(email) {
		return fmt.Errorf("auth seed: invalid %s email", label)
	}
	if len(password) < 8 {
		return fmt.Errorf("auth seed: %s password must be at least 8 characters", spec.RoleName)
	}
	if len([]byte(password)) > 72 {
		return fmt.Errorf("auth seed: %s password must be 72 bytes or fewer", spec.RoleName)
	}

	name := strings.TrimSpace(spec.Name)
	if name == "" {
		name = spec.RoleName
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("auth seed: begin tx for %s: %w", spec.RoleName, err)
	}
	defer tx.Rollback()

	var roleID uuid.UUID
	err = tx.QueryRowContext(ctx, `
		SELECT role_id
		FROM roles
		WHERE tenant_id IS NULL AND LOWER(name) = LOWER($1)
		LIMIT 1
	`, spec.RoleName).Scan(&roleID)
	if err != nil {
		return fmt.Errorf("auth seed: resolve role %q: %w", spec.RoleName, err)
	}

	created := false
	var userID uuid.UUID
	err = tx.QueryRowContext(ctx, `
		SELECT user_id
		FROM users
		WHERE LOWER(email) = LOWER($1)
		LIMIT 1
	`, email).Scan(&userID)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("auth seed: check existing %s account: %w", spec.RoleName, err)
		}

		hashed, hashErr := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
		if hashErr != nil {
			return fmt.Errorf("auth seed: hash %s password: %w", spec.RoleName, hashErr)
		}

		err = tx.QueryRowContext(ctx, `
			INSERT INTO users (name, email, password_hash, status, token_version, created_at, updated_at)
			VALUES ($1, $2, $3, 'ACTIVE', 1, NOW(), NOW())
			RETURNING user_id
		`, name, email, string(hashed)).Scan(&userID)
		if err != nil {
			return fmt.Errorf("auth seed: insert %s account: %w", spec.RoleName, err)
		}
		created = true
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO user_roles (user_id, role_id)
		VALUES ($1, $2)
		ON CONFLICT (user_id, role_id) DO NOTHING
	`, userID, roleID); err != nil {
		return fmt.Errorf("auth seed: assign role %q for %s: %w", spec.RoleName, label, err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("auth seed: commit %s account: %w", spec.RoleName, err)
	}

	if created {
		log.Printf("auth seed: created %s account with global role %q", label, spec.RoleName)
	} else {
		log.Printf("auth seed: verified existing %s account has global role %q", label, spec.RoleName)
	}

	return nil
}
