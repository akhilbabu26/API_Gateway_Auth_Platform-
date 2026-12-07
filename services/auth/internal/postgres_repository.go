package internal

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type PostgresRepository struct {
	pool *pgxpool.Pool
}

func NewPostgresRepository(pool *pgxpool.Pool) *PostgresRepository {
	return &PostgresRepository{pool: pool}
}

func (r *PostgresRepository) CreateUser(ctx context.Context, name, email, passwordHash string) (*User, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("postgres: begin create user: %w", err)
	}
	defer tx.Rollback(ctx)

	query := `
		INSERT INTO users (name, email, password_hash, status, token_version, created_at, updated_at)
		VALUES ($1, $2, $3, 'PENDING_VERIFICATION', 1, NOW(), NOW())
		RETURNING user_id, name, email, status, token_version, created_at, updated_at
	`
	user := &User{}
	err = tx.QueryRow(ctx, query, name, email, passwordHash).Scan(
		&user.ID,
		&user.Name,
		&user.Email,
		&user.Status,
		&user.TokenVersion,
		&user.CreatedAt,
		&user.UpdatedAt,
	)

	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return nil, ErrUserAlreadyExists
		}
		return nil, fmt.Errorf("postgres: failed to insert user: %w", err)
	}

	var roleID uuid.UUID
	err = tx.QueryRow(ctx, `
		SELECT role_id
		FROM roles
		WHERE tenant_id IS NULL AND LOWER(name) = 'user'
		LIMIT 1
	`).Scan(&roleID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			err = tx.QueryRow(ctx, `
				INSERT INTO roles (role_id, tenant_id, name)
				VALUES ('00000000-0000-0000-0000-000000000002', NULL, 'user')
				ON CONFLICT (role_id) DO UPDATE SET name = EXCLUDED.name
				RETURNING role_id
			`).Scan(&roleID)
		}
		if err != nil {
			return nil, fmt.Errorf("postgres: failed to resolve default user role: %w", err)
		}
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO user_roles (user_id, role_id)
		VALUES ($1, $2)
		ON CONFLICT (user_id, role_id) DO NOTHING
	`, user.ID, roleID); err != nil {
		return nil, fmt.Errorf("postgres: failed to assign default user role: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("postgres: failed to commit user creation: %w", err)
	}

	user.Roles = []string{"user"}
	return user, nil
}

func (r *PostgresRepository) GetUserByEmail(ctx context.Context, email string) (*User, error) {
	query := `
		SELECT user_id, name, email, password_hash, status, token_version, created_at, updated_at
		FROM users
		WHERE LOWER(email) = LOWER($1)
	`
	user := &User{}
	err := r.pool.QueryRow(ctx, query, email).Scan(
		&user.ID,
		&user.Name,
		&user.Email,
		&user.PasswordHash,
		&user.Status,
		&user.TokenVersion,
		&user.CreatedAt,
		&user.UpdatedAt,
	)

	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrUserNotFound
		}
		return nil, fmt.Errorf("postgres: failed to query user: %w", err)
	}

	return user, nil
}

func (r *PostgresRepository) GetUserByID(ctx context.Context, userID uuid.UUID) (*User, error) {
	query := `
		SELECT user_id, name, email, password_hash, status, token_version, created_at, updated_at
		FROM users
		WHERE user_id = $1
	`
	user := &User{}
	err := r.pool.QueryRow(ctx, query, userID).Scan(
		&user.ID,
		&user.Name,
		&user.Email,
		&user.PasswordHash,
		&user.Status,
		&user.TokenVersion,
		&user.CreatedAt,
		&user.UpdatedAt,
	)

	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrUserNotFound
		}
		return nil, fmt.Errorf("postgres: failed to query user by id: %w", err)
	}

	return user, nil
}

func (r *PostgresRepository) VerifyUserEmail(ctx context.Context, email string) error {
	query := `
		UPDATE users
		SET status = 'ACTIVE', updated_at = NOW()
		WHERE LOWER(email) = LOWER($1) AND status = 'PENDING_VERIFICATION'
	`
	cmdTag, err := r.pool.Exec(ctx, query, email)
	if err != nil {
		return fmt.Errorf("postgres: failed to verify email: %w", err)
	}
	if cmdTag.RowsAffected() == 0 {
		return errors.New("user not in pending verification state or not found")
	}
	return nil
}

func (r *PostgresRepository) UpdateUserPassword(ctx context.Context, email, newPasswordHash string) error {
	query := `
		UPDATE users
		SET password_hash = $1, token_version = token_version + 1, updated_at = NOW()
		WHERE LOWER(email) = LOWER($2)
	`
	cmdTag, err := r.pool.Exec(ctx, query, newPasswordHash, email)
	if err != nil {
		return fmt.Errorf("postgres: failed to update password: %w", err)
	}
	if cmdTag.RowsAffected() == 0 {
		return ErrUserNotFound
	}
	return nil
}

func (r *PostgresRepository) RevokeAllUserTokens(ctx context.Context, userID uuid.UUID) error {
	query := `UPDATE refresh_tokens SET is_revoked = TRUE WHERE user_id = $1`
	_, err := r.pool.Exec(ctx, query, userID)
	if err != nil {
		return fmt.Errorf("postgres: failed to revoke user tokens: %w", err)
	}
	return nil
}

func (r *PostgresRepository) GetUserRoles(ctx context.Context, userID uuid.UUID) ([]string, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT DISTINCT r.name
		FROM roles r
		INNER JOIN user_roles ur ON ur.role_id = r.role_id
		WHERE ur.user_id = $1
		ORDER BY r.name ASC
	`, userID)
	if err != nil {
		return nil, fmt.Errorf("postgres: failed to query user roles: %w", err)
	}
	defer rows.Close()

	var roles []string
	for rows.Next() {
		var roleName string
		if err := rows.Scan(&roleName); err != nil {
			return nil, fmt.Errorf("postgres: failed to scan user role: %w", err)
		}
		if roleName != "" {
			roles = append(roles, roleName)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("postgres: error iterating user roles: %w", err)
	}

	if len(roles) == 0 {
		roles = []string{"user"}
	}

	return roles, nil
}

func (r *PostgresRepository) CreateRefreshToken(ctx context.Context, token *RefreshToken) error {
	query := `
		INSERT INTO refresh_tokens (token_id, user_id, token_hash, family_id, is_revoked, expires_at, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, NOW())
	`
	_, err := r.pool.Exec(ctx, query,
		token.ID,
		token.UserID,
		token.TokenHash,
		token.FamilyID,
		token.IsRevoked,
		token.ExpiresAt,
	)
	if err != nil {
		return fmt.Errorf("postgres: failed to insert refresh token: %w", err)
	}
	return nil
}

func (r *PostgresRepository) GetRefreshTokenByHash(ctx context.Context, tokenHash string) (*RefreshToken, error) {
	query := `
		SELECT token_id, user_id, token_hash, family_id, is_revoked, expires_at, created_at
		FROM refresh_tokens
		WHERE token_hash = $1
	`
	token := &RefreshToken{}
	err := r.pool.QueryRow(ctx, query, tokenHash).Scan(
		&token.ID,
		&token.UserID,
		&token.TokenHash,
		&token.FamilyID,
		&token.IsRevoked,
		&token.ExpiresAt,
		&token.CreatedAt,
	)

	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrRefreshTokenNotFound
		}
		return nil, fmt.Errorf("postgres: failed to query refresh token: %w", err)
	}

	return token, nil
}

func (r *PostgresRepository) RevokeRefreshToken(ctx context.Context, tokenID uuid.UUID) error {
	query := `UPDATE refresh_tokens SET is_revoked = TRUE WHERE token_id = $1`
	_, err := r.pool.Exec(ctx, query, tokenID)
	if err != nil {
		return fmt.Errorf("postgres: failed to revoke token: %w", err)
	}
	return nil
}

func (r *PostgresRepository) RevokeTokenFamily(ctx context.Context, familyID uuid.UUID) error {
	query := `UPDATE refresh_tokens SET is_revoked = TRUE WHERE family_id = $1`
	_, err := r.pool.Exec(ctx, query, familyID)
	if err != nil {
		return fmt.Errorf("postgres: failed to revoke token family: %w", err)
	}
	return nil
}
