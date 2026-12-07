package internal

import (
	"context"
	"errors"

	"github.com/google/uuid"
)

var (
	ErrUserNotFound         = errors.New("repository: user not found")
	ErrUserAlreadyExists    = errors.New("repository: user with this email already exists")
	ErrRefreshTokenNotFound = errors.New("repository: refresh token not found")
)

// Repository defines database persistence operations for user-level authentication.
type Repository interface {
	CreateUser(ctx context.Context, name, email, passwordHash string) (*User, error)
	GetUserByEmail(ctx context.Context, email string) (*User, error)
	GetUserByID(ctx context.Context, userID uuid.UUID) (*User, error)
	GetUserRoles(ctx context.Context, userID uuid.UUID) ([]string, error)

	// Verification & Password Reset
	VerifyUserEmail(ctx context.Context, email string) error
	UpdateUserPassword(ctx context.Context, email, newPasswordHash string) error
	RevokeAllUserTokens(ctx context.Context, userID uuid.UUID) error

	// Refresh Tokens
	CreateRefreshToken(ctx context.Context, token *RefreshToken) error
	GetRefreshTokenByHash(ctx context.Context, tokenHash string) (*RefreshToken, error)
	RevokeRefreshToken(ctx context.Context, tokenID uuid.UUID) error
	RevokeTokenFamily(ctx context.Context, familyID uuid.UUID) error
}
