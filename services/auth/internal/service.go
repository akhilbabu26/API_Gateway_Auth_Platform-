package internal

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"auth/internal/mail"
	"platform/jwt"

	"github.com/google/uuid"
)

var (
	ErrNameRequired        = errors.New("name is required")
	ErrNameTooLong         = errors.New("name must be 100 characters or fewer")
	ErrInvalidEmail        = errors.New("invalid email address")
	ErrPasswordTooShort    = errors.New("password must be at least 8 characters long")
	ErrPasswordTooLong     = errors.New("password must be 72 bytes or fewer")
	ErrInvalidCredentials  = errors.New("invalid email or password")
	ErrAccountSuspended    = errors.New("user account is suspended")
	ErrUnverifiedAccount   = errors.New("account pending verification: please verify your email first")
	ErrAlreadyVerified     = errors.New("email is already verified")
	ErrTokenReplayDetected = errors.New("token replay detected: refresh token has already been used")
	ErrRefreshTokenExpired = errors.New("refresh token has expired")
)

var emailRegex = regexp.MustCompile(`^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$`)

type OTPManager interface {
	Generate(ctx context.Context, key string) (string, error)
	Verify(ctx context.Context, key, inputCode string) (bool, error)
}

type Service struct {
	repo         Repository
	hasher       PasswordHasher
	tokenManager *jwt.TokenManager
	otpMgr       OTPManager
	mailer       mail.Mailer
}

func NewService(repo Repository, hasher PasswordHasher, tokenManager *jwt.TokenManager, otpMgr OTPManager, mailer mail.Mailer) *Service {
	return &Service{
		repo:         repo,
		hasher:       hasher,
		tokenManager: tokenManager,
		otpMgr:       otpMgr,
		mailer:       mailer,
	}
}

// Register creates a new PENDING_VERIFICATION developer user record and dispatches an email verification OTP.
func (s *Service) Register(ctx context.Context, name, email, password string) (*User, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, ErrNameRequired
	}
	if len(name) > 100 {
		return nil, ErrNameTooLong
	}

	email = strings.TrimSpace(strings.ToLower(email))
	if !emailRegex.MatchString(email) {
		return nil, ErrInvalidEmail
	}
	if len(password) < 8 {
		return nil, ErrPasswordTooShort
	}
	if len([]byte(password)) > 72 {
		return nil, ErrPasswordTooLong
	}
	if s.otpMgr == nil {
		return nil, errors.New("otp service unavailable")
	}

	if existing, err := s.repo.GetUserByEmail(ctx, email); err == nil && existing != nil {
		return nil, ErrUserAlreadyExists
	} else if err != nil && !errors.Is(err, ErrUserNotFound) {
		return nil, fmt.Errorf("failed to check existing user: %w", err)
	}

	passwordHash, err := s.hasher.HashPassword(password)
	if err != nil {
		return nil, fmt.Errorf("failed to hash password: %w", err)
	}

	user, err := s.repo.CreateUser(ctx, name, email, passwordHash)
	if err != nil {
		return nil, err
	}
	if len(user.Roles) == 0 {
		user.Roles = []string{"user"}
	}

	otpKey := fmt.Sprintf("register:%s", email)
	code, err := s.otpMgr.Generate(ctx, otpKey)
	if err != nil {
		return nil, fmt.Errorf("failed to generate verification code: %w", err)
	}

	if s.mailer != nil {
		if err := s.mailer.SendVerificationCode(ctx, email, code); err != nil {
			return nil, fmt.Errorf("failed to send verification email: %w", err)
		}
	}

	return user, nil
}

// VerifyEmail verifies the OTP, marks a pending user ACTIVE, and issues an initial user-level TokenPair.
func (s *Service) VerifyEmail(ctx context.Context, email, code string) (*TokenPair, error) {
	if s.otpMgr == nil {
		return nil, errors.New("otp service unavailable")
	}

	email = strings.TrimSpace(strings.ToLower(email))
	code = strings.TrimSpace(code)

	existingUser, err := s.repo.GetUserByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, ErrUserNotFound) {
			return nil, errors.New("user not found")
		}
		return nil, fmt.Errorf("failed to load user: %w", err)
	}
	if existingUser.Status == "ACTIVE" {
		return nil, ErrAlreadyVerified
	}

	otpKey := fmt.Sprintf("register:%s", email)
	ok, err := s.otpMgr.Verify(ctx, otpKey, code)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("invalid verification code")
	}

	if err := s.repo.VerifyUserEmail(ctx, email); err != nil {
		return nil, fmt.Errorf("failed to activate user: %w", err)
	}

	user, err := s.repo.GetUserByEmail(ctx, email)
	if err != nil {
		return nil, fmt.Errorf("failed to load user: %w", err)
	}

	roles, err := s.repo.GetUserRoles(ctx, user.ID)
	if err != nil || len(roles) == 0 {
		roles = []string{"user"}
	}
	user.Roles = roles

	accessToken, err := s.tokenManager.GenerateUserAccessToken(user.ID, user.Email, roles)
	if err != nil {
		return nil, fmt.Errorf("failed to mint access token: %w", err)
	}

	rawRefreshToken, tokenHash, expiresAt, err := s.tokenManager.GenerateRefreshToken()
	if err != nil {
		return nil, fmt.Errorf("failed to mint refresh token: %w", err)
	}

	refreshTokenRecord := &RefreshToken{
		ID:        uuid.New(),
		UserID:    user.ID,
		TokenHash: tokenHash,
		FamilyID:  uuid.New(),
		IsRevoked: false,
		ExpiresAt: expiresAt,
	}

	if err := s.repo.CreateRefreshToken(ctx, refreshTokenRecord); err != nil {
		return nil, fmt.Errorf("failed to persist refresh token: %w", err)
	}

	return &TokenPair{
		AccessToken:  accessToken,
		RefreshToken: rawRefreshToken,
		TokenType:    "Bearer",
		ExpiresIn:    s.tokenManager.AccessTokenTTL(),
		User:         user,
	}, nil
}

// ResendVerificationCode re-generates and re-dispatches OTP for pending accounts.
func (s *Service) ResendVerificationCode(ctx context.Context, email string) error {
	if s.otpMgr == nil {
		return errors.New("otp service unavailable")
	}

	email = strings.TrimSpace(strings.ToLower(email))

	user, err := s.repo.GetUserByEmail(ctx, email)
	if err != nil {
		// Anti-enumeration: silently return success if user does not exist
		return nil
	}

	if user.Status == "ACTIVE" {
		return ErrAlreadyVerified
	}

	otpKey := fmt.Sprintf("register:%s", email)
	code, err := s.otpMgr.Generate(ctx, otpKey)
	if err != nil {
		return fmt.Errorf("failed to regenerate otp: %w", err)
	}

	if s.mailer != nil {
		return s.mailer.SendVerificationCode(ctx, email, code)
	}
	return nil
}

// ForgotPassword requests a password reset OTP for an active user.
func (s *Service) ForgotPassword(ctx context.Context, email string) error {
	if s.otpMgr == nil || s.mailer == nil {
		return nil
	}

	email = strings.TrimSpace(strings.ToLower(email))

	user, err := s.repo.GetUserByEmail(ctx, email)
	if err != nil || user.Status != "ACTIVE" {
		// Anti-enumeration: silently return success
		return nil
	}

	otpKey := fmt.Sprintf("reset:%s", email)
	code, err := s.otpMgr.Generate(ctx, otpKey)
	if err != nil {
		return fmt.Errorf("failed to generate reset otp: %w", err)
	}

	return s.mailer.SendPasswordResetCode(ctx, email, code)
}

// ResetPassword verifies reset OTP, updates password, and revokes all active sessions.
func (s *Service) ResetPassword(ctx context.Context, email, code, newPassword string) error {
	if s.otpMgr == nil {
		return errors.New("otp service unavailable")
	}

	email = strings.TrimSpace(strings.ToLower(email))
	if len(newPassword) < 8 {
		return ErrPasswordTooShort
	}
	if len([]byte(newPassword)) > 72 {
		return ErrPasswordTooLong
	}

	otpKey := fmt.Sprintf("reset:%s", email)
	ok, err := s.otpMgr.Verify(ctx, otpKey, code)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("invalid reset code")
	}

	newHash, err := s.hasher.HashPassword(newPassword)
	if err != nil {
		return fmt.Errorf("failed to hash password: %w", err)
	}

	if err := s.repo.UpdateUserPassword(ctx, email, newHash); err != nil {
		return fmt.Errorf("failed to update password: %w", err)
	}

	user, _ := s.repo.GetUserByEmail(ctx, email)
	if user != nil {
		_ = s.repo.RevokeAllUserTokens(ctx, user.ID)
	}

	return nil
}

// Login authenticates a developer by email and password without requiring Tenant ID or Project ID.
func (s *Service) Login(ctx context.Context, email, password string) (*TokenPair, error) {
	email = strings.TrimSpace(strings.ToLower(email))
	if !emailRegex.MatchString(email) || password == "" {
		return nil, ErrInvalidCredentials
	}

	user, err := s.repo.GetUserByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, ErrUserNotFound) {
			return nil, ErrInvalidCredentials
		}
		return nil, fmt.Errorf("failed to query user: %w", err)
	}

	if user.Status == "PENDING_VERIFICATION" {
		return nil, ErrUnverifiedAccount
	}

	if user.Status == "SUSPENDED" {
		return nil, ErrAccountSuspended
	}

	match, err := s.hasher.VerifyPassword(password, user.PasswordHash)
	if err != nil || !match {
		return nil, ErrInvalidCredentials
	}

	roles, err := s.repo.GetUserRoles(ctx, user.ID)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch user roles: %w", err)
	}
	if len(roles) == 0 {
		roles = []string{"user"}
	}
	user.Roles = roles

	accessToken, err := s.tokenManager.GenerateUserAccessToken(user.ID, user.Email, roles)
	if err != nil {
		return nil, fmt.Errorf("failed to generate access token: %w", err)
	}

	rawRefreshToken, tokenHash, expiresAt, err := s.tokenManager.GenerateRefreshToken()
	if err != nil {
		return nil, fmt.Errorf("failed to generate refresh token: %w", err)
	}

	familyID := uuid.New()
	refreshTokenRecord := &RefreshToken{
		ID:        uuid.New(),
		UserID:    user.ID,
		TokenHash: tokenHash,
		FamilyID:  familyID,
		IsRevoked: false,
		ExpiresAt: expiresAt,
	}

	if err := s.repo.CreateRefreshToken(ctx, refreshTokenRecord); err != nil {
		return nil, fmt.Errorf("failed to persist refresh token: %w", err)
	}

	return &TokenPair{
		AccessToken:  accessToken,
		RefreshToken: rawRefreshToken,
		TokenType:    "Bearer",
		ExpiresIn:    s.tokenManager.AccessTokenTTL(),
		User:         user,
	}, nil
}

// RefreshToken validates and rotates a user-level refresh token without requiring Tenant ID.
func (s *Service) RefreshToken(ctx context.Context, rawRefreshToken string) (*TokenPair, error) {
	if strings.TrimSpace(rawRefreshToken) == "" {
		return nil, ErrInvalidCredentials
	}

	tokenHash := s.tokenManager.HashRefreshToken(rawRefreshToken)

	tokenRecord, err := s.repo.GetRefreshTokenByHash(ctx, tokenHash)
	if err != nil {
		if errors.Is(err, ErrRefreshTokenNotFound) {
			return nil, ErrInvalidCredentials
		}
		return nil, fmt.Errorf("failed to query refresh token: %w", err)
	}

	if tokenRecord.IsRevoked {
		_ = s.repo.RevokeTokenFamily(ctx, tokenRecord.FamilyID)
		return nil, ErrTokenReplayDetected
	}

	if time.Now().After(tokenRecord.ExpiresAt) {
		return nil, ErrRefreshTokenExpired
	}

	user, err := s.repo.GetUserByID(ctx, tokenRecord.UserID)
	if err != nil {
		if errors.Is(err, ErrUserNotFound) {
			return nil, ErrInvalidCredentials
		}
		return nil, fmt.Errorf("failed to load user: %w", err)
	}
	if user.Status == "SUSPENDED" {
		return nil, ErrAccountSuspended
	}

	if err := s.repo.RevokeRefreshToken(ctx, tokenRecord.ID); err != nil {
		return nil, fmt.Errorf("failed to revoke used refresh token: %w", err)
	}

	roles, err := s.repo.GetUserRoles(ctx, user.ID)
	if err != nil || len(roles) == 0 {
		roles = []string{"user"}
	}

	newAccessToken, err := s.tokenManager.GenerateUserAccessToken(user.ID, user.Email, roles)
	if err != nil {
		return nil, fmt.Errorf("failed to mint new access token: %w", err)
	}

	newRawRefreshToken, newTokenHash, newExpiresAt, err := s.tokenManager.GenerateRefreshToken()
	if err != nil {
		return nil, fmt.Errorf("failed to mint new refresh token: %w", err)
	}

	newRefreshTokenRecord := &RefreshToken{
		ID:        uuid.New(),
		UserID:    user.ID,
		TokenHash: newTokenHash,
		FamilyID:  tokenRecord.FamilyID,
		IsRevoked: false,
		ExpiresAt: newExpiresAt,
	}

	if err := s.repo.CreateRefreshToken(ctx, newRefreshTokenRecord); err != nil {
		return nil, fmt.Errorf("failed to store new refresh token: %w", err)
	}

	return &TokenPair{
		AccessToken:  newAccessToken,
		RefreshToken: newRawRefreshToken,
		TokenType:    "Bearer",
		ExpiresIn:    s.tokenManager.AccessTokenTTL(),
	}, nil
}

// Logout invalidates the supplied refresh token so it cannot be reused.
func (s *Service) Logout(ctx context.Context, rawRefreshToken string) error {
	if strings.TrimSpace(rawRefreshToken) == "" {
		return nil
	}

	tokenHash := s.tokenManager.HashRefreshToken(rawRefreshToken)
	tokenRecord, err := s.repo.GetRefreshTokenByHash(ctx, tokenHash)
	if err != nil {
		if errors.Is(err, ErrRefreshTokenNotFound) {
			return nil
		}
		return err
	}

	if tokenRecord.IsRevoked {
		return nil
	}

	return s.repo.RevokeRefreshToken(ctx, tokenRecord.ID)
}
