package internal

import (
	"errors"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

// PasswordHasher defines password hashing and verification behavior for auth.
type PasswordHasher interface {
	HashPassword(password string) (string, error)
	VerifyPassword(password, encodedHash string) (bool, error)
}

// BcryptHasher hashes and verifies passwords using bcrypt, with an optional
// legacy verifier fallback (e.g., Argon2id) to preserve existing user accounts.
type BcryptHasher struct {
	cost           int
	legacyVerifier PasswordHasher
}

// NewBcryptHasher creates a BcryptHasher using bcrypt.DefaultCost when cost <= 0.
func NewBcryptHasher(cost int, legacyVerifier PasswordHasher) *BcryptHasher {
	if cost <= 0 {
		cost = bcrypt.DefaultCost
	}
	return &BcryptHasher{
		cost:           cost,
		legacyVerifier: legacyVerifier,
	}
}

// HashPassword hashes a plaintext password with bcrypt.
func (h *BcryptHasher) HashPassword(password string) (string, error) {
	if len([]byte(password)) > 72 {
		return "", ErrPasswordTooLong
	}
	hashed, err := bcrypt.GenerateFromPassword([]byte(password), h.cost)
	if err != nil {
		if errors.Is(err, bcrypt.ErrPasswordTooLong) {
			return "", ErrPasswordTooLong
		}
		return "", err
	}
	return string(hashed), nil
}

// VerifyPassword compares a plaintext password against a stored bcrypt (or legacy) hash.
func (h *BcryptHasher) VerifyPassword(password, encodedHash string) (bool, error) {
	if strings.HasPrefix(encodedHash, "$2a$") || strings.HasPrefix(encodedHash, "$2b$") || strings.HasPrefix(encodedHash, "$2y$") {
		err := bcrypt.CompareHashAndPassword([]byte(encodedHash), []byte(password))
		if err == nil {
			return true, nil
		}
		if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
			return false, nil
		}
		return false, err
	}

	if h.legacyVerifier != nil {
		return h.legacyVerifier.VerifyPassword(password, encodedHash)
	}

	return false, errors.New("unsupported password hash format")
}
