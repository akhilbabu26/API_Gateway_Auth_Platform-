package jwt

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestTokenManager(t *testing.T) {
	tm := NewTokenManager("super-secret-key-32-bytes-minimum-jwt", "test-issuer", 15*time.Minute, 7*24*time.Hour)

	userID := uuid.New()
	tenantID := uuid.New()
	email := "user@tradedrift-style.com"
	roles := []string{"admin", "member"}

	tokenStr, err := tm.GenerateAccessToken(userID, tenantID, email, roles)
	if err != nil {
		t.Fatalf("failed to generate access token: %v", err)
	}

	claims, err := tm.ValidateAccessToken(tokenStr)
	if err != nil {
		t.Fatalf("failed to validate token: %v", err)
	}

	if claims.UserID != userID || claims.TenantID != tenantID || claims.Email != email {
		t.Fatalf("claims mismatch: got %+v", claims)
	}

	rawRefresh, tokenHash, expiresAt, err := tm.GenerateRefreshToken()
	if err != nil || rawRefresh == "" || tokenHash == "" {
		t.Fatalf("failed to generate refresh token: %v", err)
	}
	if expiresAt.Before(time.Now()) {
		t.Fatal("expected refresh token expiration in future")
	}

	if tm.HashRefreshToken(rawRefresh) != tokenHash {
		t.Fatal("hash verification mismatch")
	}
}

func TestUserAccessTokenOmitsTenantIDAndValidatesExpiration(t *testing.T) {
	tm := NewTokenManager("super-secret-key-32-bytes-minimum-jwt", "test-issuer", 15*time.Minute, 7*24*time.Hour)

	userID := uuid.New()
	email := "developer@example.com"
	roles := []string{"user"}

	tokenStr, err := tm.GenerateUserAccessToken(userID, email, roles)
	if err != nil {
		t.Fatalf("failed to generate user access token: %v", err)
	}

	parts := strings.Split(tokenStr, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3 JWT parts, got %d", len(parts))
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode JWT payload: %v", err)
	}
	var rawClaims map[string]any
	if err := json.Unmarshal(payloadBytes, &rawClaims); err != nil {
		t.Fatalf("unmarshal JWT payload: %v", err)
	}
	if _, hasTID := rawClaims["tid"]; hasTID {
		t.Fatalf("expected user-level JWT not to contain tid claim, got %v", rawClaims)
	}
	if rawClaims["sub"] != userID.String() {
		t.Fatalf("sub = %v, want %s", rawClaims["sub"], userID)
	}
	if rawClaims["email"] != email {
		t.Fatalf("email = %v, want %s", rawClaims["email"], email)
	}

	claims, err := tm.ValidateAccessToken(tokenStr)
	if err != nil {
		t.Fatalf("ValidateAccessToken failed: %v", err)
	}
	if claims.UserID != userID || claims.TenantID != uuid.Nil || claims.Email != email || len(claims.Roles) != 1 || claims.Roles[0] != "user" {
		t.Fatalf("unexpected validated claims: %+v", claims)
	}
	if claims.IssuedAt == nil || claims.ExpiresAt == nil {
		t.Fatal("expected IssuedAt and ExpiresAt claims to be set")
	}

	// Verify expired token fails with ErrExpiredToken
	expiredTM := &TokenManager{
		secretKey:  []byte("super-secret-key-32-bytes-minimum-jwt"),
		issuer:     "test-issuer",
		accessTTL:  -1 * time.Minute,
		refreshTTL: time.Hour,
	}
	expiredToken, err := expiredTM.GenerateUserAccessToken(userID, email, roles)
	if err != nil {
		t.Fatalf("failed to generate expired token: %v", err)
	}
	if _, err := tm.ValidateAccessToken(expiredToken); err != ErrExpiredToken {
		t.Fatalf("ValidateAccessToken(expired) err = %v, want ErrExpiredToken", err)
	}
}
