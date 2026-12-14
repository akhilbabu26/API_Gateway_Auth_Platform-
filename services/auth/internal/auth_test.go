package internal

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"auth/internal/otp"
	"platform/hasher"
	"platform/jwt"
	"platform/postgres"
	redisclient "platform/redis"

	"github.com/gofiber/fiber/v2"
	jwtv5 "github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"
	"golang.org/x/crypto/bcrypt"
)

type memoryAuthRepo struct {
	mu            sync.Mutex
	usersByID     map[uuid.UUID]*User
	usersByEmail  map[string]*User
	refreshByHash map[string]*RefreshToken
}

func newMemoryAuthRepo() *memoryAuthRepo {
	return &memoryAuthRepo{
		usersByID:     make(map[uuid.UUID]*User),
		usersByEmail:  make(map[string]*User),
		refreshByHash: make(map[string]*RefreshToken),
	}
}

func cloneUser(u *User) *User {
	if u == nil {
		return nil
	}
	cp := *u
	if u.Roles != nil {
		cp.Roles = append([]string(nil), u.Roles...)
	}
	return &cp
}

func (r *memoryAuthRepo) CreateUser(_ context.Context, name, email, passwordHash string) (*User, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	key := strings.ToLower(strings.TrimSpace(email))
	if _, exists := r.usersByEmail[key]; exists {
		return nil, ErrUserAlreadyExists
	}

	now := time.Now().UTC()
	u := &User{
		ID:           uuid.New(),
		Name:         name,
		Email:        key,
		PasswordHash: passwordHash,
		Roles:        []string{"user"},
		Status:       "PENDING_VERIFICATION",
		TokenVersion: 1,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	r.usersByID[u.ID] = u
	r.usersByEmail[key] = u
	return cloneUser(u), nil
}

func (r *memoryAuthRepo) GetUserByEmail(_ context.Context, email string) (*User, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	key := strings.ToLower(strings.TrimSpace(email))
	u, ok := r.usersByEmail[key]
	if !ok {
		return nil, ErrUserNotFound
	}
	return cloneUser(u), nil
}

func (r *memoryAuthRepo) GetUserByID(_ context.Context, userID uuid.UUID) (*User, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	u, ok := r.usersByID[userID]
	if !ok {
		return nil, ErrUserNotFound
	}
	return cloneUser(u), nil
}

func (r *memoryAuthRepo) GetUserRoles(_ context.Context, userID uuid.UUID) ([]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	u, ok := r.usersByID[userID]
	if !ok {
		return nil, ErrUserNotFound
	}
	if len(u.Roles) > 0 {
		return append([]string(nil), u.Roles...), nil
	}
	return []string{"user"}, nil
}

func (r *memoryAuthRepo) VerifyUserEmail(_ context.Context, email string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	key := strings.ToLower(strings.TrimSpace(email))
	u, ok := r.usersByEmail[key]
	if !ok || u.Status != "PENDING_VERIFICATION" {
		return ErrUserNotFound
	}
	u.Status = "ACTIVE"
	u.UpdatedAt = time.Now().UTC()
	return nil
}

func (r *memoryAuthRepo) UpdateUserPassword(_ context.Context, email, newPasswordHash string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	key := strings.ToLower(strings.TrimSpace(email))
	u, ok := r.usersByEmail[key]
	if !ok {
		return ErrUserNotFound
	}
	u.PasswordHash = newPasswordHash
	u.TokenVersion++
	u.UpdatedAt = time.Now().UTC()
	return nil
}

func (r *memoryAuthRepo) RevokeAllUserTokens(_ context.Context, userID uuid.UUID) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	for _, tok := range r.refreshByHash {
		if tok.UserID == userID {
			tok.IsRevoked = true
		}
	}
	return nil
}

func (r *memoryAuthRepo) CreateRefreshToken(_ context.Context, token *RefreshToken) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	cp := *token
	cp.CreatedAt = time.Now().UTC()
	r.refreshByHash[token.TokenHash] = &cp
	return nil
}

func (r *memoryAuthRepo) GetRefreshTokenByHash(_ context.Context, tokenHash string) (*RefreshToken, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	tok, ok := r.refreshByHash[tokenHash]
	if !ok {
		return nil, ErrRefreshTokenNotFound
	}
	cp := *tok
	return &cp, nil
}

func (r *memoryAuthRepo) RevokeRefreshToken(_ context.Context, tokenID uuid.UUID) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	for _, tok := range r.refreshByHash {
		if tok.ID == tokenID {
			tok.IsRevoked = true
		}
	}
	return nil
}

func (r *memoryAuthRepo) RevokeTokenFamily(_ context.Context, familyID uuid.UUID) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	for _, tok := range r.refreshByHash {
		if tok.FamilyID == familyID {
			tok.IsRevoked = true
		}
	}
	return nil
}

type memoryOTPManager struct {
	mu       sync.Mutex
	codes    map[string]string
	attempts map[string]int
	expired  map[string]bool
	seq      int
}

func newMemoryOTPManager() *memoryOTPManager {
	return &memoryOTPManager{
		codes:    make(map[string]string),
		attempts: make(map[string]int),
		expired:  make(map[string]bool),
	}
}

func (m *memoryOTPManager) Generate(_ context.Context, key string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seq++
	code := fmt.Sprintf("%06d", 100000+(m.seq%899999))
	m.codes[key] = code
	m.attempts[key] = 0
	delete(m.expired, key)
	return code, nil
}

func (m *memoryOTPManager) Verify(_ context.Context, key, inputCode string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.expired[key] {
		return false, otp.ErrOTPNotFound
	}
	stored, ok := m.codes[key]
	if !ok {
		return false, otp.ErrOTPNotFound
	}
	attempts := m.attempts[key]
	if attempts >= 5 {
		delete(m.codes, key)
		delete(m.attempts, key)
		return false, otp.ErrMaxAttemptsExceeded
	}
	if stored != inputCode {
		m.attempts[key] = attempts + 1
		return false, nil
	}
	delete(m.codes, key)
	delete(m.attempts, key)
	return true, nil
}

func (m *memoryOTPManager) Expire(key string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.codes, key)
	delete(m.attempts, key)
	m.expired[key] = true
}

type spyEmail struct {
	Kind  string
	Email string
	Code  string
}

type spyMailer struct {
	mu   sync.Mutex
	sent []spyEmail
}

func (s *spyMailer) SendVerificationCode(_ context.Context, email, code string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sent = append(s.sent, spyEmail{Kind: "verify", Email: email, Code: code})
	return nil
}

func (s *spyMailer) SendPasswordResetCode(_ context.Context, email, code string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sent = append(s.sent, spyEmail{Kind: "reset", Email: email, Code: code})
	return nil
}

func (s *spyMailer) LatestCode(email string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := len(s.sent) - 1; i >= 0; i-- {
		if s.sent[i].Email == email {
			return s.sent[i].Code, true
		}
	}
	return "", false
}

func (s *spyMailer) CountFor(email string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for _, msg := range s.sent {
		if msg.Email == email {
			count++
		}
	}
	return count
}

func setupTestAuthAppWithOTP(accessTTL, refreshTTL time.Duration) (*fiber.App, *memoryAuthRepo, *jwt.TokenManager, *memoryOTPManager, *spyMailer) {
	repo := newMemoryAuthRepo()
	// Use bcrypt.MinCost in tests for fast deterministic execution while exercising real bcrypt hashing.
	passHasher := NewBcryptHasher(bcrypt.MinCost, hasher.NewPasswordHasher(nil))
	tokenMgr := jwt.NewTokenManager("test-secret-key-at-least-32-bytes!", "test-auth-issuer", accessTTL, refreshTTL)
	otpMgr := newMemoryOTPManager()
	mailer := &spyMailer{}
	svc := NewService(repo, passHasher, tokenMgr, otpMgr, mailer)
	h := NewHandler(svc)

	app := fiber.New()
	authGroup := app.Group("/auth")
	authGroup.Post("/register", h.Register)
	authGroup.Post("/verify-email", h.VerifyEmail)
	authGroup.Post("/resend-verification", h.ResendVerification)
	authGroup.Post("/login", h.Login)
	authGroup.Post("/refresh", h.Refresh)
	authGroup.Post("/logout", h.Logout)

	app.Get("/protected/me", RequireAuth(tokenMgr, "test-auth-issuer"), func(c *fiber.Ctx) error {
		u, ok := AuthUserFromContext(c)
		if !ok {
			return writeError(c, fiber.StatusUnauthorized, "missing user")
		}
		stdUser, okStd := AuthUserFromStdContext(c.UserContext())
		if !okStd || stdUser.UserID != u.UserID {
			return writeError(c, fiber.StatusInternalServerError, "context mismatch")
		}
		return writeJSON(c, fiber.StatusOK, u)
	})

	return app, repo, tokenMgr, otpMgr, mailer
}

func setupTestAuthApp(accessTTL, refreshTTL time.Duration) (*fiber.App, *memoryAuthRepo, *jwt.TokenManager) {
	app, repo, tokenMgr, _, _ := setupTestAuthAppWithOTP(accessTTL, refreshTTL)
	return app, repo, tokenMgr
}

func verifyTestEmail(t *testing.T, app *fiber.App, mailer *spyMailer, email string) {
	t.Helper()
	code, ok := mailer.LatestCode(strings.ToLower(strings.TrimSpace(email)))
	if !ok {
		t.Fatalf("expected verification OTP to be sent to %s", email)
	}
	resp := doJSONRequest(t, app, http.MethodPost, "/auth/verify-email", map[string]string{
		"email": email,
		"code":  code,
	}, nil)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("VerifyEmail(%s) status = %d, want 200", email, resp.StatusCode)
	}
}

func doJSONRequest(t *testing.T, app *fiber.App, method, path string, body any, headers map[string]string) *http.Response {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode request body: %v", err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := app.Test(req, -1)
	if err != nil {
		t.Fatalf("app.Test(%s %s) failed: %v", method, path, err)
	}
	return resp
}

func decodePayload(t *testing.T, resp *http.Response, dst any) {
	t.Helper()
	defer resp.Body.Close()
	if err := json.NewDecoder(resp.Body).Decode(dst); err != nil {
		t.Fatalf("decode response JSON: %v", err)
	}
}

func TestRegisterValidationAndPersistence(t *testing.T) {
	app, repo, _, _, mailer := setupTestAuthAppWithOTP(15*time.Minute, 7*24*time.Hour)

	// 1. Valid registration without X-Tenant-ID
	resp := doJSONRequest(t, app, http.MethodPost, "/auth/register", map[string]string{
		"name":     "Developer Name",
		"email":    "Developer@Example.com",
		"password": "password123",
	}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("Register status = %d, want 201", resp.StatusCode)
	}
	var regRes struct {
		User    User   `json:"user"`
		Message string `json:"message"`
	}
	decodePayload(t, resp, &regRes)
	if regRes.User.ID == uuid.Nil {
		t.Fatal("expected generated non-nil user_id")
	}
	if regRes.User.Name != "Developer Name" || regRes.User.Email != "developer@example.com" {
		t.Fatalf("unexpected registered user: %+v", regRes.User)
	}
	if len(regRes.User.Roles) != 1 || regRes.User.Roles[0] != "user" {
		t.Fatalf("expected default role [user], got %v", regRes.User.Roles)
	}
	if regRes.User.Status != "PENDING_VERIFICATION" {
		t.Fatalf("expected PENDING_VERIFICATION user status, got %q", regRes.User.Status)
	}
	if regRes.Message != "verification code sent to your email" {
		t.Fatalf("unexpected register message: %q", regRes.Message)
	}
	code, ok := mailer.LatestCode("developer@example.com")
	if !ok || len(code) != 6 {
		t.Fatalf("expected 6-digit verification OTP email, got code=%q ok=%v", code, ok)
	}

	stored, err := repo.GetUserByEmail(context.Background(), "developer@example.com")
	if err != nil {
		t.Fatalf("GetUserByEmail failed: %v", err)
	}
	if !strings.HasPrefix(stored.PasswordHash, "$2") {
		t.Fatalf("expected bcrypt hash prefix $2*, got %q", stored.PasswordHash)
	}

	// 2. Duplicate email (case-insensitive)
	dupResp := doJSONRequest(t, app, http.MethodPost, "/auth/register", map[string]string{
		"name":     "Another Dev",
		"email":    "developer@example.com",
		"password": "password123",
	}, nil)
	dupResp.Body.Close()
	if dupResp.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate email status = %d, want 409", dupResp.StatusCode)
	}

	// 3. Missing fields & invalid email
	invalidCases := []struct {
		name string
		body map[string]string
	}{
		{"missing name", map[string]string{"email": "a@example.com", "password": "password123"}},
		{"missing email", map[string]string{"name": "Dev", "password": "password123"}},
		{"missing password", map[string]string{"name": "Dev", "email": "a@example.com"}},
		{"invalid email", map[string]string{"name": "Dev", "email": "not-an-email", "password": "password123"}},
		{"short password", map[string]string{"name": "Dev", "email": "b@example.com", "password": "short"}},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			r := doJSONRequest(t, app, http.MethodPost, "/auth/register", tc.body, nil)
			r.Body.Close()
			if r.StatusCode != http.StatusBadRequest {
				t.Fatalf("%s status = %d, want 400", tc.name, r.StatusCode)
			}
		})
	}
}

func TestLoginAndUserLevelJWT(t *testing.T) {
	app, _, tokenMgr, _, mailer := setupTestAuthAppWithOTP(15*time.Minute, 7*24*time.Hour)

	regResp := doJSONRequest(t, app, http.MethodPost, "/auth/register", map[string]string{
		"name":     "Alice Dev",
		"email":    "alice@example.com",
		"password": "password123",
	}, nil)
	regResp.Body.Close()
	if regResp.StatusCode != http.StatusCreated {
		t.Fatalf("Register status = %d, want 201", regResp.StatusCode)
	}

	// 0. Login before email verification must return 403
	unverifiedResp := doJSONRequest(t, app, http.MethodPost, "/auth/login", map[string]string{
		"email":    "alice@example.com",
		"password": "password123",
	}, nil)
	var unverifiedErr ErrorResponse
	decodePayload(t, unverifiedResp, &unverifiedErr)
	if unverifiedResp.StatusCode != http.StatusForbidden {
		t.Fatalf("unverified login status = %d, want 403", unverifiedResp.StatusCode)
	}
	if !strings.Contains(strings.ToLower(unverifiedErr.Error), "pending verification") {
		t.Fatalf("expected pending verification error, got %q", unverifiedErr.Error)
	}

	verifyTestEmail(t, app, mailer, "alice@example.com")

	// 1. Login without X-Tenant-ID
	loginResp := doJSONRequest(t, app, http.MethodPost, "/auth/login", map[string]string{
		"email":    "alice@example.com",
		"password": "password123",
	}, nil)
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("Login status = %d, want 200", loginResp.StatusCode)
	}
	var pair TokenPair
	decodePayload(t, loginResp, &pair)
	if pair.AccessToken == "" || pair.RefreshToken == "" || pair.TokenType != "Bearer" {
		t.Fatalf("expected full token pair, got %+v", pair)
	}
	if pair.User == nil || pair.User.Email != "alice@example.com" || pair.User.Name != "Alice Dev" {
		t.Fatalf("expected user details in login response, got %+v", pair.User)
	}

	// 2. Inspect raw JWT payload for sub, email, roles, iat, exp, and absence of tid/pid
	parts := strings.Split(pair.AccessToken, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3 JWT segments, got %d", len(parts))
	}
	rawJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode JWT payload: %v", err)
	}
	var rawClaims map[string]any
	if err := json.Unmarshal(rawJSON, &rawClaims); err != nil {
		t.Fatalf("unmarshal JWT claims: %v", err)
	}
	if rawClaims["sub"] != pair.User.ID.String() {
		t.Fatalf("JWT sub = %v, want %s", rawClaims["sub"], pair.User.ID)
	}
	if rawClaims["email"] != "alice@example.com" {
		t.Fatalf("JWT email = %v, want alice@example.com", rawClaims["email"])
	}
	if _, hasTID := rawClaims["tid"]; hasTID {
		t.Fatalf("JWT must not include tid claim, got %v", rawClaims)
	}
	if _, hasPID := rawClaims["pid"]; hasPID {
		t.Fatalf("JWT must not include pid claim, got %v", rawClaims)
	}
	if _, hasIat := rawClaims["iat"]; !hasIat {
		t.Fatal("JWT missing iat claim")
	}
	if _, hasExp := rawClaims["exp"]; !hasExp {
		t.Fatal("JWT missing exp claim")
	}

	claims, err := tokenMgr.ValidateAccessToken(pair.AccessToken)
	if err != nil {
		t.Fatalf("ValidateAccessToken failed: %v", err)
	}
	if claims.UserID != pair.User.ID || claims.Email != "alice@example.com" || len(claims.Roles) != 1 || claims.Roles[0] != "user" {
		t.Fatalf("unexpected validated claims: %+v", claims)
	}

	// 3. Reject incorrect password
	badPassResp := doJSONRequest(t, app, http.MethodPost, "/auth/login", map[string]string{
		"email":    "alice@example.com",
		"password": "wrong-password",
	}, nil)
	badPassResp.Body.Close()
	if badPassResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong password status = %d, want 401", badPassResp.StatusCode)
	}

	// 4. Reject unknown email
	unknownResp := doJSONRequest(t, app, http.MethodPost, "/auth/login", map[string]string{
		"email":    "nobody@example.com",
		"password": "password123",
	}, nil)
	unknownResp.Body.Close()
	if unknownResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unknown email status = %d, want 401", unknownResp.StatusCode)
	}
}

func TestRefreshRotationReplayExpirationAndLogout(t *testing.T) {
	app, repo, tokenMgr, _, mailer := setupTestAuthAppWithOTP(15*time.Minute, 7*24*time.Hour)

	regResp := doJSONRequest(t, app, http.MethodPost, "/auth/register", map[string]string{
		"name":     "Bob Dev",
		"email":    "bob@example.com",
		"password": "password123",
	}, nil)
	regResp.Body.Close()
	verifyTestEmail(t, app, mailer, "bob@example.com")

	loginResp := doJSONRequest(t, app, http.MethodPost, "/auth/login", map[string]string{
		"email":    "bob@example.com",
		"password": "password123",
	}, nil)
	var loginPair TokenPair
	decodePayload(t, loginResp, &loginPair)

	// 1. Valid refresh without X-Tenant-ID issues new access + rotated refresh token
	refResp := doJSONRequest(t, app, http.MethodPost, "/auth/refresh", map[string]string{
		"refresh_token": loginPair.RefreshToken,
	}, nil)
	if refResp.StatusCode != http.StatusOK {
		t.Fatalf("Refresh status = %d, want 200", refResp.StatusCode)
	}
	var refreshedPair TokenPair
	decodePayload(t, refResp, &refreshedPair)
	if refreshedPair.AccessToken == "" || refreshedPair.RefreshToken == "" {
		t.Fatalf("expected rotated token pair, got %+v", refreshedPair)
	}
	if refreshedPair.RefreshToken == loginPair.RefreshToken {
		t.Fatal("expected refresh token rotation to produce a new refresh token")
	}

	claims, err := tokenMgr.ValidateAccessToken(refreshedPair.AccessToken)
	if err != nil {
		t.Fatalf("ValidateAccessToken on refreshed token failed: %v", err)
	}
	if claims.Email != "bob@example.com" || claims.TenantID != uuid.Nil {
		t.Fatalf("unexpected refreshed claims: %+v", claims)
	}

	// 2. Reusing the already-rotated refresh token must fail (401) and revoke the entire family
	reuseResp := doJSONRequest(t, app, http.MethodPost, "/auth/refresh", map[string]string{
		"refresh_token": loginPair.RefreshToken,
	}, nil)
	reuseResp.Body.Close()
	if reuseResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("reused refresh token status = %d, want 401", reuseResp.StatusCode)
	}
	familyRevokedResp := doJSONRequest(t, app, http.MethodPost, "/auth/refresh", map[string]string{
		"refresh_token": refreshedPair.RefreshToken,
	}, nil)
	familyRevokedResp.Body.Close()
	if familyRevokedResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("token in revoked family status = %d, want 401", familyRevokedResp.StatusCode)
	}

	// 3. Reject invalid refresh token
	invalidRefResp := doJSONRequest(t, app, http.MethodPost, "/auth/refresh", map[string]string{
		"refresh_token": "completely-invalid-token",
	}, nil)
	invalidRefResp.Body.Close()
	if invalidRefResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("invalid refresh token status = %d, want 401", invalidRefResp.StatusCode)
	}

	// 4. Reject expired refresh token
	user, err := repo.GetUserByEmail(context.Background(), "bob@example.com")
	if err != nil {
		t.Fatalf("GetUserByEmail: %v", err)
	}
	expRaw, expHash, _, err := tokenMgr.GenerateRefreshToken()
	if err != nil {
		t.Fatalf("GenerateRefreshToken: %v", err)
	}
	_ = repo.CreateRefreshToken(context.Background(), &RefreshToken{
		ID:        uuid.New(),
		UserID:    user.ID,
		TokenHash: expHash,
		FamilyID:  uuid.New(),
		IsRevoked: false,
		ExpiresAt: time.Now().Add(-1 * time.Hour),
	})
	expResp := doJSONRequest(t, app, http.MethodPost, "/auth/refresh", map[string]string{
		"refresh_token": expRaw,
	}, nil)
	expResp.Body.Close()
	if expResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expired refresh token status = %d, want 401", expResp.StatusCode)
	}

	// 5. Logout invalidates active refresh token, and reuse afterward is rejected
	login2Resp := doJSONRequest(t, app, http.MethodPost, "/auth/login", map[string]string{
		"email":    "bob@example.com",
		"password": "password123",
	}, nil)
	var login2Pair TokenPair
	decodePayload(t, login2Resp, &login2Pair)

	logoutResp := doJSONRequest(t, app, http.MethodPost, "/auth/logout", map[string]string{
		"refresh_token": login2Pair.RefreshToken,
	}, nil)
	logoutResp.Body.Close()
	if logoutResp.StatusCode != http.StatusNoContent {
		t.Fatalf("Logout status = %d, want 204", logoutResp.StatusCode)
	}

	afterLogoutRef := doJSONRequest(t, app, http.MethodPost, "/auth/refresh", map[string]string{
		"refresh_token": login2Pair.RefreshToken,
	}, nil)
	afterLogoutRef.Body.Close()
	if afterLogoutRef.StatusCode != http.StatusUnauthorized {
		t.Fatalf("refresh after logout status = %d, want 401", afterLogoutRef.StatusCode)
	}
}

func TestRequireAuthMiddleware(t *testing.T) {
	app, _, tokenMgr, _, mailer := setupTestAuthAppWithOTP(15*time.Minute, 7*24*time.Hour)

	regResp := doJSONRequest(t, app, http.MethodPost, "/auth/register", map[string]string{
		"name":     "Carol Dev",
		"email":    "carol@example.com",
		"password": "password123",
	}, nil)
	regResp.Body.Close()
	verifyTestEmail(t, app, mailer, "carol@example.com")

	loginResp := doJSONRequest(t, app, http.MethodPost, "/auth/login", map[string]string{
		"email":    "carol@example.com",
		"password": "password123",
	}, nil)
	var pair TokenPair
	decodePayload(t, loginResp, &pair)

	// 1. Valid user-level JWT succeeds without Tenant ID
	reqOK := httptest.NewRequest(http.MethodGet, "/protected/me", nil)
	reqOK.Header.Set("Authorization", "Bearer "+pair.AccessToken)
	respOK, err := app.Test(reqOK, -1)
	if err != nil {
		t.Fatal(err)
	}
	var authUser AuthenticatedUser
	decodePayload(t, respOK, &authUser)
	if respOK.StatusCode != http.StatusOK {
		t.Fatalf("protected route status = %d, want 200", respOK.StatusCode)
	}
	if authUser.UserID != pair.User.ID || authUser.Email != "carol@example.com" || len(authUser.Roles) != 1 || authUser.Roles[0] != "user" {
		t.Fatalf("unexpected authenticated user in middleware: %+v", authUser)
	}

	// 2. Missing Authorization header returns 401
	reqMissing := httptest.NewRequest(http.MethodGet, "/protected/me", nil)
	respMissing, err := app.Test(reqMissing, -1)
	if err != nil {
		t.Fatal(err)
	}
	respMissing.Body.Close()
	if respMissing.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing header status = %d, want 401", respMissing.StatusCode)
	}

	// 3. Wrong issuer returns 401
	wrongIssuerTM := jwt.NewTokenManager("test-secret-key-at-least-32-bytes!", "other-issuer", 15*time.Minute, time.Hour)
	wrongTok, _ := wrongIssuerTM.GenerateUserAccessToken(pair.User.ID, pair.User.Email, []string{"user"})
	reqWrongIss := httptest.NewRequest(http.MethodGet, "/protected/me", nil)
	reqWrongIss.Header.Set("Authorization", "Bearer "+wrongTok)
	respWrongIss, err := app.Test(reqWrongIss, -1)
	if err != nil {
		t.Fatal(err)
	}
	respWrongIss.Body.Close()
	if respWrongIss.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong issuer status = %d, want 401", respWrongIss.StatusCode)
	}

	// 4. Expired token returns 401
	expiredClaims := jwt.Claims{
		UserID: pair.User.ID,
		Email:  pair.User.Email,
		Roles:  []string{"user"},
		RegisteredClaims: jwtv5.RegisteredClaims{
			Subject:   pair.User.ID.String(),
			Issuer:    "test-auth-issuer",
			IssuedAt:  jwtv5.NewNumericDate(time.Now().Add(-20 * time.Minute)),
			ExpiresAt: jwtv5.NewNumericDate(time.Now().Add(-5 * time.Minute)),
		},
	}
	expiredJWT, err := jwtv5.NewWithClaims(jwtv5.SigningMethodHS256, expiredClaims).SignedString([]byte("test-secret-key-at-least-32-bytes!"))
	if err != nil {
		t.Fatalf("sign expired token: %v", err)
	}
	_ = tokenMgr
	reqExpired := httptest.NewRequest(http.MethodGet, "/protected/me", nil)
	reqExpired.Header.Set("Authorization", "Bearer "+expiredJWT)
	respExpired, err := app.Test(reqExpired, -1)
	if err != nil {
		t.Fatal(err)
	}
	respExpired.Body.Close()
	if respExpired.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expired token status = %d, want 401", respExpired.StatusCode)
	}
}

func TestBcryptLegacyArgon2idCompatibility(t *testing.T) {
	legacy := hasher.NewPasswordHasher(nil)
	argonHash, err := legacy.HashPassword("legacy-pass-123")
	if err != nil {
		t.Fatalf("legacy HashPassword: %v", err)
	}

	h := NewBcryptHasher(bcrypt.MinCost, legacy)
	ok, err := h.VerifyPassword("legacy-pass-123", argonHash)
	if err != nil || !ok {
		t.Fatalf("expected legacy Argon2id hash to verify, ok=%v err=%v", ok, err)
	}
	bad, err := h.VerifyPassword("wrong-pass", argonHash)
	if err != nil || bad {
		t.Fatalf("expected wrong password against Argon2id hash to fail, bad=%v err=%v", bad, err)
	}
}

func TestAuthFiberCORS(t *testing.T) {
	app := fiber.New()
	app.Use(CORS([]string{"http://localhost:5173"}))
	app.Post("/auth/login", func(c *fiber.Ctx) error {
		return writeJSON(c, fiber.StatusOK, fiber.Map{"ok": true})
	})

	pre := httptest.NewRequest(http.MethodOptions, "/auth/login", nil)
	pre.Header.Set("Origin", "https://evil.example.com")
	respPre, err := app.Test(pre, -1)
	if err != nil {
		t.Fatal(err)
	}
	respPre.Body.Close()
	if respPre.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed origin preflight, got %d", respPre.StatusCode)
	}

	preOK := httptest.NewRequest(http.MethodOptions, "/auth/login", nil)
	preOK.Header.Set("Origin", "http://localhost:5173")
	respPreOK, err := app.Test(preOK, -1)
	if err != nil {
		t.Fatal(err)
	}
	respPreOK.Body.Close()
	if respPreOK.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 for allowed origin preflight, got %d", respPreOK.StatusCode)
	}

	reqOK := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
	respOK, err := app.Test(reqOK, -1)
	if err != nil {
		t.Fatal(err)
	}
	respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 without X-Tenant-ID, got %d", respOK.StatusCode)
	}
}

func TestSeedConfigMissingCredentialsHandledSafely(t *testing.T) {
	t.Setenv("ADMIN_EMAIL", "")
	t.Setenv("ADMIN_PASSWORD", "")
	t.Setenv("DEFAULT_USER_EMAIL", "")
	t.Setenv("DEFAULT_USER_PASSWORD", "")

	cfg := SeedConfigFromEnv()
	if cfg.Admin.Password != "" || cfg.DefaultUser.Password != "" {
		t.Fatal("expected empty passwords when env vars are unset; weak defaults must never be used")
	}

	// Missing credentials must skip cleanly without DB connection or weak account creation
	if err := SeedAccounts(context.Background(), nil, cfg); err != nil {
		t.Fatalf("expected SeedAccounts with missing credentials to skip safely, got: %v", err)
	}

	// Weak/short password when email IS provided must fail validation rather than creating an insecure account
	badCfg := SeedConfig{
		Admin: SeedAccountSpec{
			Name:     "System Administrator",
			Email:    "admin@example.com",
			Password: "short",
			RoleName: "admin",
		},
	}
	if err := SeedAccounts(context.Background(), nil, badCfg); err == nil {
		t.Fatal("expected error for weak seed password < 8 chars")
	}
}

type seedTestState struct {
	mu           sync.Mutex
	adminRoleID  string
	usersByEmail map[string]struct {
		id           string
		name         string
		passwordHash string
	}
	userRoles   map[string][]string
	insertCount int
}

type seedMockDriver struct{ state *seedTestState }
type seedMockConn struct{ state *seedTestState }
type seedMockTx struct{}
type seedMockRows struct {
	cols []string
	rows [][]driver.Value
	idx  int
}

func (d *seedMockDriver) Open(_ string) (driver.Conn, error) { return &seedMockConn{state: d.state}, nil }
func (c *seedMockConn) Prepare(_ string) (driver.Stmt, error) {
	return nil, fmt.Errorf("unused")
}
func (c *seedMockConn) Close() error              { return nil }
func (c *seedMockConn) Begin() (driver.Tx, error) { return &seedMockTx{}, nil }
func (t *seedMockTx) Commit() error               { return nil }
func (t *seedMockTx) Rollback() error             { return nil }
func (r *seedMockRows) Columns() []string         { return r.cols }
func (r *seedMockRows) Close() error              { return nil }
func (r *seedMockRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}

func (c *seedMockConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.state.mu.Lock()
	defer c.state.mu.Unlock()

	switch {
	case strings.Contains(query, "FROM roles"):
		if strings.EqualFold(fmt.Sprint(args[0].Value), "admin") {
			return &seedMockRows{cols: []string{"role_id"}, rows: [][]driver.Value{{c.state.adminRoleID}}}, nil
		}
		return &seedMockRows{cols: []string{"role_id"}}, nil
	case strings.Contains(query, "FROM users"):
		email := strings.ToLower(fmt.Sprint(args[0].Value))
		if u, ok := c.state.usersByEmail[email]; ok {
			return &seedMockRows{cols: []string{"user_id"}, rows: [][]driver.Value{{u.id}}}, nil
		}
		return &seedMockRows{cols: []string{"user_id"}}, nil
	case strings.Contains(query, "INSERT INTO users"):
		uid := uuid.NewString()
		name := fmt.Sprint(args[0].Value)
		email := strings.ToLower(fmt.Sprint(args[1].Value))
		hash := fmt.Sprint(args[2].Value)
		c.state.usersByEmail[email] = struct {
			id           string
			name         string
			passwordHash string
		}{id: uid, name: name, passwordHash: hash}
		c.state.insertCount++
		return &seedMockRows{cols: []string{"user_id"}, rows: [][]driver.Value{{uid}}}, nil
	default:
		return nil, fmt.Errorf("unexpected query: %s", query)
	}
}

func (c *seedMockConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	if strings.Contains(query, "INSERT INTO user_roles") {
		uid := fmt.Sprint(args[0].Value)
		rid := fmt.Sprint(args[1].Value)
		c.state.userRoles[uid] = append(c.state.userRoles[uid], rid)
		return driver.RowsAffected(1), nil
	}
	return nil, fmt.Errorf("unexpected exec: %s", query)
}

func TestSeedAccounts_SeedsAdminIdempotentlyWithoutExposingCredentials(t *testing.T) {
	state := &seedTestState{
		adminRoleID: "00000000-0000-0000-0000-000000000001",
		usersByEmail: make(map[string]struct {
			id           string
			name         string
			passwordHash string
		}),
		userRoles: make(map[string][]string),
	}
	db := sql.OpenDB(&seedMockConnector{drv: &seedMockDriver{state: state}})
	defer db.Close()

	adminEmail := "platform-admin@example.com"
	adminPass := "StrongAdminPass123!"
	t.Setenv("ADMIN_NAME", "Platform Admin")
	t.Setenv("ADMIN_EMAIL", adminEmail)
	t.Setenv("ADMIN_PASSWORD", adminPass)
	t.Setenv("DEFAULT_USER_EMAIL", "")
	t.Setenv("DEFAULT_USER_PASSWORD", "")

	var logBuf bytes.Buffer
	origOut := log.Writer()
	log.SetOutput(&logBuf)
	defer log.SetOutput(origOut)

	cfg := SeedConfigFromEnv()
	if err := SeedAccounts(context.Background(), db, cfg); err != nil {
		t.Fatalf("first SeedAccounts failed: %v", err)
	}
	if state.insertCount != 1 {
		t.Fatalf("expected 1 inserted admin user, got %d", state.insertCount)
	}
	seeded, ok := state.usersByEmail[adminEmail]
	if !ok {
		t.Fatalf("expected admin account to be seeded")
	}
	if err := bcrypt.CompareHashAndPassword([]byte(seeded.passwordHash), []byte(adminPass)); err != nil {
		t.Fatalf("expected valid bcrypt hash for admin password: %v", err)
	}
	if roles := state.userRoles[seeded.id]; len(roles) != 1 || roles[0] != state.adminRoleID {
		t.Fatalf("expected global admin role assigned, got %v", roles)
	}

	// Second run (restart) must be idempotent and not insert duplicates
	if err := SeedAccounts(context.Background(), db, cfg); err != nil {
		t.Fatalf("second SeedAccounts failed: %v", err)
	}
	if state.insertCount != 1 {
		t.Fatalf("expected idempotent seeding (still 1 user), got %d", state.insertCount)
	}

	logs := logBuf.String()
	if strings.Contains(logs, adminPass) || strings.Contains(logs, adminEmail) {
		t.Fatalf("sensitive admin credentials appeared in logs")
	}
	if !strings.Contains(logs, "created admin account") || !strings.Contains(logs, "verified existing admin account") {
		t.Fatalf("expected clear admin seed confirmation logs, got:\n%s", logs)
	}
	if !strings.Contains(logs, "skipping default user account seeding (DEFAULT_USER_EMAIL/DEFAULT_USER_PASSWORD not set)") {
		t.Fatalf("expected clear default-user skip log, got:\n%s", logs)
	}
}

type seedMockConnector struct {
	drv driver.Driver
}

func (c *seedMockConnector) Connect(_ context.Context) (driver.Conn, error) {
	return c.drv.Open("")
}

func (c *seedMockConnector) Driver() driver.Driver { return c.drv }

func TestEmailVerificationAndResendFlows(t *testing.T) {
	app, repo, _, otpMgr, mailer := setupTestAuthAppWithOTP(15*time.Minute, 7*24*time.Hour)

	// 1. Register user
	regResp := doJSONRequest(t, app, http.MethodPost, "/auth/register", map[string]string{
		"name":     "OTP User",
		"email":    "otpuser@example.com",
		"password": "password123",
	}, nil)
	regResp.Body.Close()
	if regResp.StatusCode != http.StatusCreated {
		t.Fatalf("Register status = %d, want 201", regResp.StatusCode)
	}
	firstCode, ok := mailer.LatestCode("otpuser@example.com")
	if !ok {
		t.Fatal("expected initial verification code")
	}

	// 2. Wrong OTP is rejected cleanly with 400 and leaves user PENDING_VERIFICATION
	wrongResp := doJSONRequest(t, app, http.MethodPost, "/auth/verify-email", map[string]string{
		"email": "otpuser@example.com",
		"code":  "000000",
	}, nil)
	var wrongErr ErrorResponse
	decodePayload(t, wrongResp, &wrongErr)
	if wrongResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("wrong OTP status = %d, want 400", wrongResp.StatusCode)
	}
	u, _ := repo.GetUserByEmail(context.Background(), "otpuser@example.com")
	if u.Status != "PENDING_VERIFICATION" {
		t.Fatalf("expected user to stay PENDING_VERIFICATION, got %q", u.Status)
	}

	// 3. Expired OTP is rejected with 400
	otpMgr.Expire("register:otpuser@example.com")
	expResp := doJSONRequest(t, app, http.MethodPost, "/auth/verify-email", map[string]string{
		"email": "otpuser@example.com",
		"code":  firstCode,
	}, nil)
	var expErr ErrorResponse
	decodePayload(t, expResp, &expErr)
	if expResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expired OTP status = %d, want 400", expResp.StatusCode)
	}
	if !strings.Contains(strings.ToLower(expErr.Error), "expired") {
		t.Fatalf("expected expired error, got %q", expErr.Error)
	}

	// 4. Resend OTP generates a new code and dispatches email
	resendResp := doJSONRequest(t, app, http.MethodPost, "/auth/resend-verification", map[string]string{
		"email": "otpuser@example.com",
	}, nil)
	resendResp.Body.Close()
	if resendResp.StatusCode != http.StatusOK {
		t.Fatalf("ResendVerification status = %d, want 200", resendResp.StatusCode)
	}
	if mailer.CountFor("otpuser@example.com") != 2 {
		t.Fatalf("expected 2 emails sent after resend, got %d", mailer.CountFor("otpuser@example.com"))
	}
	secondCode, ok := mailer.LatestCode("otpuser@example.com")
	if !ok || secondCode == firstCode {
		t.Fatalf("expected new OTP after resend, first=%q second=%q", firstCode, secondCode)
	}

	// 5. Verify with new code activates account
	verifyResp := doJSONRequest(t, app, http.MethodPost, "/auth/verify-email", map[string]string{
		"email": "otpuser@example.com",
		"code":  secondCode,
	}, nil)
	verifyResp.Body.Close()
	if verifyResp.StatusCode != http.StatusOK {
		t.Fatalf("VerifyEmail with resent code status = %d, want 200", verifyResp.StatusCode)
	}
	u, _ = repo.GetUserByEmail(context.Background(), "otpuser@example.com")
	if u.Status != "ACTIVE" {
		t.Fatalf("expected user status ACTIVE, got %q", u.Status)
	}

	// 6. Resend and Verify on already-verified account return 400
	resendActiveResp := doJSONRequest(t, app, http.MethodPost, "/auth/resend-verification", map[string]string{
		"email": "otpuser@example.com",
	}, nil)
	resendActiveResp.Body.Close()
	if resendActiveResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("ResendVerification for active account status = %d, want 400", resendActiveResp.StatusCode)
	}

	verifyAgainResp := doJSONRequest(t, app, http.MethodPost, "/auth/verify-email", map[string]string{
		"email": "otpuser@example.com",
		"code":  secondCode,
	}, nil)
	verifyAgainResp.Body.Close()
	if verifyAgainResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("VerifyEmail on active account status = %d, want 400", verifyAgainResp.StatusCode)
	}

	// 7. Verified user can now log in
	loginResp := doJSONRequest(t, app, http.MethodPost, "/auth/login", map[string]string{
		"email":    "otpuser@example.com",
		"password": "password123",
	}, nil)
	loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("Login after verification status = %d, want 200", loginResp.StatusCode)
	}
}

func TestPostgresMigrationsSeedingAndAuthFlow(t *testing.T) {
	baseURL := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if baseURL == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping live PostgreSQL migration and seeding test")
	}

	u, err := url.Parse(baseURL)
	if err != nil {
		t.Fatalf("invalid TEST_DATABASE_URL: %v", err)
	}
	dbName := "auth_seed_" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")

	adminDB, err := sql.Open("pgx", baseURL)
	if err != nil {
		t.Fatalf("open base DB: %v", err)
	}
	defer adminDB.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if _, err := adminDB.ExecContext(ctx, fmt.Sprintf(`CREATE DATABASE %s`, dbName)); err != nil {
		t.Fatalf("CREATE DATABASE %s: %v", dbName, err)
	}
	defer func() {
		dctx, dcancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer dcancel()
		_, _ = adminDB.ExecContext(dctx, fmt.Sprintf(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '%s' AND pid <> pg_backend_pid()`, dbName))
		_, _ = adminDB.ExecContext(dctx, fmt.Sprintf(`DROP DATABASE IF EXISTS %s`, dbName))
	}()

	u.Path = "/" + dbName
	testDBURL := u.String()

	t.Setenv("ADMIN_NAME", "System Administrator")
	t.Setenv("ADMIN_EMAIL", "admin@example.com")
	t.Setenv("ADMIN_PASSWORD", "AdminSeedPass123!")
	t.Setenv("DEFAULT_USER_NAME", "Default User")
	t.Setenv("DEFAULT_USER_EMAIL", "user@example.com")
	t.Setenv("DEFAULT_USER_PASSWORD", "UserSeedPass123!")

	if err := postgres.EnsureExtensions(testDBURL); err != nil {
		t.Fatalf("EnsureExtensions: %v", err)
	}

	// Run migrations + seeding twice to prove idempotency
	if err := RunMigrations(testDBURL); err != nil {
		t.Fatalf("RunMigrations #1 failed: %v", err)
	}
	if err := RunMigrations(testDBURL); err != nil {
		t.Fatalf("RunMigrations #2 (idempotency) failed: %v", err)
	}

	pool, err := postgres.NewPool(ctx, testDBURL)
	if err != nil {
		t.Fatalf("postgres.NewPool: %v", err)
	}
	defer pool.Close()

	// Verify seeded roles (admin and user)
	var adminRoleCount, userRoleCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM roles WHERE tenant_id IS NULL AND name = 'admin'`).Scan(&adminRoleCount); err != nil || adminRoleCount != 1 {
		t.Fatalf("expected 1 global admin role, got %d err=%v", adminRoleCount, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM roles WHERE tenant_id IS NULL AND name = 'user'`).Scan(&userRoleCount); err != nil || userRoleCount != 1 {
		t.Fatalf("expected 1 global user role, got %d err=%v", userRoleCount, err)
	}

	// Verify no duplicate seeded accounts
	var adminCount, userCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM users WHERE email = 'admin@example.com' AND tenant_id IS NULL`).Scan(&adminCount); err != nil || adminCount != 1 {
		t.Fatalf("expected 1 seeded admin user without tenant_id, got %d err=%v", adminCount, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM users WHERE email = 'user@example.com' AND tenant_id IS NULL`).Scan(&userCount); err != nil || userCount != 1 {
		t.Fatalf("expected 1 seeded default user without tenant_id, got %d err=%v", userCount, err)
	}

	// Wire real PostgresRepository with Fiber handler and Redis-backed OTP manager when TEST_REDIS_URL is provided
	repo := NewPostgresRepository(pool)
	passHasher := NewBcryptHasher(bcrypt.MinCost, hasher.NewPasswordHasher(nil))
	tokenMgr := jwt.NewTokenManager("test-secret-key-at-least-32-bytes!", "test-auth-issuer", 15*time.Minute, 7*24*time.Hour)
	mailer := &spyMailer{}

	var otpMgr OTPManager = newMemoryOTPManager()
	testRedisURL := os.Getenv("TEST_REDIS_URL")
	if testRedisURL != "" {
		rdb, err := redisclient.NewClient(testRedisURL)
		if err != nil {
			t.Fatalf("connect Redis (%s): %v", testRedisURL, err)
		}
		defer rdb.Close()
		defer func() {
			_ = rdb.Del(ctx, "otp:code:register:newdev@example.com", "otp:attempts:register:newdev@example.com").Err()
		}()
		otpMgr = otp.NewManager(rdb, 5*time.Minute)
	}

	svc := NewService(repo, passHasher, tokenMgr, otpMgr, mailer)
	h := NewHandler(svc)

	app := fiber.New()
	authGroup := app.Group("/auth")
	authGroup.Post("/register", h.Register)
	authGroup.Post("/verify-email", h.VerifyEmail)
	authGroup.Post("/resend-verification", h.ResendVerification)
	authGroup.Post("/login", h.Login)
	authGroup.Post("/refresh", h.Refresh)
	authGroup.Post("/logout", h.Logout)

	// 1. Login seeded admin account (must get ["admin"])
	adminLogin := doJSONRequest(t, app, http.MethodPost, "/auth/login", map[string]string{
		"email":    "admin@example.com",
		"password": "AdminSeedPass123!",
	}, nil)
	if adminLogin.StatusCode != http.StatusOK {
		t.Fatalf("seeded admin login status = %d, want 200", adminLogin.StatusCode)
	}
	var adminPair TokenPair
	decodePayload(t, adminLogin, &adminPair)
	adminClaims, err := tokenMgr.ValidateAccessToken(adminPair.AccessToken)
	if err != nil {
		t.Fatalf("validate admin JWT: %v", err)
	}
	if len(adminClaims.Roles) != 1 || adminClaims.Roles[0] != "admin" {
		t.Fatalf("expected admin JWT roles [admin], got %v", adminClaims.Roles)
	}

	// 2. Login seeded default user account (must get ["user"])
	userLogin := doJSONRequest(t, app, http.MethodPost, "/auth/login", map[string]string{
		"email":    "user@example.com",
		"password": "UserSeedPass123!",
	}, nil)
	if userLogin.StatusCode != http.StatusOK {
		t.Fatalf("seeded user login status = %d, want 200", userLogin.StatusCode)
	}
	var userPair TokenPair
	decodePayload(t, userLogin, &userPair)
	userClaims, err := tokenMgr.ValidateAccessToken(userPair.AccessToken)
	if err != nil {
		t.Fatalf("validate user JWT: %v", err)
	}
	if len(userClaims.Roles) != 1 || userClaims.Roles[0] != "user" {
		t.Fatalf("expected user JWT roles [user], got %v", userClaims.Roles)
	}

	// 3. Normal registration via PostgresRepository creates PENDING_VERIFICATION, sends OTP, blocks login until verified
	regResp := doJSONRequest(t, app, http.MethodPost, "/auth/register", map[string]string{
		"name":     "New Developer",
		"email":    "newdev@example.com",
		"password": "DevPassword123!",
	}, nil)
	if regResp.StatusCode != http.StatusCreated {
		t.Fatalf("Postgres register status = %d, want 201", regResp.StatusCode)
	}
	var pgReg struct {
		User    User   `json:"user"`
		Message string `json:"message"`
	}
	decodePayload(t, regResp, &pgReg)
	if pgReg.User.Status != "PENDING_VERIFICATION" {
		t.Fatalf("Postgres register status = %q, want PENDING_VERIFICATION", pgReg.User.Status)
	}

	unverifiedLogin := doJSONRequest(t, app, http.MethodPost, "/auth/login", map[string]string{
		"email":    "newdev@example.com",
		"password": "DevPassword123!",
	}, nil)
	unverifiedLogin.Body.Close()
	if unverifiedLogin.StatusCode != http.StatusForbidden {
		t.Fatalf("Postgres unverified login status = %d, want 403", unverifiedLogin.StatusCode)
	}

	// Wrong OTP rejected
	wrongOTPResp := doJSONRequest(t, app, http.MethodPost, "/auth/verify-email", map[string]string{
		"email": "newdev@example.com",
		"code":  "000000",
	}, nil)
	wrongOTPResp.Body.Close()
	if wrongOTPResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("Postgres wrong OTP status = %d, want 400", wrongOTPResp.StatusCode)
	}

	// Resend OTP + Verify with valid code
	resendResp := doJSONRequest(t, app, http.MethodPost, "/auth/resend-verification", map[string]string{
		"email": "newdev@example.com",
	}, nil)
	resendResp.Body.Close()
	if resendResp.StatusCode != http.StatusOK {
		t.Fatalf("Postgres resend OTP status = %d, want 200", resendResp.StatusCode)
	}

	verifyTestEmail(t, app, mailer, "newdev@example.com")

	var dbStatus string
	if err := pool.QueryRow(ctx, `SELECT status FROM users WHERE email = 'newdev@example.com'`).Scan(&dbStatus); err != nil || dbStatus != "ACTIVE" {
		t.Fatalf("expected DB status ACTIVE after verify-email, got %q err=%v", dbStatus, err)
	}

	devLogin := doJSONRequest(t, app, http.MethodPost, "/auth/login", map[string]string{
		"email":    "newdev@example.com",
		"password": "DevPassword123!",
	}, nil)
	if devLogin.StatusCode != http.StatusOK {
		t.Fatalf("Postgres new dev login status = %d, want 200", devLogin.StatusCode)
	}
	var devPair TokenPair
	decodePayload(t, devLogin, &devPair)
	devClaims, err := tokenMgr.ValidateAccessToken(devPair.AccessToken)
	if err != nil {
		t.Fatalf("validate dev JWT: %v", err)
	}
	if len(devClaims.Roles) != 1 || devClaims.Roles[0] != "user" || devClaims.TenantID != uuid.Nil {
		t.Fatalf("unexpected dev JWT claims: %+v", devClaims)
	}

	// 4. Refresh and Logout against real PostgreSQL refresh_tokens
	refResp := doJSONRequest(t, app, http.MethodPost, "/auth/refresh", map[string]string{
		"refresh_token": devPair.RefreshToken,
	}, nil)
	if refResp.StatusCode != http.StatusOK {
		t.Fatalf("Postgres refresh status = %d, want 200", refResp.StatusCode)
	}
	var refPair TokenPair
	decodePayload(t, refResp, &refPair)

	logoutResp := doJSONRequest(t, app, http.MethodPost, "/auth/logout", map[string]string{
		"refresh_token": refPair.RefreshToken,
	}, nil)
	logoutResp.Body.Close()
	if logoutResp.StatusCode != http.StatusNoContent {
		t.Fatalf("Postgres logout status = %d, want 204", logoutResp.StatusCode)
	}

	afterLogout := doJSONRequest(t, app, http.MethodPost, "/auth/refresh", map[string]string{
		"refresh_token": refPair.RefreshToken,
	}, nil)
	afterLogout.Body.Close()
	if afterLogout.StatusCode != http.StatusUnauthorized {
		t.Fatalf("Postgres refresh after logout status = %d, want 401", afterLogout.StatusCode)
	}
}
