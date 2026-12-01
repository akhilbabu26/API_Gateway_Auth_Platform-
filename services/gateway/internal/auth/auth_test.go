package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"platform/jwt"
	"testing"
	"time"

	golangjwt "github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

const (
	testSecret = "test-secret-must-be-at-least-32-bytes-long!!"
	testIssuer = "test-api-gateway"
)

func newTestTokenManager(t *testing.T, accessTTL time.Duration) *jwt.TokenManager {
	t.Helper()
	return jwt.NewTokenManager(testSecret, testIssuer, accessTTL, 7*24*time.Hour)
}

func TestJWTAuth_MissingAuthorizationHeader(t *testing.T) {
	tm := newTestTokenManager(t, 15*time.Minute)
	mw := JWTAuth(tm, testIssuer)

	nextCalled := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
	})

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	rec := httptest.NewRecorder()

	mw(next).ServeHTTP(rec, req)

	if nextCalled {
		t.Error("expected next handler not to be called")
	}
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}

	var errResp errorResponse
	if err := json.NewDecoder(rec.Body).Decode(&errResp); err != nil {
		t.Fatalf("failed to decode response JSON: %v", err)
	}
	if errResp.Error != "Unauthorized" {
		t.Errorf("Error = %q, want Unauthorized", errResp.Error)
	}
	if errResp.Message != "missing authorization header" {
		t.Errorf("Message = %q, want 'missing authorization header'", errResp.Message)
	}
}

func TestJWTAuth_MalformedAuthorizationHeader(t *testing.T) {
	tm := newTestTokenManager(t, 15*time.Minute)
	mw := JWTAuth(tm, testIssuer)

	cases := []struct {
		name        string
		headerVal   string
		expectedMsg string
	}{
		{
			name:        "non-bearer scheme",
			headerVal:   "Basic dXNlcjpwYXNz",
			expectedMsg: "invalid authorization header format: must be 'Bearer <token>'",
		},
		{
			name:        "bearer without space or token",
			headerVal:   "Bearer",
			expectedMsg: "invalid authorization header format: must be 'Bearer <token>'",
		},
		{
			name:        "bearer with whitespace only",
			headerVal:   "Bearer   ",
			expectedMsg: "invalid authorization header format: must be 'Bearer <token>'",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			nextCalled := false
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				nextCalled = true
			})

			req := httptest.NewRequest(http.MethodGet, "/protected", nil)
			req.Header.Set("Authorization", tc.headerVal)
			rec := httptest.NewRecorder()

			mw(next).ServeHTTP(rec, req)

			if nextCalled {
				t.Error("expected next handler not to be called")
			}
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
			}

			var errResp errorResponse
			if err := json.NewDecoder(rec.Body).Decode(&errResp); err != nil {
				t.Fatalf("failed to decode response JSON: %v", err)
			}
			if errResp.Message != tc.expectedMsg {
				t.Errorf("Message = %q, want %q", errResp.Message, tc.expectedMsg)
			}
		})
	}
}

func TestJWTAuth_ValidToken(t *testing.T) {
	tm := newTestTokenManager(t, 15*time.Minute)
	mw := JWTAuth(tm, testIssuer)

	userID := uuid.New()
	tenantID := uuid.New()
	email := "user@example.com"
	roles := []string{"admin", "member"}

	tokenStr, err := tm.GenerateAccessToken(userID, tenantID, email, roles)
	if err != nil {
		t.Fatalf("failed to generate access token: %v", err)
	}

	var capturedClaims *jwt.Claims
	nextCalled := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
		claims, ok := ClaimsFromContext(r.Context())
		if !ok {
			t.Error("ClaimsFromContext returned false")
		}
		capturedClaims = claims
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.Header.Set("Authorization", "Bearer "+tokenStr)
	rec := httptest.NewRecorder()

	mw(next).ServeHTTP(rec, req)

	if !nextCalled {
		t.Error("expected next handler to be called")
	}
	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rec.Code)
	}
	if capturedClaims == nil {
		t.Fatal("expected claims in context to be non-nil")
	}
	if capturedClaims.UserID != userID {
		t.Errorf("UserID = %v, want %v", capturedClaims.UserID, userID)
	}
	if capturedClaims.TenantID != tenantID {
		t.Errorf("TenantID = %v, want %v", capturedClaims.TenantID, tenantID)
	}
	if capturedClaims.Email != email {
		t.Errorf("Email = %q, want %q", capturedClaims.Email, email)
	}
	if len(capturedClaims.Roles) != 2 || capturedClaims.Roles[0] != "admin" {
		t.Errorf("Roles = %v, want [admin, member]", capturedClaims.Roles)
	}
}

func TestJWTAuth_ExpiredToken(t *testing.T) {
	tm := newTestTokenManager(t, 15*time.Minute)
	mw := JWTAuth(tm, testIssuer)

	// Create an expired token manually using standard claims
	claims := jwt.Claims{
		UserID:   uuid.New(),
		TenantID: uuid.New(),
		Email:    "expired@example.com",
		Roles:    []string{"user"},
		RegisteredClaims: golangjwt.RegisteredClaims{
			Subject:   uuid.New().String(),
			Issuer:    testIssuer,
			IssuedAt:  golangjwt.NewNumericDate(time.Now().Add(-2 * time.Hour)),
			ExpiresAt: golangjwt.NewNumericDate(time.Now().Add(-1 * time.Hour)),
		},
	}
	token := golangjwt.NewWithClaims(golangjwt.SigningMethodHS256, claims)
	tokenStr, err := token.SignedString([]byte(testSecret))
	if err != nil {
		t.Fatalf("failed to sign expired token: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.Header.Set("Authorization", "Bearer "+tokenStr)
	rec := httptest.NewRecorder()

	mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})).ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	var errResp errorResponse
	_ = json.NewDecoder(rec.Body).Decode(&errResp)
	if errResp.Message != "access token has expired" {
		t.Errorf("Message = %q, want 'access token has expired'", errResp.Message)
	}
}

func TestJWTAuth_TamperedToken(t *testing.T) {
	tm := newTestTokenManager(t, 15*time.Minute)
	mw := JWTAuth(tm, testIssuer)

	tokenStr, err := tm.GenerateAccessToken(uuid.New(), uuid.New(), "user@example.com", []string{"user"})
	if err != nil {
		t.Fatalf("failed to generate token: %v", err)
	}

	// Tamper with the signature bytes
	tampered := tokenStr[:len(tokenStr)-4] + "xxxx"

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.Header.Set("Authorization", "Bearer "+tampered)
	rec := httptest.NewRecorder()

	mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})).ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	var errResp errorResponse
	_ = json.NewDecoder(rec.Body).Decode(&errResp)
	if errResp.Message != "invalid or tampered access token" {
		t.Errorf("Message = %q, want 'invalid or tampered access token'", errResp.Message)
	}
}

func TestJWTAuth_MismatchedIssuer(t *testing.T) {
	// Token signed by foreign token manager with different issuer
	foreignTM := jwt.NewTokenManager(testSecret, "rogue-issuer", 15*time.Minute, 7*24*time.Hour)
	tokenStr, err := foreignTM.GenerateAccessToken(uuid.New(), uuid.New(), "user@example.com", []string{"user"})
	if err != nil {
		t.Fatalf("failed to generate token: %v", err)
	}

	// Gateway expecting testIssuer
	gatewayTM := newTestTokenManager(t, 15*time.Minute)
	mw := JWTAuth(gatewayTM, testIssuer)

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.Header.Set("Authorization", "Bearer "+tokenStr)
	rec := httptest.NewRecorder()

	mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})).ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	var errResp errorResponse
	_ = json.NewDecoder(rec.Body).Decode(&errResp)
	if errResp.Message != "invalid token issuer" {
		t.Errorf("Message = %q, want 'invalid token issuer'", errResp.Message)
	}
}

func TestJWTAuth_NilUserID(t *testing.T) {
	tm := newTestTokenManager(t, 15*time.Minute)
	mw := JWTAuth(tm, testIssuer)

	// Token with uuid.Nil UserID
	tokenStr, err := tm.GenerateAccessToken(uuid.Nil, uuid.New(), "user@example.com", []string{"user"})
	if err != nil {
		t.Fatalf("failed to generate token: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.Header.Set("Authorization", "Bearer "+tokenStr)
	rec := httptest.NewRecorder()

	mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})).ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	var errResp errorResponse
	_ = json.NewDecoder(rec.Body).Decode(&errResp)
	if errResp.Message != "invalid token: missing or zero user id" {
		t.Errorf("Message = %q, want 'invalid token: missing or zero user id'", errResp.Message)
	}
}

func TestJWTAuth_NilTenantID(t *testing.T) {
	tm := newTestTokenManager(t, 15*time.Minute)
	mw := JWTAuth(tm, testIssuer)

	// Token with uuid.Nil TenantID
	tokenStr, err := tm.GenerateAccessToken(uuid.New(), uuid.Nil, "user@example.com", []string{"user"})
	if err != nil {
		t.Fatalf("failed to generate token: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.Header.Set("Authorization", "Bearer "+tokenStr)
	rec := httptest.NewRecorder()

	mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})).ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	var errResp errorResponse
	_ = json.NewDecoder(rec.Body).Decode(&errResp)
	if errResp.Message != "invalid token: missing or zero tenant id" {
		t.Errorf("Message = %q, want 'invalid token: missing or zero tenant id'", errResp.Message)
	}
}

func TestContextHelpers(t *testing.T) {
	if claims, ok := ClaimsFromContext(nil); ok || claims != nil {
		t.Errorf("expected false and nil for nil context, got %v, %v", ok, claims)
	}
	if claims, ok := ClaimsFromContext(context.Background()); ok || claims != nil {
		t.Errorf("expected false and nil for empty context, got %v, %v", ok, claims)
	}
}
