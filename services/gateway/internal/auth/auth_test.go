package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"platform/jwt"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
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
	nextCalled := false
	app := fiber.New()
	app.Get("/protected", JWTAuth(tm, testIssuer), func(c *fiber.Ctx) error {
		nextCalled = true
		return c.SendStatus(fiber.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	resp, err := app.Test(req, -1)
	if err != nil {
		t.Fatalf("app.Test failed: %v", err)
	}
	defer resp.Body.Close()

	if nextCalled {
		t.Error("expected next handler not to be called")
	}
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusUnauthorized)
	}

	var errResp errorResponse
	if err := json.NewDecoder(resp.Body).Decode(&errResp); err != nil {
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
			app := fiber.New()
			app.Get("/protected", JWTAuth(tm, testIssuer), func(c *fiber.Ctx) error {
				nextCalled = true
				return c.SendStatus(fiber.StatusOK)
			})

			req := httptest.NewRequest(http.MethodGet, "/protected", nil)
			req.Header.Set("Authorization", tc.headerVal)
			resp, err := app.Test(req, -1)
			if err != nil {
				t.Fatalf("app.Test failed: %v", err)
			}
			defer resp.Body.Close()

			if nextCalled {
				t.Error("expected next handler not to be called")
			}
			if resp.StatusCode != http.StatusUnauthorized {
				t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusUnauthorized)
			}

			var errResp errorResponse
			if err := json.NewDecoder(resp.Body).Decode(&errResp); err != nil {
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
	app := fiber.New()
	app.Get("/protected", JWTAuth(tm, testIssuer), func(c *fiber.Ctx) error {
		nextCalled = true
		claims, ok := ClaimsFromContext(c.UserContext())
		if !ok {
			t.Error("ClaimsFromContext returned false")
		}
		capturedClaims = claims
		return c.SendStatus(fiber.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.Header.Set("Authorization", "Bearer "+tokenStr)
	resp, err := app.Test(req, -1)
	if err != nil {
		t.Fatalf("app.Test failed: %v", err)
	}
	defer resp.Body.Close()

	if !nextCalled {
		t.Error("expected next handler to be called")
	}
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200", resp.StatusCode)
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
	app := fiber.New()
	app.Get("/protected", JWTAuth(tm, testIssuer), func(c *fiber.Ctx) error { return c.SendStatus(fiber.StatusOK) })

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
	resp, err := app.Test(req, -1)
	if err != nil {
		t.Fatalf("app.Test failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusUnauthorized)
	}
	var errResp errorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errResp)
	if errResp.Message != "access token has expired" {
		t.Errorf("Message = %q, want 'access token has expired'", errResp.Message)
	}
}

func TestJWTAuth_TamperedToken(t *testing.T) {
	tm := newTestTokenManager(t, 15*time.Minute)
	app := fiber.New()
	app.Get("/protected", JWTAuth(tm, testIssuer), func(c *fiber.Ctx) error { return c.SendStatus(fiber.StatusOK) })

	tokenStr, err := tm.GenerateAccessToken(uuid.New(), uuid.New(), "user@example.com", []string{"user"})
	if err != nil {
		t.Fatalf("failed to generate token: %v", err)
	}
	tampered := tokenStr[:len(tokenStr)-4] + "xxxx"

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.Header.Set("Authorization", "Bearer "+tampered)
	resp, err := app.Test(req, -1)
	if err != nil {
		t.Fatalf("app.Test failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusUnauthorized)
	}
	var errResp errorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errResp)
	if errResp.Message != "invalid or tampered access token" {
		t.Errorf("Message = %q, want 'invalid or tampered access token'", errResp.Message)
	}
}

func TestJWTAuth_MismatchedIssuer(t *testing.T) {
	foreignTM := jwt.NewTokenManager(testSecret, "rogue-issuer", 15*time.Minute, 7*24*time.Hour)
	tokenStr, err := foreignTM.GenerateAccessToken(uuid.New(), uuid.New(), "user@example.com", []string{"user"})
	if err != nil {
		t.Fatalf("failed to generate token: %v", err)
	}

	gatewayTM := newTestTokenManager(t, 15*time.Minute)
	app := fiber.New()
	app.Get("/protected", JWTAuth(gatewayTM, testIssuer), func(c *fiber.Ctx) error { return c.SendStatus(fiber.StatusOK) })

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.Header.Set("Authorization", "Bearer "+tokenStr)
	resp, err := app.Test(req, -1)
	if err != nil {
		t.Fatalf("app.Test failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusUnauthorized)
	}
	var errResp errorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errResp)
	if errResp.Message != "invalid token issuer" {
		t.Errorf("Message = %q, want 'invalid token issuer'", errResp.Message)
	}
}

func TestJWTAuth_NilUserID(t *testing.T) {
	tm := newTestTokenManager(t, 15*time.Minute)
	app := fiber.New()
	app.Get("/protected", JWTAuth(tm, testIssuer), func(c *fiber.Ctx) error { return c.SendStatus(fiber.StatusOK) })

	tokenStr, err := tm.GenerateAccessToken(uuid.Nil, uuid.New(), "user@example.com", []string{"user"})
	if err != nil {
		t.Fatalf("failed to generate token: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.Header.Set("Authorization", "Bearer "+tokenStr)
	resp, err := app.Test(req, -1)
	if err != nil {
		t.Fatalf("app.Test failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusUnauthorized)
	}
	var errResp errorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errResp)
	if errResp.Message != "invalid token: missing or zero user id" {
		t.Errorf("Message = %q, want 'invalid token: missing or zero user id'", errResp.Message)
	}
}

func TestJWTAuth_NilTenantID(t *testing.T) {
	tm := newTestTokenManager(t, 15*time.Minute)
	app := fiber.New()
	app.Get("/protected", JWTAuth(tm, testIssuer), func(c *fiber.Ctx) error { return c.SendStatus(fiber.StatusOK) })

	tokenStr, err := tm.GenerateAccessToken(uuid.New(), uuid.Nil, "user@example.com", []string{"user"})
	if err != nil {
		t.Fatalf("failed to generate token: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.Header.Set("Authorization", "Bearer "+tokenStr)
	resp, err := app.Test(req, -1)
	if err != nil {
		t.Fatalf("app.Test failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusUnauthorized)
	}
	var errResp errorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errResp)
	if errResp.Message != "invalid token: missing or zero tenant id" {
		t.Errorf("Message = %q, want 'invalid token: missing or zero tenant id'", errResp.Message)
	}
}

func TestContextHelpers(t *testing.T) {
	// if claims, ok := ClaimsFromContext(nil); ok || claims != nil {
	// 	t.Errorf("expected false and nil for nil context, got %v, %v", ok, claims)
	// }
	if claims, ok := ClaimsFromContext(context.Background()); ok || claims != nil {
		t.Errorf("expected false and nil for empty context, got %v, %v", ok, claims)
	}
}

func TestCheckAllowedRoles(t *testing.T) {
	app := fiber.New()
	app.Get("/open", func(c *fiber.Ctx) error {
		ok, err := CheckAllowedRoles(c, nil)
		if !ok {
			return err
		}
		return c.SendStatus(fiber.StatusOK)
	})
	app.Get("/restricted", func(c *fiber.Ctx) error {
		c.SetUserContext(ContextWithClaims(c.UserContext(), &jwt.Claims{
			UserID: uuid.New(),
			Roles:  []string{"coworker"},
		}))
		ok, err := CheckAllowedRoles(c, []string{"admin", "coworker"})
		if !ok {
			return err
		}
		return c.SendStatus(fiber.StatusOK)
	})
	app.Get("/denied", func(c *fiber.Ctx) error {
		c.SetUserContext(ContextWithClaims(c.UserContext(), &jwt.Claims{
			UserID: uuid.New(),
			Roles:  []string{"viewer"},
		}))
		ok, err := CheckAllowedRoles(c, []string{"admin", "coworker"})
		if !ok {
			return err
		}
		return c.SendStatus(fiber.StatusOK)
	})

	for _, tc := range []struct {
		path string
		want int
	}{
		{"/open", http.StatusOK},
		{"/restricted", http.StatusOK},
		{"/denied", http.StatusForbidden},
	} {
		resp, err := app.Test(httptest.NewRequest(http.MethodGet, tc.path, nil))
		if err != nil {
			t.Fatalf("%s: app.Test failed: %v", tc.path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Errorf("%s: status = %d, want %d", tc.path, resp.StatusCode, tc.want)
		}
	}
}

func TestSuperAdminJWTAuth(t *testing.T) {
	tm := newTestTokenManager(t, 15*time.Minute)
	app := fiber.New()
	app.Get("/v1/admin/overview", SuperAdminJWTAuth(tm, testIssuer), func(c *fiber.Ctx) error {
		return c.SendStatus(fiber.StatusOK)
	})

	userTok, _ := tm.GenerateUserAccessToken(uuid.New(), "user@example.com", []string{"user"})
	adminTok, _ := tm.GenerateUserAccessToken(uuid.New(), "admin@example.com", []string{"admin"})
	wrongIssuerTM := jwt.NewTokenManager(testSecret, "other-issuer", 15*time.Minute, time.Hour)
	wrongIssuerAdminTok, _ := wrongIssuerTM.GenerateUserAccessToken(uuid.New(), "admin@example.com", []string{"admin"})

	expiredClaims := jwt.Claims{
		UserID: uuid.New(),
		Email:  "admin@example.com",
		Roles:  []string{"admin"},
		RegisteredClaims: golangjwt.RegisteredClaims{
			Subject:   uuid.New().String(),
			Issuer:    testIssuer,
			IssuedAt:  golangjwt.NewNumericDate(time.Now().Add(-2 * time.Hour)),
			ExpiresAt: golangjwt.NewNumericDate(time.Now().Add(-1 * time.Hour)),
		},
	}
	expiredTok, _ := golangjwt.NewWithClaims(golangjwt.SigningMethodHS256, expiredClaims).SignedString([]byte(testSecret))

	for _, tc := range []struct {
		name string
		auth string
		want int
	}{
		{name: "missing auth", auth: "", want: http.StatusUnauthorized},
		{name: "tampered token", auth: "Bearer " + adminTok[:len(adminTok)-4] + "xxxx", want: http.StatusUnauthorized},
		{name: "expired token", auth: "Bearer " + expiredTok, want: http.StatusUnauthorized},
		{name: "wrong issuer", auth: "Bearer " + wrongIssuerAdminTok, want: http.StatusUnauthorized},
		{name: "ordinary user forbidden", auth: "Bearer " + userTok, want: http.StatusForbidden},
		{name: "super admin allowed", auth: "Bearer " + adminTok, want: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/v1/admin/overview", nil)
			if tc.auth != "" {
				req.Header.Set("Authorization", tc.auth)
			}
			resp, err := app.Test(req, -1)
			if err != nil {
				t.Fatalf("app.Test failed: %v", err)
			}
			resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.want)
			}
		})
	}
}
