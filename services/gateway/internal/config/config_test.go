package config

import (
	"testing"
	"time"
)

func TestConfigDefaults(t *testing.T) {
	t.Setenv("APP_ENV", "")
	t.Setenv("GATEWAY_PORT", "")
	t.Setenv("PORT", "")
	t.Setenv("AUTH_SERVICE_URL", "")
	t.Setenv("GATEWAY_READ_TIMEOUT", "")
	t.Setenv("GATEWAY_WRITE_TIMEOUT", "")
	t.Setenv("GATEWAY_IDLE_TIMEOUT", "")
	t.Setenv("GATEWAY_SHUTDOWN_TIMEOUT", "")
	t.Setenv("GATEWAY_CB_FAILURE_THRESHOLD", "")
	t.Setenv("GATEWAY_CB_COOLDOWN", "")
	t.Setenv("GATEWAY_CB_HALF_OPEN_MAX_CALLS", "")
	// When testing defaults, enable rate limiting with a valid test secret
	t.Setenv("GATEWAY_RATE_LIMIT_ENABLED", "true")
	t.Setenv("GATEWAY_RATE_LIMIT_KEY_SECRET", "this-is-a-valid-32-char-secret-key-1234")
	t.Setenv("GATEWAY_REDIS_URL", "")
	t.Setenv("GATEWAY_RATE_LIMIT_REQUESTS", "")
	t.Setenv("GATEWAY_RATE_LIMIT_WINDOW", "")
	t.Setenv("GATEWAY_RATE_LIMIT_FAILURE_MODE", "")
	t.Setenv("GATEWAY_TRUSTED_PROXIES", "")

	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatalf("unexpected error with defaults: %v", err)
	}

	if cfg.AppEnv != "development" {
		t.Errorf("AppEnv = %q, want development", cfg.AppEnv)
	}
	if cfg.Port != "8080" {
		t.Errorf("Port = %q, want 8080", cfg.Port)
	}
	if cfg.AuthServiceURL != "http://localhost:8081" {
		t.Errorf("AuthServiceURL = %q, want http://localhost:8081", cfg.AuthServiceURL)
	}
	if cfg.ReadTimeout != 15*time.Second {
		t.Errorf("ReadTimeout = %v, want 15s", cfg.ReadTimeout)
	}
	if cfg.WriteTimeout != 15*time.Second {
		t.Errorf("WriteTimeout = %v, want 15s", cfg.WriteTimeout)
	}
	if cfg.IdleTimeout != 60*time.Second {
		t.Errorf("IdleTimeout = %v, want 60s", cfg.IdleTimeout)
	}
	if cfg.ShutdownTimeout != 10*time.Second {
		t.Errorf("ShutdownTimeout = %v, want 10s", cfg.ShutdownTimeout)
	}
	if cfg.CBFailureThreshold != 5 {
		t.Errorf("CBFailureThreshold = %d, want 5", cfg.CBFailureThreshold)
	}
	if cfg.CBCooldown != 30*time.Second {
		t.Errorf("CBCooldown = %v, want 30s", cfg.CBCooldown)
	}
	if cfg.CBHalfOpenMaxCalls != 2 {
		t.Errorf("CBHalfOpenMaxCalls = %d, want 2", cfg.CBHalfOpenMaxCalls)
	}
	if !cfg.RateLimitEnabled {
		t.Errorf("RateLimitEnabled = %v, want true", cfg.RateLimitEnabled)
	}
	if cfg.RedisURL != "redis://localhost:6379/0" {
		t.Errorf("RedisURL = %q, want redis://localhost:6379/0", cfg.RedisURL)
	}
	if cfg.RateLimitRequests != 100 {
		t.Errorf("RateLimitRequests = %d, want 100", cfg.RateLimitRequests)
	}
	if cfg.RateLimitWindow != 1*time.Minute {
		t.Errorf("RateLimitWindow = %v, want 1m", cfg.RateLimitWindow)
	}
	if cfg.RateLimitFailureMode != "open" {
		t.Errorf("RateLimitFailureMode = %q, want open", cfg.RateLimitFailureMode)
	}
	if cfg.JWTIssuer != "apigateway-auth-service" {
		t.Errorf("JWTIssuer = %q, want apigateway-auth-service", cfg.JWTIssuer)
	}
	if cfg.JWTSecret == "" {
		t.Errorf("expected default JWTSecret in non-production, got empty")
	}
}

func TestConfigEnvironmentOverrides(t *testing.T) {
	t.Setenv("APP_ENV", "production")
	t.Setenv("GATEWAY_PORT", "9090")
	t.Setenv("AUTH_SERVICE_URL", "https://auth.internal:8443")
	t.Setenv("GATEWAY_READ_TIMEOUT", "30s")
	t.Setenv("GATEWAY_WRITE_TIMEOUT", "30s")
	t.Setenv("GATEWAY_IDLE_TIMEOUT", "120s")
	t.Setenv("GATEWAY_SHUTDOWN_TIMEOUT", "15s")
	t.Setenv("GATEWAY_CB_FAILURE_THRESHOLD", "10")
	t.Setenv("GATEWAY_CB_COOLDOWN", "45s")
	t.Setenv("GATEWAY_CB_HALF_OPEN_MAX_CALLS", "4")
	t.Setenv("GATEWAY_RATE_LIMIT_ENABLED", "true")
	t.Setenv("GATEWAY_REDIS_URL", "redis://redis.internal:6379/2")
	t.Setenv("GATEWAY_RATE_LIMIT_REQUESTS", "50")
	t.Setenv("GATEWAY_RATE_LIMIT_WINDOW", "30s")
	t.Setenv("GATEWAY_RATE_LIMIT_FAILURE_MODE", "closed")
	t.Setenv("GATEWAY_RATE_LIMIT_KEY_SECRET", "another-custom-secure-secret-32-chars-long")
	t.Setenv("GATEWAY_TRUSTED_PROXIES", "10.0.0.0/8, 192.168.1.1")
	t.Setenv("GATEWAY_JWT_SECRET", "custom-production-jwt-secret-min-32-chars-long")
	t.Setenv("GATEWAY_JWT_ISSUER", "custom-auth-issuer")

	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatalf("unexpected error with valid overrides: %v", err)
	}

	if cfg.AppEnv != "production" {
		t.Errorf("AppEnv = %q, want production", cfg.AppEnv)
	}
	if cfg.Port != "9090" {
		t.Errorf("Port = %q, want 9090", cfg.Port)
	}
	if cfg.AuthServiceURL != "https://auth.internal:8443" {
		t.Errorf("AuthServiceURL = %q, want https://auth.internal:8443", cfg.AuthServiceURL)
	}
	if cfg.ReadTimeout != 30*time.Second {
		t.Errorf("ReadTimeout = %v, want 30s", cfg.ReadTimeout)
	}
	if cfg.WriteTimeout != 30*time.Second {
		t.Errorf("WriteTimeout = %v, want 30s", cfg.WriteTimeout)
	}
	if cfg.IdleTimeout != 120*time.Second {
		t.Errorf("IdleTimeout = %v, want 120s", cfg.IdleTimeout)
	}
	if cfg.ShutdownTimeout != 15*time.Second {
		t.Errorf("ShutdownTimeout = %v, want 15s", cfg.ShutdownTimeout)
	}
	if cfg.CBFailureThreshold != 10 {
		t.Errorf("CBFailureThreshold = %d, want 10", cfg.CBFailureThreshold)
	}
	if cfg.CBCooldown != 45*time.Second {
		t.Errorf("CBCooldown = %v, want 45s", cfg.CBCooldown)
	}
	if cfg.CBHalfOpenMaxCalls != 4 {
		t.Errorf("CBHalfOpenMaxCalls = %d, want 4", cfg.CBHalfOpenMaxCalls)
	}
	if cfg.RateLimitRequests != 50 {
		t.Errorf("RateLimitRequests = %d, want 50", cfg.RateLimitRequests)
	}
	if cfg.RateLimitWindow != 30*time.Second {
		t.Errorf("RateLimitWindow = %v, want 30s", cfg.RateLimitWindow)
	}
	if cfg.RateLimitFailureMode != "closed" {
		t.Errorf("RateLimitFailureMode = %q, want closed", cfg.RateLimitFailureMode)
	}
	if len(cfg.TrustedProxies) != 2 || cfg.TrustedProxies[0] != "10.0.0.0/8" || cfg.TrustedProxies[1] != "192.168.1.1" {
		t.Errorf("TrustedProxies = %v, want [10.0.0.0/8, 192.168.1.1]", cfg.TrustedProxies)
	}
	if cfg.JWTSecret != "custom-production-jwt-secret-min-32-chars-long" {
		t.Errorf("JWTSecret = %q, want custom-production-jwt-secret-min-32-chars-long", cfg.JWTSecret)
	}
	if cfg.JWTIssuer != "custom-auth-issuer" {
		t.Errorf("JWTIssuer = %q, want custom-auth-issuer", cfg.JWTIssuer)
	}
}

func TestConfigRateLimitDisabledSkipsSecret(t *testing.T) {
	t.Setenv("GATEWAY_RATE_LIMIT_ENABLED", "false")
	t.Setenv("GATEWAY_RATE_LIMIT_KEY_SECRET", "") // Empty secret must succeed when disabled

	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatalf("unexpected error when rate limiting is disabled without secret: %v", err)
	}
	if cfg.RateLimitEnabled {
		t.Error("expected RateLimitEnabled to be false")
	}
}

func TestConfigValidationFailures(t *testing.T) {
	tests := []struct {
		name      string
		modifyEnv func()
	}{
		{
			name: "invalid non-numeric port",
			modifyEnv: func() {
				t.Setenv("GATEWAY_PORT", "abc")
			},
		},
		{
			name: "port out of range",
			modifyEnv: func() {
				t.Setenv("GATEWAY_PORT", "70000")
			},
		},
		{
			name: "port zero",
			modifyEnv: func() {
				t.Setenv("GATEWAY_PORT", "0")
			},
		},
		{
			name: "invalid auth service url without scheme",
			modifyEnv: func() {
				t.Setenv("GATEWAY_PORT", "8080")
				t.Setenv("AUTH_SERVICE_URL", "localhost:8081")
			},
		},
		{
			name: "unsupported scheme for auth service url",
			modifyEnv: func() {
				t.Setenv("GATEWAY_PORT", "8080")
				t.Setenv("AUTH_SERVICE_URL", "ftp://localhost:8081")
			},
		},
		{
			name: "cb failure threshold zero",
			modifyEnv: func() {
				t.Setenv("GATEWAY_PORT", "8080")
				t.Setenv("GATEWAY_CB_FAILURE_THRESHOLD", "0")
			},
		},
		{
			name: "cb cooldown zero",
			modifyEnv: func() {
				t.Setenv("GATEWAY_PORT", "8080")
				t.Setenv("GATEWAY_CB_COOLDOWN", "0s")
			},
		},
		{
			name: "cb half open max calls zero",
			modifyEnv: func() {
				t.Setenv("GATEWAY_PORT", "8080")
				t.Setenv("GATEWAY_CB_HALF_OPEN_MAX_CALLS", "0")
			},
		},
		{
			name: "rate limit enabled with secret too short",
			modifyEnv: func() {
				t.Setenv("GATEWAY_PORT", "8080")
				t.Setenv("GATEWAY_RATE_LIMIT_ENABLED", "true")
				t.Setenv("GATEWAY_RATE_LIMIT_KEY_SECRET", "too-short")
			},
		},
		{
			name: "rate limit invalid failure mode",
			modifyEnv: func() {
				t.Setenv("GATEWAY_PORT", "8080")
				t.Setenv("GATEWAY_RATE_LIMIT_ENABLED", "true")
				t.Setenv("GATEWAY_RATE_LIMIT_KEY_SECRET", "this-is-a-valid-32-char-secret-key-1234")
				t.Setenv("GATEWAY_RATE_LIMIT_FAILURE_MODE", "invalid-mode")
			},
		},
		{
			name: "rate limit invalid trusted proxy",
			modifyEnv: func() {
				t.Setenv("GATEWAY_PORT", "8080")
				t.Setenv("GATEWAY_RATE_LIMIT_ENABLED", "true")
				t.Setenv("GATEWAY_RATE_LIMIT_KEY_SECRET", "this-is-a-valid-32-char-secret-key-1234")
				t.Setenv("GATEWAY_TRUSTED_PROXIES", "invalid-ip-format")
			},
		},
		{
			name: "empty jwt issuer",
			modifyEnv: func() {
				t.Setenv("GATEWAY_PORT", "8080")
				t.Setenv("GATEWAY_JWT_ISSUER", " ")
			},
		},
		{
			name: "production with default jwt secret",
			modifyEnv: func() {
				t.Setenv("APP_ENV", "production")
				t.Setenv("GATEWAY_PORT", "8080")
				t.Setenv("GATEWAY_JWT_SECRET", "super-secret-production-grade-hmac-key-256bit")
			},
		},
		{
			name: "production with short jwt secret",
			modifyEnv: func() {
				t.Setenv("APP_ENV", "production")
				t.Setenv("GATEWAY_PORT", "8080")
				t.Setenv("GATEWAY_JWT_SECRET", "short-secret")
			},
		},
		{
			name: "dynamic routing with invalid control service url",
			modifyEnv: func() {
				t.Setenv("GATEWAY_DYNAMIC_ROUTING_ENABLED", "true")
				t.Setenv("CONTROL_SERVICE_URL", "not-a-url")
				t.Setenv("CONTROL_SERVICE_AUTH_SECRET", "this-is-a-valid-32-char-secret-key-1234")
			},
		},
		{
			name: "dynamic routing in production without control auth secret",
			modifyEnv: func() {
				t.Setenv("APP_ENV", "production")
				t.Setenv("GATEWAY_PORT", "8080")
				t.Setenv("GATEWAY_JWT_SECRET", "prod-jwt-secret-with-at-least-32-chars")
				t.Setenv("GATEWAY_RATE_LIMIT_ENABLED", "false")
				t.Setenv("GATEWAY_DYNAMIC_ROUTING_ENABLED", "true")
				t.Setenv("CONTROL_SERVICE_URL", "http://control-service:8083")
				t.Setenv("CONTROL_SERVICE_AUTH_SECRET", "")
				t.Setenv("RISK_SERVICE_AUTH_SECRET", "")
			},
		},
		{
			name: "dynamic routing with short control auth secret",
			modifyEnv: func() {
				t.Setenv("GATEWAY_DYNAMIC_ROUTING_ENABLED", "true")
				t.Setenv("CONTROL_SERVICE_URL", "http://localhost:8083")
				t.Setenv("CONTROL_SERVICE_AUTH_SECRET", "too-short")
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.modifyEnv()
			_, err := LoadFromEnv()
			if err == nil {
				t.Fatalf("expected validation error for test case %q, got nil", tt.name)
			}
		})
	}
}
