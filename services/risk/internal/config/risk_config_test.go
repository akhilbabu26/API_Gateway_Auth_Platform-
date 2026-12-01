package config

import (
	"testing"
	"time"
)

func TestLoadFromEnv_DevelopmentDefaults(t *testing.T) {
	t.Setenv("APP_ENV", "development")
	t.Setenv("RISK_PORT", "")
	t.Setenv("PORT", "")
	t.Setenv("RISK_FINGERPRINT_PEPPER", "")
	t.Setenv("RISK_SERVICE_AUTH_SECRET", "")
	t.Setenv("RISK_MAX_CONCURRENT_EVALS", "")
	t.Setenv("RISK_EVAL_TIMEOUT_MS", "")
	t.Setenv("RISK_STRICT_REDIS_READINESS", "")

	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatalf("expected development config to load, got error: %v", err)
	}
	if cfg.Port != "8082" {
		t.Errorf("expected default port 8082, got %s", cfg.Port)
	}
	if cfg.MaxConcurrentEvals != 200 {
		t.Errorf("expected default max concurrent evals 200, got %d", cfg.MaxConcurrentEvals)
	}
	if cfg.EvalTimeout != 250*time.Millisecond {
		t.Errorf("expected default eval timeout 250ms, got %v", cfg.EvalTimeout)
	}
	if cfg.StrictRedisReadiness {
		t.Errorf("expected StrictRedisReadiness false by default")
	}
}

func TestLoadFromEnv_ProductionValidation(t *testing.T) {
	t.Setenv("APP_ENV", "production")
	t.Setenv("POSTGRES_USER", "prod_user")
	t.Setenv("POSTGRES_PASSWORD", "very_strong_prod_password_12345")
	t.Setenv("POSTGRES_DB", "apigateway_risk")
	t.Setenv("DATABASE_URL", "postgres://prod_user:very_strong_prod_password_12345@postgres:5432/apigateway_risk?sslmode=disable")
	t.Setenv("JWT_SECRET", "prod_jwt_secret_with_sufficient_length_over_32_chars")
	t.Setenv("CORS_ALLOWED_ORIGINS", "https://app.example.com")

	// Missing pepper must fail
	t.Setenv("RISK_FINGERPRINT_PEPPER", "")
	t.Setenv("RISK_SERVICE_AUTH_SECRET", "prod_service_auth_secret_over_32_chars_long")
	if _, err := LoadFromEnv(); err == nil {
		t.Fatal("expected error when RISK_FINGERPRINT_PEPPER is missing in production")
	}

	// Short service auth secret must fail
	t.Setenv("RISK_FINGERPRINT_PEPPER", "prod_fingerprint_pepper_over_32_chars_long")
	t.Setenv("RISK_SERVICE_AUTH_SECRET", "too-short")
	if _, err := LoadFromEnv(); err == nil {
		t.Fatal("expected error when RISK_SERVICE_AUTH_SECRET is too short in production")
	}

	// Valid production config passes
	t.Setenv("RISK_SERVICE_AUTH_SECRET", "prod_service_auth_secret_over_32_chars_long")
	t.Setenv("RISK_PORT", "8092")
	t.Setenv("RISK_EVAL_TIMEOUT_MS", "200")
	t.Setenv("RISK_STRICT_REDIS_READINESS", "true")

	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatalf("expected valid production config to pass, got: %v", err)
	}
	if cfg.Port != "8092" {
		t.Errorf("expected port 8092, got %s", cfg.Port)
	}
	if cfg.EvalTimeout != 200*time.Millisecond {
		t.Errorf("expected 200ms eval timeout, got %v", cfg.EvalTimeout)
	}
	if !cfg.StrictRedisReadiness {
		t.Error("expected StrictRedisReadiness true")
	}
}

func TestLoadFromEnv_InvalidNumericEnv(t *testing.T) {
	t.Setenv("APP_ENV", "development")
	t.Setenv("RISK_MAX_CONCURRENT_EVALS", "-5")
	if _, err := LoadFromEnv(); err == nil {
		t.Fatal("expected error for negative RISK_MAX_CONCURRENT_EVALS")
	}
}
