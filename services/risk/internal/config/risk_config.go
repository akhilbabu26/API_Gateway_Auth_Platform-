package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	platformcfg "platform/config"
)

const (
	defaultRiskPort              = "8082"
	defaultMaxConcurrentEvals    = 200
	defaultEvalTimeoutMS         = 250
	devDefaultFingerprintPepper  = "dev-risk-fingerprint-pepper-32chars"
	devDefaultServiceAuthSecret  = "dev-risk-service-auth-secret-32c"
)

// RiskConfig holds validated runtime configuration for the Device Risk Engine.
type RiskConfig struct {
	Base                *platformcfg.AppConfig
	Port                string
	FingerprintPepper   string
	ServiceAuthSecret   string
	MaxConcurrentEvals  int
	EvalTimeout         time.Duration
	StrictRedisReadiness bool
}

// Load reads .env files (if present) and validates Risk Engine configuration.
func Load() (*RiskConfig, error) {
	baseCfg, err := platformcfg.LoadAndValidateConfig()
	if err != nil {
		return nil, err
	}
	return fromBase(baseCfg)
}

// LoadFromEnv validates Risk Engine configuration from the active process environment.
func LoadFromEnv() (*RiskConfig, error) {
	baseCfg, err := platformcfg.ValidateConfigFromEnv()
	if err != nil {
		return nil, err
	}
	return fromBase(baseCfg)
}

func fromBase(baseCfg *platformcfg.AppConfig) (*RiskConfig, error) {
	port := strings.TrimSpace(os.Getenv("RISK_PORT"))
	if port == "" {
		port = strings.TrimSpace(os.Getenv("PORT"))
	}
	if port == "" {
		port = defaultRiskPort
	}

	pepper := strings.TrimSpace(os.Getenv("RISK_FINGERPRINT_PEPPER"))
	serviceSecret := strings.TrimSpace(os.Getenv("RISK_SERVICE_AUTH_SECRET"))

	if baseCfg.AppEnv == "production" {
		if len(pepper) < 32 || pepper == devDefaultFingerprintPepper {
			return nil, errors.New("risk config: RISK_FINGERPRINT_PEPPER must be at least 32 characters in production")
		}
		if len(serviceSecret) < 32 || serviceSecret == devDefaultServiceAuthSecret {
			return nil, errors.New("risk config: RISK_SERVICE_AUTH_SECRET must be at least 32 characters in production")
		}
	} else {
		if pepper == "" {
			pepper = devDefaultFingerprintPepper
		}
		if serviceSecret == "" {
			serviceSecret = devDefaultServiceAuthSecret
		}
	}

	maxConcurrent, err := parsePositiveIntEnv("RISK_MAX_CONCURRENT_EVALS", defaultMaxConcurrentEvals)
	if err != nil {
		return nil, err
	}

	evalTimeoutMS, err := parsePositiveIntEnv("RISK_EVAL_TIMEOUT_MS", defaultEvalTimeoutMS)
	if err != nil {
		return nil, err
	}

	strictRedis := strings.EqualFold(strings.TrimSpace(os.Getenv("RISK_STRICT_REDIS_READINESS")), "true")

	return &RiskConfig{
		Base:                 baseCfg,
		Port:                 port,
		FingerprintPepper:    pepper,
		ServiceAuthSecret:    serviceSecret,
		MaxConcurrentEvals:   maxConcurrent,
		EvalTimeout:          time.Duration(evalTimeoutMS) * time.Millisecond,
		StrictRedisReadiness: strictRedis,
	}, nil
}

func parsePositiveIntEnv(key string, fallback int) (int, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	val, err := strconv.Atoi(raw)
	if err != nil || val <= 0 {
		return 0, fmt.Errorf("risk config: %s must be a positive integer", key)
	}
	return val, nil
}
