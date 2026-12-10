package config

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"platform/config"
	"strconv"
	"strings"
	"time"
)

// Config holds runtime configuration settings for the API Gateway.
type Config struct {
	// AppEnv denotes the execution environment (e.g., development, production, test).
	AppEnv string

	// Port is the TCP port on which the Gateway listens for client traffic.
	Port string

	// AuthServiceURL is the upstream base URL for routing authentication requests.
	AuthServiceURL string

	// ProjectsServiceURL is the upstream base URL for routing project management requests.
	ProjectsServiceURL string

	// ReadTimeout is the maximum duration for reading the entire incoming request.
	ReadTimeout time.Duration

	// WriteTimeout is the maximum duration before timing out writes of the response.
	WriteTimeout time.Duration

	// IdleTimeout is the maximum amount of time to keep idle keep-alive connections open.
	IdleTimeout time.Duration

	// ShutdownTimeout is the maximum duration allowed for in-flight requests to complete during graceful shutdown.
	ShutdownTimeout time.Duration

	// CBFailureThreshold is the number of consecutive upstream failures to trip the circuit breaker.
	CBFailureThreshold int

	// CBCooldown is the duration the circuit breaker remains OPEN before allowing trial requests in HALF-OPEN.
	CBCooldown time.Duration

	// CBHalfOpenMaxCalls is the maximum number of concurrent trial requests admitted in HALF-OPEN.
	CBHalfOpenMaxCalls int

	// RateLimitEnabled indicates whether rate limiting is enforced on external traffic.
	RateLimitEnabled bool

	// RedisURL is the connection URL for the Redis server.
	RedisURL string

	// RateLimitRequests is the maximum allowed requests within the rate limit window.
	RateLimitRequests int

	// RateLimitWindow is the sliding window duration.
	RateLimitWindow time.Duration

	// RateLimitFailureMode specifies behavior when Redis fails ("open" or "closed").
	RateLimitFailureMode string

	// RateLimitKeySecret is the HMAC secret for hashing rate limit identity keys (min 32 chars).
	RateLimitKeySecret string

	// TrustedProxies contains trusted proxy IP addresses or CIDR blocks.
	TrustedProxies []string

	// JWTSecret is the HMAC secret for validating access tokens (must match Auth Service).
	JWTSecret string

	// JWTIssuer is the expected token issuer claim (must match Auth Service).
	JWTIssuer string

	// RiskEnabled enables Device Risk Engine evaluation on sensitive auth routes.
	RiskEnabled bool

	// RiskServiceURL is the internal base URL for the Device Risk Engine.
	RiskServiceURL string

	// RiskServiceAuthSecret is the shared HMAC secret used to sign X-Service-Auth JWTs.
	RiskServiceAuthSecret string

	// RiskEvalTimeout is the maximum deadline for synchronous Risk Engine evaluation.
	RiskEvalTimeout time.Duration

	// DynamicRoutingEnabled enables multi-tenant dynamic routing via Control API.
	DynamicRoutingEnabled bool

	// ControlServiceURL is the internal base URL for the Control API.
	ControlServiceURL string

	// ControlServiceAuthSecret is the shared HMAC secret used to sign X-Service-Auth JWTs for Control API.
	ControlServiceAuthSecret string

	// ControlClientTimeout is the HTTP client timeout for Control API snapshot/resolve calls.
	ControlClientTimeout time.Duration
}

// LoadAndValidate loads configuration from .env files and environment variables,
// validates all fields, and returns a verified *Config.
func LoadAndValidate() (*Config, error) {
	// Automatically load .env files if present (workspace root or service dir)
	_ = config.LoadEnv(".env", "../../.env")

	return LoadFromEnv()
}

// LoadFromEnv parses the current environment variables without touching disk.
func LoadFromEnv() (*Config, error) {
	appEnv := strings.ToLower(strings.TrimSpace(os.Getenv("APP_ENV")))
	if appEnv == "" {
		appEnv = "development"
	}

	port := strings.TrimSpace(os.Getenv("GATEWAY_PORT"))
	if port == "" {
		port = strings.TrimSpace(os.Getenv("PORT"))
	}
	if port == "" {
		port = "8080"
	}

	authServiceURL := strings.TrimSpace(os.Getenv("AUTH_SERVICE_URL"))
	if authServiceURL == "" {
		if appEnv == "production" {
			authServiceURL = "http://auth-service:8081"
		} else {
			authServiceURL = "http://localhost:8081"
		}
	}

	readTimeout := parseDurationWithDefault(os.Getenv("GATEWAY_READ_TIMEOUT"), 15*time.Second)
	writeTimeout := parseDurationWithDefault(os.Getenv("GATEWAY_WRITE_TIMEOUT"), 15*time.Second)
	idleTimeout := parseDurationWithDefault(os.Getenv("GATEWAY_IDLE_TIMEOUT"), 60*time.Second)
	shutdownTimeout := parseDurationWithDefault(os.Getenv("GATEWAY_SHUTDOWN_TIMEOUT"), 10*time.Second)

	cbFailureThreshold := parseIntWithDefault(os.Getenv("GATEWAY_CB_FAILURE_THRESHOLD"), 5)
	cbCooldown := parseDurationWithDefault(os.Getenv("GATEWAY_CB_COOLDOWN"), 30*time.Second)
	cbHalfOpenMaxCalls := parseIntWithDefault(os.Getenv("GATEWAY_CB_HALF_OPEN_MAX_CALLS"), 2)

	rateLimitEnabled := parseBoolWithDefault(os.Getenv("GATEWAY_RATE_LIMIT_ENABLED"), true)

	redisURL := strings.TrimSpace(os.Getenv("GATEWAY_REDIS_URL"))
	if redisURL == "" {
		redisURL = "redis://localhost:6379/0"
	}

	rateLimitRequests := parseIntWithDefault(os.Getenv("GATEWAY_RATE_LIMIT_REQUESTS"), 100)
	rateLimitWindow := parseDurationWithDefault(os.Getenv("GATEWAY_RATE_LIMIT_WINDOW"), 1*time.Minute)

	rateLimitFailureMode := strings.ToLower(strings.TrimSpace(os.Getenv("GATEWAY_RATE_LIMIT_FAILURE_MODE")))
	if rateLimitFailureMode == "" {
		rateLimitFailureMode = "open"
	}

	rateLimitKeySecret := os.Getenv("GATEWAY_RATE_LIMIT_KEY_SECRET")

	jwtSecret := strings.TrimSpace(os.Getenv("GATEWAY_JWT_SECRET"))
	if jwtSecret == "" {
		jwtSecret = strings.TrimSpace(os.Getenv("JWT_SECRET"))
	}
	if jwtSecret == "" {
		jwtSecret = strings.TrimSpace(os.Getenv("AUTH_JWT_SECRET"))
	}
	if jwtSecret == "" && appEnv != "production" {
		jwtSecret = "super-secret-production-grade-hmac-key-256bit"
	}

	jwtIssuer := strings.TrimSpace(os.Getenv("GATEWAY_JWT_ISSUER"))
	if jwtIssuer == "" {
		jwtIssuer = strings.TrimSpace(os.Getenv("JWT_ISSUER"))
	}
	if jwtIssuer == "" {
		jwtIssuer = "apigateway-auth-service"
	}

	trustedProxiesRaw := strings.TrimSpace(os.Getenv("GATEWAY_TRUSTED_PROXIES"))
	var trustedProxies []string
	if trustedProxiesRaw != "" {
		parts := strings.Split(trustedProxiesRaw, ",")
		for _, p := range parts {
			trimmed := strings.TrimSpace(p)
			if trimmed != "" {
				trustedProxies = append(trustedProxies, trimmed)
			}
		}
	}

	riskEnabled := parseBoolWithDefault(os.Getenv("GATEWAY_RISK_ENABLED"), false)
	riskServiceURL := strings.TrimSpace(os.Getenv("RISK_SERVICE_URL"))
	if riskServiceURL == "" {
		if appEnv == "production" {
			riskServiceURL = "http://risk-service:8082"
		} else {
			riskServiceURL = "http://localhost:8082"
		}
	}
	riskServiceSecret := strings.TrimSpace(os.Getenv("RISK_SERVICE_AUTH_SECRET"))
	if riskServiceSecret == "" && appEnv != "production" {
		riskServiceSecret = "dev-risk-service-auth-secret-32c"
	}
	riskEvalTimeout := parseDurationWithDefault(os.Getenv("GATEWAY_RISK_TIMEOUT"), 200*time.Millisecond)

	dynamicRoutingEnabled := parseBoolWithDefault(os.Getenv("GATEWAY_DYNAMIC_ROUTING_ENABLED"), false)
	controlServiceURL := strings.TrimSpace(os.Getenv("CONTROL_SERVICE_URL"))
	if controlServiceURL == "" {
		if appEnv == "production" {
			controlServiceURL = "http://control-service:8083"
		} else {
			controlServiceURL = "http://localhost:8083"
		}
	}

	projectsServiceURL := strings.TrimSpace(os.Getenv("PROJECTS_SERVICE_URL"))
	if projectsServiceURL == "" {
		if appEnv == "production" {
			projectsServiceURL = "http://projects-service:8084"
		} else {
			projectsServiceURL = "http://localhost:8084"
		}
	}
	controlServiceSecret := strings.TrimSpace(os.Getenv("CONTROL_SERVICE_AUTH_SECRET"))
	if controlServiceSecret == "" {
		controlServiceSecret = riskServiceSecret
	}
	controlClientTimeout := parseDurationWithDefault(os.Getenv("GATEWAY_CONTROL_TIMEOUT"), 500*time.Millisecond)

	cfg := &Config{
		AppEnv:                   appEnv,
		Port:                     port,
		AuthServiceURL:           authServiceURL,
		ProjectsServiceURL:       projectsServiceURL,
		ReadTimeout:              readTimeout,
		WriteTimeout:             writeTimeout,
		IdleTimeout:              idleTimeout,
		ShutdownTimeout:          shutdownTimeout,
		CBFailureThreshold:       cbFailureThreshold,
		CBCooldown:               cbCooldown,
		CBHalfOpenMaxCalls:       cbHalfOpenMaxCalls,
		RateLimitEnabled:         rateLimitEnabled,
		RedisURL:                 redisURL,
		RateLimitRequests:        rateLimitRequests,
		RateLimitWindow:          rateLimitWindow,
		RateLimitFailureMode:     rateLimitFailureMode,
		RateLimitKeySecret:       rateLimitKeySecret,
		TrustedProxies:           trustedProxies,
		JWTSecret:                jwtSecret,
		JWTIssuer:                jwtIssuer,
		RiskEnabled:              riskEnabled,
		RiskServiceURL:           riskServiceURL,
		RiskServiceAuthSecret:    riskServiceSecret,
		RiskEvalTimeout:          riskEvalTimeout,
		DynamicRoutingEnabled:    dynamicRoutingEnabled,
		ControlServiceURL:        controlServiceURL,
		ControlServiceAuthSecret: controlServiceSecret,
		ControlClientTimeout:     controlClientTimeout,
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	return cfg, nil
}

// Validate verifies that all configuration fields satisfy operational constraints.
func (c *Config) Validate() error {
	// Validate Port is numeric and in valid port range (1-65535)
	portNum, err := strconv.Atoi(c.Port)
	if err != nil || portNum < 1 || portNum > 65535 {
		return fmt.Errorf("config: invalid GATEWAY_PORT %q; must be an integer between 1 and 65535", c.Port)
	}

	// Validate AuthServiceURL
	if c.AuthServiceURL == "" {
		return fmt.Errorf("config: AUTH_SERVICE_URL cannot be empty")
	}
	parsedURL, err := url.Parse(c.AuthServiceURL)
	if err != nil || parsedURL.Scheme == "" || parsedURL.Host == "" {
		return fmt.Errorf("config: invalid AUTH_SERVICE_URL %q; must be a valid absolute URL (e.g. http://localhost:8081)", c.AuthServiceURL)
	}
	if parsedURL.Scheme != "http" && parsedURL.Scheme != "https" {
		return fmt.Errorf("config: AUTH_SERVICE_URL scheme must be http or https, got %q", parsedURL.Scheme)
	}

	// Validate Timeouts
	if c.ReadTimeout <= 0 {
		return fmt.Errorf("config: GATEWAY_READ_TIMEOUT must be positive, got %v", c.ReadTimeout)
	}
	if c.WriteTimeout <= 0 {
		return fmt.Errorf("config: GATEWAY_WRITE_TIMEOUT must be positive, got %v", c.WriteTimeout)
	}
	if c.IdleTimeout <= 0 {
		return fmt.Errorf("config: GATEWAY_IDLE_TIMEOUT must be positive, got %v", c.IdleTimeout)
	}
	if c.ShutdownTimeout <= 0 {
		return fmt.Errorf("config: GATEWAY_SHUTDOWN_TIMEOUT must be positive, got %v", c.ShutdownTimeout)
	}

	// Validate Circuit Breaker Settings
	if c.CBFailureThreshold < 1 {
		return fmt.Errorf("config: GATEWAY_CB_FAILURE_THRESHOLD must be at least 1, got %d", c.CBFailureThreshold)
	}
	if c.CBCooldown <= 0 {
		return fmt.Errorf("config: GATEWAY_CB_COOLDOWN must be positive, got %v", c.CBCooldown)
	}
	if c.CBHalfOpenMaxCalls < 1 {
		return fmt.Errorf("config: GATEWAY_CB_HALF_OPEN_MAX_CALLS must be at least 1, got %d", c.CBHalfOpenMaxCalls)
	}

	// Validate Rate Limiter Settings (only enforced when RateLimitEnabled is true)
	if c.RateLimitEnabled {
		if c.RateLimitRequests < 1 {
			return fmt.Errorf("config: GATEWAY_RATE_LIMIT_REQUESTS must be at least 1, got %d", c.RateLimitRequests)
		}
		if c.RateLimitWindow <= 0 {
			return fmt.Errorf("config: GATEWAY_RATE_LIMIT_WINDOW must be positive, got %v", c.RateLimitWindow)
		}
		if c.RateLimitFailureMode != "open" && c.RateLimitFailureMode != "closed" {
			return fmt.Errorf("config: GATEWAY_RATE_LIMIT_FAILURE_MODE must be either 'open' or 'closed', got %q", c.RateLimitFailureMode)
		}
		if len(c.RateLimitKeySecret) < 32 {
			return fmt.Errorf("config: GATEWAY_RATE_LIMIT_KEY_SECRET must be at least 32 characters long when rate limiting is enabled")
		}
		if c.RedisURL == "" {
			return fmt.Errorf("config: GATEWAY_REDIS_URL cannot be empty when rate limiting is enabled")
		}
		parsedRedis, err := url.Parse(c.RedisURL)
		if err != nil || (parsedRedis.Scheme != "redis" && parsedRedis.Scheme != "rediss") {
			return fmt.Errorf("config: invalid GATEWAY_REDIS_URL; must have redis:// or rediss:// scheme")
		}
		for _, proxyRaw := range c.TrustedProxies {
			_, _, err := net.ParseCIDR(proxyRaw)
			if err != nil && net.ParseIP(proxyRaw) == nil {
				return fmt.Errorf("config: invalid trusted proxy address or CIDR %q", proxyRaw)
			}
		}
	}

	// Validate JWT Configuration
	if c.JWTIssuer == "" {
		return fmt.Errorf("config: GATEWAY_JWT_ISSUER cannot be empty")
	}
	if c.AppEnv == "production" && (c.JWTSecret == "" || c.JWTSecret == "super-secret-production-grade-hmac-key-256bit" || len(c.JWTSecret) < 32) {
		return fmt.Errorf("config: secure GATEWAY_JWT_SECRET of at least 32 characters is required in production")
	}
	if c.JWTSecret == "" {
		return fmt.Errorf("config: GATEWAY_JWT_SECRET cannot be empty")
	}

	if c.RiskEnabled {
		parsedRisk, err := url.Parse(c.RiskServiceURL)
		if err != nil || (parsedRisk.Scheme != "http" && parsedRisk.Scheme != "https") || parsedRisk.Host == "" {
			return fmt.Errorf("config: invalid RISK_SERVICE_URL %q", c.RiskServiceURL)
		}
		if len(c.RiskServiceAuthSecret) < 32 {
			return fmt.Errorf("config: RISK_SERVICE_AUTH_SECRET must be at least 32 characters when risk evaluation is enabled")
		}
		if c.RiskEvalTimeout <= 0 {
			return fmt.Errorf("config: GATEWAY_RISK_TIMEOUT must be positive, got %v", c.RiskEvalTimeout)
		}
	}

	if c.DynamicRoutingEnabled {
		parsedControl, err := url.Parse(c.ControlServiceURL)
		if err != nil || (parsedControl.Scheme != "http" && parsedControl.Scheme != "https") || parsedControl.Host == "" {
			return fmt.Errorf("config: invalid CONTROL_SERVICE_URL %q", c.ControlServiceURL)
		}
		if len(c.ControlServiceAuthSecret) < 32 {
			return fmt.Errorf("config: CONTROL_SERVICE_AUTH_SECRET must be at least 32 characters when dynamic routing is enabled")
		}
		if c.AppEnv == "production" && c.ControlServiceAuthSecret == "dev-risk-service-auth-secret-32c" {
			return fmt.Errorf("config: secure CONTROL_SERVICE_AUTH_SECRET is required in production")
		}
		if c.ControlClientTimeout <= 0 {
			return fmt.Errorf("config: GATEWAY_CONTROL_TIMEOUT must be positive, got %v", c.ControlClientTimeout)
		}
	}

	return nil
}

func parseBoolWithDefault(raw string, defaultVal bool) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return defaultVal
	}
	b, err := strconv.ParseBool(trimmed)
	if err != nil {
		return defaultVal
	}
	return b
}

func parseIntWithDefault(raw string, defaultVal int) int {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return defaultVal
	}
	val, err := strconv.Atoi(trimmed)
	if err != nil {
		return defaultVal
	}
	return val
}

func parseDurationWithDefault(raw string, defaultVal time.Duration) time.Duration {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return defaultVal
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil {
		return defaultVal
	}
	return d
}
