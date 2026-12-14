package server

import (
	"context"
	"fmt"
	"gateway/internal/auth"
	"gateway/internal/config"
	gwmiddleware "gateway/internal/middleware"
	"gateway/internal/proxy"
	"gateway/internal/riskclient"
	"net/url"
	"platform/circuitbreaker"
	"platform/jwt"
	"platform/ratelimit"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/cors"
	fiberlogger "github.com/gofiber/fiber/v2/middleware/logger"
	"github.com/gofiber/fiber/v2/middleware/recover"
	"github.com/gofiber/fiber/v2/middleware/requestid"
)

// HealthResponse represents the health payload returned by liveness and readiness probes.
type HealthResponse struct {
	Status      string    `json:"status"`
	Service     string    `json:"service"`
	Environment string    `json:"environment"`
	Timestamp   time.Time `json:"timestamp"`
}

// Server encapsulates the Gateway Fiber app, circuit breaker, rate limiter, and JWT auth.
type Server struct {
	cfg             *config.Config
	app             *fiber.App
	cbManager       *circuitbreaker.Manager
	rateStore       ratelimit.Store
	rateLimiterMW   fiber.Handler
	tokenManager    *jwt.TokenManager
	jwtMiddleware   fiber.Handler
	riskEvaluator   gwmiddleware.RiskEvaluator
	dynamicHandlers []fiber.Handler
}

// ServerOption defines optional configuration for initializing the Server.
type ServerOption func(*Server)

// WithCircuitBreakerManager allows injecting a custom Circuit Breaker Manager (e.g. for testing with mock clocks).
func WithCircuitBreakerManager(m *circuitbreaker.Manager) ServerOption {
	return func(s *Server) {
		s.cbManager = m
	}
}

// WithRateLimitStore allows injecting a custom Rate Limit Store (e.g. a fake store for deterministic testing).
func WithRateLimitStore(store ratelimit.Store) ServerOption {
	return func(s *Server) {
		s.rateStore = store
	}
}

// WithTokenManager allows injecting a custom TokenManager (e.g. for testing).
func WithTokenManager(tm *jwt.TokenManager) ServerOption {
	return func(s *Server) {
		s.tokenManager = tm
	}
}

// WithRiskEvaluator allows injecting a custom RiskEvaluator (e.g. for testing).
func WithRiskEvaluator(e gwmiddleware.RiskEvaluator) ServerOption {
	return func(s *Server) {
		s.riskEvaluator = e
	}
}

// WithDynamicHandler mounts fallback handlers for tenant-managed dynamic routes
// while keeping platform routes (/healthz, /readyz, /auth/*, /api/v1/auth/*) isolated.
func WithDynamicHandler(handlers ...fiber.Handler) ServerOption {
	return func(s *Server) {
		for _, h := range handlers {
			if h != nil {
				s.dynamicHandlers = append(s.dynamicHandlers, h)
			}
		}
	}
}

// NewServer initializes the Gateway Fiber app, mounts base middleware, and sets up routes.
func NewServer(cfg *config.Config, opts ...ServerOption) (*Server, error) {
	app := fiber.New(fiber.Config{
		ReadTimeout:  cfg.ReadTimeout,
		WriteTimeout: cfg.WriteTimeout,
		IdleTimeout:  cfg.IdleTimeout,
	})

	// Base middleware stack:
	// Trusted proxy resolution is handled securely within platform/ratelimit.
	app.Use(requestid.New())
	app.Use(fiberlogger.New())
	app.Use(recover.New())
	app.Use(cors.New(cors.Config{
		AllowOrigins: "http://localhost:5173, http://localhost:3000, https://apigatewayauthplatform-frontend.vercel.app",
		AllowMethods: "GET,POST,PUT,PATCH,DELETE,OPTIONS",
		AllowHeaders: "Origin,Content-Type,Accept,Authorization,X-Tenant-ID,X-API-Key",
	}))

	s := &Server{
		cfg: cfg,
		app: app,
	}

	for _, opt := range opts {
		opt(s)
	}

	// Initialize default Circuit Breaker Manager if not injected
	if s.cbManager == nil {
		cbCfg := circuitbreaker.Config{
			FailureThreshold: cfg.CBFailureThreshold,
			Cooldown:         cfg.CBCooldown,
			HalfOpenMaxCalls: cfg.CBHalfOpenMaxCalls,
		}
		if err := cbCfg.Validate(); err != nil {
			return nil, fmt.Errorf("server: invalid circuit breaker config: %w", err)
		}
		s.cbManager = circuitbreaker.NewManager(cbCfg)
	}

	// Initialize Rate Limit Middleware if enabled
	if cfg.RateLimitEnabled {
		if s.rateStore == nil {
			rdb, err := InitRedisClient(cfg.RedisURL, cfg.RateLimitFailureMode, nil)
			if err != nil {
				return nil, fmt.Errorf("server: failed to initialize redis for rate limiter: %w", err)
			}
			redisStore, err := ratelimit.NewRedisStore(rdb)
			if err != nil {
				_ = rdb.Close()
				return nil, fmt.Errorf("server: failed to create rate limit redis store: %w", err)
			}
			s.rateStore = redisStore
		}

		failureMode := ratelimit.FailOpen
		if cfg.RateLimitFailureMode == "closed" {
			failureMode = ratelimit.FailClosed
		}

		rlConfig := ratelimit.Config{
			Enabled:      true,
			FailureMode:  failureMode,
			TrustedProxy: cfg.TrustedProxies,
			KeySecret:    cfg.RateLimitKeySecret,
		}

		rlPolicy := ratelimit.Policy{
			Name:   "global_ip",
			Limit:  cfg.RateLimitRequests,
			Window: cfg.RateLimitWindow,
		}

		mw, err := ratelimit.NewFiberMiddleware(s.rateStore, rlConfig, rlPolicy, nil)
		if err != nil {
			return nil, fmt.Errorf("server: failed to create rate limit middleware: %w", err)
		}
		s.rateLimiterMW = mw
	}

	// Initialize JWT TokenManager and Authentication Middleware
	if s.tokenManager == nil {
		s.tokenManager = jwt.NewTokenManager(cfg.JWTSecret, cfg.JWTIssuer, 15*time.Minute, 7*24*time.Hour)
	}
	s.jwtMiddleware = auth.JWTAuth(s.tokenManager, cfg.JWTIssuer)

	// Initialize Device Risk Engine Client if enabled and not injected
	if s.riskEvaluator == nil && cfg.RiskEnabled {
		s.riskEvaluator = riskclient.NewClient(cfg.RiskServiceURL, cfg.RiskServiceAuthSecret, cfg.RiskEvalTimeout)
	}

	if err := s.setupRoutes(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Server) setupRoutes() error {
	// Liveness & Readiness Probes: Root-level, completely outside the rate limiter
	s.app.Get("/healthz", s.handleLiveness)
	s.app.Get("/readyz", s.handleReadiness)

	if err := s.setupProxyRoutes(); err != nil {
		return err
	}

	if len(s.dynamicHandlers) > 0 {
		args := make([]any, 0, len(s.dynamicHandlers))
		for _, h := range s.dynamicHandlers {
			args = append(args, h)
		}
		s.app.Use(args...)
	}
	return nil
}

func (s *Server) setupProxyRoutes() error {
	targetURL, err := url.Parse(s.cfg.AuthServiceURL)
	if err != nil {
		return fmt.Errorf("server: invalid auth service URL %q: %w", s.cfg.AuthServiceURL, err)
	}

	authBreaker, err := s.cbManager.GetOrCreate("auth-service")
	if err != nil {
		return fmt.Errorf("server: failed to create circuit breaker for auth-service: %w", err)
	}

	baseTransport := proxy.NewDefaultTransport(s.cfg.WriteTimeout)
	cbTransport := circuitbreaker.NewRoundTripper(authBreaker, circuitbreaker.DefaultClassifier{}, baseTransport)

	authProxy, err := proxy.NewReverseProxy(proxy.ProxyConfig{
		TargetURL:                  targetURL,
		Transport:                  cbTransport,
		ResponseHeaderTimeout:      s.cfg.WriteTimeout,
		PreserveClientTenantHeader: true,
	})
	if err != nil {
		return fmt.Errorf("server: failed to initialize auth reverse proxy: %w", err)
	}

	apiV1AuthProxy, err := proxy.NewReverseProxy(proxy.ProxyConfig{
		TargetURL:                  targetURL,
		PathPrefixToStrip:          "/api/v1",
		Transport:                  cbTransport,
		ResponseHeaderTimeout:      s.cfg.WriteTimeout,
		PreserveClientTenantHeader: true,
	})
	if err != nil {
		return fmt.Errorf("server: failed to initialize api/v1 auth reverse proxy: %w", err)
	}

	tenantProxy, err := proxy.NewReverseProxy(proxy.ProxyConfig{
		TargetURL:             targetURL,
		Transport:             cbTransport,
		ResponseHeaderTimeout: s.cfg.WriteTimeout,
	})
	if err != nil {
		return fmt.Errorf("server: failed to initialize tenant reverse proxy: %w", err)
	}

	apiV1TenantProxy, err := proxy.NewReverseProxy(proxy.ProxyConfig{
		TargetURL:             targetURL,
		PathPrefixToStrip:     "/api/v1",
		Transport:             cbTransport,
		ResponseHeaderTimeout: s.cfg.WriteTimeout,
	})
	if err != nil {
		return fmt.Errorf("server: failed to initialize api/v1 tenant reverse proxy: %w", err)
	}

	authHandler := proxy.AdaptHTTPHandler(authProxy)
	apiV1AuthHandler := proxy.AdaptHTTPHandler(apiV1AuthProxy)
	tenantHandler := proxy.AdaptHTTPHandler(tenantProxy)
	apiV1TenantHandler := proxy.AdaptHTTPHandler(apiV1TenantProxy)

	var staticAuthMiddlewares []fiber.Handler
	if s.rateLimiterMW != nil {
		staticAuthMiddlewares = append(staticAuthMiddlewares, s.rateLimiterMW)
	}

	var riskGuard fiber.Handler
	if s.riskEvaluator != nil {
		riskGuard = gwmiddleware.RiskGuard(s.riskEvaluator, gwmiddleware.RiskGuardConfig{
			EvalTimeout: s.cfg.RiskEvalTimeout,
			FailClosedRoutes: map[string]bool{
				"POST /auth/reset-password":         true,
				"POST /auth/forgot-password":        true,
				"POST /api/v1/auth/reset-password":  true,
				"POST /api/v1/auth/forgot-password": true,
			},
		})
	}

	mountWithRateLimit := func(handlers ...fiber.Handler) []fiber.Handler {
		if len(staticAuthMiddlewares) == 0 {
			return handlers
		}
		out := make([]fiber.Handler, 0, len(staticAuthMiddlewares)+len(handlers))
		out = append(out, staticAuthMiddlewares...)
		out = append(out, handlers...)
		return out
	}

	if riskGuard != nil {
		s.app.Post("/auth/login", mountWithRateLimit(riskGuard, authHandler)...)
		s.app.Post("/auth/register", mountWithRateLimit(riskGuard, authHandler)...)
		s.app.Post("/auth/forgot-password", mountWithRateLimit(riskGuard, authHandler)...)
		s.app.Post("/auth/reset-password", mountWithRateLimit(riskGuard, authHandler)...)
		s.app.Post("/auth/refresh", mountWithRateLimit(riskGuard, authHandler)...)

		s.app.Post("/api/v1/auth/login", mountWithRateLimit(riskGuard, apiV1AuthHandler)...)
		s.app.Post("/api/v1/auth/register", mountWithRateLimit(riskGuard, apiV1AuthHandler)...)
		s.app.Post("/api/v1/auth/forgot-password", mountWithRateLimit(riskGuard, apiV1AuthHandler)...)
		s.app.Post("/api/v1/auth/reset-password", mountWithRateLimit(riskGuard, apiV1AuthHandler)...)
		s.app.Post("/api/v1/auth/refresh", mountWithRateLimit(riskGuard, apiV1AuthHandler)...)
	}

	s.app.All("/auth", mountWithRateLimit(authHandler)...)
	s.app.All("/auth/*", mountWithRateLimit(authHandler)...)

	s.app.All("/api/v1/auth", mountWithRateLimit(apiV1AuthHandler)...)
	s.app.All("/api/v1/auth/*", mountWithRateLimit(apiV1AuthHandler)...)

	// Public tenant onboarding endpoint (no X-Tenant-ID or JWT required)
	s.app.Post("/tenants/register", mountWithRateLimit(tenantHandler)...)
	s.app.Post("/api/v1/tenants/register", mountWithRateLimit(apiV1TenantHandler)...)

	// Authenticated tenant endpoints: enforce JWT at Gateway and inject verified identity headers
	s.app.All("/tenants", mountWithRateLimit(s.jwtMiddleware, tenantHandler)...)
	s.app.All("/tenants/*", mountWithRateLimit(s.jwtMiddleware, tenantHandler)...)
	s.app.All("/api/v1/tenants", mountWithRateLimit(s.jwtMiddleware, apiV1TenantHandler)...)
	s.app.All("/api/v1/tenants/*", mountWithRateLimit(s.jwtMiddleware, apiV1TenantHandler)...)

	if s.cfg.ProjectsServiceURL != "" {
		projectsURL, err := url.Parse(s.cfg.ProjectsServiceURL)
		if err != nil {
			return fmt.Errorf("server: invalid projects service URL %q: %w", s.cfg.ProjectsServiceURL, err)
		}
		projectsBreaker, err := s.cbManager.GetOrCreate("projects-service")
		if err != nil {
			return fmt.Errorf("server: failed to create circuit breaker for projects-service: %w", err)
		}
		projectsTransport := circuitbreaker.NewRoundTripper(projectsBreaker, circuitbreaker.DefaultClassifier{}, baseTransport)
		projectsProxy, err := proxy.NewReverseProxy(proxy.ProxyConfig{
			TargetURL:             projectsURL,
			Transport:             projectsTransport,
			ResponseHeaderTimeout: s.cfg.WriteTimeout,
		})
		if err != nil {
			return fmt.Errorf("server: failed to initialize projects reverse proxy: %w", err)
		}
		projectsHandler := proxy.AdaptHTTPHandler(projectsProxy)
		s.app.All("/api/v1/projects", mountWithRateLimit(projectsHandler)...)
		s.app.All("/api/v1/projects/*", mountWithRateLimit(projectsHandler)...)
	}

	if s.cfg.ControlServiceURL != "" {
		controlURL, err := url.Parse(s.cfg.ControlServiceURL)
		if err != nil {
			return fmt.Errorf("server: invalid control service URL %q: %w", s.cfg.ControlServiceURL, err)
		}
		controlBreaker, err := s.cbManager.GetOrCreate("control-service")
		if err != nil {
			return fmt.Errorf("server: failed to create circuit breaker for control-service: %w", err)
		}
		controlTransport := circuitbreaker.NewRoundTripper(controlBreaker, circuitbreaker.DefaultClassifier{}, baseTransport)
		controlProxy, err := proxy.NewReverseProxy(proxy.ProxyConfig{
			TargetURL:                  controlURL,
			Transport:                  controlTransport,
			ResponseHeaderTimeout:      s.cfg.WriteTimeout,
			PreserveClientTenantHeader: true,
		})
		if err != nil {
			return fmt.Errorf("server: failed to initialize control reverse proxy: %w", err)
		}
		controlHandler := proxy.AdaptHTTPHandler(controlProxy)
		superAdminMW := auth.SuperAdminJWTAuth(s.tokenManager, s.cfg.JWTIssuer)
		s.app.All("/v1/admin", mountWithRateLimit(superAdminMW, controlHandler)...)
		s.app.All("/v1/admin/*", mountWithRateLimit(superAdminMW, controlHandler)...)
		s.app.All("/v1/*", mountWithRateLimit(controlHandler)...)
	}

	return nil
}

// CBManager returns the Circuit Breaker Manager used by this server.
func (s *Server) CBManager() *circuitbreaker.Manager {
	return s.cbManager
}

// JWTAuthMiddleware returns the JWT authentication middleware configured for this server.
func (s *Server) JWTAuthMiddleware() fiber.Handler {
	return s.jwtMiddleware
}

// TokenManager returns the JWT TokenManager used by this server.
func (s *Server) TokenManager() *jwt.TokenManager {
	return s.tokenManager
}

func (s *Server) handleLiveness(c *fiber.Ctx) error {
	return c.Status(fiber.StatusOK).JSON(HealthResponse{
		Status:      "UP",
		Service:     "api-gateway",
		Environment: s.cfg.AppEnv,
		Timestamp:   time.Now().UTC(),
	})
}

func (s *Server) handleReadiness(c *fiber.Ctx) error {
	return c.Status(fiber.StatusOK).JSON(HealthResponse{
		Status:      "READY",
		Service:     "api-gateway",
		Environment: s.cfg.AppEnv,
		Timestamp:   time.Now().UTC(),
	})
}

// Router returns the underlying Fiber app (useful for tests and mounting subroutes).
func (s *Server) Router() *fiber.App {
	return s.app
}

// Start begins listening and serving traffic. It blocks until the server closes or an error occurs.
func (s *Server) Start() error {
	return s.app.Listen("0.0.0.0:" + s.cfg.Port)
}

// Shutdown gracefully stops the server, draining active requests within the context deadline.
func (s *Server) Shutdown(ctx context.Context) error {
	return s.app.ShutdownWithContext(ctx)
}
