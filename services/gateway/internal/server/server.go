package server

import (
	"context"
	"encoding/json"
	"fmt"
	"gateway/internal/auth"
	"gateway/internal/config"
	gwmiddleware "gateway/internal/middleware"
	"gateway/internal/proxy"
	"gateway/internal/riskclient"
	"net/http"
	"net/url"
	"platform/circuitbreaker"
	"platform/jwt"
	"platform/ratelimit"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
)

// HealthResponse represents the health payload returned by liveness and readiness probes.
type HealthResponse struct {
	Status      string    `json:"status"`
	Service     string    `json:"service"`
	Environment string    `json:"environment"`
	Timestamp   time.Time `json:"timestamp"`
}

// Server encapsulates the Gateway HTTP server, router, circuit breaker, rate limiter, and JWT auth.
type Server struct {
	cfg           *config.Config
	router        chi.Router
	httpServer    *http.Server
	cbManager     *circuitbreaker.Manager
	rateStore     ratelimit.Store
	rateLimiterMW func(http.Handler) http.Handler
	tokenManager   *jwt.TokenManager
	jwtMiddleware  func(http.Handler) http.Handler
	riskEvaluator  gwmiddleware.RiskEvaluator
	dynamicHandler http.Handler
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

// WithDynamicHandler mounts a fallback handler for tenant-managed dynamic routes
// while keeping platform routes (/healthz, /readyz, /auth/*, /api/v1/auth/*) isolated.
func WithDynamicHandler(h http.Handler) ServerOption {
	return func(s *Server) {
		s.dynamicHandler = h
	}
}

// NewServer initializes the Gateway router, mounts base middleware, and sets up routes.
func NewServer(cfg *config.Config, opts ...ServerOption) (*Server, error) {
	r := chi.NewRouter()

	// Base middleware stack:
	// Notice: Chi's middleware.RealIP is omitted to prevent premature, unverified overwriting of r.RemoteAddr.
	// Trusted proxy resolution is handled securely within platform/ratelimit.
	r.Use(middleware.RequestID)
	r.Use(responseRequestID)
	r.Use(middleware.Logger)
	r.Use(middleware.Recoverer)

	s := &Server{
		cfg:    cfg,
		router: r,
		httpServer: &http.Server{
			Addr:         "0.0.0.0:" + cfg.Port,
			Handler:      r,
			ReadTimeout:  cfg.ReadTimeout,
			WriteTimeout: cfg.WriteTimeout,
			IdleTimeout:  cfg.IdleTimeout,
		},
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
			// Construct default RedisStore from RedisURL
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

		// Use existing IP-based identity behavior for this milestone (nil identity falls back to resolved client IP)
		mw, err := ratelimit.NewMiddleware(s.rateStore, rlConfig, rlPolicy, nil)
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
	s.router.Get("/healthz", s.handleLiveness)
	s.router.Get("/readyz", s.handleReadiness)

	// Setup Reverse Proxy Routes
	if err := s.setupProxyRoutes(); err != nil {
		return err
	}

	if s.dynamicHandler != nil {
		s.router.NotFound(s.dynamicHandler.ServeHTTP)
	}
	return nil
}

func (s *Server) setupProxyRoutes() error {
	targetURL, err := url.Parse(s.cfg.AuthServiceURL)
	if err != nil {
		return fmt.Errorf("server: invalid auth service URL %q: %w", s.cfg.AuthServiceURL, err)
	}

	// 1. Obtain exactly one Circuit Breaker for the logical "auth-service" upstream
	authBreaker, err := s.cbManager.GetOrCreate("auth-service")
	if err != nil {
		return fmt.Errorf("server: failed to create circuit breaker for auth-service: %w", err)
	}

	// 2. Create one base HTTP transport with production pooling and timeouts
	baseTransport := proxy.NewDefaultTransport(s.cfg.WriteTimeout)

	// 3. Wrap the base transport in circuitbreaker.RoundTripper
	cbTransport := circuitbreaker.NewRoundTripper(authBreaker, circuitbreaker.DefaultClassifier{}, baseTransport)

	// 4. Create direct proxy for /auth/* -> upstream /auth/* sharing the cbTransport
	authProxy, err := proxy.NewReverseProxy(proxy.ProxyConfig{
		TargetURL:             targetURL,
		Transport:             cbTransport,
		ResponseHeaderTimeout: s.cfg.WriteTimeout,
	})
	if err != nil {
		return fmt.Errorf("server: failed to initialize auth reverse proxy: %w", err)
	}

	// 5. Create prefixed proxy for /api/v1/auth/* -> strips /api/v1, sharing the same cbTransport & breaker
	apiV1AuthProxy, err := proxy.NewReverseProxy(proxy.ProxyConfig{
		TargetURL:             targetURL,
		PathPrefixToStrip:     "/api/v1",
		Transport:             cbTransport,
		ResponseHeaderTimeout: s.cfg.WriteTimeout,
	})
	if err != nil {
		return fmt.Errorf("server: failed to initialize api/v1 auth reverse proxy: %w", err)
	}

	// 6. Mount auth routes inside a protected route group where rate limiting (and optional RiskGuard) is applied
	s.router.Group(func(r chi.Router) {
		if s.rateLimiterMW != nil {
			r.Use(s.rateLimiterMW)
		}

		if s.riskEvaluator != nil {
			riskGuard := gwmiddleware.RiskGuard(s.riskEvaluator, gwmiddleware.RiskGuardConfig{
				EvalTimeout: s.cfg.RiskEvalTimeout,
				FailClosedRoutes: map[string]bool{
					"POST /auth/reset-password":         true,
					"POST /auth/forgot-password":        true,
					"POST /api/v1/auth/reset-password":  true,
					"POST /api/v1/auth/forgot-password": true,
				},
			})

			r.Group(func(protected chi.Router) {
				protected.Use(riskGuard)
				protected.Post("/auth/login", authProxy.ServeHTTP)
				protected.Post("/auth/register", authProxy.ServeHTTP)
				protected.Post("/auth/forgot-password", authProxy.ServeHTTP)
				protected.Post("/auth/reset-password", authProxy.ServeHTTP)
				protected.Post("/auth/refresh", authProxy.ServeHTTP)

				protected.Post("/api/v1/auth/login", apiV1AuthProxy.ServeHTTP)
				protected.Post("/api/v1/auth/register", apiV1AuthProxy.ServeHTTP)
				protected.Post("/api/v1/auth/forgot-password", apiV1AuthProxy.ServeHTTP)
				protected.Post("/api/v1/auth/reset-password", apiV1AuthProxy.ServeHTTP)
				protected.Post("/api/v1/auth/refresh", apiV1AuthProxy.ServeHTTP)
			})
		}

		r.Handle("/auth", authProxy)
		r.Handle("/auth/*", authProxy)

		r.Handle("/api/v1/auth", apiV1AuthProxy)
		r.Handle("/api/v1/auth/*", apiV1AuthProxy)
	})

	return nil
}

// CBManager returns the Circuit Breaker Manager used by this server.
func (s *Server) CBManager() *circuitbreaker.Manager {
	return s.cbManager
}

// JWTAuthMiddleware returns the JWT authentication middleware configured for this server.
func (s *Server) JWTAuthMiddleware() func(http.Handler) http.Handler {
	return s.jwtMiddleware
}

// TokenManager returns the JWT TokenManager used by this server.
func (s *Server) TokenManager() *jwt.TokenManager {
	return s.tokenManager
}

func (s *Server) handleLiveness(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, HealthResponse{
		Status:      "UP",
		Service:     "api-gateway",
		Environment: s.cfg.AppEnv,
		Timestamp:   time.Now().UTC(),
	})
}

func (s *Server) handleReadiness(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, HealthResponse{
		Status:      "READY",
		Service:     "api-gateway",
		Environment: s.cfg.AppEnv,
		Timestamp:   time.Now().UTC(),
	})
}

// Router returns the underlying Chi router (useful for tests and mounting subroutes).
func (s *Server) Router() chi.Router {
	return s.router
}

// Start begins listening and serving traffic. It blocks until the server closes or an error occurs.
func (s *Server) Start() error {
	return s.httpServer.ListenAndServe()
}

// Shutdown gracefully stops the server, draining active requests within the context deadline.
func (s *Server) Shutdown(ctx context.Context) error {
	return s.httpServer.Shutdown(ctx)
}

func writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

// responseRequestID echoes the context request ID to the outgoing response header.
func responseRequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if reqID := middleware.GetReqID(r.Context()); reqID != "" {
			w.Header().Set("X-Request-Id", reqID)
		}
		next.ServeHTTP(w, r)
	})
}
