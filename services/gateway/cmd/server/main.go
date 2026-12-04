package main

import (
	"context"
	"flag"
	"fmt"
	"gateway/internal/config"
	gwmiddleware "gateway/internal/middleware"
	"gateway/internal/proxy"
	"gateway/internal/riskclient"
	"gateway/internal/routing"
	"gateway/internal/server"
	"log"
	"net/http"
	"os"
	"os/signal"
	"platform/circuitbreaker"
	"platform/jwt"
	"platform/ratelimit"
	"syscall"
	"time"

	"github.com/redis/go-redis/v9"
)

func main() {
	// 1. Parse CLI flags (Used for container healthchecks without curl/wget dependencies)
	healthCheckFlag := flag.Bool("healthcheck", false, "Query the local healthcheck endpoint and exit")
	flag.Parse()

	if *healthCheckFlag {
		port := os.Getenv("GATEWAY_PORT")
		if port == "" {
			port = os.Getenv("PORT")
		}
		if port == "" {
			port = "8080"
		}

		client := &http.Client{Timeout: 3 * time.Second}
		resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%s/healthz", port))
		if err != nil {
			os.Exit(1)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			os.Exit(1)
		}
		os.Exit(0)
	}

	// 2. Load and validate configuration
	cfg, err := config.LoadAndValidate()
	if err != nil {
		log.Fatalf("Fatal: gateway configuration error: %v\n", err)
	}

	log.Printf("Starting API Gateway in [%s] mode on port %s...\n", cfg.AppEnv, cfg.Port)
	log.Printf("Upstream Auth Service configured at: %s\n", cfg.AuthServiceURL)

	// 3. Initialize Redis Client for Rate Limiting if enabled
	var redisClient *redis.Client
	var rateStore ratelimit.Store
	var serverOpts []server.ServerOption

	if cfg.RateLimitEnabled {
		logger := log.New(os.Stdout, "[rate-limiter] ", log.LstdFlags)
		rdb, err := server.InitRedisClient(cfg.RedisURL, cfg.RateLimitFailureMode, logger)
		if err != nil {
			log.Fatalf("Fatal: failed to initialize redis: %v\n", err)
		}
		redisClient = rdb
		defer func() {
			if redisClient != nil {
				_ = redisClient.Close()
			}
		}()

		redisStore, err := ratelimit.NewRedisStore(rdb)
		if err != nil {
			log.Fatalf("Fatal: failed to initialize redis rate limit store: %v\n", err)
		}
		rateStore = redisStore
		serverOpts = append(serverOpts, server.WithRateLimitStore(redisStore))
	}

	var riskEval gwmiddleware.RiskEvaluator
	if cfg.RiskEnabled {
		riskEval = riskclient.NewClient(cfg.RiskServiceURL, cfg.RiskServiceAuthSecret, cfg.RiskEvalTimeout)
		serverOpts = append(serverOpts, server.WithRiskEvaluator(riskEval))
	}

	// 3b. Initialize Dynamic Routing (Control API + RouteStore + TenantResolver) if enabled
	bgCtx, bgCancel := context.WithCancel(context.Background())
	defer bgCancel()
	var healthChecker *proxy.HealthChecker

	if cfg.DynamicRoutingEnabled {
		if redisClient == nil && cfg.RedisURL != "" {
			logger := log.New(os.Stdout, "[routing-redis] ", log.LstdFlags)
			if rdb, err := server.InitRedisClient(cfg.RedisURL, "open", logger); err == nil {
				redisClient = rdb
				defer func() {
					if redisClient != nil {
						_ = redisClient.Close()
					}
				}()
			}
		}

		tm := jwt.NewTokenManager(cfg.JWTSecret, cfg.JWTIssuer, 15*time.Minute, 7*24*time.Hour)
		serverOpts = append(serverOpts, server.WithTokenManager(tm))

		cbManager := circuitbreaker.NewManager(circuitbreaker.Config{
			FailureThreshold: cfg.CBFailureThreshold,
			Cooldown:         cfg.CBCooldown,
			HalfOpenMaxCalls: cfg.CBHalfOpenMaxCalls,
		})
		serverOpts = append(serverOpts, server.WithCircuitBreakerManager(cbManager))

		controlClient := routing.NewControlHTTPClient(cfg.ControlServiceURL, cfg.ControlServiceAuthSecret, cfg.ControlClientTimeout)
		routeStore := routing.NewRouteStore(redisClient, controlClient, 30*time.Second)
		go routeStore.StartInvalidationListener(bgCtx)
		go routeStore.StartReconciler(bgCtx, 60*time.Second)

		healthChecker = proxy.NewHealthChecker(proxy.HealthCheckConfig{
			Interval:       15 * time.Second,
			Timeout:        3 * time.Second,
			MaxConcurrency: 16,
		}, routeStore.CachedSnapshots)
		healthChecker.Start(bgCtx)

		dynProxy := proxy.NewDynamicProxy(cbManager, cfg.WriteTimeout, proxy.WithHealthChecker(healthChecker))
		if rateStore == nil && redisClient != nil {
			if rs, err := ratelimit.NewRedisStore(redisClient); err == nil {
				rateStore = rs
			}
		}
		keySecret := cfg.RateLimitKeySecret
		if keySecret == "" {
			keySecret = cfg.JWTSecret
		}
		dynRateLimit := gwmiddleware.DynamicRateLimit(gwmiddleware.DynamicRateLimitConfig{
			Store:          rateStore,
			KeySecret:      keySecret,
			TrustedProxies: cfg.TrustedProxies,
		})
		dynRiskGuard := gwmiddleware.DynamicRiskGuard(riskEval, cfg.RiskEvalTimeout)
		dynChain := dynRateLimit(dynRiskGuard(dynProxy))

		resolver := routing.NewTenantResolver(routeStore, tm, cfg.JWTIssuer, 30*time.Second)
		dispatcher := routing.NewDynamicDispatcher(resolver, routeStore, tm, cfg.JWTIssuer, dynChain)
		serverOpts = append(serverOpts, server.WithDynamicHandler(dispatcher))
		log.Printf("Dynamic routing enabled (Control API: %s)\n", cfg.ControlServiceURL)
	}

	// 4. Initialize HTTP Server
	srv, err := server.NewServer(cfg, serverOpts...)
	if err != nil {
		log.Fatalf("Fatal: failed to initialize server: %v\n", err)
	}

	// 4. Start Server asynchronously in a goroutine
	serverErr := make(chan error, 1)
	go func() {
		log.Printf("API Gateway listening on 0.0.0.0:%s...\n", cfg.Port)
		if err := srv.Start(); err != nil && err != http.ErrServerClosed {
			serverErr <- err
		}
	}()

	// 5. Graceful OS signal handling
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)

	select {
	case sig := <-stop:
		log.Printf("Received shutdown signal [%s]. Initiating graceful shutdown...\n", sig)
	case err := <-serverErr:
		log.Fatalf("Fatal: server runtime error: %v\n", err)
	}

	// 6. Graceful shutdown with configured timeout
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer shutdownCancel()

	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Fatalf("Fatal: server graceful shutdown failed: %v\n", err)
	}
	bgCancel()
	if healthChecker != nil {
		healthChecker.Stop()
	}

	log.Println("API Gateway stopped cleanly.")
}
