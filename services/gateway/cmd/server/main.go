package main

import (
	"context"
	"flag"
	"fmt"
	"gateway/internal/config"
	"gateway/internal/server"
	"log"
	"net/http"
	"os"
	"os/signal"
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
		serverOpts = append(serverOpts, server.WithRateLimitStore(redisStore))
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

	log.Println("API Gateway stopped cleanly.")
}
