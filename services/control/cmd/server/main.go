package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"platform/config"
	"platform/jwt"
	"platform/postgres"
	platformredis "platform/redis"
	"control/internal/cache"
	"control/internal/handler"
	"control/internal/middleware"
	ctrlpg "control/internal/repository/postgres"
	"control/internal/service"

	"github.com/redis/go-redis/v9"
)

func main() {
	healthCheckFlag := flag.Bool("healthcheck", false, "Query local healthcheck endpoint and exit")
	flag.Parse()

	if *healthCheckFlag {
		port := strings.TrimSpace(os.Getenv("CONTROL_PORT"))
		if port == "" {
			port = "8083"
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

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	cfg, err := config.LoadAndValidateConfig()
	if err != nil {
		logger.Error("fatal configuration error", "error", err)
		os.Exit(1)
	}

	port := strings.TrimSpace(os.Getenv("CONTROL_PORT"))
	if port == "" {
		port = "8083"
	}

	dbCtx, dbCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer dbCancel()

	pool, err := postgres.NewPool(dbCtx, cfg.DatabaseURL)
	if err != nil {
		logger.Error("fatal postgresql connection failed", "error", err)
		os.Exit(1)
	}
	defer pool.Close()

	if err := ctrlpg.RunMigrations(cfg.DatabaseURL); err != nil {
		logger.Error("fatal database migration failed", "error", err)
		os.Exit(1)
	}

	serviceSecret := strings.TrimSpace(os.Getenv("CONTROL_SERVICE_AUTH_SECRET"))
	if serviceSecret == "" {
		serviceSecret = strings.TrimSpace(os.Getenv("RISK_SERVICE_AUTH_SECRET"))
	}
	if serviceSecret == "" {
		if cfg.AppEnv == "production" {
			logger.Error("CONTROL_SERVICE_AUTH_SECRET is required in production")
			os.Exit(1)
		}
		serviceSecret = "dev-risk-service-auth-secret-32c"
	}

	var rdb *redis.Client
	if rClient, rerr := platformredis.NewClient(cfg.RedisURL); rerr != nil {
		logger.Warn("redis unavailable at startup; outbox relay will retry on recovery", "error", rerr)
	} else {
		rdb = rClient
		defer rdb.Close()
	}

	tokenMgr := jwt.NewTokenManager(cfg.JWTSecret, cfg.JWTIssuer, 15*time.Minute, 7*24*time.Hour)
	repo := ctrlpg.NewControlRepository(pool)
	distributor := cache.NewDistributor(rdb, repo)

	relayCtx, relayCancel := context.WithCancel(context.Background())
	defer relayCancel()
	go distributor.StartOutboxRelay(relayCtx, 2*time.Second)

	svc := service.NewControlService(repo, distributor)
	ctrlHandler := handler.NewControlHandler(svc)
	internalHandler := handler.NewInternalHandler(repo)
	corsMW, err := middleware.NewCORS(cfg.AllowedOrigins, cfg.AppEnv)
	if err != nil {
		logger.Error("fatal CORS configuration error", "error", err)
		os.Exit(1)
	}

	healthHandler := handler.NewHealthHandler(repo, cfg.AppEnv)
	router := handler.NewRouter(
		healthHandler,
		ctrlHandler,
		internalHandler,
		middleware.AdminAuth(tokenMgr, cfg.JWTIssuer),
		middleware.InternalServiceAuth(serviceSecret),
		corsMW,
	)

	srv := &http.Server{
		Addr:              "0.0.0.0:" + port,
		Handler:           router,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("control api listening", "addr", srv.Addr, "env", cfg.AppEnv)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)

	select {
	case err := <-errCh:
		logger.Error("server error", "error", err)
		os.Exit(1)
	case sig := <-stop:
		logger.Info("shutting down control api", "signal", sig.String())
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
}
