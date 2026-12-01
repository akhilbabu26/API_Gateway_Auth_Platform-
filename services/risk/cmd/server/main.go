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
	"syscall"
	"time"

	"platform/postgres"
	platformredis "platform/redis"
	riskcfg "risk/internal/config"
	"risk/internal/handler"
	riskmw "risk/internal/middleware"
	"risk/internal/repository/cache"
	riskpg "risk/internal/repository/postgres"
	"risk/internal/service"

	"github.com/redis/go-redis/v9"
)

type redisPingAdapter struct {
	client *redis.Client
}

func (a redisPingAdapter) Ping(ctx context.Context) error {
	return a.client.Ping(ctx).Err()
}

func main() {
	healthCheckFlag := flag.Bool("healthcheck", false, "Query the local healthcheck endpoint and exit")
	flag.Parse()

	if *healthCheckFlag {
		port := os.Getenv("RISK_PORT")
		if port == "" {
			port = os.Getenv("PORT")
		}
		if port == "" {
			port = "8082"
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

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))
	slog.SetDefault(logger)

	cfg, err := riskcfg.Load()
	if err != nil {
		logger.Error("fatal configuration error", "error", err)
		os.Exit(1)
	}

	logger.Info("starting device risk engine",
		"env", cfg.Base.AppEnv,
		"port", cfg.Port,
		"eval_timeout_ms", cfg.EvalTimeout.Milliseconds(),
		"max_concurrent_evals", cfg.MaxConcurrentEvals,
	)

	dbCtx, dbCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer dbCancel()

	pool, err := postgres.NewPool(dbCtx, cfg.Base.DatabaseURL)
	if err != nil {
		logger.Error("fatal postgresql connection failed", "error", err)
		os.Exit(1)
	}
	defer pool.Close()
	logger.Info("connected to postgresql")

	if err := riskpg.RunMigrations(cfg.Base.DatabaseURL); err != nil {
		logger.Error("fatal database migration failed", "error", err)
		os.Exit(1)
	}
	logger.Info("database migrations executed successfully")

	var redisPinger handler.RedisPinger
	rdb, err := platformredis.NewClient(cfg.Base.RedisURL)
	if err != nil {
		logger.Warn("redis unavailable at startup; continuing in degraded mode", "error", err)
	} else {
		defer rdb.Close()
		redisPinger = redisPingAdapter{client: rdb}
		logger.Info("connected to redis")
	}

	redisStore := cache.NewRedisStore(rdb)

	deviceRepo := riskpg.NewDeviceRepository(pool)
	deviceSvc := service.NewDeviceService(deviceRepo, cfg.FingerprintPepper)
	deviceHandler := handler.NewDeviceHandler(deviceSvc)

	telemetryRepo := riskpg.NewTelemetryRepository(pool)
	telemetrySvc := service.NewTelemetryService(deviceSvc, telemetryRepo)
	telemetryHandler := handler.NewTelemetryHandler(telemetrySvc)

	ruleRepo := riskpg.NewRuleRepository(pool)
	ruleSvc := service.NewRuleService(ruleRepo, redisStore)
	ruleHandler := handler.NewRuleHandler(ruleSvc)

	policyRepo := riskpg.NewPolicyRepository(pool)
	policySvc := service.NewPolicyService(policyRepo, redisStore)
	policyHandler := handler.NewPolicyHandler(policySvc)

	metrics := riskmw.NewMetrics()

	riskRepo := riskpg.NewRiskRepository(pool)
	riskSvc := service.NewRiskService(deviceSvc, telemetrySvc, ruleRepo, policyRepo, riskRepo, redisStore)
	riskHandler := handler.NewRiskHandler(riskSvc, metrics)

	serviceAuth := riskmw.NewServiceAuthenticator(cfg.ServiceAuthSecret)

	healthHandler := handler.NewHealthHandler(pool, redisPinger, cfg.Base.AppEnv, cfg.StrictRedisReadiness)
	router := handler.NewRouter(handler.RouterConfig{
		Health:             healthHandler,
		Device:             deviceHandler,
		Telemetry:          telemetryHandler,
		Rule:               ruleHandler,
		Policy:             policyHandler,
		Risk:               riskHandler,
		Metrics:            metrics,
		ServiceAuth:        serviceAuth,
		MaxConcurrentEvals: cfg.MaxConcurrentEvals,
		EvalTimeout:        cfg.EvalTimeout,
	})

	server := &http.Server{
		Addr:              "0.0.0.0:" + cfg.Port,
		Handler:           router,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	serverErr := make(chan error, 1)
	go func() {
		logger.Info("device risk engine listening", "addr", server.Addr)
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serverErr <- err
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)

	select {
	case err := <-serverErr:
		logger.Error("http server failed", "error", err)
		os.Exit(1)
	case sig := <-stop:
		logger.Info("shutting down device risk engine", "signal", sig.String())
	}

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()

	if err := server.Shutdown(shutdownCtx); err != nil {
		logger.Error("graceful shutdown failed", "error", err)
		os.Exit(1)
	}
	logger.Info("device risk engine stopped cleanly")
}
