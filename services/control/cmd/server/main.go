package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"control/internal/cache"
	"control/internal/handler"
	"control/internal/middleware"
	"control/internal/model"
	ctrlpg "control/internal/repository/postgres"
	"control/internal/service"
	"platform/config"
	"platform/jwt"
	"platform/postgres"
	platformredis "platform/redis"

	"github.com/redis/go-redis/v9"
)

type redisPingAdapter struct {
	client *redis.Client
}

func (a redisPingAdapter) Ping(ctx context.Context) error {
	return a.client.Ping(ctx).Err()
}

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

	if strings.ToLower(strings.TrimSpace(os.Getenv("RUN_MIGRATIONS_ON_STARTUP"))) != "false" {
		migURL := strings.TrimSpace(os.Getenv("MIGRATION_DATABASE_URL"))
		if migURL == "" {
			migURL = cfg.DatabaseURL
		}
		if err := ctrlpg.RunMigrations(migURL); err != nil {
			logger.Error("fatal database migration failed", "error", err)
			os.Exit(1)
		}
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

	var redisPinger service.RedisPinger
	if rdb != nil {
		redisPinger = redisPingAdapter{client: rdb}
	}
	healthTargets := []model.AdminHealthTarget{
		{ID: "api-gateway", Name: "API Gateway", URL: os.Getenv("GATEWAY_URL")},
		{ID: "auth-service", Name: "Auth Service", URL: os.Getenv("AUTH_SERVICE_URL")},
		{ID: "projects-service", Name: "Projects Service", URL: os.Getenv("PROJECTS_SERVICE_URL")},
		{ID: "risk-service", Name: "Risk Service", URL: os.Getenv("RISK_SERVICE_URL")},
	}
	adminRepo := ctrlpg.NewAdminRepository(pool)
	adminSvc := service.NewAdminService(adminRepo, redisPinger, healthTargets)
	adminHandler := handler.NewAdminHandler(adminSvc)

	healthHandler := handler.NewHealthHandler(repo, cfg.AppEnv)
	app := handler.NewRouterWithAdmin(
		healthHandler,
		ctrlHandler,
		internalHandler,
		adminHandler,
		middleware.AdminAuth(tokenMgr, cfg.JWTIssuer, middleware.NewPostgresMembershipReader(pool)),
		middleware.SuperAdminAuth(tokenMgr, cfg.JWTIssuer, middleware.NewPostgresGlobalRoleReader(pool)),
		middleware.InternalServiceAuth(serviceSecret),
		corsMW,
	)

	addr := "0.0.0.0:" + port
	errCh := make(chan error, 1)
	go func() {
		logger.Info("control api listening", "addr", addr, "env", cfg.AppEnv)
		if err := app.Listen(addr); err != nil {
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
	_ = app.ShutdownWithContext(shutdownCtx)
}
