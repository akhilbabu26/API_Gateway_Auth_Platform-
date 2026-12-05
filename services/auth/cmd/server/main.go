package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"auth/internal"
	"auth/internal/mail"
	"auth/internal/otp"
	"platform/config"
	"platform/hasher"
	"platform/jwt"
	"platform/postgres"
	redisclient "platform/redis"

	"github.com/gofiber/fiber/v2"
	fiberlogger "github.com/gofiber/fiber/v2/middleware/logger"
	"github.com/gofiber/fiber/v2/middleware/recover"
	"github.com/gofiber/fiber/v2/middleware/requestid"
)

func main() {
	// Parse CLI flags (used by Docker healthcheck without curl/wget dependencies)
	healthCheckFlag := flag.Bool("healthcheck", false, "Query the local healthcheck endpoint and exit")
	flag.Parse()

	if *healthCheckFlag {
		port := os.Getenv("AUTH_PORT")
		if port == "" {
			port = os.Getenv("PORT")
		}
		if port == "" {
			port = "8081"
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

	// 1. Load and Validate Configuration (Fails fast if production secrets/CORS are invalid)
	cfg, err := config.LoadAndValidateConfig()
	if err != nil {
		log.Fatalf("Fatal configuration error: %v\n", err)
	}
	log.Printf("Starting Auth Service in [%s] mode on port %s...\n", cfg.AppEnv, cfg.Port)

	// 2. Connect to PostgreSQL (Fatal if unavailable - ensures readiness before accepting traffic)
	dbCtx, dbCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer dbCancel()

	pool, err := postgres.NewPool(dbCtx, cfg.DatabaseURL)
	if err != nil {
		log.Fatalf("Fatal: PostgreSQL connection failed: %v\n", err)
	}
	defer pool.Close()
	log.Println("Connected to PostgreSQL successfully.")

	// 3. Run Database Migrations (skip when centralized db-migrator handles schema migrations)
	if os.Getenv("RUN_MIGRATIONS_ON_STARTUP") != "false" {
		migURL := os.Getenv("MIGRATION_DATABASE_URL")
		if migURL == "" {
			migURL = cfg.DatabaseURL
		}
		if err := internal.RunMigrations(migURL); err != nil {
			log.Fatalf("Fatal: Database migration failed: %v\n", err)
		}
		log.Println("Database migrations executed successfully (Goose UP).")
	}

	// 4. Connect to Redis (Fatal if unavailable - OTP and token tracking depend on Redis)
	rdb, err := redisclient.NewClient(cfg.RedisURL)
	if err != nil {
		log.Fatalf("Fatal: Redis connection failed on %s: %v\n", cfg.RedisURL, err)
	}
	defer rdb.Close()
	log.Println("Connected to Redis successfully.")

	// 5. Initialize Components
	repo := internal.NewPostgresRepository(pool)
	passHasher := hasher.NewPasswordHasher(nil)
	tokenMgr := jwt.NewTokenManager(cfg.JWTSecret, cfg.JWTIssuer, 15*time.Minute, 7*24*time.Hour)
	otpMgr := otp.NewManager(rdb, 5*time.Minute)
	mailer := mail.NewLogMailer()

	authSvc := internal.NewService(repo, passHasher, tokenMgr, otpMgr, mailer)
	authHandler := internal.NewHandler(authSvc)
	tenantRepo := internal.NewTenantRepository(pool)
	tenantHandler := internal.NewTenantHandler(tenantRepo, passHasher)
	healthHandler := internal.NewHealthHandler(pool, rdb, cfg.AppEnv)

	// 6. Fiber App & Middleware Stack
	app := fiber.New(fiber.Config{
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
		IdleTimeout:  60 * time.Second,
		BodyLimit:    1 << 20,
	})
	app.Use(requestid.New())
	app.Use(internal.CORS(cfg.AllowedOrigins))
	app.Use(fiberlogger.New())
	app.Use(recover.New())

	app.Get("/healthz", healthHandler.Liveness)
	app.Get("/readyz", healthHandler.Readiness)

	authGroup := app.Group("/auth")
	authGroup.Post("/register", authHandler.Register)
	authGroup.Post("/verify-email", authHandler.VerifyEmail)
	authGroup.Post("/resend-verification", authHandler.ResendVerification)
	authGroup.Post("/forgot-password", authHandler.ForgotPassword)
	authGroup.Post("/reset-password", authHandler.ResetPassword)
	authGroup.Post("/login", authHandler.Login)
	authGroup.Post("/refresh", authHandler.Refresh)
	authGroup.Post("/logout", authHandler.Logout)

	tenantsGroup := app.Group("/tenants")
	tenantsGroup.Post("/register", tenantHandler.Register)
	tenantsProtected := tenantsGroup.Group("", internal.TenantIdentity(tokenMgr, tenantRepo))
	tenantsProtected.Get("/me", tenantHandler.Me)
	tenantsProtected.Get("/:id", tenantHandler.Get)
	tenantsProtected.Patch("/:id", tenantHandler.Update)
	tenantsProtected.Patch("/:id/status", tenantHandler.Status)

	// 7. Explicit Bind on 0.0.0.0 for Containers & Cloud Instances
	addr := "0.0.0.0:" + cfg.Port
	serverErr := make(chan error, 1)
	go func() {
		log.Printf("Auth Service listening on %s (Allowed CORS: %v)...\n", addr, cfg.AllowedOrigins)
		if err := app.Listen(addr); err != nil {
			serverErr <- err
		}
	}()

	// 8. Graceful OS Signal Handling
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	select {
	case sig := <-stop:
		log.Printf("Received shutdown signal %s", sig)
	case err := <-serverErr:
		log.Fatalf("Server error: %v", err)
	}

	log.Println("Shutting down auth server gracefully...")
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()

	if err := app.ShutdownWithContext(shutdownCtx); err != nil {
		log.Fatalf("Server shutdown failed: %v\n", err)
	}
	log.Println("Auth server stopped cleanly.")
}
