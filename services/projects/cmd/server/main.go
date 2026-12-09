package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gofiber/fiber/v2"
	"platform/jwt"
	"platform/postgres"
	"projects/internal"
)

func main() {
	dbURL := os.Getenv("DATABASE_URL")
	secret := os.Getenv("JWT_SECRET")
	issuer := os.Getenv("JWT_ISSUER")
	if issuer == "" {
		issuer = "apigateway-auth-service"
	}
	port := os.Getenv("PROJECTS_PORT")
	if port == "" {
		port = "8082"
	}
	if dbURL == "" || len(secret) < 32 {
		log.Fatal("DATABASE_URL and a JWT_SECRET of at least 32 characters are required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	pool, err := postgres.NewPool(ctx, dbURL)
	cancel()
	if err != nil {
		log.Fatal(err)
	}
	defer pool.Close()
	if err := internal.RunMigrations(dbURL); err != nil {
		log.Fatal(err)
	}
	manager := jwt.NewTokenManager(secret, issuer, 15*time.Minute, 24*time.Hour)
	app := fiber.New(fiber.Config{ErrorHandler: internal.ErrorHandler, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second})
	app.Get("/healthz", func(c *fiber.Ctx) error { return c.JSON(fiber.Map{"status": "ok"}) })
	handler := internal.NewHandler(internal.NewService(internal.NewPostgresRepository(pool)))
	handler.Register(app, internal.Auth(manager, issuer))
	go func() {
		if err := app.Listen(":" + port); err != nil {
			log.Printf("projects service stopped: %v", err)
		}
	}()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	ctx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := app.ShutdownWithContext(ctx); err != nil {
		log.Printf("shutdown: %v", err)
	}
}
