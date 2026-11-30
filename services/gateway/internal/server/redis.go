package server

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/redis/go-redis/v9"
)

// InitRedisClient creates a configured Redis client according to the failure mode policy.
// It sets bounded timeouts (DialTimeout: 2s, ReadTimeout: 250ms, WriteTimeout: 250ms) to ensure
// Redis operations never add excessive latency to client requests.
//
// In FailOpen mode:
//   - If Ping fails at startup, a diagnostic warning is logged, and the initialized client is returned
//     so that background reconnection can occur when Redis recovers.
//
// In FailClosed mode:
//   - If Ping fails at startup, the client is closed and a startup error is returned, preventing the
//     Gateway from serving unthrottled traffic.
func InitRedisClient(redisURL string, failureMode string, logger *log.Logger) (*redis.Client, error) {
	opts, err := redis.ParseURL(redisURL)
	if err != nil {
		return nil, fmt.Errorf("redis: invalid URL: %w", err)
	}

	// Bounded timeouts ensure Redis commands never stall Gateway request processing
	opts.DialTimeout = 2 * time.Second
	opts.ReadTimeout = 250 * time.Millisecond
	opts.WriteTimeout = 250 * time.Millisecond
	opts.MaxRetries = 1

	rdb := redis.NewClient(opts)

	// Bounded startup check
	pingCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	pingErr := rdb.Ping(pingCtx).Err()
	if pingErr != nil {
		if failureMode == "open" {
			if logger != nil {
				logger.Printf("WARN: Redis unavailable at startup (%v). Running in FailOpen mode (requests allowed unthrottled until Redis connects).", pingErr)
			}
			return rdb, nil
		}

		// FailClosed mode: must not serve unthrottled traffic
		_ = rdb.Close()
		return nil, fmt.Errorf("redis: connection failed at startup in FailClosed mode: %w", pingErr)
	}

	if logger != nil {
		logger.Printf("Connected to Redis successfully.")
	}
	return rdb, nil
}
