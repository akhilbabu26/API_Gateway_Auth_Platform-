package middleware

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"platform/ratelimit"
	"strconv"
	"strings"
	"time"

	"gateway/internal/auth"
	"gateway/internal/routing"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

// DynamicRateLimitConfig configures the per-route dynamic rate limiting middleware.
type DynamicRateLimitConfig struct {
	Store          ratelimit.Store
	KeySecret      string
	TrustedProxies []string
}

// DynamicRateLimit enforces per-route rate limits from RouteContext.Snapshot.RateLimits.
func DynamicRateLimit(cfg DynamicRateLimitConfig) fiber.Handler {
	proxies := parseTrustedProxies(cfg.TrustedProxies)

	return func(c *fiber.Ctx) error {
		rc, ok := routing.RouteFromContext(c.UserContext())
		if !ok || rc.Snapshot == nil || rc.Match == nil || rc.Match.Route == nil {
			return c.Next()
		}

		rl, found := findRouteRateLimit(rc.Snapshot.RateLimits, rc.Match.Route.RouteID)
		if !found || !rl.Enabled || rl.RequestsPerWindow < 1 || rl.WindowSeconds < 1 {
			return c.Next()
		}

		if cfg.Store == nil {
			if strings.EqualFold(rl.FailureMode, "closed") {
				return writeJSONError(c, fiber.StatusServiceUnavailable, "RATE_LIMIT_UNAVAILABLE", "Request admission is temporarily unavailable.")
			}
			return c.Next()
		}

		identityVal := resolveRateLimitIdentity(c, rc, rl.KeyStrategy, proxies)
		mac := hmac.New(sha256.New, []byte(cfg.KeySecret))
		_, _ = mac.Write([]byte(identityVal))
		key := "ratelimit:route:" + rc.Match.Route.RouteID.String() + ":" + hex.EncodeToString(mac.Sum(nil))

		window := time.Duration(rl.WindowSeconds) * time.Second
		allowed, remaining, retryAfter, err := cfg.Store.Allow(c.UserContext(), key, rl.RequestsPerWindow, window)
		if err != nil {
			if strings.EqualFold(rl.FailureMode, "closed") {
				return writeJSONError(c, fiber.StatusServiceUnavailable, "RATE_LIMIT_UNAVAILABLE", "Request admission is temporarily unavailable.")
			}
			return c.Next()
		}

		if remaining < 0 {
			remaining = 0
		}
		c.Set("X-RateLimit-Limit", strconv.Itoa(rl.RequestsPerWindow))
		c.Set("X-RateLimit-Remaining", strconv.Itoa(remaining))
		c.Set("X-RateLimit-Reset", strconv.FormatInt(time.Now().Add(retryAfter).Unix(), 10))

		if !allowed {
			seconds := int64((retryAfter + time.Second - 1) / time.Second)
			if seconds < 1 {
				seconds = 1
			}
			c.Set("Retry-After", strconv.FormatInt(seconds, 10))
			return writeJSONError(c, fiber.StatusTooManyRequests, "RATE_LIMIT_EXCEEDED", "Too many requests. Please try again later.")
		}

		return c.Next()
	}
}

func findRouteRateLimit(limits []routing.RouteRateLimit, routeID uuid.UUID) (routing.RouteRateLimit, bool) {
	for _, rl := range limits {
		if rl.RouteID == routeID {
			return rl, true
		}
	}
	return routing.RouteRateLimit{}, false
}

func resolveRateLimitIdentity(c *fiber.Ctx, rc *routing.RouteContext, strategy string, proxies []*net.IPNet) string {
	ctx := c.UserContext()
	switch strings.ToLower(strings.TrimSpace(strategy)) {
	case "user":
		if claims, ok := auth.ClaimsFromContext(ctx); ok {
			return "user:" + claims.UserID.String()
		}
		if apiKey, ok := auth.APIKeyFromContext(ctx); ok {
			return "apikey:" + apiKey.APIKeyID.String()
		}
	case "api_key":
		if apiKey, ok := auth.APIKeyFromContext(ctx); ok {
			return "apikey:" + apiKey.APIKeyID.String()
		}
	case "tenant":
		return "tenant:" + rc.TenantID.String()
	}
	return "ip:" + resolveTrustedClientIP(c, proxies)
}

func parseTrustedProxies(rawList []string) []*net.IPNet {
	proxies := make([]*net.IPNet, 0, len(rawList))
	for _, raw := range rawList {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if _, block, err := net.ParseCIDR(trimmed); err == nil {
			proxies = append(proxies, block)
			continue
		}
		if ip := net.ParseIP(trimmed); ip != nil {
			bits := 128
			if ip.To4() != nil {
				bits = 32
			}
			proxies = append(proxies, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
		}
	}
	return proxies
}

func resolveTrustedClientIP(c *fiber.Ctx, trusted []*net.IPNet) string {
	remoteAddr := c.Context().RemoteAddr().String()
	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = h
	}
	remote := net.ParseIP(strings.TrimSpace(host))
	if remote == nil {
		return "unknown"
	}
	if !isTrustedProxy(remote, trusted) {
		return remote.String()
	}
	forwarded := strings.Split(c.Get("X-Forwarded-For"), ",")
	for i := len(forwarded) - 1; i >= 0; i-- {
		ip := net.ParseIP(strings.TrimSpace(forwarded[i]))
		if ip == nil {
			break
		}
		if !isTrustedProxy(ip, trusted) {
			return ip.String()
		}
	}
	return remote.String()
}

func isTrustedProxy(ip net.IP, trusted []*net.IPNet) bool {
	for _, block := range trusted {
		if block.Contains(ip) {
			return true
		}
	}
	return false
}
