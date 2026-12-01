# API Gateway Rate Limiting Integration

## 1. What the Rate Limiter Does

The API Gateway incorporates distributed sliding-window rate limiting powered by `platform/ratelimit` and Redis. It tracks request volume per client IP address and throttles excessive requests before they reach the Reverse Proxy, Circuit Breaker, or backend upstream services.

---

## 2. Protected Routes vs. Exempt Routes

Rate limiting in this milestone is applied strictly to external Auth proxy routes:

- **Protected Routes (Rate-Limited):**
  - `/auth` and `/auth/*` (e.g. `POST /auth/login`, `POST /auth/register`)
  - `/api/v1/auth` and `/api/v1/auth/*` (e.g. `POST /api/v1/auth/login`)
- **Exempt Routes (Bypassed):**
  - `/healthz` (Gateway Liveness Probe)
  - `/readyz` (Gateway Readiness Probe)
- **Unmatched Routes:**
  - Return `404 Not Found` (Standard Chi behavior).

---

## 3. Trusted Proxy & Client IP Resolution (Anti-Spoofing)

To prevent clients from bypassing IP rate limits by sending arbitrary headers like `X-Forwarded-For: 1.2.3.4`:
- Chi's unauthenticated `middleware.RealIP` is **omitted**.
- The Gateway uses `platform/ratelimit`'s secure trusted proxy resolution:
  - If the direct TCP peer (`r.RemoteAddr`) is untrusted, the peer IP is used directly. All client-supplied `X-Forwarded-For` headers are ignored.
  - If the peer is within a configured `GATEWAY_TRUSTED_PROXIES` CIDR (e.g. an AWS ALB or Cloudflare proxy), the header is safely parsed from right to left to locate the true client IP.

---

## 4. Pipeline Order & Failure Strategy

```text
Incoming Request
      │
      ▼
1. RequestID & Logger Stack
      │
      ├── /healthz, /readyz ─────────► Bypasses Rate Limiter (200 OK)
      │
      ▼
2. Rate Limiting Middleware (Global IP Policy)
      │
      ├── Limit Exceeded ─────────────► Returns HTTP 429 Too Many Requests
      │                                (Includes Retry-After & X-RateLimit-* headers)
      │
      ▼
3. Reverse Proxy Engine (Rewrite, Path Prefix Stripping)
      │
      ▼
4. Circuit Breaker RoundTripper
      │
      ├── Breaker OPEN ───────────────► Returns HTTP 503 Service Unavailable
      │
      ▼
5. Upstream Auth Service (:8081)
```

### Redis Failure Modes:
- **`FailOpen` (`GATEWAY_RATE_LIMIT_FAILURE_MODE="open"` - Default):**
  - If Redis is down at startup or fails during runtime, requests continue to the backend service unthrottled.
  - Recommended for development and high-availability setups where transient Redis blips should not cause outages.
- **`FailClosed` (`GATEWAY_RATE_LIMIT_FAILURE_MODE="closed"`):**
  - If Redis is down at startup, the Gateway refuses to boot.
  - If Redis fails at runtime, requests are rejected with `HTTP 503 Service Unavailable` (`RATE_LIMIT_UNAVAILABLE`).
  - Recommended for strict zero-trust production tiers where unthrottled traffic is prohibited.

---

## 5. Configuration Reference

| Environment Variable | Default | Valid Range / Format | Description |
| :--- | :--- | :--- | :--- |
| `GATEWAY_RATE_LIMIT_ENABLED` | `true` | `true` or `false` | Toggles rate limiting on/off |
| `GATEWAY_REDIS_URL` | `redis://localhost:6379/0` | `redis://...` | Connection URL for Redis |
| `GATEWAY_RATE_LIMIT_REQUESTS` | `100` | `>= 1` | Allowed requests per sliding window |
| `GATEWAY_RATE_LIMIT_WINDOW` | `1m` | `> 0s` | Duration of the sliding window |
| `GATEWAY_RATE_LIMIT_FAILURE_MODE` | `open` | `open` or `closed` | Strategy when Redis encounters errors |
| `GATEWAY_RATE_LIMIT_KEY_SECRET` | *(None)* | `>= 32` characters | HMAC-SHA256 secret key for hashing IP keys |
| `GATEWAY_TRUSTED_PROXIES` | `""` | Comma-separated IPs or CIDRs | Proxies authorized to forward client IPs |

> [!IMPORTANT]
> When `GATEWAY_RATE_LIMIT_ENABLED=true`, `GATEWAY_RATE_LIMIT_KEY_SECRET` must be set to a cryptographically random string of at least 32 characters. Never commit or log this secret.

---

## 6. Client HTTP Response Contract

### When Limit Exceeded (HTTP 429):
```http
HTTP/1.1 429 Too Many Requests
Content-Type: application/json
Retry-After: 5
X-RateLimit-Limit: 100
X-RateLimit-Remaining: 0
X-RateLimit-Reset: 1772314500
X-Request-Id: trace-abc-123

{
  "success": false,
  "error": "RATE_LIMIT_EXCEEDED",
  "message": "Too many requests. Please try again later."
}
```

### When Redis Unavailable under FailClosed (HTTP 503):
```http
HTTP/1.1 503 Service Unavailable
Content-Type: application/json

{
  "success": false,
  "error": "RATE_LIMIT_UNAVAILABLE",
  "message": "Request admission is temporarily unavailable."
}
```
