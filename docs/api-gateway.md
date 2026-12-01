# API Gateway Documentation

## 1. Overview

The **API Gateway** (`services/gateway`) serves as the single perimeter ingress entry point for the **API Gateway Auth Platform**. It provides a secure, resilient, and observable reverse proxy that routes external client traffic to backend microservices, beginning with the **Authentication Service** (`services/auth`).

### 1.1 Purpose and Motivations
Modern cloud-native systems require decoupling public internet-facing concerns from internal service implementations. We built the API Gateway to:
* **Centralize Perimeter Defenses:** Provide unified distributed rate limiting, denial-of-service (DoS) protection, and token validation at the edge before requests reach core application services.
* **Shield Downstream Microservices:** Prevent cascading system failures through automated in-memory circuit breaking that fails fast when an upstream dependency experiences latency or downtime.
* **Enforce Zero-Trust Downstream Identity:** Strip unauthenticated or spoofed client identity headers, validate cryptographically signed JSON Web Tokens (JWT), and inject authoritative user claims (`X-User-ID`, `X-Tenant-ID`, `X-User-Email`, `X-User-Roles`) into downstream requests.
* **Normalize Client Routing:** Decouple external client API versioning (e.g. `/api/v1/auth/*`) from backend service internal route structures (e.g. `/auth/*`).
* **Ensure Operational Observability:** Standardize request correlation IDs (`X-Request-Id`), structured HTTP access logging, panic recovery, and health probe telemetry.

### 1.2 Core Responsibilities
1. **Reverse Proxying & Path Rewriting:** Translates direct `/auth/*` and versioned `/api/v1/auth/*` client requests into upstream calls directed at `http://auth-service:8081/auth/*`.
2. **Resilience & Fault Tolerance:** In-memory Circuit Breaker wraps the upstream HTTP transport, preventing resource exhaustion during upstream outages.
3. **Abuse Prevention & Traffic Shaping:** Sliding-window rate limiting backed by Redis protects backend services against brute-force attacks and traffic surges.
4. **Authentication & Identity Propagation:** Validates incoming Bearer JWT access tokens, sanitizes incoming identity headers to eliminate spoofing, and forwards authoritative user claims to downstream services.
5. **Correlation & Monitoring:** Injects and propagates `X-Request-Id` across all hops and exposes dedicated liveness (`/healthz`) and readiness (`/readyz`) endpoints.

### 1.3 Technologies and Libraries
* **Language:** Go (1.23+)
* **HTTP Router:** [`github.com/go-chi/chi/v5`](https://github.com/go-chi/chi) — Lightweight, idiomatic Go HTTP router with composable middleware chaining.
* **Reverse Proxy:** Standard library `net/http/httputil.ReverseProxy` using the modern `Rewrite` API for secure request modification.
* **Circuit Breaker:** Custom platform package `platform/circuitbreaker` implementing in-memory three-state machine mechanics, trial permitting, and HTTP transport wrapping.
* **Rate Limiting:** Custom platform package `platform/ratelimit` utilizing a Redis-backed sliding-window sorted-set Lua script.
* **Redis Driver:** [`github.com/redis/go-redis/v9`](https://github.com/redis/go-redis) — High-performance Redis client with connection pooling, keep-alives, and automatic reconnection.
* **JWT Verification:** [`github.com/golang-jwt/jwt/v5`](https://github.com/golang-jwt/jwt) encapsulated via `platform/jwt.TokenManager`.
* **UUID Handling:** [`github.com/google/uuid`](https://github.com/google/uuid) for claim validation and request correlation.

---

## 2. Architecture

### 2.1 Perimeter Ingress Position
The API Gateway sits at the edge of the platform network. External clients (web browsers, mobile applications, third-party API clients) communicate exclusively with the Gateway over public networks. Downstream microservices (such as the Auth Service) reside within private internal networks and accept traffic solely from the Gateway.

```mermaid
flowchart TD
    Client["External Client (Web / Mobile / CLI)"]
    Gateway["API Gateway (Port 8080)"]
    Redis[("Redis Cluster / Cache (Port 6379)")]
    AuthService["Auth Service (Port 8081)"]
    Postgres[("PostgreSQL Database (Port 5432)")]

    Client -->|"HTTP Requests (Bearer JWT, Cookies, Payloads)"| Gateway
    Gateway <-->|"Sliding-Window Lua Script (ZSET)"| Redis
    Gateway -->|"Reverse Proxy + Circuit Breaker (X-User-*, X-Request-Id)"| AuthService
    AuthService <-->|"SQL Migrations & Queries"| Postgres
    AuthService <-->|"OTP & Session Store"| Redis
```

### 2.2 System Relationship and Platform Packages
The repository is organized as a multi-module Go workspace (`go.work`). The Gateway depends on shared, domain-agnostic platform packages:

* **`platform/circuitbreaker`**: In-memory state machine providing upstream failure classification, closed/open/half-open transitions, and `http.RoundTripper` decoration.
* **`platform/ratelimit`**: Sliding-window rate limiter providing atomic Lua script execution on Redis sorted sets, trusted proxy resolution, and HMAC key hashing.
* **`platform/jwt`**: Multi-tenant token manager handling HMAC-SHA256 signing, claims parsing, and expiration validation.
* **`platform/config`**: Environment variable loading from `.env` files with precedence management.

### 2.3 End-to-End Request Flow
The following sequence diagram details the full lifecycle of an incoming request traversing the Gateway:

```mermaid
sequenceDiagram
    autonumber
    actor Client
    participant GW as API Gateway
    participant RL as Redis Store
    participant CB as Circuit Breaker
    participant Upstream as Auth Service

    Client->>GW: POST /api/v1/auth/login (X-Request-Id, Payload)
    Note over GW: 1. RequestID, Logger, Recoverer Middleware

    alt Route is /healthz or /readyz
        GW-->>Client: 200 OK {"status":"UP"} (Bypasses Rate Limiter)
    end

    Note over GW: 2. Rate Limiting Check
    GW->>RL: Eval sliding-window Lua script (Client IP HMAC)
    alt Rate Limit Exceeded
        RL-->>GW: Limit exceeded, Retry-After: 5s
        GW-->>Client: 429 Too Many Requests (X-RateLimit-* headers)
    else Redis Unavailable (FailOpen)
        GW->>GW: Log warning, allow request unthrottled
    else Redis Unavailable (FailClosed)
        GW-->>Client: 503 Service Unavailable (RATE_LIMIT_UNAVAILABLE)
    end

    Note over GW: 3. Reverse Proxy Rewrite
    GW->>GW: Strip Path Prefix: /api/v1/auth/login -> /auth/login
    GW->>GW: Sanitize Spoofed Headers (Del X-User-ID, etc.)
    GW->>GW: Populate X-Forwarded-For, X-Forwarded-Host, X-Request-Id

    Note over GW: 4. Circuit Breaker Transport (RoundTrip)
    GW->>CB: Allow() Check
    alt Circuit is OPEN
        CB-->>GW: ErrCircuitOpen
        GW-->>Client: 503 Service Unavailable (Upstream Circuit Open)
    else Circuit is HALF-OPEN (Trial Exhausted)
        CB-->>GW: ErrCircuitOpen
        GW-->>Client: 503 Service Unavailable (Trial Limit Reached)
    else Circuit is CLOSED or Trial Permitted
        CB->>Upstream: Forward Request (Pooled HTTP Connection)
        alt Upstream 200 OK / 4xx Client Error
            Upstream-->>CB: Response
            CB->>CB: permit.Success() (Reset failure counter)
            CB-->>GW: Response
            GW-->>Client: Forwarded Upstream Response + X-Request-Id
        else Upstream 5xx / Connection Refused / Timeout
            Upstream-->>CB: 502 / 504 / Network Error
            CB->>CB: permit.Failure() (Increment failure counter)
            CB-->>GW: Error Response
            GW-->>Client: 502 Bad Gateway / 504 Gateway Timeout
        end
    end
```

---

## 3. Project Structure

The Gateway codebase is organized inside `services/gateway` following standard Go project layouts:

```
services/gateway/
├── cmd/
│   └── server/
│       └── main.go              # Gateway entry point: CLI flags, bootstrap, signal trapping
├── internal/
│   ├── auth/
│   │   ├── auth.go              # JWT authentication middleware and context helpers
│   │   └── auth_test.go         # Comprehensive unit tests for JWT validation
│   ├── config/
│   │   ├── config.go            # Configuration struct, environment parsing, validation
│   │   └── config_test.go       # Tests for defaults, overrides, and production checks
│   ├── proxy/
│   │   ├── proxy.go             # httputil.ReverseProxy setup, Rewrite hook, error handling
│   │   └── proxy_test.go        # Tests for path stripping, anti-spoofing, error mapping
│   └── server/
│       ├── redis.go             # Redis client initialization (FailOpen vs FailClosed)
│       ├── server.go            # HTTP server, Chi router, route mounting, probes
│       └── server_test.go       # Integration tests (health, rate limiting, circuit breaker)
├── go.mod                       # Gateway Go module definition
└── go.sum                       # Gateway checksum verification
```

### Component Roles & File Relationships
* **`cmd/server/main.go`**:
  * Parses command-line flags (e.g. `--healthcheck` for lightweight Docker health probes).
  * Loads configuration via `config.LoadAndValidate()`.
  * If rate limiting is enabled, invokes `server.InitRedisClient()` and attaches the `ratelimit.NewRedisStore()` to the server options.
  * Starts the HTTP server in a background goroutine and catches `SIGINT` / `SIGTERM` for graceful shutdown.
* **`internal/config/config.go`**:
  * Loads environment variables with automatic fallback to parent `.env` files.
  * Validates network address bounds, timeout durations, and production secret constraints.
* **`internal/server/server.go`**:
  * Instantiates the Chi router and mounts global base middleware (`RequestID`, `Logger`, `Recoverer`).
  * Mounts health probes directly on root paths (`/healthz`, `/readyz`).
  * Creates and manages the `circuitbreaker.Manager` ensuring a single, shared circuit breaker for `auth-service`.
  * Mounts the rate limiter middleware only on the external proxy route group (`/auth/*`, `/api/v1/auth/*`).
  * Initializes the `jwt.TokenManager` and provides `JWTAuthMiddleware()` for future protected route groups.
* **`internal/server/redis.go`**:
  * Configures connection timeouts (Dial: 2s, Read: 250ms, Write: 250ms, MaxRetries: 1).
  * Executes startup `Ping` probe; logs warnings in `FailOpen` mode or halts execution in `FailClosed` mode.
* **`internal/proxy/proxy.go`**:
  * Creates `httputil.ReverseProxy` using `Rewrite(pr *httputil.ProxyRequest)`.
  * Strips URL prefix `/api/v1` when configured.
  * Removes client-supplied identity headers (`X-User-ID`, `X-Tenant-ID`, `X-User-Email`, `X-User-Roles`).
  * Injects validated context claims if request is authenticated.
  * Provides `customErrorHandler` translating circuit trips to 503, timeouts to 504, and network drops to 502.
* **`internal/auth/auth.go`**:
  * Extracts Bearer tokens case-insensitively.
  * Validates token format, HMAC signature, expiration, expected issuer, and non-nil UUIDs.
  * Stores claims in request context using an unexported context key.

---

## 4. Configuration

The Gateway is configured purely via environment variables. Configuration loading and validation are managed by [`internal/config/config.go`](file:///c:/Users/Lenovo/API_Gateway_Auth_Platform-/services/gateway/internal/config/config.go).

### 4.1 Complete Environment Variable Reference

| Environment Variable | Default (Dev) | Type | Required? | Validation Rules & Description |
| :--- | :--- | :--- | :--- | :--- |
| `APP_ENV` | `development` | String | No | Target environment: `development`, `test`, or `production`. Controls strictness of validation rules. |
| `GATEWAY_PORT` | `8080` | String | No | Port on which the Gateway listens for client traffic. Accepts fallback to `PORT`. Valid range: `1`–`65535`. |
| `AUTH_SERVICE_URL` | `http://localhost:8081` (Dev)<br>`http://auth-service:8081` (Prod) | URL | Yes | Target base URL of upstream Auth Service. Must be a valid absolute URL with `http://` or `https://` scheme. |
| `GATEWAY_READ_TIMEOUT` | `15s` | Duration | No | Maximum duration for reading the entire incoming request, including body. Must be positive (`> 0s`). |
| `GATEWAY_WRITE_TIMEOUT` | `15s` | Duration | No | Maximum duration before timing out response writes. Also used as upstream response header timeout. Must be `> 0s`. |
| `GATEWAY_IDLE_TIMEOUT` | `60s` | Duration | No | Maximum idle keep-alive connection duration before closing. Must be `> 0s`. |
| `GATEWAY_SHUTDOWN_TIMEOUT` | `10s` | Duration | No | Timeout allowed for in-flight requests to drain during graceful SIGINT/SIGTERM shutdown. Must be `> 0s`. |
| `GATEWAY_CB_FAILURE_THRESHOLD`| `5` | Int | No | Consecutive upstream 5xx/network errors to trip circuit breaker from CLOSED to OPEN. Must be `>= 1`. |
| `GATEWAY_CB_COOLDOWN` | `30s` | Duration | No | Duration breaker remains in OPEN state before admitting trial requests in HALF-OPEN. Must be `> 0s`. |
| `GATEWAY_CB_HALF_OPEN_MAX_CALLS`| `2` | Int | No | Maximum concurrent trial requests allowed through in HALF-OPEN state. Must be `>= 1`. |
| `GATEWAY_RATE_LIMIT_ENABLED` | `true` | Boolean | No | Toggles rate limiting enforcement. When `false`, Redis connections and limits are skipped entirely. |
| `GATEWAY_REDIS_URL` | `redis://localhost:6379/0` | URL | Cond. | Redis connection URL. Required when rate limiting is enabled. Scheme must be `redis://` or `rediss://`. |
| `GATEWAY_RATE_LIMIT_REQUESTS` | `100` | Int | Cond. | Maximum allowed requests per sliding window per client IP. Must be `>= 1`. |
| `GATEWAY_RATE_LIMIT_WINDOW` | `1m` | Duration | Cond. | Sliding window duration. Must be positive (`> 0s`). |
| `GATEWAY_RATE_LIMIT_FAILURE_MODE`| `open` | String | Cond. | Behavior when Redis fails. Must be strictly `open` (allow requests) or `closed` (reject with 503). |
| `GATEWAY_RATE_LIMIT_KEY_SECRET` | *(None)* | String | Cond. | HMAC-SHA256 secret key used to hash IP addresses into Redis keys. Must be `>= 32` characters when enabled. |
| `GATEWAY_TRUSTED_PROXIES` | `""` | String | No | Comma-separated list of IP addresses or CIDR blocks (e.g. `10.0.0.0/8, 172.16.0.0/12`) representing trusted load balancers. |
| `GATEWAY_JWT_SECRET` | Dev Fallback Key | String | Cond. | HMAC-SHA256 secret for validating tokens. Falls back to `JWT_SECRET` and `AUTH_JWT_SECRET`. In production, must be `>= 32` characters. |
| `GATEWAY_JWT_ISSUER` | `apigateway-auth-service` | String | No | Expected JWT `iss` claim. Falls back to `JWT_ISSUER`. Must not be empty. |

### 4.2 Development Defaults vs. Production Requirements

| Feature / Setting | Development Behavior | Production Requirement (`APP_ENV=production`) |
| :--- | :--- | :--- |
| **Auth Service URL** | Defaults to `http://localhost:8081` | Defaults to `http://auth-service:8081` (can be overridden by `AUTH_SERVICE_URL`) |
| **JWT Signing Secret** | Defaults to `"super-secret-production-grade-hmac-key-256bit"` | **Strictly forbidden** to use default key. Must be explicitly provided and `>= 32` characters long. |
| **Rate Limit Secret** | Requires `>= 32` characters if enabled | Requires `>= 32` characters; must be a high-entropy cryptographically random string. |
| **Redis Failure Mode** | Typically `open` to allow local hacking without Redis | Set according to SLA: `closed` for zero-trust strict tiers; `open` for high-availability tiers. |
| **Trusted Proxies** | Empty (peer IP taken directly from socket) | Must include AWS ALB / Cloudflare ingress CIDRs to prevent IP header spoofing. |

---

## 5. HTTP Server and Middleware Stack

The Gateway HTTP server is constructed in [`internal/server/server.go`](file:///c:/Users/Lenovo/API_Gateway_Auth_Platform-/services/gateway/internal/server/server.go).

### 5.1 Middleware Pipeline Execution Order

```
Incoming Request
      │
      ▼
1. middleware.RequestID
      │ Extracts existing X-Request-Id header or generates a random UUID string; injects into r.Context().
      ▼
2. responseRequestID
      │ Custom Gateway middleware: Guarantees X-Request-Id is written to outgoing HTTP response headers.
      ▼
3. middleware.Logger
      │ Structured HTTP access logging (method, path, status, latency).
      ▼
4. middleware.Recoverer
      │ Catches unhandled panics, logs stack traces, and returns HTTP 500 Internal Server Error.
      │
      ├──► /healthz (Liveness Probe: 200 OK)  ─── [Bypasses Rate Limiter & Upstream]
      ├──► /readyz  (Readiness Probe: 200 OK) ─── [Bypasses Rate Limiter & Upstream]
      │
      ▼
5. Route-Group Middleware: ratelimit.Middleware
      │ (Applied strictly to /auth/* and /api/v1/auth/*)
      │ Resolves client IP (evaluating trusted proxies), computes HMAC key, checks Redis sliding window.
      │ Exceeded -> Returns 429 Too Many Requests.
      ▼
6. Reverse Proxy Handler (httputil.ReverseProxy)
      │ Rewrites path, sanitizes headers, injects authenticated claims, and forwards via Circuit Breaker.
```

### 5.2 Graceful Shutdown Lifecycle
When the Gateway process receives `SIGINT` or `SIGTERM`:
1. Signal notification is trapped by `main.go`.
2. `srv.Shutdown(ctx)` is invoked with `GATEWAY_SHUTDOWN_TIMEOUT` (default: 10s).
3. The underlying `http.Server` ceases accepting new incoming TCP connections.
4. Active in-flight requests are granted up to the shutdown deadline to finish processing and receive responses.
5. If rate limiting is enabled, the Redis client connection pool is cleanly closed via `defer redisClient.Close()`.
6. Process exits cleanly with return code 0.

### 5.3 Health Probes and Rate Limiting Exemption
The Gateway provides two dedicated probe endpoints:
* **`GET /healthz` (Liveness):** Confirms that the Gateway HTTP server process is running and responding to TCP events.
* **`GET /readyz` (Readiness):** Confirms that the Gateway is prepared to accept network traffic.

```json
{
  "status": "UP",
  "service": "api-gateway",
  "environment": "development",
  "timestamp": "2026-11-30T12:00:00Z"
}
```

> [!IMPORTANT]
> **Why Health Endpoints Bypass Rate Limiting:**
> Container orchestrators (such as Kubernetes or AWS ECS) execute liveness and readiness checks every 2–10 seconds from internal cluster IPs. If health probes were subject to rate limiting, a burst of traffic or tight probe intervals would cause Redis to rate-limit the orchestrator (HTTP 429), triggering false-positive pod restarts and cascading infrastructure downtime. Hence, `/healthz` and `/readyz` are mounted directly on the root router, completely outside the rate-limiting route group.

---

## 6. Reverse Proxy Engine

The reverse proxy implementation is located in [`internal/proxy/proxy.go`](file:///c:/Users/Lenovo/API_Gateway_Auth_Platform-/services/gateway/internal/proxy/proxy.go).

### 6.1 Route Mapping and Path Rewriting
The Gateway exposes two route prefixes that forward traffic to the Auth Service:

1. **Direct Auth Proxy (`/auth/*`):**
   * Client calls: `POST /auth/login`
   * Upstream receives: `POST /auth/login`
   * No prefix stripping occurs (`stripPrefix == ""`).
2. **Prefixed Auth Proxy (`/api/v1/auth/*`):**
   * Client calls: `POST /api/v1/auth/login?param=true`
   * Gateway strips `/api/v1` prefix (`PathPrefixToStrip = "/api/v1"`).
   * Upstream receives: `POST /auth/login?param=true`
   * Query parameters, URL fragments, and encoded path segments (`%2F`) are preserved byte-for-byte.

### 6.2 Header Handling & Forwarded Headers
* **Standard Forwarding:** `pr.SetXForwarded()` safely sets `X-Forwarded-For`, `X-Forwarded-Host`, and `X-Forwarded-Proto` based on the direct connection details.
* **Request ID Propagation:** The Gateway checks `middleware.GetReqID(pr.In.Context())` and propagates it upstream via `X-Request-Id`. If the upstream service responds with a different or empty request ID, the Gateway's `ModifyResponse` handler forces the Gateway's original request ID back into the client response header.
* **Cookies and Response Headers:** Upstream response headers (such as `Set-Cookie` for refresh tokens, `Content-Type`, and custom business headers) are preserved and returned unaltered to the client.

### 6.3 Transport Configuration & Connection Pooling
The Gateway avoids using `http.DefaultTransport` in favor of a tuned, production-grade transport constructed by `proxy.NewDefaultTransport()`:

```go
&http.Transport{
    Proxy:                 http.ProxyFromEnvironment,
    DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
    ForceAttemptHTTP2:     true,
    MaxIdleConns:          100,               // Total idle connections across all hosts
    MaxIdleConnsPerHost:   20,                // Reusable idle connections per upstream host
    IdleConnTimeout:       90 * time.Second,  // Duration to keep idle keep-alives open
    TLSHandshakeTimeout:   5 * time.Second,
    ResponseHeaderTimeout: cfg.WriteTimeout,  // Upstream response header deadline (default: 15s)
    ExpectContinueTimeout: 1 * time.Second,
}
```

### 6.4 Upstream Error Mapping
When network or upstream failures occur, `customErrorHandler` maps Go errors into standardized JSON payloads:

| Error Cause | Detected By | HTTP Status | Returned JSON Code |
| :--- | :--- | :--- | :--- |
| **Circuit Breaker Open** | `errors.Is(err, circuitbreaker.ErrCircuitOpen)` | `503 Service Unavailable` | `{"error": "Service Unavailable", "message": "The upstream service circuit breaker is open."}` |
| **Upstream Timeout** | `context.DeadlineExceeded` or `netErr.Timeout()` | `504 Gateway Timeout` | `{"error": "Gateway Timeout", "message": "The upstream service timed out responding to the request."}` |
| **Connection Refused / Broken Socket** | Network dial error, ECONNREFUSED | `502 Bad Gateway` | `{"error": "Bad Gateway", "message": "The upstream service is currently unavailable."}` |
| **Client Disconnection** | `errors.Is(r.Context().Err(), context.Canceled)` | *None* | Suppressed. The Gateway avoids writing headers to closed client sockets. |

---

## 7. Circuit Breaker Integration

The Gateway integrates the custom in-memory circuit breaker from `platform/circuitbreaker`.

### 7.1 Why the Circuit Breaker is Needed
If the Auth Service crashes, experiences database connection pool exhaustion, or suffers slow query degradation:
* Without a circuit breaker, every incoming client request holds an open TCP socket, an active goroutine, and memory buffers on the Gateway while waiting for upstream timeouts (15s).
* Under heavy load, the Gateway quickly runs out of file descriptors and memory, crashing the entire edge layer (**cascading failure**).
* With the Circuit Breaker, once failures reach the threshold, requests fail fast within microseconds with `503 Service Unavailable`, protecting Gateway resources and giving the upstream service time to recover.

### 7.2 State Machine
The Circuit Breaker runs an in-memory finite state machine:

```
          ┌───────────────────────────────────────────────────────────┐
          │                                                           │
          ▼                                                           │
     ┌───────────┐         Consecutive Failures >= Threshold         ┌──────────┐
     │  CLOSED   │ ────────────────────────────────────────────────> │   OPEN   │
     └─────▲─────┘                                                   └────┬─────┘
           │                                                              │
           │                                                              │ Cooldown
           │                                                              │ Expired
           │                    ┌─────────────┐                           │
           └─────────────────── │  HALF-OPEN  │ <─────────────────────────┘
                Trial Success   └─────────────┘
                                       │
                                       │ Trial Failed
                                       ▼
                                (Reopen to OPEN)
```

1. **CLOSED:** Normal operating state. Requests pass through to upstream. Consecutive failure counter increments on failures and resets to zero on successes.
2. **OPEN:** Triggered when consecutive failures reach `GATEWAY_CB_FAILURE_THRESHOLD` (default: 5). Requests are immediately rejected at the Gateway with `503 Service Unavailable`. No upstream network calls are attempted.
3. **HALF-OPEN:** Entered when `GATEWAY_CB_COOLDOWN` (default: 30s) expires. Allows up to `GATEWAY_CB_HALF_OPEN_MAX_CALLS` (default: 2) trial requests to evaluate upstream recovery. If trial requests succeed, the breaker resets to **CLOSED**. If any trial fails, it immediately returns to **OPEN** with a fresh cooldown timer.

### 7.3 Failure Classification
The Gateway utilizes `circuitbreaker.DefaultClassifier{}` to evaluate request outcomes:
* **Upstream Failures (`permit.Failure()`):**
  * Network errors: Connection refused (`ECONNREFUSED`), connection reset (`ECONNRESET`), unexpected EOF.
  * Timeouts: Genuine upstream dial or response header timeouts (`net.Error` with `Timeout() == true`).
  * HTTP status codes: `500 Internal Server Error`, `502 Bad Gateway`, `503 Service Unavailable`, `504 Gateway Timeout`.
* **Upstream Successes (`permit.Success()`):**
  * HTTP status codes: `2xx`, `3xx`, and standard client errors (`400 Bad Request`, `401 Unauthorized`, `403 Forbidden`, `404 Not Found`).
  * Rate-limit backpressure: `429 Too Many Requests` is treated as an upstream success (it indicates the upstream is healthy and applying its own rate limits).
* **Client Abandonment (`permit.Abandon()`):**
  * If a client disconnects or cancels its context in-flight, the permit is abandoned. It is **not** penalized as an upstream failure.

### 7.4 Architectural Decision: Shared Upstream Breaker
In [`internal/server/server.go`](file:///c:/Users/Lenovo/API_Gateway_Auth_Platform-/services/gateway/internal/server/server.go), the server creates exactly **one** circuit breaker instance for the logical `"auth-service"` upstream:

```go
authBreaker, err := s.cbManager.GetOrCreate("auth-service")
cbTransport := circuitbreaker.NewRoundTripper(authBreaker, circuitbreaker.DefaultClassifier{}, baseTransport)
```

Both the direct proxy (`/auth/*`) and the prefixed proxy (`/api/v1/auth/*`) share this exact same `cbTransport`. If the Auth Service fails under `/api/v1/auth/login`, requests to `/auth/login` will immediately recognize that the circuit is OPEN, ensuring coherent cluster-wide failure state for the same physical backend.

> [!NOTE]
> **In-Memory Breaker Scope:**
> The Circuit Breaker state is maintained in-memory per Gateway instance. It is not currently shared across multiple Gateway container replicas via Redis. Each Gateway replica monitors its own upstream connection pool health.

---

## 8. Rate Limiting Integration

Rate limiting is powered by [`platform/ratelimit`](file:///c:/Users/Lenovo/API_Gateway_Auth_Platform-/platform/ratelimit) using Redis.

### 8.1 Sliding-Window Algorithm and Lua Atomicity
Unlike naive fixed-window limiters that allow double the burst capacity at window boundaries, the Gateway implements a **true sliding window** using Redis Sorted Sets (`ZSET`):

* **Redis Key:** `ratelimit:<policy_name>:<hmac_hash_of_client_ip>`
* **Score:** Millisecond timestamp of the request (`now`).
* **Member:** 16-byte cryptographically random hex nonce (guarantees uniqueness for concurrent requests).

The operation is executed atomically via a single Lua script (`slidingWindowScript`):
1. Calls `redis.call('TIME')` to obtain canonical Redis server time, eliminating clock-drift discrepancies across multiple Gateway nodes.
2. Removes expired entries: `ZREMRANGEBYSCORE key -inf (now - window)`.
3. Counts active entries: `ZCARD key`.
4. If `count < limit`: Adds current request `ZADD key now nonce`, increments count, sets `allowed = 1`.
5. Computes earliest expiring member via `ZRANGE key 0 0 WITHSCORES` to calculate the exact `retryAfter` duration.
6. Sets key expiration: `PEXPIRE key window` (idle keys automatically clean up).
7. Returns `{allowed, count, retryAfterMs}` in one round-trip.

### 8.2 Trusted Proxy Resolution & Anti-Spoofing
External clients frequently attempt to bypass IP rate limits by injecting fake headers like `X-Forwarded-For: 8.8.8.8`.
* The Gateway **does not** use Chi's `middleware.RealIP`, which blindly trusts the leftmost forwarded IP.
* Instead, `platform/ratelimit` parses `GATEWAY_TRUSTED_PROXIES` CIDR ranges:
  * If the direct socket peer (`r.RemoteAddr`) is untrusted, the socket IP is used directly. All `X-Forwarded-For` headers are discarded.
  * If the direct peer is within a trusted CIDR (e.g. AWS Application Load Balancer), the Gateway traverses `X-Forwarded-For` from **right to left**, stopping at the first untrusted IP address.

### 8.3 Privacy and HMAC Key Hashing
To comply with data privacy standards (such as GDPR) and avoid storing raw client IP addresses in Redis:
* The client identity string (e.g. `ip:203.0.113.195`) is hashed using HMAC-SHA256 with `GATEWAY_RATE_LIMIT_KEY_SECRET`.
* The resulting key in Redis is `ratelimit:global_ip:<64-char-hex-digest>`. Raw IP addresses never persist in Redis memory or persistence dumps.

### 8.4 HTTP Contract and Response Headers
On every rate-limited request, the Gateway attaches informative headers:

```http
HTTP/1.1 200 OK
X-RateLimit-Limit: 100
X-RateLimit-Remaining: 94
X-RateLimit-Reset: 1772314500
X-Request-Id: 3d50821e-128a-446a-a237-76b6d5f75601
```

When the limit is exceeded, the Gateway halts execution and returns `429 Too Many Requests`:

```http
HTTP/1.1 429 Too Many Requests
Content-Type: application/json
Retry-After: 14
X-RateLimit-Limit: 100
X-RateLimit-Remaining: 0
X-RateLimit-Reset: 1772314514
X-Request-Id: 3d50821e-128a-446a-a237-76b6d5f75601

{
  "success": false,
  "error": "RATE_LIMIT_EXCEEDED",
  "message": "Too many requests. Please try again later."
}
```

### 8.5 Redis Connection Lifecycle & Failure Modes
Redis connections are managed via [`internal/server/redis.go`](file:///c:/Users/Lenovo/API_Gateway_Auth_Platform-/services/gateway/internal/server/redis.go):

* **Timeouts:** Dial: 2s, Read: 250ms, Write: 250ms, MaxRetries: 1. These bounded timeouts guarantee that slow Redis queries cannot stall incoming HTTP traffic.
* **FailOpen (`GATEWAY_RATE_LIMIT_FAILURE_MODE="open"`):**
  * If Redis is unreachable at startup, the Gateway logs a warning and boots successfully.
  * If Redis commands fail at runtime, the rate limiter allows requests through unthrottled.
  * Background reconnects happen automatically via `go-redis` once Redis returns.
* **FailClosed (`GATEWAY_RATE_LIMIT_FAILURE_MODE="closed"`):**
  * If Redis is unreachable at startup, the Gateway halts immediately.
  * If Redis fails at runtime, requests are rejected with `503 Service Unavailable` (`RATE_LIMIT_UNAVAILABLE`).

---

## 9. JWT Authentication and Identity Propagation

The Gateway implements JWT authentication in [`internal/auth/auth.go`](file:///c:/Users/Lenovo/API_Gateway_Auth_Platform-/services/gateway/internal/auth/auth.go).

### 9.1 Authentication Pipeline
The `JWTAuth(tm *jwt.TokenManager, expectedIssuer string)` middleware enforces authentication on protected routes:

1. **Header Extraction:** Extracts the `Authorization` header. If missing, immediately returns `401 Unauthorized` (`missing authorization header`).
2. **Bearer Parsing:** Verifies format matches `Bearer <token>` case-insensitively (`strings.EqualFold`). If malformed or token string is blank, returns `401 Unauthorized`.
3. **Cryptographic Validation:** Calls `tm.ValidateAccessToken(tokenStr)`. Verifies HMAC-SHA256 signature and checks standard expiration (`exp`). Expired tokens return `401 Unauthorized` (`access token has expired`). Tampered tokens return `401 Unauthorized` (`invalid or tampered access token`).
4. **Defensive Issuer Check:** Verifies `claims.Issuer == expectedIssuer`. Tokens signed by foreign issuers return `401 Unauthorized` (`invalid token issuer`).
5. **UUID Validation:** Checks `claims.UserID != uuid.Nil` and `claims.TenantID != uuid.Nil`. Missing identity claims return `401 Unauthorized`.
6. **Context Attachment:** Injects validated `*jwt.Claims` into `r.Context()` via `ContextWithClaims(ctx, claims)`.

### 9.2 Context Helpers
The `auth` package exports type-safe context helpers:
* `ContextWithClaims(ctx context.Context, claims *jwt.Claims) context.Context`
* `ClaimsFromContext(ctx context.Context) (*jwt.Claims, bool)`: Safely extracts claims; returns `false` if unauthenticated or context is nil.

### 9.3 Sanitizing & Injecting Identity Headers
To prevent external attackers from impersonating users by sending spoofed identity headers, `internal/proxy/proxy.go` executes anti-spoofing logic inside its `Rewrite` hook:

```go
// 1. Unconditionally strip client-supplied headers
pr.Out.Header.Del("X-User-ID")
pr.Out.Header.Del("X-Tenant-ID")
pr.Out.Header.Del("X-User-Email")
pr.Out.Header.Del("X-User-Roles")

// 2. Inject verified claims if request was authenticated
if claims, ok := auth.ClaimsFromContext(pr.In.Context()); ok {
    pr.Out.Header.Set("X-User-ID", claims.UserID.String())
    pr.Out.Header.Set("X-Tenant-ID", claims.TenantID.String())
    pr.Out.Header.Set("X-User-Email", claims.Email)
    pr.Out.Header.Set("X-User-Roles", strings.Join(claims.Roles, ","))
}
```

* **Unauthenticated Requests:** Identity headers are stripped and not re-added. The upstream receives zero identity headers.
* **Authenticated Requests:** Any client-supplied values are stripped, and authentic values from the cryptographically verified JWT claims are injected.

### 9.4 Route Categorization: Public vs. Future Protected Routes
* **Current Public Routes:** All Auth Service routes (`/auth/*` and `/api/v1/auth/*`) represent public onboarding or credential exchange flows (`/login`, `/register`, `/verify-email`, `/forgot-password`, `/reset-password`, `/refresh`). These routes **must not** require a Bearer token.
* **Future Protected Routes:** As microservices (such as User Management, Billing, or Documents) are added to the platform, their route groups will be wrapped using `srv.JWTAuthMiddleware()`. No dummy or fake protected routes were placed in production routing.

---

## 10. Security Considerations

The API Gateway incorporates defense-in-depth security across every layer:

1. **Anti-Spoofing Protections:**
   * **Client IP Anti-Spoofing:** Client-supplied `X-Forwarded-For` headers are ignored unless forwarded by a verified trusted proxy CIDR.
   * **Downstream Header Anti-Spoofing:** Client-supplied `X-User-*` headers are stripped in the proxy rewrite hook before requests are dispatched upstream.
2. **Cryptographic Validation:**
   * JWT signatures are verified using HMAC-SHA256. Weak or zero-length keys are rejected at startup.
   * In production (`APP_ENV=production`), `GATEWAY_JWT_SECRET` and `GATEWAY_RATE_LIMIT_KEY_SECRET` must be at least 32 characters long. The hardcoded development fallback secret is explicitly rejected during startup validation.
   * Expected token issuer is enforced (`apigateway-auth-service`), preventing cross-service token replay attacks.
3. **Data Privacy (GDPR / CCPA):**
   * Client IP addresses are hashed using HMAC-SHA256 before being used as Redis keys, ensuring raw personal identifiable information (PII) is not stored in cache memory.
4. **Error Masking & Information Leakage:**
   * Internal database errors, Redis errors, and low-level Go crypto errors are masked behind standardized JSON error messages (`502 Bad Gateway`, `503 Service Unavailable`, `401 Unauthorized`).
   * Sensitive secrets (`JWTSecret`, `RateLimitKeySecret`) are never logged to console or telemetry.
5. **Request Correlation & Auditability:**
   * Gateway assigns or validates an authoritative `X-Request-Id` for every request, logging it at the edge and propagating it upstream to maintain an end-to-end audit trail.
6. **Network Isolation:**
   * The Gateway acts as the sole public-facing service. Upstream microservices (Auth Service, Redis, PostgreSQL) reside in private VPC subnets and reject traffic not originating from the Gateway.

---

## 11. Local Development and Testing

### 11.1 Running the Gateway Locally

Ensure Redis and the Auth Service are running, then launch the Gateway:

```bash
# Navigate to the workspace root
cd C:\Users\Lenovo\API_Gateway_Auth_Platform

# Run the API Gateway server
go run services/gateway/cmd/server/main.go
```

To run with custom environment overrides:
```powershell
$env:GATEWAY_PORT="8080"
$env:AUTH_SERVICE_URL="http://localhost:8081"
$env:GATEWAY_RATE_LIMIT_ENABLED="true"
$env:GATEWAY_RATE_LIMIT_KEY_SECRET="test-secret-at-least-32-characters-long!!"
go run services/gateway/cmd/server/main.go
```

### 11.2 Verifying Probes
```bash
curl -i http://localhost:8080/healthz
curl -i http://localhost:8080/readyz
```

### 11.3 Running the Test Suite
The Gateway has 100% passing unit, integration, and race detection test coverage:

```bash
# Run all Gateway unit tests
go test -v -count=1 ./services/gateway/...

# Run tests with the Go race detector enabled
go test -race -count=1 ./services/gateway/...

# Run tests for shared platform packages
go test ./platform/jwt/...
go test ./platform/ratelimit/...
go test ./platform/circuitbreaker/...

# Run static analysis
go vet ./services/gateway/...
```

---

## 12. Extensibility Guide: Adding New Services

When new downstream microservices (e.g. `user-service`, `billing-service`) are added to the platform, integrate them into the Gateway as follows:

1. **Add Upstream URL to Config:**
   In [`internal/config/config.go`](file:///c:/Users/Lenovo/API_Gateway_Auth_Platform-/services/gateway/internal/config/config.go), define `UserServiceURL string` and validate it in `Validate()`.
2. **Instantiate Circuit Breaker & Transport:**
   In [`internal/server/server.go`](file:///c:/Users/Lenovo/API_Gateway_Auth_Platform-/services/gateway/internal/server/server.go), create a breaker for the new service:
   ```go
   userBreaker, _ := s.cbManager.GetOrCreate("user-service")
   userTransport := circuitbreaker.NewRoundTripper(userBreaker, circuitbreaker.DefaultClassifier{}, baseTransport)
   ```
3. **Create Reverse Proxy:**
   ```go
   userProxy, _ := proxy.NewReverseProxy(proxy.ProxyConfig{
       TargetURL: targetURL,
       PathPrefixToStrip: "/api/v1",
       Transport: userTransport,
       ResponseHeaderTimeout: s.cfg.WriteTimeout,
   })
   ```
4. **Mount Protected Route Group with JWT Auth:**
   ```go
   s.router.Group(func(r chi.Router) {
       // Apply Rate Limiting
       if s.rateLimiterMW != nil {
           r.Use(s.rateLimiterMW)
       }
       // Apply JWT Authentication
       r.Use(s.JWTAuthMiddleware())

       // Mount routes
       r.Handle("/api/v1/users", userProxy)
       r.Handle("/api/v1/users/*", userProxy)
   })
   ```
   Validated user identity headers (`X-User-ID`, `X-Tenant-ID`, `X-User-Email`, `X-User-Roles`) will be automatically injected into requests forwarded to `user-service`.
