# API Gateway Circuit Breaker Integration

## 1. What the Circuit Breaker Does

The Circuit Breaker acts as an automated safety switch between the API Gateway and backend upstream services (such as the Authentication Service). Just like an electrical circuit breaker trips to cut off current when overloaded or shorted, software circuit breakers temporarily halt requests to an upstream service when that service begins failing repeatedly.

---

## 2. Why the Gateway Needs It

In a microservice or reverse-proxy architecture:
- If a downstream service (like Auth Service) crashes, is slow, or encounters database timeouts, hundreds of incoming client requests will still arrive at the Gateway.
- Without a circuit breaker, each client request opens a network socket, waits for a timeout, and exhausts Gateway threads, memory, and file descriptors. This is called a **cascading failure**.
- With a circuit breaker, the Gateway fails fast immediately without touching the network, freeing resources and giving the troubled service time and capacity to recover.

---

## 3. The Three States of the Circuit Breaker

The state machine runs in-memory:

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

1. **CLOSED (Normal Operation):**
   - All client requests pass through to the backend service.
   - If a request fails with an upstream server error (e.g. 500, 502, 503, 504, connection refused, or network timeout), the consecutive failure counter increments.
   - If requests succeed or return client errors (4xx like 400, 401, 404), the consecutive failure counter resets to 0.
   - When consecutive failures reach the configured threshold (`GATEWAY_CB_FAILURE_THRESHOLD`), the breaker trips to **OPEN**.

2. **OPEN (Fast Failure):**
   - The Gateway immediately rejects client requests with **`503 Service Unavailable`** without sending any traffic to the backend service.
   - The breaker stays OPEN for a cooldown duration (`GATEWAY_CB_COOLDOWN`, e.g., 30 seconds).

3. **HALF-OPEN (Recovery Trial):**
   - Once the cooldown period expires, the breaker transitions to **HALF-OPEN**.
   - It permits a small number of trial requests (`GATEWAY_CB_HALF_OPEN_MAX_CALLS`, e.g., 2 concurrent requests) to probe upstream health.
   - If trial requests succeed, the breaker resets to **CLOSED** and normal traffic resumes.
   - If any trial request fails, the breaker immediately re-trips to **OPEN** with a fresh cooldown timer.
   - If a trial request is canceled by the client, it is abandoned without counting as a failure.

---

## 4. How the Gateway Integrates It Through `http.RoundTripper`

The Gateway integrates the Circuit Breaker cleanly as a decorator around the standard `http.RoundTripper` (`http.Transport`):

```text
Client Request
      │
      ▼
Gateway Router (Chi)
      │
      ▼
httputil.ReverseProxy
      │
      ├── Rewrite: Rewrites URL, preserves query strings, sets X-Forwarded-* and X-Request-Id
      │
      ▼
ReverseProxy.Transport: circuitbreaker.RoundTripper
      │
      ├── 1. Breaker.Allow() check
      │        ├── If OPEN or trial capacity exhausted: Returns ErrCircuitOpen immediately
      │        └── If CLOSED or trial available: Issues *Permit token
      │
      ├── 2. Executes Base http.Transport.RoundTrip() (connection pool, timeouts)
      │
      └── 3. Evaluates outcome with circuitbreaker.DefaultClassifier:
               ├── 2xx, 3xx, 4xx (except 5xx) ──> permit.Success()
               ├── 5xx or network transport error ──> permit.Failure()
               └── Client cancellation ───────────> permit.Abandon()
```

Both route prefixes (`/auth/*` and `/api/v1/auth/*`) share the exact same `RoundTripper` and underlying `Breaker` for `auth-service`.

---

## 5. Configuration Variables & Defaults

| Environment Variable | Default | Description |
| :--- | :--- | :--- |
| `GATEWAY_CB_FAILURE_THRESHOLD` | `5` | Number of consecutive upstream failures to trip the circuit to OPEN. Must be >= 1. |
| `GATEWAY_CB_COOLDOWN` | `30s` | Cooldown period before an OPEN circuit attempts recovery in HALF-OPEN. |
| `GATEWAY_CB_HALF_OPEN_MAX_CALLS` | `2` | Maximum concurrent trial requests admitted in HALF-OPEN state. Must be >= 1. |

---

## 6. What HTTP Response Clients Receive When the Breaker is OPEN

When a request arrives while the circuit breaker is OPEN, the Gateway immediately returns **`503 Service Unavailable`** with the standard structured JSON error format:

```http
HTTP/1.1 503 Service Unavailable
Content-Type: application/json
X-Request-Id: <gateway-request-id>

{
  "error": "Service Unavailable",
  "message": "The upstream service circuit breaker is open."
}
```

### Error Code Summary:
- **`503 Service Unavailable`**: Circuit breaker is OPEN (or trial capacity exhausted).
- **`502 Bad Gateway`**: Upstream service is down / connection refused.
- **`504 Gateway Timeout`**: Upstream took too long to send response headers.
- **Client Cancellation**: Connection dropped cleanly without error response write.

---

## 7. How to Test the Behavior Locally

1. **Start the API Gateway:**
   ```bash
   go run ./services/gateway/cmd/server
   ```
2. **Observe normal requests (CLOSED):**
   ```bash
   curl -i http://localhost:8080/healthz
   # Returns 200 OK
   ```
3. **Trip the Breaker:**
   If the Auth Service on port 8081 is stopped or returning 500 errors, make consecutive requests:
   ```bash
   curl -i http://localhost:8080/auth/login
   ```
   After 5 consecutive failures, the breaker enters OPEN.
4. **Fast-Failure in OPEN state:**
   ```bash
   curl -i http://localhost:8080/auth/login
   # Returns HTTP/1.1 503 Service Unavailable immediately without waiting or hanging.
   ```
5. **Run the Automated Tests:**
   ```bash
   go test -v ./services/gateway/...
   go test -race ./services/gateway/...
   ```
