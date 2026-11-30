# Gateway JWT Authentication & Downstream Identity Architecture

## 1. Architectural Overview

In the API Gateway Auth Platform, the API Gateway serves as the single perimeter ingress entry point for client traffic. Its responsibility with respect to authentication and identity propagation is to:

1. **Verify Identity at the Perimeter:** Validate incoming client authentication credentials (JWT Bearer tokens) before traffic reaches protected internal services.
2. **Sanitize Downstream Headers:** Unconditionally strip client-supplied identity headers (`X-User-ID`, `X-Tenant-ID`, `X-User-Email`, `X-User-Roles`) from all incoming requests to prevent header spoofing.
3. **Propagate Authoritative Context:** Inject validated user claims as trusted HTTP headers for downstream microservices.
4. **Preserve Public Endpoints:** Maintain unauthenticated access to onboarding, login, token refresh, and health probe endpoints.

```
+---------------+        +----------------------+        +-----------------------+
| External User | -----> |     API Gateway      | -----> | Downstream Services   |
+---------------+        +----------------------+        +-----------------------+
   Bearer JWT               1. Verify JWT                   Authoritative Headers:
                            2. Strip spoofed headers        - X-User-ID
                            3. Inject verified claims       - X-Tenant-ID
                                                            - X-User-Email
                                                            - X-User-Roles
```

---

## 2. Platform Component Reuse

The Gateway does **not** implement custom JWT cryptography or token generation logic. Instead, it reuses the existing, battle-tested `platform/jwt` package:

- **`jwt.TokenManager`**: Initialized with the shared HMAC secret (`GATEWAY_JWT_SECRET`) and expected issuer (`GATEWAY_JWT_ISSUER`).
- **`ValidateAccessToken(tokenStr)`**: Parses the token, verifies the cryptographic signature (HMAC-SHA256), and validates standard expiration (`exp`) and not-before (`nbf`) claims.
- **`jwt.Claims`**: Shared structure carrying `UserID` (`uuid.UUID`), `TenantID` (`uuid.UUID`), `Email` (`string`), and `Roles` (`[]string`).

No duplicate cryptographic logic or third-party JWT libraries are introduced in the Gateway service.

---

## 3. JWT Authentication Middleware

The JWT authentication middleware is implemented in `services/gateway/internal/auth/auth.go`:

```go
func JWTAuth(tm *jwt.TokenManager, expectedIssuer string) func(http.Handler) http.Handler
```

### Validation Pipeline

For every request traversing a protected route:

1. **Header Extraction:** Extracts the `Authorization` header. If missing, responds immediately with `HTTP 401 Unauthorized` and `missing authorization header`.
2. **Bearer Scheme Verification:** Parses the header format. It must follow `Bearer <token>` (case-insensitive `Bearer`). Malformed headers return `HTTP 401 Unauthorized`.
3. **Token Cryptographic Validation:** Invokes `tm.ValidateAccessToken(tokenStr)`.
   - If expired (`jwt.ErrExpiredToken`), returns `HTTP 401 Unauthorized` with `access token has expired`.
   - If signature is invalid or token is tampered, returns `HTTP 401 Unauthorized` with `invalid or tampered access token`.
4. **Defensive Issuer Validation:** Validates that `claims.Issuer == expectedIssuer`. If mismatched, returns `HTTP 401 Unauthorized` with `invalid token issuer`.
5. **Required Claims Validation:**
   - Validates `claims.UserID != uuid.Nil`. Missing or zero User IDs return `HTTP 401 Unauthorized` with `invalid token: missing or zero user id`.
   - Validates `claims.TenantID != uuid.Nil`. Missing or zero Tenant IDs return `HTTP 401 Unauthorized` with `invalid token: missing or zero tenant id`.
6. **Context Attachment:** Injects the verified claims into the request context via `ContextWithClaims(ctx, claims)` and passes execution to `next.ServeHTTP(w, r)`.

### Standardized Error Format

All authentication failures return `401 Unauthorized` with a standardized JSON body:

```json
{
  "error": "Unauthorized",
  "message": "access token has expired"
}
```

---

## 4. Context Helpers

The `auth` package provides strongly-typed context helpers using an unexported key type:

- **`ContextWithClaims(ctx context.Context, claims *jwt.Claims) context.Context`**: Returns a child context holding the validated `*jwt.Claims`.
- **`ClaimsFromContext(ctx context.Context) (*jwt.Claims, bool)`**: Safely extracts `*jwt.Claims` from the context. Returns `nil, false` if the context is nil or unauthenticated.

---

## 5. Downstream Identity Header Contract

When proxying requests to downstream microservices, the Gateway's `httputil.ReverseProxy.Rewrite` hook enforces the identity contract:

| Injected Header | Source | Description |
|---|---|---|
| `X-User-ID` | `claims.UserID.String()` | UUID string representing the authenticated subject |
| `X-Tenant-ID` | `claims.TenantID.String()` | UUID string representing the subject's tenant |
| `X-User-Email` | `claims.Email` | Verified email address of the authenticated subject |
| `X-User-Roles` | `strings.Join(claims.Roles, ",")` | Comma-separated list of assigned user roles |

---

## 6. Anti-Spoofing and Sanitization

### The Spoofing Threat

If an untrusted external client sends headers like `X-User-ID: 00000000-0000-0000-0000-000000000001` or `X-User-Roles: superadmin`, a naive reverse proxy could forward these headers to downstream microservices. Downstream services trusting these headers would suffer privilege escalation or impersonation.

### Gateway Defense-in-Depth

The Gateway mitigates this vulnerability in `internal/proxy/proxy.go` within the `Rewrite` handler:

1. **Unconditional Deletion:** The Gateway unconditionally removes `X-User-ID`, `X-Tenant-ID`, `X-User-Email`, and `X-User-Roles` from `pr.Out.Header`.
2. **Conditional Injection:** Only if `auth.ClaimsFromContext(pr.In.Context())` succeeds are these headers repopulated with validated claim values.
3. **Result:**
   - Unauthenticated requests forward **zero** identity headers downstream, even if the client supplied them.
   - Authenticated requests overwrite any client-supplied spoofed headers with authoritative values derived from the cryptographic signature.

```go
// Sanitize client-supplied downstream identity headers to prevent spoofing
pr.Out.Header.Del("X-User-ID")
pr.Out.Header.Del("X-Tenant-ID")
pr.Out.Header.Del("X-User-Email")
pr.Out.Header.Del("X-User-Roles")

// Inject trusted downstream identity headers if request was authenticated
if claims, ok := auth.ClaimsFromContext(pr.In.Context()); ok {
    pr.Out.Header.Set("X-User-ID", claims.UserID.String())
    pr.Out.Header.Set("X-Tenant-ID", claims.TenantID.String())
    pr.Out.Header.Set("X-User-Email", claims.Email)
    pr.Out.Header.Set("X-User-Roles", strings.Join(claims.Roles, ","))
}
```

### Downstream Network Isolation

Header sanitization at the Gateway is the perimeter line of defense. Downstream services must also run in private network subnets (e.g., Kubernetes service mesh or VPC) that refuse direct client connections, ensuring all downstream traffic must pass through the Gateway.

---

## 7. Public vs Protected Routes

The Gateway router separates public routes from authenticated routes:

### Public Routes (No JWT Required)

The following routes are public and **must not** have JWT middleware applied:

- `/healthz` — Liveness probe.
- `/readyz` — Readiness probe.
- `/auth/*` and `/api/v1/auth/*` — Auth Service onboarding and authentication routes:
  - `/auth/register`
  - `/auth/login`
  - `/auth/refresh`
  - `/auth/verify-email`
  - `/auth/resend-verification`
  - `/auth/forgot-password`
  - `/auth/reset-password`
  - `/auth/logout`

These routes remain public so unauthenticated users can register, log in, or exchange refresh tokens.

### Protected Routes (JWT Required)

Protected route groups are mounted using the server's `JWTAuthMiddleware()`:

```go
srv.Router().Group(func(r chi.Router) {
    r.Use(srv.JWTAuthMiddleware())
    r.Mount("/api/v1/users", usersProxy)
    r.Mount("/api/v1/billing", billingProxy)
})
```

---

## 8. Configuration Reference

The Gateway exposes the following configuration variables for JWT:

| Environment Variable | Default | Constraints | Description |
|---|---|---|---|
| `GATEWAY_JWT_SECRET` | Dev fallback key | Min 32 chars in production | Shared HMAC signing secret |
| `GATEWAY_JWT_ISSUER` | `apigateway-auth-service` | Non-empty | Expected `iss` claim value |

### Fallback Order for `GATEWAY_JWT_SECRET`

To simplify local development and shared configuration across services, the Gateway checks:
1. `GATEWAY_JWT_SECRET`
2. `JWT_SECRET`
3. `AUTH_JWT_SECRET`
4. Development fallback: `"super-secret-production-grade-hmac-key-256bit"` (blocked in production)

### Production Security Constraints

When `APP_ENV=production`:
- `GATEWAY_JWT_SECRET` must be explicitly configured.
- The secret must be at least 32 characters in length.
- The development default key is strictly rejected during startup validation.
