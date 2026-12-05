# Postman Collection — Go Multi-Tenant API Gateway Platform

This directory contains an importable Postman Collection v2.1 and local environment for testing the API Gateway, Auth Service, Control Plane Service, and Device Risk Engine.

## Files

- `API_Gateway_Platform.postman_collection.json` — Complete Postman v2.1 collection organized into 11 folders (`01`–`11`) plus a separate `12 — Cleanup (Manual Only)` folder.
- `API_Gateway_Local.postman_environment.json` — Local Docker Compose environment variables (`http://localhost:8080` Gateway, plus dev-only direct ports `8081`–`8083`).

## Service Exposure (Local Dev vs Production)

| Service | Local Dev (`docker-compose.yml`) | Production (`docker-compose.prod.yml`) |
|---|---|---|
| **API Gateway** | `http://localhost:8080` (`{{base_url}}`) | Public (`:8080`) |
| **Auth Service** | `http://localhost:8081` (`{{auth_base_url}}`) | **Internal only** (`ports: !reset []`) |
| **Risk Service** | `http://localhost:8082` (`{{risk_base_url}}`) | **Internal only** (`ports: !reset []`) |
| **Control Service** | `http://localhost:8083` (`{{control_base_url}}`) | **Internal only** (`ports: !reset []`) |

> **Note:** Gateway proxies `/auth/*` and `/api/v1/auth/*` to Auth Service. `/tenants/*` is currently mounted only on Auth Service (`{{auth_base_url}}`), so Tenant Management requests target `{{auth_base_url}}`. Internal Control (`/internal/v1/*`) and Risk (`/v1/*`) endpoints require `X-Service-Auth: Bearer <jwt>` and are internal-only in production.

## Setup & Prerequisites

1. **Start the local Docker Compose stack:**
   ```powershell
   docker compose up -d
   docker compose ps
   ```
2. **Import into Postman:**
   - Import `postman/API_Gateway_Platform.postman_collection.json`
   - Import `postman/API_Gateway_Local.postman_environment.json` and select it as the active environment.
3. **Set test credentials in your active environment (never commit real secrets):**
   - `test_password`: e.g. a strong password meeting Auth policy (`Str0ngP@ssword!2026`).
   - `service_auth_secret` *(optional, only needed for internal `/internal/v1/*` and Risk `/v1/*` requests)*: must match `CONTROL_SERVICE_AUTH_SECRET` / `RISK_SERVICE_AUTH_SECRET` in your local `.env`. If set, the pre-request script on internal requests automatically mints an HS256 `X-Service-Auth` JWT into `{{service_auth_token}}`.
4. **Email Verification / Password Reset OTP:**
   - Auth Service uses `LogMailer` in development, which logs the 6-digit verification/reset code to stdout.
   - Retrieve it with:
     ```powershell
     docker compose logs auth-service --tail=50
     ```
   - Paste the 6-digit code into `{{verification_code}}` before running **Verify Email** or **Reset Password**.

## Recommended Execution Order

1. `01 — Health Checks`
2. `02 — Tenant Management` (registers Tenant A and Tenant B; saves `tenant_a_id`, `tenant_b_id`, `tenant_a_slug`, `tenant_b_slug`)
3. `03 — Authentication` (registers/logs in Tenant A & Tenant B users; saves `access_token`, `tenant_b_access_token`, `refresh_token`)
4. `04 — Control Plane: Upstreams` (creates upstream & target; saves `upstream_id`, `target_id`)
5. `05 — Control Plane: Routes` (creates & manages route; saves `route_id`)
6. `06 — Control Plane: Policies and Configuration` (rate limits, RiskGuard toggle, domains, API keys, internal snapshot/resolve)
7. `07 — Gateway: Dynamic Routing`
8. `08 — Rate Limiting`
9. `09 — RiskGuard`
10. `10 — Security and Multi-Tenancy`
11. `11 — Error Handling and Edge Cases`
12. `12 — Cleanup (Manual Only)` *(run manually after testing)*
