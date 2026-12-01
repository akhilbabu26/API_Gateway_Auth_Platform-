# Device Risk Engine — Technical System Design (Frozen Architecture v1.1)

> [!NOTE]
> This design is aligned with the existing `apigateway` Go workspace (`go.work`, `platform/{config,errors,jwt,postgres,redis}`, `services/auth`, `services/gateway`) and assumes `services/risk` will run as a standalone Go microservice on `RISK_PORT=8082`.

---

## 1. High-Level Architecture & Component Interactions

The **Device Risk Engine** (`services/risk`) is a stateless-compute, stateful-persistence Go microservice. It sits behind the **API Gateway** (`services/gateway`) on the internal Docker network (`internal-net`), alongside `auth-service`, PostgreSQL, and Redis.

```mermaid
flowchart LR
    Client["Client App / SDK"] -->|"1. HTTPS + Telemetry"| Gateway["API Gateway (services/gateway)"]
    Gateway -->|"2. Authenticated Internal HTTP + Trusted X-Forwarded-For"| RiskAPI["Risk Engine HTTP Layer (Chi)"]
    Gateway -->|"Auth Requests"| Auth["Auth Service (services/auth)"]

    subgraph RiskEngine["Device Risk Engine (services/risk :8082)"]
        RiskAPI --> MW["Middleware (Service Auth, Tenant Binding, Concurrency, Idempotency, Metrics)"]
        MW --> Svc["Service Layer (Device, Telemetry, Assessment, Rule, Policy)"]
        Svc --> Engine["Deterministic Risk & Decision Engine"]
        Svc --> Cache["Redis Cache Adapter (Circuit Breaker)"]
        Svc --> Repo["PostgreSQL Repository (pgx + sqlc + RLS)"]
    end

    Cache <-->|"Fast Cache / Idempotency / Velocity"| Redis[("Redis 7")]
    Repo <-->|"Durable Source of Truth / Unique Idempotency"| PG[("PostgreSQL 16")]
    RiskAPI -->|"/metrics"| Prom["Prometheus"]
```

### Component Responsibilities
- **API Gateway (`services/gateway`)**: Terminates public TLS, authenticates requests, resolves the verified tenant identity and real client IP, forwards device telemetry to the Risk Engine over authenticated internal HTTP, and enforces the returned `ALLOW`, `CHALLENGE`, or `BLOCK` decision.
- **Chi HTTP Layer & Middleware**: Verifies Gateway-to-Risk-Engine service authentication, binds the authenticated service identity to the authorized `X-Tenant-ID` UUID, enforces request deadlines and concurrency limits, checks fast Redis idempotency, and records Prometheus metrics.
- **Service Layer**: Orchestrates device registration/lookup, telemetry normalization, historical context retrieval, rule evaluation, scoring, policy decisioning, and durable persistence.
- **Deterministic Risk & Decision Engine**: Pure, side-effect-free Go package that evaluates allowlisted, versioned rules against normalized telemetry + device profile history, computes a `0–100` score, classifies `LOW` (`0–39`) / `MEDIUM` (`40–69`) / `HIGH` (`70–100`), and separates **risk assessment** from **policy decision** (`ALLOW` / `CHALLENGE` / `BLOCK`).
- **PostgreSQL (`pgx/v5` + `sqlc`)**: Durable source of truth for devices, telemetry events, immutable versioned rules and policies, risk assessments, risk decisions, and database-enforced idempotency constraints.
- **Redis**: Low-latency acceleration layer for active rule sets, tenant/route policies, latest device risk summaries, velocity counters, and fast idempotency checks (never the sole durability guarantee).

---

## 2. Detailed Service & Package Structure

The service plugs directly into `go.work` as `./services/risk` and reuses shared infrastructure packages from `./platform`.

```text
apigateway/
├── go.work                               # Add ./services/risk
├── platform/                             # Shared workspace libraries
│   ├── config/
│   ├── errors/
│   ├── jwt/
│   ├── postgres/
│   └── redis/
└── services/
    └── risk/
        ├── Dockerfile                    # Multi-stage build, non-root runtime, /healthz check
        ├── go.mod                        # module risk (replace platform => ../../platform)
        ├── sqlc.yaml                     # sqlc codegen config (pgx/v5, uuid, timestamptz)
        ├── cmd/
        │   └── server/
        │       └── main.go               # Wiring, DB/Redis init, migrations, graceful shutdown
        ├── migrations/
        │   ├── 001_risk_schema.sql       # Core tables, RLS policies, unique constraints, indexes
        │   └── 002_rule_seed.sql         # Baseline versioned risk rules & default policies
        ├── api/
        │   └── openapi.yaml              # OpenAPI 3.1 specification
        └── internal/
            ├── middleware/
            │   ├── service_auth.go       # Gateway-to-Risk auth + tenant authorization binding
            │   ├── tenant.go             # Strict X-Tenant-ID UUID validation
            │   ├── resilience.go         # Request deadlines & concurrency semaphore
            │   ├── idempotency.go        # Fast Redis idempotency check (backed by PG)
            │   ├── metrics.go            # Prometheus HTTP metrics middleware
            │   └── logging.go            # Structured slog request logging (scrubbed)
            ├── handler/
            │   ├── router.go             # Chi router setup (/healthz, /readyz, /metrics, /v1/*)
            │   ├── device_handler.go     # Register & profile endpoints
            │   ├── telemetry_handler.go  # Telemetry ingestion endpoint
            │   ├── risk_handler.go       # Evaluate & history endpoints
            │   ├── rule_handler.go       # Admin rule CRUD & versioning endpoints
            │   ├── policy_handler.go     # Admin policy CRUD & versioning endpoints
            │   └── response.go           # Unified JSON error, degraded-mode & payload helpers
            ├── service/
            │   ├── device_service.go     # Device identity, fingerprint matching, profile updates
            │   ├── telemetry_service.go  # Normalization, server-side signal enrichment, storage
            │   ├── risk_service.go       # End-to-end assessment + durable idempotency + decision
            │   ├── rule_service.go       # Allowlist/depth validation, immutable versioning, cache invalidation
            │   └── policy_service.go     # Method+route policy versioning & cache invalidation
            ├── engine/
            │   ├── validator.go          # Rule AST field allowlist, operator, type & depth validator
            │   ├── evaluator.go          # Deterministic rule evaluator (no eval/dynamic code)
            │   ├── scorer.go             # Weighted score aggregation (0-100) & standardized tiers
            │   ├── decider.go            # Policy matching (tenant + http_method + route_pattern)
            │   └── types.go              # EvaluationContext, TriggeredRule, Assessment, Decision
            ├── repository/
            │   ├── postgres/
            │   │   ├── queries/          # .sql files for sqlc (all scoped by tenant_id)
            │   │   └── sqlcgen/          # Generated type-safe pgx queries
            │   └── cache/
            │       └── redis_store.go    # Circuit-breaker-wrapped cache + singleflight
            └── model/
                └── domain.go             # Domain structs & enums (RiskTier, Decision, RuleOp)
```

---

## 3. Database Schema & Entity Relationships

All tables include `tenant_id` (matching the multi-tenant boundary established in `services/auth/migration/001_auth_schema.sql`), enforce tenant-scoped `WHERE tenant_id = $1` clauses in every `sqlc` query, and are protected by PostgreSQL **Row-Level Security (RLS)** as defense-in-depth.

```mermaid
erDiagram
    TENANTS ||--o{ DEVICES : owns
    TENANTS ||--o{ RISK_RULE_VERSIONS : owns
    TENANTS ||--o{ RISK_POLICY_VERSIONS : owns
    RISK_RULE_VERSIONS ||--o| RISK_RULE_PUBLICATIONS : published_as
    RISK_POLICY_VERSIONS ||--o| RISK_POLICY_PUBLICATIONS : published_as
    DEVICES ||--o{ TELEMETRY_EVENTS : emits
    DEVICES ||--o{ RISK_ASSESSMENTS : receives
    TELEMETRY_EVENTS ||--o| RISK_ASSESSMENTS : triggers
    RISK_ASSESSMENTS ||--o{ ASSESSMENT_TRIGGERED_RULES : records
    RISK_RULE_VERSIONS ||--o{ ASSESSMENT_TRIGGERED_RULES : references
    RISK_ASSESSMENTS ||--|| RISK_DECISIONS : produces
    RISK_POLICY_VERSIONS ||--o{ RISK_DECISIONS : governs

    DEVICES {
        uuid device_id PK
        uuid tenant_id FK
        varchar client_fingerprint_hash
        varchar os_family
        varchar device_model
        varchar status
        int latest_risk_score
        varchar latest_risk_tier
        timestamptz first_seen_at
        timestamptz last_seen_at
    }
    TELEMETRY_EVENTS {
        uuid event_id PK
        uuid tenant_id
        uuid device_id FK
        varchar idempotency_key
        inet client_ip
        jsonb normalized_signals
        timestamptz received_at
    }
    RISK_RULE_VERSIONS {
        uuid rule_version_id PK
        uuid tenant_id
        varchar code
        int version
        int priority
        int weight
        jsonb condition_json
        timestamptz created_at
    }
    RISK_RULE_PUBLICATIONS {
        uuid tenant_id PK
        varchar code PK
        uuid active_rule_version_id FK
        boolean is_enabled
        timestamptz updated_at
    }
    RISK_POLICY_VERSIONS {
        uuid policy_version_id PK
        uuid tenant_id
        varchar http_method
        varchar route_pattern
        int version
        int priority
        int challenge_threshold
        int block_threshold
        timestamptz created_at
    }
    RISK_POLICY_PUBLICATIONS {
        uuid tenant_id PK
        varchar http_method PK
        varchar route_pattern PK
        uuid active_policy_version_id FK
        boolean is_enabled
        timestamptz updated_at
    }
    RISK_ASSESSMENTS {
        uuid assessment_id PK
        uuid tenant_id
        uuid device_id FK
        uuid event_id FK
        varchar idempotency_key
        char request_hash
        int score
        varchar risk_tier
        varchar rule_set_hash
        timestamptz created_at
    }
    RISK_DECISIONS {
        uuid decision_id PK
        uuid tenant_id
        uuid assessment_id FK
        uuid policy_version_id FK
        varchar http_method
        varchar route_pattern
        varchar decision
        varchar reason
        timestamptz created_at
    }
```

### Key PostgreSQL DDL Highlights
- **`devices`**:
  - `PRIMARY KEY (device_id)`
  - `UNIQUE (tenant_id, client_fingerprint_hash)` for deterministic returning-device lookup.
  - Columns: `device_id UUID`, `tenant_id UUID`, `user_id UUID NULL`, `client_fingerprint_hash CHAR(64)`, `os_family VARCHAR(64)`, `os_version VARCHAR(64)`, `browser_family VARCHAR(64)`, `device_model VARCHAR(128)`, `status VARCHAR(20)` (`ACTIVE`, `SUSPENDED`, `BLOCKED`), `latest_risk_score SMALLINT`, `latest_risk_tier VARCHAR(16)`, `assessment_count INT`, `first_seen_at TIMESTAMPTZ`, `last_seen_at TIMESTAMPTZ`.
- **`telemetry_events`**:
  - `UNIQUE (tenant_id, idempotency_key)` (partial index `WHERE idempotency_key IS NOT NULL`) for durable telemetry deduplication.
  - `client_ip INET` (populated exclusively from trusted Gateway forwarding headers, never from SDK body), `ip_country CHAR(2)`, `asn INT`, `is_emulator BOOLEAN`, `is_rooted BOOLEAN`, `app_version VARCHAR(32)`, `raw_metadata JSONB`, `received_at TIMESTAMPTZ`.
- **`risk_rule_versions` & `risk_rule_publications`** (Genuinely Immutable Versioning):
  - `risk_rule_versions` is **append-only and immutable** (`UNIQUE (tenant_id, code, version)`). Existing rows are never updated or deleted, guaranteeing historical assessments can always reconstruct exact rule logic and weights.
  - `risk_rule_publications` (`PRIMARY KEY (tenant_id, code)`) holds the mutable publication state: `active_rule_version_id UUID REFERENCES risk_rule_versions(rule_version_id)`, `is_enabled BOOLEAN`, `updated_at TIMESTAMPTZ`. Enabling, disabling, or promoting a new version (`v+1`) updates only the publication pointer.
- **`risk_policy_versions` & `risk_policy_publications`** (Immutable Versioning + Threshold Model):
  - `risk_policy_versions` is **append-only and immutable** (`UNIQUE (tenant_id, http_method, route_pattern, version)`), storing `policy_version_id UUID`, `tenant_id UUID`, `http_method VARCHAR(10)` (`POST`, `GET`, `*`), `route_pattern VARCHAR(255)` (`/v1/auth/login`, `/v1/payments/*`, `*`), `version INT`, `priority SMALLINT`, `challenge_threshold SMALLINT CHECK (challenge_threshold BETWEEN 0 AND 100)`, `block_threshold SMALLINT CHECK (block_threshold BETWEEN challenge_threshold AND 100)`, and `created_at TIMESTAMPTZ`.
  - `risk_policy_publications` (`PRIMARY KEY (tenant_id, http_method, route_pattern)`) holds `active_policy_version_id UUID REFERENCES risk_policy_versions(policy_version_id)`, `is_enabled BOOLEAN`, and `updated_at TIMESTAMPTZ`.
- **`risk_assessments` & `assessment_triggered_rules`**:
  - `UNIQUE (tenant_id, idempotency_key)` (partial index `WHERE idempotency_key IS NOT NULL`) with `request_hash CHAR(64) NOT NULL` so PostgreSQL durably rejects duplicate assessments on retries and detects payload mismatches (`409 Conflict`).
  - Stores `score SMALLINT CHECK (score BETWEEN 0 AND 100)`, `risk_tier VARCHAR(16)` (`LOW`, `MEDIUM`, `HIGH`), `explanation TEXT`.
  - `assessment_triggered_rules` stores `(assessment_id, rule_version_id, rule_code, rule_version, weight_applied, matched_detail JSONB)` so every historical score retains the exact immutable rule version used.
- **`risk_decisions`** (Separated from Score):
  - `UNIQUE (assessment_id)` — 1:1 with `risk_assessments`, storing `policy_version_id`, `http_method`, `route_pattern`, `decision` (`ALLOW`, `CHALLENGE`, `BLOCK`), `reason`, and `created_at`.
- **Row-Level Security (Defense-in-Depth)**:
  - `ALTER TABLE <table_name> ENABLE ROW LEVEL SECURITY;`
  - Policy: `CREATE POLICY tenant_isolation ON <table_name> USING (tenant_id = current_setting('app.current_tenant_id', true)::uuid);`
  - Repository transactions set `SET LOCAL app.current_tenant_id = '<uuid>'` alongside explicit `WHERE tenant_id = $1` clauses.
- **Indexes**:
  - `idx_devices_tenant_last_seen ON devices(tenant_id, last_seen_at DESC)`
  - `idx_telemetry_device_time ON telemetry_events(tenant_id, device_id, received_at DESC)`
  - `idx_assessments_device_time ON risk_assessments(tenant_id, device_id, created_at DESC)`
  - `idx_rule_pub_enabled ON risk_rule_publications(tenant_id, is_enabled) WHERE is_enabled = true`
  - `idx_policy_pub_enabled ON risk_policy_publications(tenant_id, is_enabled) WHERE is_enabled = true`

---

## 4. API Endpoints (REST over Chi)

The SDK **never** communicates directly with the Risk Engine (`SDK -> API Gateway -> Risk Engine`). Every `/v1/*` endpoint is internal-only and requires `X-Tenant-ID: <uuid>` bound to verified Gateway/Admin service authentication (`X-Service-Auth`).

| Method | Path | Caller | Purpose |
| :--- | :--- | :--- | :--- |
| `GET` | `/healthz` | Docker / LB | Process liveness |
| `GET` | `/readyz` | Docker / LB | PostgreSQL + Redis readiness |
| `GET` | `/metrics` | Prometheus | Runtime & domain metrics |
| `POST` | `/v1/devices/register` | API Gateway | Register or resolve a device ID |
| `GET` | `/v1/devices/{deviceId}` | API Gateway / Admin (via Gateway) | Retrieve device profile & latest risk |
| `POST` | `/v1/telemetry` | API Gateway | Ingest telemetry idempotently (`Idempotency-Key`) |
| `POST` | `/v1/risk/evaluate` | API Gateway | Ingest/correlate telemetry + compute score + return decision |
| `GET` | `/v1/devices/{deviceId}/assessments` | Admin (via Gateway) | Paginated risk assessment & decision history |
| `POST` | `/v1/rules` | Admin (via Gateway) | Create a risk rule (`v1`) + publication pointer |
| `PUT` | `/v1/rules/{code}` | Admin (via Gateway) | Publish new immutable version (`v+1`) of a rule |
| `PATCH` | `/v1/rules/{code}/status` | Admin (via Gateway) | Enable/disable rule publication pointer |
| `GET` | `/v1/rules` | Admin (via Gateway) | List published rules for tenant |
| `PUT` | `/v1/policies` | Admin (via Gateway) | Publish new immutable version of tenant/method/route policy |
| `GET` | `/v1/policies` | Admin (via Gateway) | List published policies for tenant |

### Request & Response Examples

#### `POST /v1/risk/evaluate` (Primary Gateway Endpoint)
Note that `client_ip` is **not** accepted in the JSON body; it is read exclusively from trusted Gateway forwarding headers (`X-Forwarded-For` / `X-Real-IP`) after Gateway authentication succeeds. Risk score (`assessment`) and enforcement (`decision`) are cleanly separated in the response contract.

**Headers:**
```http
X-Tenant-ID: a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11
X-Service-Auth: Bearer <gateway_signed_service_jwt>
X-Forwarded-For: 203.0.113.42
Idempotency-Key: req-9f8e7d6c-5b4a-3210
```

**Request Body:**
```json
{
  "device_id": "d290f1ee-6c54-4b01-90e6-d701748f0851",
  "user_id": "7f3c1a90-2b4d-4e11-9c12-112233445566",
  "route": "/v1/auth/login",
  "http_method": "POST",
  "telemetry": {
    "fingerprint_seed": "fp_v2_98ab12cd...",
    "os_family": "Android",
    "os_version": "14",
    "browser_family": "Chrome Mobile",
    "device_model": "Pixel 8",
    "app_version": "2.4.1",
    "is_emulator": true,
    "is_rooted": false,
    "network_type": "cellular"
  }
}
```

**Response (`200 OK`):**
```json
{
  "assessment": {
    "assessment_id": "9a8b7c6d-1111-2222-3333-444455556666",
    "device_id": "d290f1ee-6c54-4b01-90e6-d701748f0851",
    "score": 65,
    "risk_tier": "MEDIUM",
    "triggered_rules": [
      {
        "code": "EMULATOR_DETECTED",
        "version": 2,
        "weight": 45,
        "reason": "Device telemetry indicates an emulated runtime environment"
      },
      {
        "code": "NEW_DEVICE_SENSITIVE_ROUTE",
        "version": 1,
        "weight": 20,
        "reason": "Device first seen less than 15 minutes ago on POST /v1/auth/login"
      }
    ],
    "evaluated_at": "2026-12-01T03:20:52Z"
  },
  "decision": {
    "decision_id": "dec00001-1111-2222-3333-444455556666",
    "action": "CHALLENGE",
    "policy_id": "p0000001-0000-0000-0000-000000000001",
    "policy_version": 3,
    "reason": "Score 65 (MEDIUM) matched POST /v1/auth/login challenge threshold (>= 40)"
  },
  "degraded_mode": false
}
```

#### `POST /v1/rules` (Admin Rule Creation)
**Request:**
```json
{
  "code": "HIGH_VELOCITY_IP_CHANGE",
  "name": "Rapid IP Country Hop",
  "priority": 10,
  "weight": 35,
  "condition": {
    "field": "ip_country_changed_within_minutes",
    "operator": "lte",
    "value": 30
  }
}
```

---

## 5. Device Identification & Telemetry Workflows

```mermaid
sequenceDiagram
    participant SDK as Client SDK
    participant GW as API Gateway
    participant RE as Risk Engine
    participant Redis as Redis Cache
    participant PG as PostgreSQL

    SDK->>GW: Request + Telemetry + Optional Device-ID
    GW->>RE: POST /v1/risk/evaluate (X-Service-Auth, X-Tenant-ID, X-Forwarded-For, Idempotency-Key)
    RE->>RE: Verify Gateway JWT & Bind Tenant Authorization
    RE->>Redis: Fast Idempotency Check (tenant + key)
    alt Redis Hit (Duplicate)
        Redis-->>RE: Cached Assessment + Decision
        RE-->>GW: 200 OK (X-Idempotent-Replay: true)
    else Redis Miss or Redis Unavailable
        RE->>PG: Check Durable Idempotency (risk_assessments WHERE tenant_id + idempotency_key)
        alt PG Hit (Duplicate after Redis expiry/outage)
            PG-->>RE: Stored Assessment + Decision
            RE-->>GW: 200 OK (X-Idempotent-Replay: true)
        else New Evaluation
            RE->>RE: Extract trusted client_ip from X-Forwarded-For
            RE->>RE: Compute HMAC-SHA256(pepper, tenant_id + fingerprint_seed)
            RE->>PG: Lookup or Upsert Device (tenant_id + fingerprint_hash)
            RE->>Redis: Fetch active rules & policies (PG fallback on miss/outage)
            RE->>RE: Evaluate Rules -> Score (0-100) -> Policy Decision
            RE->>PG: Tx: Insert telemetry, assessment (ON CONFLICT DO NOTHING), rules, decision
            alt Concurrent Duplicate Race (0 rows inserted)
                RE->>PG: Fetch winning transaction's Assessment + Decision
            end
            RE->>Redis: Best-effort cache latest device risk + idempotency response
            RE-->>GW: 200 OK (Assessment, Decision, degraded_mode)
        end
    end
```

### Key Integrity Guarantees
- **Fingerprint as Probabilistic Identifier (Not Authentication)**: The SDK sends raw technical attributes (`os_family`, `device_model`, `fingerprint_seed`). The Risk Engine computes `client_fingerprint_hash = HMAC-SHA256(server_pepper, tenant_id + ":" + normalized_seed)` to protect the stored identifier at rest. Because a client can manipulate `fingerprint_seed` or replay a `device_id`, the fingerprint is treated strictly as a **probabilistic identifier**, never as authentication.
- **Supplied `device_id` Verification**: Whenever a request supplies `device_id`, the Risk Engine verifies that the `device_id` belongs to the authenticated `tenant_id` **and** matches the expected device identity (`client_fingerprint_hash`). A mismatch does not blindly trust the supplied `device_id`—it rejects or flags a `DEVICE_IDENTITY_MISMATCH` risk signal.
- **Future Attestation**: Hardware/platform device attestation (e.g., Apple App Attest, Google Play Integrity) is planned as a future enhancement to cryptographically verify device integrity.
- **No Client-Supplied Scores or IPs**: Any `score`, `risk_tier`, `decision`, or `client_ip` field in a client JSON payload is rejected/ignored.
- **Signals as Risk Indicators**: Attributes such as `is_emulator` and `is_rooted` are treated strictly as weighted risk indicators (contributing points to the overall score), never as definitive proof of fraud.
- **Payload-Verified Two-Tier Idempotency**: Both Redis (`risk:idem:{tenant_id}:{idempotency_key}`) and PostgreSQL (`risk_assessments.request_hash` + `UNIQUE (tenant_id, idempotency_key)`) store a canonical SHA-256 `request_hash` of the original request payload. If the same `Idempotency-Key` arrives with a different payload, the engine returns `409 Conflict` rather than silently returning an unrelated assessment. Concurrent identical retries return the exact same durable `Assessment` + `Decision`.

---

## 6. Rule Evaluation & Risk-Scoring Algorithms

### Rule-Engine Security & Validation (`engine/validator.go`)
Rules are stored as structured JSON predicates evaluated without `eval()` or dynamic code execution. Before any rule is persisted (`POST /v1/rules`, `PUT /v1/rules/{code}`), the validator enforces:
1. **Strict Field Allowlisting**: Only fields registered in the typed Go `AllowedFields` map are permitted:
   - Telemetry booleans (`bool`): `is_emulator`, `is_rooted`
   - Telemetry strings (`string`): `os_family`, `app_version`, `network_type`
   - Server-derived numerics (`int`): `device_age_minutes`, `telemetry_count_1h`, `distinct_users_on_device_24h`, `previous_risk_score`, `ip_country_changed_within_minutes`
   - Server-derived booleans (`bool`): `ip_changed`
2. **Supported Operator Validation**: `eq`, `neq`, `gt`, `gte`, `lt`, `lte`, `in`, `not_in`, `exists`, `and`, `or`.
3. **Type Validation**: Operators and literal values must match the target field's declared type (e.g., `gt`/`lte` only on `int` fields; `eq`/`neq` with `bool` on boolean fields; `in`/`not_in` only with non-empty arrays of matching scalar type).
4. **Maximum Condition Depth**: Recursive AST depth is capped at **4 levels** (`MaxConditionDepth = 4`) to prevent CPU-exhaustion / deeply nested condition bombs.
5. **Maximum Rule Count per Evaluation**: Tenants are capped at **50 active rules** (`MaxActiveRulesPerTenant = 50`) to bound p99 evaluation latency.
6. **Rule Version Validation**: Rule updates must increment `version` monotonically (`v+1`) and never mutate historical rule versions in place.

### Deterministic Scoring Algorithm
1. Load active rules for `tenant_id`, sorted deterministically by `(priority ASC, code ASC)`.
2. Build `EvaluationContext` from normalized incoming telemetry + server-derived historical signals.
3. Evaluate each rule independently:
   - If condition evaluates to `true`, append `TriggeredRule{Code, Version, Weight, Reason}` and add `rule.Weight` to `rawScore`.
   - Missing optional signals evaluate safely to `false` (fail-safe, non-panicking).
4. Clamp score to `[0, 100]`:
   $$\text{finalScore} = \min\left(100, \max\left(0, \sum_{r \in \text{Triggered}} r.\text{weight}\right)\right)$$
5. Standardized Risk Tier Classification:
   - `0–39` $\rightarrow$ `LOW`
   - `40–69` $\rightarrow$ `MEDIUM`
   - `70–100` $\rightarrow$ `HIGH`
6. Return deterministic `Assessment` containing `score`, `risk_tier`, and `triggered_rules` (with exact rule `version`s).

---

## 7. Risk Decision Workflow

The **Decision Engine** operates separately from the Risk Scorer and translates `(assessment.score, assessment.risk_tier, device.status, http_method, route)` into an enforcement action (`ALLOW`, `CHALLENGE`, or `BLOCK`):

1. **Device Status Override**: If `device.status == 'BLOCKED'`, immediately return `BLOCK` (reason: `DEVICE_EXPLICITLY_BLOCKED`), regardless of rule score.
2. **Policy Lookup Precedence** (matching `tenant_id`, `http_method`, and `route_pattern`):
   - Exact match: `(http_method, exact_route)` (e.g., `POST /v1/auth/login`)
   - Method + wildcard prefix match: `(http_method, /v1/payments/*)`
   - Any-method route match: `(*, exact_route)` or `(*, /v1/payments/*)`
   - Tenant default policy: `(*, *)`
   - System safe baseline: `LOW (0–39) -> ALLOW`, `MEDIUM (40–69) -> CHALLENGE`, `HIGH (70–100) -> BLOCK`
3. **Threshold Evaluation**:
   - If `score >= policy.block_threshold` $\rightarrow$ `BLOCK`
   - Else if `score >= policy.challenge_threshold` $\rightarrow$ `CHALLENGE`
   - Else $\rightarrow$ `ALLOW`
4. **Audit Persistence**: Persist `risk_decisions` linked to `assessment_id`, `policy_id`, and `policy_version`.

---

## 8. Redis Caching & Failure Degradation Strategy

| Key Pattern | Value | TTL | Purpose & Invalidation |
| :--- | :--- | :--- | :--- |
| `risk:rules:{tenant_id}` | JSON array of active `RiskRule`s | `5m` | Accelerates rule reads; invalidated synchronously on `POST/PUT/PATCH /v1/rules`. |
| `risk:policies:{tenant_id}` | JSON array of active `RiskPolicy`s | `5m` | Accelerates policy lookup; invalidated synchronously on `PUT /v1/policies`. |
| `risk:device:latest:{tenant_id}:{device_id}` | Latest `Assessment` + `Decision` summary | `2m` | Fast read for profile queries; updated write-through on new assessment. |
| `risk:idem:{tenant_id}:{idempotency_key}` | Serialized evaluation response | `10m` | Fast-path duplicate check; backed durably by PostgreSQL unique constraint. |
| `risk:vel:{tenant_id}:{device_id}:1h` | Redis `INCR` counter | `1h` | O(1) velocity tracking (`telemetry_count_1h`). |

- **Cache Stampede Protection**: `golang.org/x/sync/singleflight` on rule and policy cache misses.

### Exact Behavior During Redis Failure (Circuit Breaker Open)
| Operation | Behavior When Redis Is Unavailable | Degraded Mode? |
| :--- | :--- | :--- |
| Rule & Policy Reads | Fall back directly to PostgreSQL (`publications` joined with `versions` where `is_enabled = true`) | Yes (`degraded_mode: true`) |
| Idempotency Check | Fall back to PostgreSQL `UNIQUE (tenant_id, idempotency_key)` | Yes (`degraded_mode: true`) |
| Velocity Signal (`telemetry_count_1h`) | Fall back to bounded Postgres `COUNT(*)` (`LIMIT 100` over last 1h) or skip with default `0` if DB latency budget is tight | Yes (`degraded_mode: true`) |
| `/readyz` Readiness Probe | Returns `200 OK` if Postgres is up (with `redis: "degraded"`) or `503` if configured strict, while `/healthz` stays `200` | Configurable |
| PostgreSQL Unavailable | **All `/v1/*` evaluation/write operations fail fast with `503 Service Unavailable`** | Fail-fast |

---

## 9. API Gateway Integration

1. **Synchronous Pre-Auth / High-Risk Route Check**:
   - On sensitive routes (`POST /v1/auth/login`, `POST /v1/auth/register`, `POST /v1/auth/reset-password`, token refresh), the API Gateway authenticates the tenant context, attaches `X-Service-Auth`, `X-Tenant-ID`, `X-Forwarded-For`, and a request `Idempotency-Key`, and calls `POST http://risk-service:8082/v1/risk/evaluate` with a **200ms deadline**.
2. **Gateway Enforcement**:
   - `ALLOW`: Forward request upstream to `auth-service` (injecting `X-Device-ID` and `X-Risk-Tier`).
   - `CHALLENGE`: Trigger step-up verification (e.g., OTP verification flow in `auth-service`) or return `403` with `challenge_required`.
   - `BLOCK`: Reject immediately with `403 Forbidden` and emit an audit log.
3. **Resilience (Fail-Open vs. Fail-Closed)**:
   - Configured per `(http_method, route)` in the Gateway: **Fail-Closed** on password-reset and admin routes; **Fail-Open with alert metric** on standard routes if the Risk Engine circuit breaker trips.

---

## 10. Security, Tenant Isolation & Privacy

- **Trusted Service-to-Service Auth & Tenant Binding**:
  - `X-Tenant-ID` is never trusted solely from an unauthenticated header.
  - `services/gateway` signs internal requests with a short-lived service JWT (or HMAC token) containing `authorized_tenants` (or `*` for the trusted Gateway service principal). Middleware verifies the signature via `platform/jwt` and confirms the requested `X-Tenant-ID` UUID is authorized for the caller.
- **Multi-Layer Database Isolation**:
  - Every `sqlc` query filters by `tenant_id = $1`.
  - PostgreSQL **Row-Level Security (RLS)** enforces `tenant_id` isolation at the storage engine level.
  - Cross-tenant `device_id` lookups return `404 Not Found` (preventing cross-tenant enumeration).
- **Privacy by Design (Data Minimization)**:
  - **No PII or biometrics**: Never collect raw MAC addresses, IMEI, contacts, GPS coordinates, or biometric data.
  - **Fingerprint & IP Protection**: `fingerprint_seed` is HMAC-hashed with a server-side pepper before storage; `client_ip` is stored as `INET` for security auditing and pruned on a configurable retention schedule (e.g., 90 days).
  - **Log Scrubbing**: Structured `slog` logs omit raw tokens, seeds, and full forwarding headers.

---

## 11. Error Handling, Resilience & Failure Scenarios

### Resilience Controls
- **Circuit Breaker**: Wraps Redis calls (trips after consecutive failures, half-open probe every 15s) so a slow Redis never stalls request goroutines.
- **Request Deadlines**: Strict `context.WithTimeout` (e.g., `250ms` for `/v1/risk/evaluate`, `50ms` per Redis call, `100ms` per Postgres query).
- **Bounded Retries**: Up to 1–2 bounded retries with jitter only on transient network/connection resets for idempotent reads or requests carrying a verified `Idempotency-Key` (never creating duplicate assessments).
- **Concurrency Limits**: Middleware semaphore caps maximum concurrent in-flight `/v1/risk/evaluate` requests to protect the PostgreSQL connection pool.
- **Graceful Shutdown**: On `SIGTERM`/`SIGINT`, stop accepting new HTTP requests, drain active evaluations within a 10s shutdown window, flush Prometheus/logs, and close `pgxpool` and Redis clients cleanly.

### Failure Matrix
| Failure Scenario | Handling Strategy | HTTP Status / Behavior |
| :--- | :--- | :--- |
| Invalid JSON / missing `X-Tenant-ID` / invalid UUID | Reject in Chi middleware/handler via `platform/errors` | `400 Bad Request` |
| Missing/invalid `X-Service-Auth` or unauthorized tenant | Reject before reaching service layer | `401 Unauthorized` / `403 Forbidden` |
| Duplicate `Idempotency-Key` with matching `request_hash` | Return durable original `Assessment` + `Decision` (`X-Idempotent-Replay: true`) | `200 OK` |
| Duplicate `Idempotency-Key` with mismatched `request_hash` | Reject conflicting payload reuse (`IDEMPOTENCY_KEY_REUSE_MISMATCH`) | `409 Conflict` |
| Concurrency limit saturated | Fast-reject excess load with `Retry-After` header | `429 Too Many Requests` / `503` |
| Redis unavailable (circuit open) | Fall back to PostgreSQL; set `"degraded_mode": true` & `X-Risk-Degraded: true` | `200 OK` (degraded) |
| PostgreSQL unavailable / deadline exceeded | Fail fast via context deadline; `/readyz` returns `503` | `503 Service Unavailable` |
| Invalid rule condition (disallowed field, bad type, depth > 4) | Reject in `engine/validator.go` before DB write | `422 Unprocessable Entity` |

---

## 12. Testing Strategy, Observability, Scalability & Deployment

### Testing Strategy
- **Pure Engine Unit Tests (`internal/engine`)**: Implemented and tested first with table-driven tests covering field allowlisting, operator/type checks, max depth (`4`), score clamping (`0–100`), standardized tier boundaries (`39/40`, `69/70`), deterministic sorting, and `(http_method, route_pattern)` policy precedence.
- **Integration Tests (`repository/postgres`, `service`)**: Ephemeral PostgreSQL + Redis containers verifying `sqlc` queries, RLS tenant isolation, PostgreSQL unique idempotency under concurrent goroutines, and immutable rule/policy versioning.
- **HTTP Contract & Resilience Tests (`handler`, `middleware`)**: `httptest` suite validating auth/tenant binding, degraded-mode Redis outage handling, concurrency limits, and OpenAPI schema conformance.

### Observability
- **Prometheus Metrics (`/metrics`)**:
  - `risk_http_requests_total{method, route, status}`
  - `risk_evaluation_duration_seconds` (histogram targeting `< 15ms` p99 on cache hit)
  - `risk_decisions_total{action, risk_tier}` (kept free of `tenant_id` to prevent unbounded metric cardinality; per-tenant breakdowns belong in structured logs and PostgreSQL audit tables)
  - `risk_rules_triggered_total{rule_code}`
  - `risk_cache_hits_total` / `risk_cache_misses_total` / `risk_degraded_evaluations_total` / `risk_degraded_evaluations_total`
- **Structured Logging**: JSON `log/slog` with `trace_id`, `tenant_id`, `device_id`, `assessment_id`, `decision`, `degraded_mode`, and `duration_ms`.

### Scalability & Deployment
- **Horizontal Scaling**: `services/risk` is stateless; multiple replicas scale horizontally behind an internal load balancer sharing PostgreSQL and Redis.
- **Database Scaling**: Monthly range partitioning on `telemetry_events` and `risk_assessments` by timestamp once volume scales, paired with a retention cleanup job.
- **Docker & Compose Integration**:
  - Add `risk-service` to `docker-compose.yml` and `docker-compose.prod.yml` on `internal-net` (port `8082` internal-only in production, no public host port mapping).
  - Multi-stage `services/risk/Dockerfile` matching `services/auth/Dockerfile` (Go builder $\rightarrow$ `alpine` non-root user + `HEALTHCHECK` hitting `/healthz`).

---

## 13. Phased Implementation Plan (Architecture-First Order)

Implementing the pure risk engine early allows us to test scoring, rule validation, and decision-making independently before introducing HTTP, Redis, and database complexity:

| Phase | Scope | Key Deliverables |
| :--- | :--- | :--- |
| **1** | Go service foundation and infrastructure | Add `./services/risk` to `go.work`, `go.mod`, config loading (`platform/config`), Chi server skeleton, `/healthz`, `/readyz`, graceful shutdown. |
| **2** | PostgreSQL schema and migrations | `001_risk_schema.sql` (tables, unique idempotency constraints, RLS policies, indexes), `002_rule_seed.sql`, `sqlc.yaml`, generated `sqlcgen`. |
| **3** | Pure risk evaluation and scoring engine | `internal/engine` (`validator.go`, `evaluator.go`, `scorer.go`) with full table-driven unit tests (no DB/Redis/HTTP dependencies). |
| **4** | Device registration and identification | Server-side HMAC fingerprint hashing, `device_service.go`, `POST /v1/devices/register`, `GET /v1/devices/{deviceId}`. |
| **5** | Telemetry ingestion and device profiling | Trusted `X-Forwarded-For` IP extraction, telemetry normalization, derived behavioral signals, `POST /v1/telemetry`. |
| **6** | Configurable rule management | Admin rule CRUD + immutable versioning (`v+1`), field/operator/depth validation, `POST/PUT/PATCH/GET /v1/rules`. |
| **7** | Risk decision engine | `internal/engine/decider.go` (`http_method` + `route_pattern` matching), immutable policy versioning (`PUT/GET /v1/policies`), `risk_decisions` persistence. |
| **8** | Redis caching and durable idempotency | Circuit-breaker Redis adapter, `singleflight` rule/policy caching, 2-tier Redis + PostgreSQL idempotency, velocity counters, degraded-mode handling. |
| **9** | API Gateway integration | Wire `services/gateway` to `POST /v1/risk/evaluate` with service auth, 200ms deadline, `ALLOW`/`CHALLENGE`/`BLOCK` enforcement, fail-open/fail-closed rules. |
| **10** | Testing, monitoring and deployment | End-to-end integration tests, Prometheus `/metrics`, OpenAPI spec, `services/risk/Dockerfile`, `docker-compose.yml` & `docker-compose.prod.yml` wiring. |
