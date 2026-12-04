-- +goose Up
-- +goose StatementBegin
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- Ensure tenants table exists when running standalone or in isolated test DBs
CREATE TABLE IF NOT EXISTS tenants (
    tenant_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(100) NOT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'ACTIVE',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS slug VARCHAR(63);
UPDATE tenants
SET slug = 'tenant-' || replace(tenant_id::text, '-', '')
WHERE slug IS NULL OR btrim(slug) = '';

INSERT INTO tenants (tenant_id, name, slug, status)
VALUES ('a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11', 'Default Tenant', 'default-tenant', 'ACTIVE')
ON CONFLICT (tenant_id) DO NOTHING;

-- 1. Upstreams (logical backend services per tenant)
CREATE TABLE IF NOT EXISTS upstreams (
    upstream_id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id             UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    name                  VARCHAR(100) NOT NULL,
    lb_strategy           VARCHAR(32) NOT NULL DEFAULT 'round_robin'
                              CHECK (lb_strategy IN ('round_robin', 'weighted_round_robin', 'least_conn')),
    timeout_ms            INT NOT NULL DEFAULT 5000 CHECK (timeout_ms BETWEEN 50 AND 60000),
    max_retries           SMALLINT NOT NULL DEFAULT 0 CHECK (max_retries BETWEEN 0 AND 2),
    cb_failure_threshold  SMALLINT NOT NULL DEFAULT 5 CHECK (cb_failure_threshold >= 1),
    cb_cooldown_ms        INT NOT NULL DEFAULT 30000 CHECK (cb_cooldown_ms >= 1000),
    cb_half_open_max_calls SMALLINT NOT NULL DEFAULT 2 CHECK (cb_half_open_max_calls >= 1),
    health_check_path     VARCHAR(255) NOT NULL DEFAULT '',
    is_internal_trusted   BOOLEAN NOT NULL DEFAULT FALSE,
    is_active             BOOLEAN NOT NULL DEFAULT TRUE,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_upstreams_tenant_name UNIQUE (tenant_id, name),
    CONSTRAINT uq_upstreams_tenant_id UNIQUE (tenant_id, upstream_id)
);

-- 2. Upstream Targets (1:N load-balanced endpoints per upstream)
CREATE TABLE IF NOT EXISTS upstream_targets (
    target_id    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    upstream_id  UUID NOT NULL,
    target_url   VARCHAR(512) NOT NULL,
    weight       SMALLINT NOT NULL DEFAULT 100 CHECK (weight BETWEEN 1 AND 1000),
    is_active    BOOLEAN NOT NULL DEFAULT TRUE,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_targets_upstream_tenant
        FOREIGN KEY (tenant_id, upstream_id) REFERENCES upstreams(tenant_id, upstream_id) ON DELETE CASCADE,
    CONSTRAINT uq_targets_upstream_url UNIQUE (upstream_id, target_url)
);

CREATE INDEX IF NOT EXISTS idx_targets_upstream_active
    ON upstream_targets (tenant_id, upstream_id, is_active)
    WHERE is_active = TRUE;

-- 3. Routes (core dynamic routing + auth + RiskGuard activation)
CREATE TABLE IF NOT EXISTS routes (
    route_id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    upstream_id         UUID NOT NULL,
    name                VARCHAR(100) NOT NULL,
    host                VARCHAR(255) NOT NULL DEFAULT '*',
    http_method         VARCHAR(10) NOT NULL CHECK (http_method IN ('GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', '*')),
    path_pattern        VARCHAR(255) NOT NULL,
    strip_prefix        VARCHAR(100) NOT NULL DEFAULT '',
    rewrite_path        VARCHAR(255) NOT NULL DEFAULT '',
    auth_mode           VARCHAR(16) NOT NULL DEFAULT 'jwt' CHECK (auth_mode IN ('public', 'jwt', 'api_key')),
    risk_enabled        BOOLEAN NOT NULL DEFAULT FALSE,
    risk_fail_mode      VARCHAR(10) NOT NULL DEFAULT 'open' CHECK (risk_fail_mode IN ('open', 'closed')),
    timeout_override_ms INT NULL CHECK (timeout_override_ms IS NULL OR timeout_override_ms BETWEEN 50 AND 60000),
    header_policy_json  JSONB NOT NULL DEFAULT '{}'::jsonb,
    active_version      INT NOT NULL DEFAULT 1 CHECK (active_version >= 1),
    is_active           BOOLEAN NOT NULL DEFAULT TRUE,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_routes_upstream_tenant
        FOREIGN KEY (tenant_id, upstream_id) REFERENCES upstreams(tenant_id, upstream_id) ON DELETE RESTRICT,
    CONSTRAINT uq_routes_tenant_host_method_path UNIQUE (tenant_id, host, http_method, path_pattern),
    CONSTRAINT uq_routes_tenant_id UNIQUE (tenant_id, route_id)
);

CREATE INDEX IF NOT EXISTS idx_routes_tenant_active
    ON routes (tenant_id, is_active)
    WHERE is_active = TRUE;

-- 4. Route Rate Limits (1:1 optional extension per route)
CREATE TABLE IF NOT EXISTS route_rate_limits (
    route_id            UUID PRIMARY KEY,
    tenant_id           UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    enabled             BOOLEAN NOT NULL DEFAULT FALSE,
    requests_per_window INT NOT NULL DEFAULT 100 CHECK (requests_per_window >= 1),
    window_seconds      INT NOT NULL DEFAULT 60 CHECK (window_seconds >= 1),
    key_strategy        VARCHAR(16) NOT NULL DEFAULT 'ip' CHECK (key_strategy IN ('ip', 'user', 'api_key')),
    failure_mode        VARCHAR(10) NOT NULL DEFAULT 'closed' CHECK (failure_mode IN ('open', 'closed')),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_rate_limits_route_tenant
        FOREIGN KEY (tenant_id, route_id) REFERENCES routes(tenant_id, route_id) ON DELETE CASCADE
);

-- 5. Route Versions (append-only immutable configuration snapshots for rollback)
CREATE TABLE IF NOT EXISTS route_versions (
    route_version_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    route_id         UUID NOT NULL,
    version          INT NOT NULL CHECK (version >= 1),
    snapshot_json    JSONB NOT NULL,
    created_by       UUID NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_route_versions_route_tenant
        FOREIGN KEY (tenant_id, route_id) REFERENCES routes(tenant_id, route_id) ON DELETE CASCADE,
    CONSTRAINT uq_route_versions_num UNIQUE (route_id, version)
);

-- 6. Custom Domains (verified hostnames for tenant resolution)
CREATE TABLE IF NOT EXISTS route_domains (
    domain_id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id          UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    hostname           VARCHAR(255) NOT NULL,
    verification_token VARCHAR(128) NOT NULL,
    status             VARCHAR(16) NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'VERIFIED', 'FAILED')),
    verified_at        TIMESTAMPTZ NULL,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_route_domains_hostname UNIQUE (hostname)
);

CREATE INDEX IF NOT EXISTS idx_domains_hostname_verified
    ON route_domains (hostname)
    WHERE status = 'VERIFIED';

-- 7. API Keys (hashed credentials for auth_mode = 'api_key')
CREATE TABLE IF NOT EXISTS api_keys (
    api_key_id  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    name        VARCHAR(100) NOT NULL,
    key_prefix  VARCHAR(16) NOT NULL,
    key_hash    CHAR(64) NOT NULL UNIQUE,
    status      VARCHAR(16) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'REVOKED')),
    expires_at  TIMESTAMPTZ NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_api_keys_tenant_status
    ON api_keys (tenant_id, status)
    WHERE status = 'ACTIVE';

-- 8. Route Audit Logs (immutable compliance history)
CREATE TABLE IF NOT EXISTS route_audit_logs (
    audit_id      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id     UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    actor_user_id UUID NULL,
    entity_type   VARCHAR(32) NOT NULL,
    entity_id     UUID NOT NULL,
    action        VARCHAR(32) NOT NULL,
    diff_json     JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_tenant_time
    ON route_audit_logs (tenant_id, created_at DESC);

-- 9. Monotonic Tenant Config Versions & Transactional Outbox
CREATE TABLE IF NOT EXISTS tenant_config_versions (
    tenant_id      UUID PRIMARY KEY REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    config_version BIGINT NOT NULL DEFAULT 1 CHECK (config_version >= 1),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS config_outbox (
    outbox_id      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id      UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    event_type     VARCHAR(64) NOT NULL,
    config_version BIGINT NOT NULL,
    payload        JSONB NOT NULL DEFAULT '{}'::jsonb,
    published_at   TIMESTAMPTZ NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_outbox_unpublished
    ON config_outbox (created_at ASC)
    WHERE published_at IS NULL;

-- 10. Strict Row-Level Security (USING + WITH CHECK + FORCE ROW LEVEL SECURITY)
ALTER TABLE upstreams ENABLE ROW LEVEL SECURITY;
ALTER TABLE upstreams FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_upstreams ON upstreams;
CREATE POLICY tenant_isolation_upstreams ON upstreams
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE upstream_targets ENABLE ROW LEVEL SECURITY;
ALTER TABLE upstream_targets FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_targets ON upstream_targets;
CREATE POLICY tenant_isolation_targets ON upstream_targets
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE routes ENABLE ROW LEVEL SECURITY;
ALTER TABLE routes FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_routes ON routes;
CREATE POLICY tenant_isolation_routes ON routes
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE route_rate_limits ENABLE ROW LEVEL SECURITY;
ALTER TABLE route_rate_limits FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_rate_limits ON route_rate_limits;
CREATE POLICY tenant_isolation_rate_limits ON route_rate_limits
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE route_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE route_versions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_route_versions ON route_versions;
CREATE POLICY tenant_isolation_route_versions ON route_versions
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE route_domains ENABLE ROW LEVEL SECURITY;
ALTER TABLE route_domains FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_route_domains ON route_domains;
CREATE POLICY tenant_isolation_route_domains ON route_domains
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE api_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE api_keys FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_api_keys ON api_keys;
CREATE POLICY tenant_isolation_api_keys ON api_keys
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE route_audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE route_audit_logs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_audit_logs ON route_audit_logs;
CREATE POLICY tenant_isolation_audit_logs ON route_audit_logs
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE tenant_config_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_config_versions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_config_versions ON tenant_config_versions;
CREATE POLICY tenant_isolation_config_versions ON tenant_config_versions
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE config_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE config_outbox FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_config_outbox ON config_outbox;
CREATE POLICY tenant_isolation_config_outbox ON config_outbox
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS config_outbox;
DROP TABLE IF EXISTS tenant_config_versions;
DROP TABLE IF EXISTS route_audit_logs;
DROP TABLE IF EXISTS api_keys;
DROP TABLE IF EXISTS route_domains;
DROP TABLE IF EXISTS route_versions;
DROP TABLE IF EXISTS route_rate_limits;
DROP TABLE IF EXISTS routes;
DROP TABLE IF EXISTS upstream_targets;
DROP TABLE IF EXISTS upstreams;
-- +goose StatementEnd
