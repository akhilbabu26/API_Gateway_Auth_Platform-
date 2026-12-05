-- +goose Up
-- +goose StatementBegin
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- Ensure tenants table exists when running standalone or in isolated test DBs.
-- Compatible with Auth 003_tenant_management.sql (which sets tenants.slug NOT NULL).
CREATE TABLE IF NOT EXISTS tenants (
    tenant_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(100) NOT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'ACTIVE',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS slug VARCHAR(63);

INSERT INTO tenants (tenant_id, name, slug, status)
SELECT 'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11', 'Default Tenant', 'default-tenant', 'ACTIVE'
WHERE NOT EXISTS (
    SELECT 1 FROM tenants WHERE tenant_id = 'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11'
);

-- 1. Devices
CREATE TABLE IF NOT EXISTS devices (
    device_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    user_id UUID NULL,
    client_fingerprint_hash CHAR(64) NOT NULL,
    os_family VARCHAR(64) NOT NULL DEFAULT '',
    os_version VARCHAR(64) NOT NULL DEFAULT '',
    browser_family VARCHAR(64) NOT NULL DEFAULT '',
    device_model VARCHAR(128) NOT NULL DEFAULT '',
    status VARCHAR(20) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED', 'BLOCKED')),
    latest_risk_score SMALLINT NOT NULL DEFAULT 0 CHECK (latest_risk_score BETWEEN 0 AND 100),
    latest_risk_tier VARCHAR(16) NOT NULL DEFAULT 'LOW' CHECK (latest_risk_tier IN ('LOW', 'MEDIUM', 'HIGH')),
    assessment_count INT NOT NULL DEFAULT 0,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_devices_tenant_fp UNIQUE (tenant_id, client_fingerprint_hash)
);

CREATE INDEX IF NOT EXISTS idx_devices_tenant_last_seen
    ON devices(tenant_id, last_seen_at DESC);

-- 2. Telemetry Events
CREATE TABLE IF NOT EXISTS telemetry_events (
    event_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    device_id UUID NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
    user_id UUID NULL,
    idempotency_key VARCHAR(128) NULL,
    client_ip INET NULL,
    ip_country CHAR(2) NOT NULL DEFAULT '',
    asn INT NULL,
    is_emulator BOOLEAN NOT NULL DEFAULT FALSE,
    is_rooted BOOLEAN NOT NULL DEFAULT FALSE,
    app_version VARCHAR(32) NOT NULL DEFAULT '',
    network_type VARCHAR(32) NOT NULL DEFAULT '',
    normalized_signals JSONB NOT NULL DEFAULT '{}'::jsonb,
    received_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_telemetry_tenant_idem
    ON telemetry_events(tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_telemetry_device_time
    ON telemetry_events(tenant_id, device_id, received_at DESC);

-- 3. Immutable Risk Rule Versions & Mutable Publication Pointers
CREATE TABLE IF NOT EXISTS risk_rule_versions (
    rule_version_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    code VARCHAR(64) NOT NULL,
    name VARCHAR(128) NOT NULL,
    version INT NOT NULL CHECK (version >= 1),
    priority SMALLINT NOT NULL DEFAULT 100,
    weight SMALLINT NOT NULL CHECK (weight BETWEEN 0 AND 100),
    condition_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_rule_versions_tenant_code_ver UNIQUE (tenant_id, code, version)
);

CREATE TABLE IF NOT EXISTS risk_rule_publications (
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    code VARCHAR(64) NOT NULL,
    active_rule_version_id UUID NOT NULL REFERENCES risk_rule_versions(rule_version_id),
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, code)
);

CREATE INDEX IF NOT EXISTS idx_rule_pub_enabled
    ON risk_rule_publications(tenant_id, is_enabled)
    WHERE is_enabled = TRUE;

-- 4. Immutable Risk Policy Versions & Mutable Publication Pointers
CREATE TABLE IF NOT EXISTS risk_policy_versions (
    policy_version_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    http_method VARCHAR(10) NOT NULL,
    route_pattern VARCHAR(255) NOT NULL,
    version INT NOT NULL CHECK (version >= 1),
    priority SMALLINT NOT NULL DEFAULT 100,
    challenge_threshold SMALLINT NOT NULL CHECK (challenge_threshold BETWEEN 0 AND 100),
    block_threshold SMALLINT NOT NULL CHECK (block_threshold BETWEEN challenge_threshold AND 100),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_policy_versions_key UNIQUE (tenant_id, http_method, route_pattern, version)
);

CREATE TABLE IF NOT EXISTS risk_policy_publications (
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    http_method VARCHAR(10) NOT NULL,
    route_pattern VARCHAR(255) NOT NULL,
    active_policy_version_id UUID NOT NULL REFERENCES risk_policy_versions(policy_version_id),
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, http_method, route_pattern)
);

CREATE INDEX IF NOT EXISTS idx_policy_pub_enabled
    ON risk_policy_publications(tenant_id, is_enabled)
    WHERE is_enabled = TRUE;

-- 5. Risk Assessments & Triggered Rules
CREATE TABLE IF NOT EXISTS risk_assessments (
    assessment_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    device_id UUID NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
    event_id UUID NOT NULL REFERENCES telemetry_events(event_id) ON DELETE CASCADE,
    idempotency_key VARCHAR(128) NULL,
    request_hash CHAR(64) NOT NULL,
    score SMALLINT NOT NULL CHECK (score BETWEEN 0 AND 100),
    risk_tier VARCHAR(16) NOT NULL CHECK (risk_tier IN ('LOW', 'MEDIUM', 'HIGH')),
    rule_set_hash CHAR(64) NOT NULL DEFAULT '',
    explanation TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_assessments_tenant_idem
    ON risk_assessments(tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_assessments_device_time
    ON risk_assessments(tenant_id, device_id, created_at DESC);

CREATE TABLE IF NOT EXISTS assessment_triggered_rules (
    assessment_id UUID NOT NULL REFERENCES risk_assessments(assessment_id) ON DELETE CASCADE,
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    rule_version_id UUID NOT NULL REFERENCES risk_rule_versions(rule_version_id),
    rule_code VARCHAR(64) NOT NULL,
    rule_version INT NOT NULL,
    weight_applied SMALLINT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    matched_detail JSONB NOT NULL DEFAULT '{}'::jsonb,
    PRIMARY KEY (assessment_id, rule_version_id)
);

-- 6. Risk Decisions (Separated from Score)
CREATE TABLE IF NOT EXISTS risk_decisions (
    decision_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    assessment_id UUID NOT NULL UNIQUE REFERENCES risk_assessments(assessment_id) ON DELETE CASCADE,
    policy_version_id UUID NULL REFERENCES risk_policy_versions(policy_version_id),
    http_method VARCHAR(10) NOT NULL,
    route_pattern VARCHAR(255) NOT NULL,
    decision VARCHAR(16) NOT NULL CHECK (decision IN ('ALLOW', 'CHALLENGE', 'BLOCK')),
    reason TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 7. Defense-in-Depth Row-Level Security (RLS)
ALTER TABLE devices ENABLE ROW LEVEL SECURITY;
ALTER TABLE devices FORCE ROW LEVEL SECURITY;
ALTER TABLE telemetry_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE telemetry_events FORCE ROW LEVEL SECURITY;
ALTER TABLE risk_rule_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE risk_rule_versions FORCE ROW LEVEL SECURITY;
ALTER TABLE risk_rule_publications ENABLE ROW LEVEL SECURITY;
ALTER TABLE risk_rule_publications FORCE ROW LEVEL SECURITY;
ALTER TABLE risk_policy_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE risk_policy_versions FORCE ROW LEVEL SECURITY;
ALTER TABLE risk_policy_publications ENABLE ROW LEVEL SECURITY;
ALTER TABLE risk_policy_publications FORCE ROW LEVEL SECURITY;
ALTER TABLE risk_assessments ENABLE ROW LEVEL SECURITY;
ALTER TABLE risk_assessments FORCE ROW LEVEL SECURITY;
ALTER TABLE assessment_triggered_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE assessment_triggered_rules FORCE ROW LEVEL SECURITY;
ALTER TABLE risk_decisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE risk_decisions FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation ON devices;
CREATE POLICY tenant_isolation ON devices
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS tenant_isolation ON telemetry_events;
CREATE POLICY tenant_isolation ON telemetry_events
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS tenant_isolation ON risk_rule_versions;
CREATE POLICY tenant_isolation ON risk_rule_versions
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS tenant_isolation ON risk_rule_publications;
CREATE POLICY tenant_isolation ON risk_rule_publications
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS tenant_isolation ON risk_policy_versions;
CREATE POLICY tenant_isolation ON risk_policy_versions
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS tenant_isolation ON risk_policy_publications;
CREATE POLICY tenant_isolation ON risk_policy_publications
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS tenant_isolation ON risk_assessments;
CREATE POLICY tenant_isolation ON risk_assessments
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS tenant_isolation ON assessment_triggered_rules;
CREATE POLICY tenant_isolation ON assessment_triggered_rules
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS tenant_isolation ON risk_decisions;
CREATE POLICY tenant_isolation ON risk_decisions
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS risk_decisions;
DROP TABLE IF EXISTS assessment_triggered_rules;
DROP TABLE IF EXISTS risk_assessments;
DROP TABLE IF EXISTS risk_policy_publications;
DROP TABLE IF EXISTS risk_policy_versions;
DROP TABLE IF EXISTS risk_rule_publications;
DROP TABLE IF EXISTS risk_rule_versions;
DROP TABLE IF EXISTS telemetry_events;
DROP TABLE IF EXISTS devices;
-- +goose StatementEnd
