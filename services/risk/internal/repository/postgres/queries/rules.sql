-- name: ListActiveRulesForTenant :many
SELECT
    v.rule_version_id, v.tenant_id, v.code, v.name, v.version,
    v.priority, v.weight, v.condition_json, v.created_at,
    p.is_enabled, p.updated_at
FROM risk_rule_publications p
JOIN risk_rule_versions v ON v.rule_version_id = p.active_rule_version_id
WHERE p.tenant_id = $1 AND p.is_enabled = TRUE
ORDER BY v.priority ASC, v.code ASC;

-- name: ListPublishedRulesForTenant :many
SELECT
    v.rule_version_id, v.tenant_id, v.code, v.name, v.version,
    v.priority, v.weight, v.condition_json, v.created_at,
    p.is_enabled, p.updated_at
FROM risk_rule_publications p
JOIN risk_rule_versions v ON v.rule_version_id = p.active_rule_version_id
WHERE p.tenant_id = $1
ORDER BY v.priority ASC, v.code ASC;

-- name: GetLatestRuleVersionNumber :one
SELECT COALESCE(MAX(version), 0)::int AS max_version
FROM risk_rule_versions
WHERE tenant_id = $1 AND code = $2;

-- name: InsertRuleVersion :one
INSERT INTO risk_rule_versions (
    tenant_id, code, name, version, priority, weight, condition_json
)
VALUES ($1, $2, $3, $4, $5, $6, $7)
RETURNING
    rule_version_id, tenant_id, code, name, version,
    priority, weight, condition_json, created_at;

-- name: UpsertRulePublication :exec
INSERT INTO risk_rule_publications (
    tenant_id, code, active_rule_version_id, is_enabled, updated_at
)
VALUES ($1, $2, $3, $4, NOW())
ON CONFLICT (tenant_id, code) DO UPDATE
SET
    active_rule_version_id = EXCLUDED.active_rule_version_id,
    is_enabled = EXCLUDED.is_enabled,
    updated_at = NOW();

-- name: SetRulePublicationEnabled :execrows
UPDATE risk_rule_publications
SET is_enabled = $3, updated_at = NOW()
WHERE tenant_id = $1 AND code = $2;
