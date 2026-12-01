-- name: ListActivePoliciesForTenant :many
SELECT
    v.policy_version_id, v.tenant_id, v.http_method, v.route_pattern,
    v.version, v.priority, v.challenge_threshold, v.block_threshold,
    v.created_at, p.is_enabled, p.updated_at
FROM risk_policy_publications p
JOIN risk_policy_versions v ON v.policy_version_id = p.active_policy_version_id
WHERE p.tenant_id = $1 AND p.is_enabled = TRUE
ORDER BY v.priority ASC, v.http_method ASC, v.route_pattern ASC;

-- name: ListPublishedPoliciesForTenant :many
SELECT
    v.policy_version_id, v.tenant_id, v.http_method, v.route_pattern,
    v.version, v.priority, v.challenge_threshold, v.block_threshold,
    v.created_at, p.is_enabled, p.updated_at
FROM risk_policy_publications p
JOIN risk_policy_versions v ON v.policy_version_id = p.active_policy_version_id
WHERE p.tenant_id = $1
ORDER BY v.priority ASC, v.http_method ASC, v.route_pattern ASC;

-- name: GetLatestPolicyVersionNumber :one
SELECT COALESCE(MAX(version), 0)::int AS max_version
FROM risk_policy_versions
WHERE tenant_id = $1 AND http_method = $2 AND route_pattern = $3;

-- name: InsertPolicyVersion :one
INSERT INTO risk_policy_versions (
    tenant_id, http_method, route_pattern, version,
    priority, challenge_threshold, block_threshold
)
VALUES ($1, $2, $3, $4, $5, $6, $7)
RETURNING
    policy_version_id, tenant_id, http_method, route_pattern,
    version, priority, challenge_threshold, block_threshold, created_at;

-- name: UpsertPolicyPublication :exec
INSERT INTO risk_policy_publications (
    tenant_id, http_method, route_pattern, active_policy_version_id, is_enabled, updated_at
)
VALUES ($1, $2, $3, $4, $5, NOW())
ON CONFLICT (tenant_id, http_method, route_pattern) DO UPDATE
SET
    active_policy_version_id = EXCLUDED.active_policy_version_id,
    is_enabled = EXCLUDED.is_enabled,
    updated_at = NOW();
