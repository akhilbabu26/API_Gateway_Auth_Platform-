-- name: GetDeviceByID :one
SELECT
    device_id, tenant_id, user_id, client_fingerprint_hash,
    os_family, os_version, browser_family, device_model,
    status, latest_risk_score, latest_risk_tier, assessment_count,
    first_seen_at, last_seen_at
FROM devices
WHERE tenant_id = $1 AND device_id = $2
LIMIT 1;

-- name: GetDeviceByFingerprint :one
SELECT
    device_id, tenant_id, user_id, client_fingerprint_hash,
    os_family, os_version, browser_family, device_model,
    status, latest_risk_score, latest_risk_tier, assessment_count,
    first_seen_at, last_seen_at
FROM devices
WHERE tenant_id = $1 AND client_fingerprint_hash = $2
LIMIT 1;

-- name: UpsertDevice :one
INSERT INTO devices (
    tenant_id, user_id, client_fingerprint_hash,
    os_family, os_version, browser_family, device_model
)
VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT (tenant_id, client_fingerprint_hash) DO UPDATE
SET
    user_id = COALESCE(EXCLUDED.user_id, devices.user_id),
    os_family = CASE WHEN EXCLUDED.os_family <> '' THEN EXCLUDED.os_family ELSE devices.os_family END,
    os_version = CASE WHEN EXCLUDED.os_version <> '' THEN EXCLUDED.os_version ELSE devices.os_version END,
    browser_family = CASE WHEN EXCLUDED.browser_family <> '' THEN EXCLUDED.browser_family ELSE devices.browser_family END,
    device_model = CASE WHEN EXCLUDED.device_model <> '' THEN EXCLUDED.device_model ELSE devices.device_model END,
    last_seen_at = NOW()
RETURNING
    device_id, tenant_id, user_id, client_fingerprint_hash,
    os_family, os_version, browser_family, device_model,
    status, latest_risk_score, latest_risk_tier, assessment_count,
    first_seen_at, last_seen_at;

-- name: UpdateDeviceRiskSummary :exec
UPDATE devices
SET
    latest_risk_score = $3,
    latest_risk_tier = $4,
    assessment_count = assessment_count + 1,
    last_seen_at = NOW()
WHERE tenant_id = $1 AND device_id = $2;
