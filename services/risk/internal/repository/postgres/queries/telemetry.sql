-- name: InsertTelemetryEvent :one
INSERT INTO telemetry_events (
    tenant_id, device_id, user_id, idempotency_key,
    client_ip, ip_country, asn, is_emulator, is_rooted,
    app_version, network_type, normalized_signals
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
ON CONFLICT (tenant_id, idempotency_key) WHERE idempotency_key IS NOT NULL DO NOTHING
RETURNING
    event_id, tenant_id, device_id, user_id, idempotency_key,
    client_ip, ip_country, asn, is_emulator, is_rooted,
    app_version, network_type, normalized_signals, received_at;

-- name: GetTelemetryByIdempotencyKey :one
SELECT
    event_id, tenant_id, device_id, user_id, idempotency_key,
    client_ip, ip_country, asn, is_emulator, is_rooted,
    app_version, network_type, normalized_signals, received_at
FROM telemetry_events
WHERE tenant_id = $1 AND idempotency_key = $2
LIMIT 1;

-- name: GetLatestTelemetryForDevice :one
SELECT
    event_id, tenant_id, device_id, user_id, idempotency_key,
    client_ip, ip_country, asn, is_emulator, is_rooted,
    app_version, network_type, normalized_signals, received_at
FROM telemetry_events
WHERE tenant_id = $1 AND device_id = $2
ORDER BY received_at DESC
LIMIT 1;

-- name: CountRecentTelemetryForDevice :one
SELECT COUNT(*)::int AS event_count
FROM telemetry_events
WHERE tenant_id = $1
  AND device_id = $2
  AND received_at >= $3;

-- name: CountDistinctUsersOnDevice :one
SELECT COUNT(DISTINCT user_id)::int AS user_count
FROM telemetry_events
WHERE tenant_id = $1
  AND device_id = $2
  AND user_id IS NOT NULL
  AND received_at >= $3;
