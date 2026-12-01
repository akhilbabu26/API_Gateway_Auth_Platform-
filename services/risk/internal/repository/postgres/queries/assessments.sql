-- name: InsertAssessment :one
INSERT INTO risk_assessments (
    tenant_id, device_id, event_id, idempotency_key,
    request_hash, score, risk_tier, rule_set_hash, explanation
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
ON CONFLICT (tenant_id, idempotency_key) WHERE idempotency_key IS NOT NULL DO NOTHING
RETURNING
    assessment_id, tenant_id, device_id, event_id, idempotency_key,
    request_hash, score, risk_tier, rule_set_hash, explanation, created_at;

-- name: GetAssessmentByIdempotencyKey :one
SELECT
    assessment_id, tenant_id, device_id, event_id, idempotency_key,
    request_hash, score, risk_tier, rule_set_hash, explanation, created_at
FROM risk_assessments
WHERE tenant_id = $1 AND idempotency_key = $2
LIMIT 1;

-- name: InsertTriggeredRule :exec
INSERT INTO assessment_triggered_rules (
    assessment_id, tenant_id, rule_version_id, rule_code,
    rule_version, weight_applied, reason, matched_detail
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
ON CONFLICT (assessment_id, rule_version_id) DO NOTHING;

-- name: ListTriggeredRulesForAssessment :many
SELECT
    assessment_id, tenant_id, rule_version_id, rule_code,
    rule_version, weight_applied, reason, matched_detail
FROM assessment_triggered_rules
WHERE tenant_id = $1 AND assessment_id = $2
ORDER BY rule_code ASC;

-- name: ListAssessmentsForDevice :many
SELECT
    a.assessment_id, a.tenant_id, a.device_id, a.event_id,
    a.score, a.risk_tier, a.explanation, a.created_at,
    d.decision_id, d.policy_version_id, d.http_method, d.route_pattern,
    d.decision, d.reason AS decision_reason
FROM risk_assessments a
LEFT JOIN risk_decisions d ON d.assessment_id = a.assessment_id
WHERE a.tenant_id = $1 AND a.device_id = $2
ORDER BY a.created_at DESC
LIMIT $3 OFFSET $4;
