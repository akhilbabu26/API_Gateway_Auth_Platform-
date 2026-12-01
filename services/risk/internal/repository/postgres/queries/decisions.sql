-- name: InsertDecision :one
INSERT INTO risk_decisions (
    tenant_id, assessment_id, policy_version_id,
    http_method, route_pattern, decision, reason
)
VALUES ($1, $2, $3, $4, $5, $6, $7)
RETURNING
    decision_id, tenant_id, assessment_id, policy_version_id,
    http_method, route_pattern, decision, reason, created_at;

-- name: GetDecisionByAssessmentID :one
SELECT
    decision_id, tenant_id, assessment_id, policy_version_id,
    http_method, route_pattern, decision, reason, created_at
FROM risk_decisions
WHERE tenant_id = $1 AND assessment_id = $2
LIMIT 1;
