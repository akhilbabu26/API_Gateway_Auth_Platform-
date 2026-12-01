package model

import (
	"encoding/json"
	"net/netip"
	"time"

	"github.com/google/uuid"
)

// RiskTier represents the standardized classification of a risk score.
type RiskTier string

const (
	RiskTierLow    RiskTier = "LOW"    // 0-39
	RiskTierMedium RiskTier = "MEDIUM" // 40-69
	RiskTierHigh   RiskTier = "HIGH"   // 70-100
)

// DecisionAction represents the enforcement outcome returned by the Decision Engine.
type DecisionAction string

const (
	DecisionAllow     DecisionAction = "ALLOW"
	DecisionChallenge DecisionAction = "CHALLENGE"
	DecisionBlock     DecisionAction = "BLOCK"
)

// DeviceStatus represents the administrative lifecycle state of a device.
type DeviceStatus string

const (
	DeviceStatusActive    DeviceStatus = "ACTIVE"
	DeviceStatusSuspended DeviceStatus = "SUSPENDED"
	DeviceStatusBlocked   DeviceStatus = "BLOCKED"
)

// Operator represents a supported rule condition operator.
type Operator string

const (
	OpEq     Operator = "eq"
	OpNeq    Operator = "neq"
	OpGt     Operator = "gt"
	OpGte    Operator = "gte"
	OpLt     Operator = "lt"
	OpLte    Operator = "lte"
	OpIn     Operator = "in"
	OpNotIn  Operator = "not_in"
	OpExists Operator = "exists"
	OpAnd    Operator = "and"
	OpOr     Operator = "or"
)

// FieldType defines the expected data type of an allowlisted evaluation field.
type FieldType string

const (
	FieldTypeBool   FieldType = "bool"
	FieldTypeString FieldType = "string"
	FieldTypeInt    FieldType = "int"
)

// Device represents a probabilistic device profile scoped to a tenant.
type Device struct {
	DeviceID              uuid.UUID    `json:"device_id"`
	TenantID              uuid.UUID    `json:"tenant_id"`
	UserID                *uuid.UUID   `json:"user_id,omitempty"`
	ClientFingerprintHash string       `json:"-"`
	OSFamily              string       `json:"os_family"`
	OSVersion             string       `json:"os_version"`
	BrowserFamily         string       `json:"browser_family"`
	DeviceModel           string       `json:"device_model"`
	Status                DeviceStatus `json:"status"`
	LatestRiskScore       int          `json:"latest_risk_score"`
	LatestRiskTier        RiskTier     `json:"latest_risk_tier"`
	AssessmentCount       int          `json:"assessment_count"`
	FirstSeenAt           time.Time    `json:"first_seen_at"`
	LastSeenAt            time.Time    `json:"last_seen_at"`
}

// TelemetryEvent represents a normalized, server-enriched device telemetry record.
type TelemetryEvent struct {
	EventID           uuid.UUID      `json:"event_id"`
	TenantID          uuid.UUID      `json:"tenant_id"`
	DeviceID          uuid.UUID      `json:"device_id"`
	UserID            *uuid.UUID     `json:"user_id,omitempty"`
	IdempotencyKey    string         `json:"idempotency_key,omitempty"`
	ClientIP          *netip.Addr    `json:"client_ip,omitempty"`
	IPCountry         string         `json:"ip_country,omitempty"`
	ASN               *int           `json:"asn,omitempty"`
	IsEmulator        bool           `json:"is_emulator"`
	IsRooted          bool           `json:"is_rooted"`
	AppVersion        string         `json:"app_version"`
	NetworkType       string         `json:"network_type"`
	NormalizedSignals map[string]any `json:"normalized_signals,omitempty"`
	ReceivedAt        time.Time      `json:"received_at"`
}

// PublishedRule represents the currently published version and activation state of a risk rule.
type PublishedRule struct {
	RuleVersionID uuid.UUID       `json:"rule_version_id"`
	TenantID      uuid.UUID       `json:"tenant_id"`
	Code          string          `json:"code"`
	Name          string          `json:"name"`
	Version       int             `json:"version"`
	Priority      int             `json:"priority"`
	Weight        int             `json:"weight"`
	ConditionJSON json.RawMessage `json:"condition"`
	IsEnabled     bool            `json:"is_enabled"`
	CreatedAt     time.Time       `json:"created_at"`
	UpdatedAt     time.Time       `json:"updated_at"`
}

// PublishedPolicy represents the currently published version and activation state of a route policy.
type PublishedPolicy struct {
	PolicyVersionID    uuid.UUID `json:"policy_version_id"`
	TenantID           uuid.UUID `json:"tenant_id"`
	HTTPMethod         string    `json:"http_method"`
	RoutePattern       string    `json:"route_pattern"`
	Version            int       `json:"version"`
	Priority           int       `json:"priority"`
	ChallengeThreshold int       `json:"challenge_threshold"`
	BlockThreshold     int       `json:"block_threshold"`
	IsEnabled          bool      `json:"is_enabled"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
}

// TriggeredRuleSummary represents a rule that contributed to an assessment.
type TriggeredRuleSummary struct {
	RuleVersionID uuid.UUID `json:"rule_version_id,omitempty"`
	Code          string    `json:"code"`
	Version       int       `json:"version"`
	Weight        int       `json:"weight"`
	Reason        string    `json:"reason"`
}

// AssessmentSummary represents the risk scoring outcome (separated from enforcement decision).
type AssessmentSummary struct {
	AssessmentID   uuid.UUID              `json:"assessment_id"`
	DeviceID       uuid.UUID              `json:"device_id"`
	Score          int                    `json:"score"`
	RiskTier       RiskTier               `json:"risk_tier"`
	TriggeredRules []TriggeredRuleSummary `json:"triggered_rules"`
	Explanation    string                 `json:"explanation,omitempty"`
	EvaluatedAt    time.Time              `json:"evaluated_at"`
}

// DecisionSummary represents the policy enforcement outcome (separated from risk score).
type DecisionSummary struct {
	DecisionID      uuid.UUID      `json:"decision_id"`
	Action          DecisionAction `json:"action"`
	PolicyVersionID *uuid.UUID     `json:"policy_version_id,omitempty"`
	PolicyVersion   int            `json:"policy_version,omitempty"`
	HTTPMethod      string         `json:"http_method"`
	RoutePattern    string         `json:"route_pattern"`
	Reason          string         `json:"reason"`
}

// EvaluationResponse separates risk assessment from policy decision in the API contract.
type EvaluationResponse struct {
	Assessment   AssessmentSummary `json:"assessment"`
	Decision     DecisionSummary   `json:"decision"`
	DegradedMode bool              `json:"degraded_mode"`
}

// AssessmentHistoryItem represents a historical assessment and its paired decision.
type AssessmentHistoryItem struct {
	AssessmentID    uuid.UUID      `json:"assessment_id"`
	DeviceID        uuid.UUID      `json:"device_id"`
	EventID         uuid.UUID      `json:"event_id"`
	Score           int            `json:"score"`
	RiskTier        RiskTier       `json:"risk_tier"`
	Explanation     string         `json:"explanation"`
	CreatedAt       time.Time      `json:"created_at"`
	DecisionID      uuid.UUID      `json:"decision_id"`
	PolicyVersionID *uuid.UUID     `json:"policy_version_id,omitempty"`
	HTTPMethod      string         `json:"http_method"`
	RoutePattern    string         `json:"route_pattern"`
	Action          DecisionAction `json:"action"`
	DecisionReason  string         `json:"decision_reason"`
}
