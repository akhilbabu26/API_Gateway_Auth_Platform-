package engine

import (
	"risk/internal/model"

	"github.com/google/uuid"
)

const (
	// MaxConditionDepth bounds rule AST nesting to prevent expensive evaluations.
	MaxConditionDepth = 4

	// MaxActiveRulesPerTenant caps active rules evaluated per request to bound latency.
	MaxActiveRulesPerTenant = 50
)

// EvaluationContext holds normalized telemetry and server-derived behavioral signals.
// All fields are optional pointers so missing signals fail safe during evaluation.
type EvaluationContext struct {
	// Normalized telemetry signals
	IsEmulator  *bool
	IsRooted    *bool
	OSFamily    *string
	AppVersion  *string
	NetworkType *string

	// Server-derived behavioral signals
	DeviceAgeMinutes              *int
	TelemetryCount1h              *int
	DistinctUsers24h              *int
	PreviousRiskScore             *int
	IPCountryChangedWithinMinutes *int
	IPChanged                     *bool
	DeviceIdentityMismatch        *bool
}

// GetField retrieves an allowlisted field value from the context.
func (c EvaluationContext) GetField(name string) (any, bool) {
	switch name {
	case "is_emulator":
		if c.IsEmulator != nil {
			return *c.IsEmulator, true
		}
	case "is_rooted":
		if c.IsRooted != nil {
			return *c.IsRooted, true
		}
	case "os_family":
		if c.OSFamily != nil {
			return *c.OSFamily, true
		}
	case "app_version":
		if c.AppVersion != nil {
			return *c.AppVersion, true
		}
	case "network_type":
		if c.NetworkType != nil {
			return *c.NetworkType, true
		}
	case "device_age_minutes":
		if c.DeviceAgeMinutes != nil {
			return *c.DeviceAgeMinutes, true
		}
	case "telemetry_count_1h":
		if c.TelemetryCount1h != nil {
			return *c.TelemetryCount1h, true
		}
	case "distinct_users_on_device_24h":
		if c.DistinctUsers24h != nil {
			return *c.DistinctUsers24h, true
		}
	case "previous_risk_score":
		if c.PreviousRiskScore != nil {
			return *c.PreviousRiskScore, true
		}
	case "ip_country_changed_within_minutes":
		if c.IPCountryChangedWithinMinutes != nil {
			return *c.IPCountryChangedWithinMinutes, true
		}
	case "ip_changed":
		if c.IPChanged != nil {
			return *c.IPChanged, true
		}
	case "device_identity_mismatch":
		if c.DeviceIdentityMismatch != nil {
			return *c.DeviceIdentityMismatch, true
		}
	}
	return nil, false
}

// Condition represents a node in a deterministic JSON rule AST.
type Condition struct {
	Field      string         `json:"field,omitempty"`
	Operator   model.Operator `json:"operator"`
	Value      any            `json:"value,omitempty"`
	Conditions []Condition    `json:"conditions,omitempty"`
}

// ActiveRule represents a compiled, active rule version ready for evaluation.
type ActiveRule struct {
	RuleVersionID uuid.UUID
	Code          string
	Name          string
	Version       int
	Priority      int
	Weight        int
	Condition     Condition
}

// TriggeredRule records a rule that matched during evaluation.
type TriggeredRule struct {
	RuleVersionID uuid.UUID      `json:"rule_version_id"`
	Code          string         `json:"code"`
	Version       int            `json:"version"`
	Weight        int            `json:"weight"`
	Reason        string         `json:"reason"`
	MatchedDetail map[string]any `json:"matched_detail,omitempty"`
}

// AssessmentOutput is the deterministic output of the scoring engine.
type AssessmentOutput struct {
	Score          int             `json:"score"`
	RiskTier       model.RiskTier  `json:"risk_tier"`
	TriggeredRules []TriggeredRule `json:"triggered_rules"`
	Explanation    string          `json:"explanation"`
}
