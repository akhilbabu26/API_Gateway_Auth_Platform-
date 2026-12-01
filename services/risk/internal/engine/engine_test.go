package engine

import (
	"testing"

	"risk/internal/model"

	"github.com/google/uuid"
)

func boolPtr(b bool) *bool       { return &b }
func strPtr(s string) *string   { return &s }
func intPtr(i int) *int         { return &i }

func TestValidateCondition(t *testing.T) {
	tests := []struct {
		name    string
		cond    Condition
		wantErr bool
	}{
		{
			name: "valid bool eq",
			cond: Condition{Field: "is_emulator", Operator: model.OpEq, Value: true},
		},
		{
			name: "valid int lte with float64 from json",
			cond: Condition{Field: "device_age_minutes", Operator: model.OpLte, Value: float64(15)},
		},
		{
			name: "valid string in",
			cond: Condition{Field: "network_type", Operator: model.OpIn, Value: []any{"tor", "vpn"}},
		},
		{
			name: "valid nested and/or within depth 4",
			cond: Condition{
				Operator: model.OpAnd,
				Conditions: []Condition{
					{Field: "is_emulator", Operator: model.OpEq, Value: true},
					{
						Operator: model.OpOr,
						Conditions: []Condition{
							{Field: "telemetry_count_1h", Operator: model.OpGte, Value: 30},
							{Field: "ip_changed", Operator: model.OpEq, Value: true},
						},
					},
				},
			},
		},
		{
			name:    "reject disallowed field",
			cond:    Condition{Field: "raw_ssn", Operator: model.OpEq, Value: "123"},
			wantErr: true,
		},
		{
			name:    "reject invalid operator for bool",
			cond:    Condition{Field: "is_emulator", Operator: model.OpGt, Value: true},
			wantErr: true,
		},
		{
			name:    "reject type mismatch on int field",
			cond:    Condition{Field: "device_age_minutes", Operator: model.OpGte, Value: "15"},
			wantErr: true,
		},
		{
			name:    "reject fractional float on int field",
			cond:    Condition{Field: "device_age_minutes", Operator: model.OpGte, Value: 15.5},
			wantErr: true,
		},
		{
			name:    "reject empty in slice",
			cond:    Condition{Field: "os_family", Operator: model.OpIn, Value: []any{}},
			wantErr: true,
		},
		{
			name: "reject depth exceeding MaxConditionDepth (4)",
			cond: Condition{
				Operator: model.OpAnd,
				Conditions: []Condition{{
					Operator: model.OpOr,
					Conditions: []Condition{{
						Operator: model.OpAnd,
						Conditions: []Condition{{
							Operator: model.OpOr,
							Conditions: []Condition{
								{Field: "is_rooted", Operator: model.OpEq, Value: true},
							},
						}},
					}},
				}},
			},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateCondition(tc.cond)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateCondition() error = %v, wantErr = %v", err, tc.wantErr)
			}
		})
	}

	if err := ValidateRuleCount(MaxActiveRulesPerTenant); err != nil {
		t.Fatalf("expected %d rules to be valid, got %v", MaxActiveRulesPerTenant, err)
	}
	if err := ValidateRuleCount(MaxActiveRulesPerTenant + 1); err == nil {
		t.Fatal("expected error when active rule count exceeds max")
	}
}

func TestEvaluateCondition_OperatorsAndMissingFields(t *testing.T) {
	ctx := EvaluationContext{
		IsEmulator:       boolPtr(true),
		OSFamily:         strPtr("Android"),
		DeviceAgeMinutes: intPtr(10),
		TelemetryCount1h: intPtr(25),
	}

	cases := []struct {
		name string
		cond Condition
		want bool
	}{
		{"eq true", Condition{Field: "is_emulator", Operator: model.OpEq, Value: true}, true},
		{"neq false", Condition{Field: "is_emulator", Operator: model.OpNeq, Value: false}, true},
		{"missing bool fails safe", Condition{Field: "is_rooted", Operator: model.OpEq, Value: false}, false},
		{"exists true when present", Condition{Field: "os_family", Operator: model.OpExists, Value: true}, true},
		{"exists false when missing", Condition{Field: "network_type", Operator: model.OpExists, Value: false}, true},
		{"string in", Condition{Field: "os_family", Operator: model.OpIn, Value: []string{"iOS", "Android"}}, true},
		{"string not_in", Condition{Field: "os_family", Operator: model.OpNotIn, Value: []string{"Windows", "Linux"}}, true},
		{"int lte", Condition{Field: "device_age_minutes", Operator: model.OpLte, Value: 10}, true},
		{"int gt false", Condition{Field: "telemetry_count_1h", Operator: model.OpGt, Value: 25}, false},
		{"int in", Condition{Field: "telemetry_count_1h", Operator: model.OpIn, Value: []int{20, 25, 30}}, true},
		{"composite and", Condition{
			Operator: model.OpAnd,
			Conditions: []Condition{
				{Field: "is_emulator", Operator: model.OpEq, Value: true},
				{Field: "device_age_minutes", Operator: model.OpLt, Value: 15},
			},
		}, true},
		{"composite or", Condition{
			Operator: model.OpOr,
			Conditions: []Condition{
				{Field: "is_rooted", Operator: model.OpEq, Value: true},
				{Field: "os_family", Operator: model.OpEq, Value: "Android"},
			},
		}, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := EvaluateCondition(ctx, tc.cond)
			if got != tc.want {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestScore_DeterministicClampingAndTiers(t *testing.T) {
	id1, id2, id3 := uuid.New(), uuid.New(), uuid.New()
	rules := []ActiveRule{
		{
			RuleVersionID: id3,
			Code:          "Z_HIGH_VELOCITY",
			Name:          "High velocity",
			Version:       1,
			Priority:      30,
			Weight:        50,
			Condition:     Condition{Field: "telemetry_count_1h", Operator: model.OpGte, Value: 30},
		},
		{
			RuleVersionID: id1,
			Code:          "A_EMULATOR",
			Name:          "Emulator detected",
			Version:       2,
			Priority:      10,
			Weight:        45,
			Condition:     Condition{Field: "is_emulator", Operator: model.OpEq, Value: true},
		},
		{
			RuleVersionID: id2,
			Code:          "B_NEW_DEVICE",
			Name:          "New device",
			Version:       1,
			Priority:      10,
			Weight:        25,
			Condition:     Condition{Field: "device_age_minutes", Operator: model.OpLte, Value: 15},
		},
	}

	// Score = 45 + 25 + 50 = 120 -> clamped to 100 (HIGH)
	out := Score(EvaluationContext{
		IsEmulator:       boolPtr(true),
		DeviceAgeMinutes: intPtr(5),
		TelemetryCount1h: intPtr(40),
	}, rules)

	if out.Score != 100 {
		t.Fatalf("expected clamped score 100, got %d", out.Score)
	}
	if out.RiskTier != model.RiskTierHigh {
		t.Fatalf("expected HIGH tier, got %s", out.RiskTier)
	}
	if len(out.TriggeredRules) != 3 {
		t.Fatalf("expected 3 triggered rules, got %d", len(out.TriggeredRules))
	}
	// Priority tie-breaking: (10, A_EMULATOR) -> (10, B_NEW_DEVICE) -> (30, Z_HIGH_VELOCITY)
	if out.TriggeredRules[0].Code != "A_EMULATOR" || out.TriggeredRules[1].Code != "B_NEW_DEVICE" || out.TriggeredRules[2].Code != "Z_HIGH_VELOCITY" {
		t.Errorf("unexpected deterministic rule order: %+v", out.TriggeredRules)
	}
}

func TestClassifyRiskTier_Boundaries(t *testing.T) {
	boundaries := map[int]model.RiskTier{
		0:   model.RiskTierLow,
		39:  model.RiskTierLow,
		40:  model.RiskTierMedium,
		69:  model.RiskTierMedium,
		70:  model.RiskTierHigh,
		100: model.RiskTierHigh,
	}
	for score, want := range boundaries {
		if got := ClassifyRiskTier(score); got != want {
			t.Errorf("ClassifyRiskTier(%d) = %s, want %s", score, got, want)
		}
	}
}
