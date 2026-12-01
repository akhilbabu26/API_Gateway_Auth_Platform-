package engine

import (
	"errors"
	"fmt"
	"math"

	"risk/internal/model"
)

// AllowedFields defines the strict allowlist of fields and their types usable in risk rules.
var AllowedFields = map[string]model.FieldType{
	"is_emulator":                       model.FieldTypeBool,
	"is_rooted":                         model.FieldTypeBool,
	"os_family":                         model.FieldTypeString,
	"app_version":                       model.FieldTypeString,
	"network_type":                      model.FieldTypeString,
	"device_age_minutes":                model.FieldTypeInt,
	"telemetry_count_1h":                model.FieldTypeInt,
	"distinct_users_on_device_24h":      model.FieldTypeInt,
	"previous_risk_score":               model.FieldTypeInt,
	"ip_country_changed_within_minutes": model.FieldTypeInt,
	"ip_changed":                        model.FieldTypeBool,
	"device_identity_mismatch":          model.FieldTypeBool,
}

// ValidateRuleCount ensures a tenant does not exceed the maximum active rule limit.
func ValidateRuleCount(activeCount int) error {
	if activeCount > MaxActiveRulesPerTenant {
		return fmt.Errorf("rule validation: active rule count %d exceeds maximum %d", activeCount, MaxActiveRulesPerTenant)
	}
	return nil
}

// ValidateCondition validates a rule AST for allowlisted fields, operators, value types, and depth.
func ValidateCondition(cond Condition) error {
	return validateConditionNode(cond, 1)
}

func validateConditionNode(cond Condition, depth int) error {
	if depth > MaxConditionDepth {
		return fmt.Errorf("rule validation: condition depth exceeds maximum of %d", MaxConditionDepth)
	}

	switch cond.Operator {
	case model.OpAnd, model.OpOr:
		if cond.Field != "" {
			return fmt.Errorf("rule validation: composite operator %q must not specify a field", cond.Operator)
		}
		if len(cond.Conditions) == 0 {
			return fmt.Errorf("rule validation: composite operator %q requires at least one child condition", cond.Operator)
		}
		for i, child := range cond.Conditions {
			if err := validateConditionNode(child, depth+1); err != nil {
				return fmt.Errorf("child[%d]: %w", i, err)
			}
		}
		return nil
	}

	fieldType, ok := AllowedFields[cond.Field]
	if !ok {
		return fmt.Errorf("rule validation: field %q is not in the allowlist", cond.Field)
	}

	if cond.Operator == model.OpExists {
		if cond.Value == nil {
			return nil
		}
		if _, isBool := cond.Value.(bool); !isBool {
			return errors.New("rule validation: 'exists' operator value must be a boolean")
		}
		return nil
	}

	switch fieldType {
	case model.FieldTypeBool:
		return validateBoolOperator(cond.Operator, cond.Value)
	case model.FieldTypeString:
		return validateStringOperator(cond.Operator, cond.Value)
	case model.FieldTypeInt:
		return validateIntOperator(cond.Operator, cond.Value)
	default:
		return fmt.Errorf("rule validation: unsupported field type %q", fieldType)
	}
}

func validateBoolOperator(op model.Operator, val any) error {
	if op != model.OpEq && op != model.OpNeq {
		return fmt.Errorf("rule validation: operator %q is not valid for bool field", op)
	}
	if _, ok := val.(bool); !ok {
		return fmt.Errorf("rule validation: operator %q requires a bool value", op)
	}
	return nil
}

func validateStringOperator(op model.Operator, val any) error {
	switch op {
	case model.OpEq, model.OpNeq:
		if _, ok := val.(string); !ok {
			return fmt.Errorf("rule validation: operator %q requires a string value", op)
		}
		return nil
	case model.OpIn, model.OpNotIn:
		items, ok := toStringSlice(val)
		if !ok || len(items) == 0 {
			return fmt.Errorf("rule validation: operator %q requires a non-empty string array", op)
		}
		return nil
	default:
		return fmt.Errorf("rule validation: operator %q is not valid for string field", op)
	}
}

func validateIntOperator(op model.Operator, val any) error {
	switch op {
	case model.OpEq, model.OpNeq, model.OpGt, model.OpGte, model.OpLt, model.OpLte:
		if _, ok := toInt64(val); !ok {
			return fmt.Errorf("rule validation: operator %q requires an integer value", op)
		}
		return nil
	case model.OpIn, model.OpNotIn:
		items, ok := toInt64Slice(val)
		if !ok || len(items) == 0 {
			return fmt.Errorf("rule validation: operator %q requires a non-empty integer array", op)
		}
		return nil
	default:
		return fmt.Errorf("rule validation: operator %q is not valid for int field", op)
	}
}

func toInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case int:
		return int64(n), true
	case int64:
		return n, true
	case int32:
		return int64(n), true
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || math.Trunc(n) != n {
			return 0, false
		}
		return int64(n), true
	default:
		return 0, false
	}
}

func toStringSlice(v any) ([]string, bool) {
	switch s := v.(type) {
	case []string:
		return s, true
	case []any:
		out := make([]string, 0, len(s))
		for _, item := range s {
			str, ok := item.(string)
			if !ok {
				return nil, false
			}
			out = append(out, str)
		}
		return out, true
	default:
		return nil, false
	}
}

func toInt64Slice(v any) ([]int64, bool) {
	switch s := v.(type) {
	case []int:
		out := make([]int64, len(s))
		for i, item := range s {
			out[i] = int64(item)
		}
		return out, true
	case []int64:
		return s, true
	case []any:
		out := make([]int64, 0, len(s))
		for _, item := range s {
			n, ok := toInt64(item)
			if !ok {
				return nil, false
			}
			out = append(out, n)
		}
		return out, true
	default:
		return nil, false
	}
}
