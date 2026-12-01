package engine

import (
	"slices"

	"risk/internal/model"
)

// EvaluateCondition deterministically evaluates a validated rule AST against EvaluationContext.
// Missing optional fields evaluate safely to false (except exists=false).
func EvaluateCondition(ctx EvaluationContext, cond Condition) (bool, map[string]any) {
	switch cond.Operator {
	case model.OpAnd:
		for _, child := range cond.Conditions {
			matched, _ := EvaluateCondition(ctx, child)
			if !matched {
				return false, nil
			}
		}
		return len(cond.Conditions) > 0, map[string]any{"operator": "and", "matched_count": len(cond.Conditions)}

	case model.OpOr:
		for _, child := range cond.Conditions {
			if matched, detail := EvaluateCondition(ctx, child); matched {
				return true, detail
			}
		}
		return false, nil
	}

	actual, exists := ctx.GetField(cond.Field)
	if cond.Operator == model.OpExists {
		expected := true
		if b, ok := cond.Value.(bool); ok {
			expected = b
		}
		if exists == expected {
			return true, map[string]any{"field": cond.Field, "exists": exists}
		}
		return false, nil
	}

	if !exists {
		return false, nil
	}

	fieldType, ok := AllowedFields[cond.Field]
	if !ok {
		return false, nil
	}

	var matched bool
	switch fieldType {
	case model.FieldTypeBool:
		matched = evalBool(actual, cond.Operator, cond.Value)
	case model.FieldTypeString:
		matched = evalString(actual, cond.Operator, cond.Value)
	case model.FieldTypeInt:
		matched = evalInt(actual, cond.Operator, cond.Value)
	}

	if !matched {
		return false, nil
	}

	return true, map[string]any{
		"field":    cond.Field,
		"operator": string(cond.Operator),
		"actual":   actual,
	}
}

func evalBool(actual any, op model.Operator, expected any) bool {
	a, ok1 := actual.(bool)
	e, ok2 := expected.(bool)
	if !ok1 || !ok2 {
		return false
	}
	switch op {
	case model.OpEq:
		return a == e
	case model.OpNeq:
		return a != e
	default:
		return false
	}
}

func evalString(actual any, op model.Operator, expected any) bool {
	a, ok := actual.(string)
	if !ok {
		return false
	}
	switch op {
	case model.OpEq:
		e, ok := expected.(string)
		return ok && a == e
	case model.OpNeq:
		e, ok := expected.(string)
		return ok && a != e
	case model.OpIn:
		items, ok := toStringSlice(expected)
		return ok && slices.Contains(items, a)
	case model.OpNotIn:
		items, ok := toStringSlice(expected)
		return ok && !slices.Contains(items, a)
	default:
		return false
	}
}

func evalInt(actual any, op model.Operator, expected any) bool {
	a, ok := toInt64(actual)
	if !ok {
		return false
	}
	switch op {
	case model.OpEq:
		e, ok := toInt64(expected)
		return ok && a == e
	case model.OpNeq:
		e, ok := toInt64(expected)
		return ok && a != e
	case model.OpGt:
		e, ok := toInt64(expected)
		return ok && a > e
	case model.OpGte:
		e, ok := toInt64(expected)
		return ok && a >= e
	case model.OpLt:
		e, ok := toInt64(expected)
		return ok && a < e
	case model.OpLte:
		e, ok := toInt64(expected)
		return ok && a <= e
	case model.OpIn:
		items, ok := toInt64Slice(expected)
		return ok && slices.Contains(items, a)
	case model.OpNotIn:
		items, ok := toInt64Slice(expected)
		return ok && !slices.Contains(items, a)
	default:
		return false
	}
}
