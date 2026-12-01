package engine

import (
	"fmt"
	"slices"
	"strings"

	"risk/internal/model"
)

// ClassifyRiskTier maps a clamped 0-100 score to a standardized risk tier.
// LOW: 0-39, MEDIUM: 40-69, HIGH: 70-100.
func ClassifyRiskTier(score int) model.RiskTier {
	switch {
	case score >= 70:
		return model.RiskTierHigh
	case score >= 40:
		return model.RiskTierMedium
	default:
		return model.RiskTierLow
	}
}

// Score deterministically evaluates active rules against ctx, aggregates weights,
// clamps the score to [0, 100], and produces an explainable AssessmentOutput.
func Score(ctx EvaluationContext, rules []ActiveRule) AssessmentOutput {
	sorted := make([]ActiveRule, len(rules))
	copy(sorted, rules)
	slices.SortFunc(sorted, func(a, b ActiveRule) int {
		if a.Priority != b.Priority {
			if a.Priority < b.Priority {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Code, b.Code)
	})

	triggered := make([]TriggeredRule, 0)
	rawScore := 0
	reasons := make([]string, 0)

	for _, rule := range sorted {
		matched, detail := EvaluateCondition(ctx, rule.Condition)
		if !matched {
			continue
		}
		reason := rule.Name
		if reason == "" {
			reason = rule.Code
		}
		triggered = append(triggered, TriggeredRule{
			RuleVersionID: rule.RuleVersionID,
			Code:          rule.Code,
			Version:       rule.Version,
			Weight:        rule.Weight,
			Reason:        reason,
			MatchedDetail: detail,
		})
		rawScore += rule.Weight
		reasons = append(reasons, fmt.Sprintf("%s(v%d,+%d)", rule.Code, rule.Version, rule.Weight))
	}

	finalScore := rawScore
	if finalScore < 0 {
		finalScore = 0
	} else if finalScore > 100 {
		finalScore = 100
	}

	tier := ClassifyRiskTier(finalScore)
	explanation := "No risk rules triggered"
	if len(reasons) > 0 {
		explanation = fmt.Sprintf("Score %d (%s) from rules: %s", finalScore, tier, strings.Join(reasons, ", "))
	}

	return AssessmentOutput{
		Score:          finalScore,
		RiskTier:       tier,
		TriggeredRules: triggered,
		Explanation:    explanation,
	}
}
