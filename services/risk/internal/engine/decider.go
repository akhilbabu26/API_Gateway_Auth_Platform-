package engine

import (
	"fmt"
	"strings"

	"risk/internal/model"

	"github.com/google/uuid"
)

const (
	defaultChallengeThreshold = 40
	defaultBlockThreshold     = 70
)

// ActivePolicy represents an enabled policy version for decision evaluation.
type ActivePolicy struct {
	PolicyVersionID    uuid.UUID
	HTTPMethod         string
	RoutePattern       string
	Version            int
	Priority           int
	ChallengeThreshold int
	BlockThreshold     int
}

// DecisionOutput represents the enforcement action resolved by the Decision Engine.
type DecisionOutput struct {
	Action          model.DecisionAction
	PolicyVersionID *uuid.UUID
	PolicyVersion   int
	MatchedMethod   string
	MatchedPattern  string
	Reason          string
}

// Decide evaluates an AssessmentOutput against device status and tenant/method/route policies.
func Decide(
	assessment AssessmentOutput,
	deviceStatus model.DeviceStatus,
	httpMethod string,
	route string,
	policies []ActivePolicy,
) DecisionOutput {
	method := strings.ToUpper(strings.TrimSpace(httpMethod))
	if method == "" {
		method = "*"
	}
	cleanRoute := strings.TrimSpace(route)
	if cleanRoute == "" {
		cleanRoute = "*"
	}

	if deviceStatus == model.DeviceStatusBlocked {
		return DecisionOutput{
			Action:         model.DecisionBlock,
			MatchedMethod:  method,
			MatchedPattern: cleanRoute,
			Reason:         "DEVICE_EXPLICITLY_BLOCKED",
		}
	}

	matched := selectPolicy(method, cleanRoute, policies)
	if matched == nil {
		return applyThresholds(
			assessment.Score,
			assessment.RiskTier,
			nil,
			0,
			"*",
			"*",
			defaultChallengeThreshold,
			defaultBlockThreshold,
		)
	}

	id := matched.PolicyVersionID
	return applyThresholds(
		assessment.Score,
		assessment.RiskTier,
		&id,
		matched.Version,
		matched.HTTPMethod,
		matched.RoutePattern,
		matched.ChallengeThreshold,
		matched.BlockThreshold,
	)
}

func applyThresholds(
	score int,
	tier model.RiskTier,
	policyVersionID *uuid.UUID,
	policyVersion int,
	matchedMethod string,
	matchedPattern string,
	challengeThreshold int,
	blockThreshold int,
) DecisionOutput {
	switch {
	case score >= blockThreshold:
		return DecisionOutput{
			Action:          model.DecisionBlock,
			PolicyVersionID: policyVersionID,
			PolicyVersion:   policyVersion,
			MatchedMethod:   matchedMethod,
			MatchedPattern:  matchedPattern,
			Reason:          fmt.Sprintf("Score %d (%s) reached block threshold (>= %d) for %s %s", score, tier, blockThreshold, matchedMethod, matchedPattern),
		}
	case score >= challengeThreshold:
		return DecisionOutput{
			Action:          model.DecisionChallenge,
			PolicyVersionID: policyVersionID,
			PolicyVersion:   policyVersion,
			MatchedMethod:   matchedMethod,
			MatchedPattern:  matchedPattern,
			Reason:          fmt.Sprintf("Score %d (%s) reached challenge threshold (>= %d) for %s %s", score, tier, challengeThreshold, matchedMethod, matchedPattern),
		}
	default:
		return DecisionOutput{
			Action:          model.DecisionAllow,
			PolicyVersionID: policyVersionID,
			PolicyVersion:   policyVersion,
			MatchedMethod:   matchedMethod,
			MatchedPattern:  matchedPattern,
			Reason:          fmt.Sprintf("Score %d (%s) below challenge threshold (< %d) for %s %s", score, tier, challengeThreshold, matchedMethod, matchedPattern),
		}
	}
}

func selectPolicy(method, route string, policies []ActivePolicy) *ActivePolicy {
	var best *ActivePolicy
	bestRank := 999
	bestPrefixLen := -1

	for i := range policies {
		p := &policies[i]
		rank, prefixLen := matchRank(method, route, strings.ToUpper(strings.TrimSpace(p.HTTPMethod)), strings.TrimSpace(p.RoutePattern))
		if rank == 999 {
			continue
		}
		if best == nil ||
			rank < bestRank ||
			(rank == bestRank && prefixLen > bestPrefixLen) ||
			(rank == bestRank && prefixLen == bestPrefixLen && p.Priority < best.Priority) {
			best = p
			bestRank = rank
			bestPrefixLen = prefixLen
		}
	}
	return best
}

// Precedence ranks (lower is higher priority):
// 1: exact method + exact route
// 2: exact method + prefix* wildcard
// 3: * method + exact route
// 4: * method + prefix* wildcard
// 5: * method + * route (tenant default)
func matchRank(reqMethod, reqRoute, polMethod, polPattern string) (int, int) {
	if polMethod != reqMethod && polMethod != "*" {
		return 999, -1
	}

	if polPattern == "*" {
		if polMethod == reqMethod {
			return 2, 0
		}
		return 5, 0
	}

	if strings.HasSuffix(polPattern, "/*") {
		prefix := strings.TrimSuffix(polPattern, "*")
		if strings.HasPrefix(reqRoute, prefix) {
			if polMethod == reqMethod {
				return 2, len(prefix)
			}
			return 4, len(prefix)
		}
		return 999, -1
	}

	if polPattern == reqRoute {
		if polMethod == reqMethod {
			return 1, len(polPattern)
		}
		return 3, len(polPattern)
	}

	return 999, -1
}
