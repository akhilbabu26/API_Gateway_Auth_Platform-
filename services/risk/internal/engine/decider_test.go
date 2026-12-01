package engine

import (
	"testing"

	"risk/internal/model"

	"github.com/google/uuid"
)

func TestDecide_DeviceBlockedOverride(t *testing.T) {
	out := Decide(
		AssessmentOutput{Score: 0, RiskTier: model.RiskTierLow},
		model.DeviceStatusBlocked,
		"POST",
		"/v1/auth/login",
		nil,
	)
	if out.Action != model.DecisionBlock {
		t.Fatalf("expected BLOCK for blocked device, got %s", out.Action)
	}
	if out.Reason != "DEVICE_EXPLICITLY_BLOCKED" {
		t.Errorf("unexpected reason: %s", out.Reason)
	}
}

func TestDecide_PolicyPrecedenceAndThresholds(t *testing.T) {
	pDefault := ActivePolicy{PolicyVersionID: uuid.New(), HTTPMethod: "*", RoutePattern: "*", Version: 1, Priority: 1000, ChallengeThreshold: 40, BlockThreshold: 70}
	pWildcardAny := ActivePolicy{PolicyVersionID: uuid.New(), HTTPMethod: "*", RoutePattern: "/v1/auth/*", Version: 1, Priority: 50, ChallengeThreshold: 35, BlockThreshold: 65}
	pExactAny := ActivePolicy{PolicyVersionID: uuid.New(), HTTPMethod: "*", RoutePattern: "/v1/auth/login", Version: 1, Priority: 40, ChallengeThreshold: 30, BlockThreshold: 60}
	pWildcardPost := ActivePolicy{PolicyVersionID: uuid.New(), HTTPMethod: "POST", RoutePattern: "/v1/auth/*", Version: 2, Priority: 30, ChallengeThreshold: 25, BlockThreshold: 55}
	pExactPost := ActivePolicy{PolicyVersionID: uuid.New(), HTTPMethod: "POST", RoutePattern: "/v1/auth/login", Version: 3, Priority: 20, ChallengeThreshold: 20, BlockThreshold: 50}

	policies := []ActivePolicy{pDefault, pWildcardAny, pExactAny, pWildcardPost, pExactPost}

	// 1. Exact POST /v1/auth/login wins -> challenge >= 20, block >= 50
	out1 := Decide(AssessmentOutput{Score: 22, RiskTier: model.RiskTierLow}, model.DeviceStatusActive, "POST", "/v1/auth/login", policies)
	if out1.Action != model.DecisionChallenge || out1.PolicyVersion != 3 {
		t.Fatalf("expected CHALLENGE from v3 exact POST policy, got %+v", out1)
	}

	// 2. POST /v1/auth/register matches POST /v1/auth/* (v2) -> block >= 55
	out2 := Decide(AssessmentOutput{Score: 55, RiskTier: model.RiskTierMedium}, model.DeviceStatusActive, "POST", "/v1/auth/register", policies)
	if out2.Action != model.DecisionBlock || out2.PolicyVersion != 2 {
		t.Fatalf("expected BLOCK from v2 POST wildcard policy, got %+v", out2)
	}

	// 3. GET /v1/auth/login matches (*, /v1/auth/login) -> challenge >= 30
	out3 := Decide(AssessmentOutput{Score: 28, RiskTier: model.RiskTierLow}, model.DeviceStatusActive, "GET", "/v1/auth/login", policies)
	if out3.Action != model.DecisionAllow {
		t.Fatalf("expected ALLOW below challenge threshold 30, got %+v", out3)
	}

	// 4. Unmatched route falls back to (*, *) default -> challenge >= 40
	out4 := Decide(AssessmentOutput{Score: 40, RiskTier: model.RiskTierMedium}, model.DeviceStatusActive, "GET", "/v1/profile", policies)
	if out4.Action != model.DecisionChallenge || out4.MatchedPattern != "*" {
		t.Fatalf("expected CHALLENGE from default (*, *) policy, got %+v", out4)
	}
}

func TestDecide_SystemBaselineFallback(t *testing.T) {
	outAllow := Decide(AssessmentOutput{Score: 39, RiskTier: model.RiskTierLow}, model.DeviceStatusActive, "GET", "/any", nil)
	if outAllow.Action != model.DecisionAllow {
		t.Errorf("expected ALLOW at 39, got %s", outAllow.Action)
	}

	outChallenge := Decide(AssessmentOutput{Score: 40, RiskTier: model.RiskTierMedium}, model.DeviceStatusActive, "GET", "/any", nil)
	if outChallenge.Action != model.DecisionChallenge {
		t.Errorf("expected CHALLENGE at 40, got %s", outChallenge.Action)
	}

	outBlock := Decide(AssessmentOutput{Score: 70, RiskTier: model.RiskTierHigh}, model.DeviceStatusActive, "GET", "/any", nil)
	if outBlock.Action != model.DecisionBlock {
		t.Errorf("expected BLOCK at 70, got %s", outBlock.Action)
	}
}
