package aimatch

import "testing"

// This value is pinned independently in both agentic-agent and
// agentic-server. Updating one side's built-in regex rules without updating the
// platform-identical bundle fails this parity gate.
const pinnedPlatformRuleBundleFingerprint = "fca29dbdd1ece3bb568f703d3fb56cb0e230968fc8466f7043f75cddca1678af"

func TestBuiltinRuleBundleMatchesPlatformParityFingerprint(t *testing.T) {
	bundle := BuiltinRuleBundle()
	if bundle.RulesetVersion != RulesetVersion {
		t.Fatalf("built-in ruleset version = %q, want %q", bundle.RulesetVersion, RulesetVersion)
	}
	if got := RuleBundleFingerprint(bundle); got != pinnedPlatformRuleBundleFingerprint {
		t.Fatalf("built-in rule bundle fingerprint = %q, want pinned platform %q", got, pinnedPlatformRuleBundleFingerprint)
	}
	if err := ResetToBuiltinRuleBundle(); err != nil {
		t.Fatalf("enable built-in rule bundle: %v", err)
	}
	if got := RuleBundleFingerprint(CurrentRuleBundle()); got != pinnedPlatformRuleBundleFingerprint {
		t.Fatalf("current rule bundle fingerprint = %q, want %q", got, pinnedPlatformRuleBundleFingerprint)
	}
}

func TestAnalyzedResultCarriesTheCurrentRuleBundleFingerprint(t *testing.T) {
	result := Analyze(Capture{
		ID: "fingerprint-contract", Direction: DirectionRequest, Complete: true,
		Units: []Unit{{
			ID: "unit-1", Kind: UnitText, Role: "user",
			Text: "Review the approved local security policy.", Complete: true,
		}},
	})
	if result.Status != CoverageComplete ||
		result.RulesetFingerprint != CurrentRuleFingerprint() ||
		result.RulesetFingerprint != pinnedPlatformRuleBundleFingerprint {
		t.Fatalf("analysis rule identity = %#v", result)
	}
}
