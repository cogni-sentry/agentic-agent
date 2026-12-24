package aimatch

import "testing"

// This value is pinned independently in both agentic-agent and
// agentic-server. Updating one side's built-in regex rules without updating the
// platform-identical bundle fails this parity gate.
const pinnedPlatformRuleBundleFingerprint = "54d3d6caa3e2811fd4ef7d662def5c1b9d2344296c8ed81eedccc774bb2379a9"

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
