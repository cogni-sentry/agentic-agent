package aimatch

import "testing"

// This value is pinned independently in both agentic-agent and
// agentic-server. Updating one side's built-in regex rules without updating the
// platform-identical bundle fails this parity gate.
const pinnedPlatformRuleBundleFingerprint = "80913ae0bda53b29b3b9f736d47d03235e454b8b5f86cc9f08bf5df0dd2aa325"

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
