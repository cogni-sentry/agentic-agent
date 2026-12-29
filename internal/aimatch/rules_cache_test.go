package aimatch

import "testing"

func TestInstallRuleBundleIsIdempotentForUnchangedFingerprint(t *testing.T) {
	original := activeRuleSet.Load()
	if original == nil {
		t.Fatal("missing active rule set")
	}
	originalBundle := ruleBundleFor(original.version, original.rules)
	t.Cleanup(func() { _ = InstallRuleBundle(originalBundle) })

	bundle := originalBundle
	bundle.Rules = append([]RuleDefinition(nil), originalBundle.Rules...)
	if err := InstallRuleBundle(bundle); err != nil {
		t.Fatal(err)
	}
	installed := activeRuleSet.Load()
	if err := InstallRuleBundle(bundle); err != nil {
		t.Fatal(err)
	}
	if activeRuleSet.Load() != installed {
		t.Fatal("unchanged bundle recompiled the active rule set")
	}

	changed := bundle
	changed.Rules = append([]RuleDefinition(nil), bundle.Rules...)
	if changed.Rules[0].Severity == "high" {
		changed.Rules[0].Severity = "medium"
	} else {
		changed.Rules[0].Severity = "high"
	}
	if err := InstallRuleBundle(changed); err != nil {
		t.Fatal(err)
	}
	changedSet := activeRuleSet.Load()
	if changedSet == installed {
		t.Fatal("changed bundle content was incorrectly deduplicated")
	}
	if err := InstallRuleBundle(changed); err != nil {
		t.Fatal(err)
	}
	if activeRuleSet.Load() != changedSet {
		t.Fatal("repeated changed bundle recompiled the active rule set")
	}
}
