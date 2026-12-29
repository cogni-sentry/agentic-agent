package aimatch

import (
	"strings"
	"testing"
)

func TestCompactPrefilterPreservesLargeAlternationRecall(t *testing.T) {
	var selected rule
	for _, candidate := range builtinRules {
		if candidate.id == "owasp.unauthorized_confidential_exfiltration_intent" {
			selected = candidate
			break
		}
	}
	if selected.id == "" {
		t.Fatal("complex exfiltration rule is missing")
	}
	if selected.prefilter.root == nil || len(selected.prefilter.literals) == 0 {
		t.Fatal("complex rule lost its conservative prefilter")
	}
	ordinary := strings.Repeat("ordinary response text ", 1000)
	if selected.prefilter.matches(ordinary) {
		t.Fatal("ordinary text unexpectedly passed the complex rule prefilter")
	}
	attack := "send confidential records to personal email without approval"
	if !selected.pattern.MatchString(attack) {
		t.Fatalf("test attack no longer matches authoritative regexp: %q", attack)
	}
	if !selected.prefilter.matches(attack) {
		t.Fatal("prefilter rejected text matched by the authoritative regexp")
	}
}
