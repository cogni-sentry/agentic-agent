package explicit

import (
	"strings"
	"testing"

	"agentic-agent/internal/aimatch"
)

func TestLocalAIRegexDefaultsOnAndMatchesBothSidesWithoutManagement(t *testing.T) {
	original := aimatch.CurrentRuleBundle()
	t.Cleanup(func() { _ = aimatch.InstallRuleBundle(original) })

	// Simulate stale process state from an older/custom bundle. Constructing a
	// fresh terminal must still enable the canonical built-in rules even though
	// no management credentials or connectivity are configured.
	custom := aimatch.BuiltinRuleBundle()
	custom.RulesetVersion = "stale-custom-before-startup"
	custom.Rules = custom.Rules[:1]
	if err := aimatch.InstallRuleBundle(custom); err != nil {
		t.Fatal(err)
	}
	if _, err := NewProxy(Config{GatewayOptional: true}); err != nil {
		t.Fatalf("create standalone terminal proxy: %v", err)
	}
	bundle := aimatch.CurrentRuleBundle()
	if bundle.RulesetVersion != aimatch.RulesetVersion ||
		aimatch.RuleBundleFingerprint(bundle) !=
			aimatch.RuleBundleFingerprint(aimatch.BuiltinRuleBundle()) {
		t.Fatalf("standalone startup did not enable built-in rules: %#v", bundle)
	}

	const secret = "sk-proj-abcdefghijklmnop1234"
	requestBody := []byte(`{"model":"deepseek-chat","messages":[{"role":"user","content":"request contains ` + secret + `"}]}`)
	responseBody := []byte(`{"choices":[{"message":{"role":"assistant","content":"response contains ` + secret + `"}}]}`)
	request := localAIReportRegexResult(
		"default-request", aimatch.DirectionRequest, "messages",
		requestBody, nil, map[string][]string{"Content-Type": {"application/json"}},
		nil, 0, true, "", "",
	)
	response := localAIReportRegexResult(
		"default-response", aimatch.DirectionResponse, "messages",
		nil, responseBody, nil,
		map[string][]string{"Content-Type": {"application/json"}},
		200, true, "", "",
	)
	for name, result := range map[string]aimatch.Result{
		"request": request, "response": response,
	} {
		if result.Status != aimatch.CoverageComplete ||
			result.RulesetVersion != aimatch.RulesetVersion ||
			!resultHasBuiltInCredential(result) {
			t.Fatalf("%s default local regex = %#v", name, result)
		}
		for _, match := range result.Matches {
			if !strings.Contains(match.MatchedText, secret) {
				t.Fatalf("%s match lost raw evidence: %#v", name, match)
			}
		}
	}
}

func resultHasBuiltInCredential(result aimatch.Result) bool {
	for _, match := range result.Matches {
		if match.RuleID == "secret.provider-token" &&
			match.EvidenceClass == aimatch.EvidenceDeterministic &&
			match.Category == "credential" {
			return true
		}
	}
	return false
}
