package proxypolicy

import (
	"testing"
	"time"
)

func TestExternalAccessPolicyCanonicalizesAndPrefersExactAPI(t *testing.T) {
	now := time.Now().UTC()
	policy, err := NormalizeExternalAccess(ExternalAccessPolicy{
		Enabled: true, Rules: []ExternalAccessRule{
			{ID: "domain", AgentID: "app:codex", Host: "*.example.test", Action: ExternalAccessAllow, Enabled: true},
			{ID: "block-upload", AgentID: "app:codex", Host: "api.example.test", Method: "post",
				APIPath: "/v1/files/42/upload?token=secret", Action: ExternalAccessBlock, Enabled: true},
		}, UpdatedAt: now,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if got := policy.Rules[1].APIPath; got != "/v1/files/:id/upload" {
		t.Fatalf("canonical API path = %q", got)
	}
	for _, rule := range policy.Rules {
		if rule.Host == "api.example.test" && rule.Method != "POST" {
			t.Fatalf("method was not canonicalized: %#v", rule)
		}
	}

	action, ruleID, source := ExternalAccessDecision(
		policy, "app:codex", "API.EXAMPLE.TEST:443", "POST", "/v1/files/42/upload",
	)
	if action != ExternalAccessBlock || ruleID != "block-upload" || source != "external-access-api" {
		t.Fatalf("API decision = %s/%s/%s", action, ruleID, source)
	}
	action, ruleID, size := ExternalAccessDecision(
		policy, "app:codex", "other.example.test", "GET", "/health",
	)
	if action != ExternalAccessAllow || ruleID != "domain" || size != "external-access-domain" {
		t.Fatalf("domain decision = %s/%s/%s", action, ruleID, size)
	}
}

func TestCanonicalAPIPathNormalizesPaddedOpaqueResourceIDs(t *testing.T) {
	input := "/v1/pages/ChVDaHJvbWUvMTU5LjAuODE1NC4xMTMSbAmc7Uo7saTTuBINDZSQkvoqBhgFIAcoBhgFIAMoAxINDZSQkvoqBhgFIAUoAhIPDZFhlU4qCBgBIAAoBjgGEg8NvYWDDyoIGAEgACgFOAAh2hRydwEm7kcp2hRydwEm7kcyAA=="
	if got := CanonicalAPIPath(input); got != "/v1/pages/:id" {
		t.Fatalf("canonical padded resource path = %q", got)
	}
	if got := CanonicalAPIPath("/v1/model/responses"); got != "/v1/model/responses" {
		t.Fatalf("ordinary API path changed to %q", got)
	}
}

func TestExternalAccessPolicyNeverCreatesGlobalBlock(t *testing.T) {
	policy, err := NormalizeExternalAccess(ExternalAccessPolicy{
		Enabled: true, DefaultAction: ExternalAccessBlock,
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	action, ruleID, source := ExternalAccessDecision(policy, "app:codex", "private.example.test", "POST", "/v1/data")
	if action != ExternalAccessAllow || ruleID != "" || source != "external-access-default" {
		t.Fatalf("decision = %s/%s/%s", action, ruleID, source)
	}
}

func TestDisabledExternalAccessDoesNotCreateUnstablePolicyRevision(t *testing.T) {
	updatedAt := time.Now().UTC()
	base := Policy{Configured: true, TrafficEnabled: true, UpdatedAt: updatedAt}
	first, err := Normalize(base, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	second, err := Normalize(base, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if first.Revision != second.Revision || !first.ExternalAccess.UpdatedAt.IsZero() {
		t.Fatalf("revision changed: %q != %q; external=%#v", first.Revision, second.Revision, first.ExternalAccess)
	}
}

func TestExplicitBlockOutranksMoreSpecificAllow(t *testing.T) {
	now := time.Now().UTC()
	policy, err := NormalizeExternalAccess(ExternalAccessPolicy{
		Enabled: true, DefaultAction: ExternalAccessBlock,
		Rules: []ExternalAccessRule{
			{ID: "exact", AgentID: "app:codex", Host: "api.example.test", Action: ExternalAccessAllow, Enabled: true, UpdatedAt: now},
			{ID: "wildcard", AgentID: "app:codex", Host: "*.example.test", Action: ExternalAccessBlock, Enabled: true, UpdatedAt: now.Add(time.Minute)},
		},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	action, ruleID, _ := ExternalAccessDecision(policy, "app:codex", "api.example.test", "GET", "/health")
	if action != ExternalAccessBlock || ruleID != "wildcard" {
		t.Fatalf("decision=%s/%s", action, ruleID)
	}
	if action, ruleID, matched := ExternalAccessDomainDecision(policy, "app:codex", "api.example.test"); !matched ||
		action != ExternalAccessBlock || ruleID != "wildcard" {
		t.Fatalf("opaque decision = %s/%s/%v, want wildcard block", action, ruleID, matched)
	}
}

func TestAgentBlockCannotBeOverriddenOnOpaqueTraffic(t *testing.T) {
	now := time.Now().UTC()
	policy, err := NormalizeExternalAccess(ExternalAccessPolicy{
		Enabled: true, DefaultAction: ExternalAccessAllow,
		Rules: []ExternalAccessRule{
			{ID: "block-agent", AgentID: "app:codex", Host: "*", Action: ExternalAccessBlock, Enabled: true, UpdatedAt: now},
			{ID: "allow-exact", AgentID: "app:codex", Host: "api.example.test", Action: ExternalAccessAllow, Enabled: true, UpdatedAt: now.Add(time.Minute)},
		},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if !ExternalAccessDomainBlocked(policy, "app:codex", "api.example.test") {
		t.Fatal("exact domain allow overrode the agent-wide block before TLS inspection")
	}
	action, ruleID, matched := ExternalAccessDomainDecision(policy, "app:codex", "api.example.test")
	if !matched || action != ExternalAccessBlock || ruleID != "block-agent" {
		t.Fatalf("opaque decision = %s/%s/%v, want block-agent", action, ruleID, matched)
	}
}

func TestAgentBlockStopsEveryEndpointAndCannotBeOverridden(t *testing.T) {
	now := time.Now().UTC()
	policy, err := NormalizeExternalAccess(ExternalAccessPolicy{
		Enabled: true, Rules: []ExternalAccessRule{
			{ID: "block-agent", AgentID: "app:codex", Host: "*", Action: ExternalAccessBlock, Enabled: true},
			{ID: "allow-api", AgentID: "app:codex", Host: "api.example.test", Method: "POST",
				APIPath: "/v1/chat/completions", Action: ExternalAccessAllow, Enabled: true},
		},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	action, ruleID, source := ExternalAccessDecision(
		policy, "app:codex", "api.example.test", "POST", "/v1/chat/completions",
	)
	if action != ExternalAccessBlock || ruleID != "block-agent" || source != "external-access-agent" {
		t.Fatalf("agent block decision = %s/%s/%s", action, ruleID, source)
	}
	action, ruleID, source = ExternalAccessDecision(
		policy, "app:codex", "another.example.test", "GET", "/anything",
	)
	if action != ExternalAccessBlock || ruleID != "block-agent" || source != "external-access-agent" {
		t.Fatalf("second endpoint decision = %s/%s/%s", action, ruleID, source)
	}
	if !ExternalAccessDomainBlocked(policy, "app:codex", "opaque.example.test") {
		t.Fatal("agent block did not apply before TLS inspection")
	}
}

func TestDuplicateTargetKeepsBlockWhenAllowAppearsFirst(t *testing.T) {
	policy, err := NormalizeExternalAccess(ExternalAccessPolicy{
		Enabled: true,
		Rules: []ExternalAccessRule{
			{ID: "allow-first", AgentID: "app:codex", Host: "api.example.test", Method: "POST",
				APIPath: "/v1/upload", Action: ExternalAccessAllow, Enabled: true},
			{ID: "block-second", AgentID: "app:codex", Host: "api.example.test", Method: "POST",
				APIPath: "/v1/upload", Action: ExternalAccessBlock, Enabled: true},
		},
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	action, ruleID, _ := ExternalAccessDecision(
		policy, "app:codex", "api.example.test", "POST", "/v1/upload",
	)
	if action != ExternalAccessBlock || ruleID != "block-second" {
		t.Fatalf("duplicate decision=%s/%s rules=%#v", action, ruleID, policy.Rules)
	}
}

func TestConcreteDomainRuleOwnsAllURLLevelRules(t *testing.T) {
	policy, err := NormalizeExternalAccess(ExternalAccessPolicy{
		Enabled: true,
		Rules: []ExternalAccessRule{
			{ID: "allow-domain", AgentID: "app:codex", Host: "www.bing.com",
				Action: ExternalAccessAllow, Enabled: true},
			{ID: "old-api-block", AgentID: "app:codex", Host: "www.bing.com",
				Method: "GET", APIPath: "/", Action: ExternalAccessBlock, Enabled: true},
			{ID: "other-domain-block", AgentID: "app:codex", Host: "c.bing.com",
				Method: "GET", APIPath: "/c.gif", Action: ExternalAccessBlock, Enabled: true},
		},
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(policy.Rules) != 2 {
		t.Fatalf("domain rules did not prune URL descendants: %#v", policy.Rules)
	}
	action, ruleID, source := ExternalAccessDecision(
		policy, "app:codex", "www.bing.com", "GET", "/",
	)
	if action != ExternalAccessAllow || ruleID != "allow-domain" || source != "external-access-domain" {
		t.Fatalf("domain allow did not cover root URL: %s/%s/%s", action, ruleID, source)
	}
	action, ruleID, _ = ExternalAccessDecision(
		policy, "app:codex", "c.bing.com", "POST", "/another/api",
	)
	if action != ExternalAccessAllow || ruleID != "" {
		t.Fatalf("API-only block affected another API: %s/%s", action, ruleID)
	}
}

func TestExplicitDomainBlockCanBeEnforcedBeforeTLSInspection(t *testing.T) {
	policy := ExternalAccessPolicy{
		Enabled: true, DefaultAction: ExternalAccessAllow,
		Rules: []ExternalAccessRule{{
			ID: "block-private", AgentID: "app:codex", Host: "private.example.test",
			Action: ExternalAccessBlock, Enabled: true,
		}},
	}
	if !ExternalAccessDomainBlocked(policy, "app:codex", "private.example.test") {
		t.Fatal("explicit domain block was not selected before TLS inspection")
	}
	policy.Rules = append(policy.Rules, ExternalAccessRule{
		ID: "allow-model-api", AgentID: "app:codex", Host: "private.example.test",
		Method: "POST", APIPath: "/v1/chat/completions",
		Action: ExternalAccessAllow, Enabled: true,
	})
	if !ExternalAccessDomainBlocked(policy, "app:codex", "private.example.test") {
		t.Fatal("block must remain effective before TLS inspection")
	}
	action, ruleID, source := ExternalAccessDecision(
		policy, "app:codex", "private.example.test", "GET", "/another/url",
	)
	if action != ExternalAccessBlock || ruleID != "block-private" || source != "external-access-domain" {
		t.Fatalf("domain block did not cover every URL: %s/%s/%s", action, ruleID, source)
	}
}

func TestDomainOnlyDecisionNeverUsesDefaultOrExactAPIRules(t *testing.T) {
	policy := ExternalAccessPolicy{
		Enabled: true, DefaultAction: ExternalAccessBlock,
		Rules: []ExternalAccessRule{{
			ID: "allow-exact", AgentID: "app:codex", Host: "private.example.test",
			Method: "POST", APIPath: "/v1/chat/completions",
			Action: ExternalAccessAllow, Enabled: true,
		}},
	}
	action, ruleID, matched := ExternalAccessDomainDecision(
		policy, "app:codex", "private.example.test",
	)
	if matched || action != "" || ruleID != "" {
		t.Fatalf("domain-only decision guessed API rule: %s/%s/%v", action, ruleID, matched)
	}
	policy.Rules = append(policy.Rules, ExternalAccessRule{
		ID: "allow-domain", AgentID: "app:codex", Host: "private.example.test",
		Action: ExternalAccessAllow, Enabled: true,
	})
	action, ruleID, matched = ExternalAccessDomainDecision(
		policy, "app:codex", "private.example.test",
	)
	if !matched || action != ExternalAccessAllow || ruleID != "allow-domain" {
		t.Fatalf("explicit domain decision = %s/%s/%v", action, ruleID, matched)
	}
}

func TestExternalAccessBlockMatchesEquivalentAbsoluteFQDN(t *testing.T) {
	policy, err := NormalizeExternalAccess(ExternalAccessPolicy{
		Enabled: true,
		Rules: []ExternalAccessRule{{
			ID:      "block-example",
			AgentID: "app:example",
			Host:    "api.example.test",
			Action:  ExternalAccessBlock,
			Enabled: true,
		}},
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"api.example.test", "API.EXAMPLE.TEST."} {
		if !ExternalAccessDomainBlocked(policy, "app:example", host) {
			t.Fatalf("domain block missed equivalent host %q", host)
		}
		action, ruleID, source := ExternalAccessDecision(
			policy, "app:example", host, "GET", "/v1/data",
		)
		if action != ExternalAccessBlock || ruleID != "block-example" ||
			source != "external-access-domain" {
			t.Fatalf("observable request %q = (%q, %q, %q)", host, action, ruleID, source)
		}
	}
	if !ExternalAccessDomainBlocked(policy, "app:example", "api.example.test..") {
		t.Fatal("malformed root labels opened a bypass for the blocked domain")
	}

	trailingRule, err := NormalizeExternalAccess(ExternalAccessPolicy{
		Enabled: true,
		Rules: []ExternalAccessRule{{
			ID: "block-trailing-rule", AgentID: "app:example",
			Host: "api.example.test.", Action: ExternalAccessBlock, Enabled: true,
		}},
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if got := trailingRule.Rules[0].Host; got != "api.example.test" {
		t.Fatalf("normalized rule host = %q", got)
	}
	if !ExternalAccessDomainBlocked(trailingRule, "app:example", "api.example.test") {
		t.Fatal("rule with an absolute FQDN did not block its canonical host")
	}
}
