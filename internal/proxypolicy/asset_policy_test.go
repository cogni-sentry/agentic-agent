package proxypolicy

import (
	"testing"
	"time"
)

func TestAssetPolicyDecisionsDoNotRequireDomainRules(t *testing.T) {
	now := time.Date(2026, 12, 9, 2, 0, 0, 0, time.UTC)
	policy, err := Normalize(Policy{
		Configured:          true,
		TrafficEnabled:      true,
		SyncIntervalSeconds: 2,
		AssetDefaultAction:  AssetAuditRequired,
		Assets: []AssetRule{
			{
				AssetID: "codex", AuditPolicy: AssetAuditRequired,
				ProcessPaths: []string{"/Applications/ChatGPT.app"},
				Hosts:        []string{"api.openai.com", "*.openai.com"},
				Ports:        []int{443},
			},
			{
				AssetID: "approved-local-ai", AuditPolicy: AssetBypassAllowed,
				Networks: []string{"10.20.0.0/16"},
				Ports:    []int{443, 8443},
			},
			{
				AssetID: "blocked-ai", AuditPolicy: AssetBlock,
				Hosts: []string{"blocked.example.com"},
			},
		},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(policy.Assets) != 3 || policy.AssetDefaultAction != AssetAuditRequired {
		t.Fatalf("normalized policy = %#v", policy)
	}

	decision := AssetDecisionForTarget(
		&policy,
		"/Applications/ChatGPT.app/Contents/MacOS/ChatGPT",
		"ChatGPT",
		"com.openai.chat",
		"api.openai.com:443",
		"203.0.113.10:443",
	)
	if !decision.Matched || decision.Action != AssetAuditRequired || decision.AssetID != "codex" {
		t.Fatalf("codex decision = %#v", decision)
	}

	decision = AssetDecisionForTarget(
		&policy,
		"",
		"",
		"",
		"anything.example.com:443",
		"10.20.5.8:8443",
	)
	if !decision.Matched || decision.Action != AssetBypassAllowed ||
		decision.AssetID != "approved-local-ai" {
		t.Fatalf("network decision = %#v", decision)
	}

	decision = AssetDecisionForTarget(
		&policy,
		"",
		"",
		"",
		"blocked.example.com:443",
		"203.0.113.20:443",
	)
	if !decision.Matched || decision.Action != AssetBlock {
		t.Fatalf("block decision = %#v", decision)
	}

	decision = AssetDecisionForTarget(
		&policy,
		"/Applications/Unknown.app",
		"Unknown",
		"example.unknown",
		"unknown.example.net:443",
		"198.51.100.8:443",
	)
	if decision.Matched || decision.Action != AssetAuditRequired ||
		decision.Source != "asset-default" {
		t.Fatalf("default decision = %#v", decision)
	}
}

func TestAssetRulePrecedenceIsBlockThenAuditThenBypass(t *testing.T) {
	now := time.Date(2026, 12, 9, 2, 0, 0, 0, time.UTC)
	policy, err := Normalize(Policy{
		Configured:          true,
		TrafficEnabled:      true,
		SyncIntervalSeconds: 2,
		Assets: []AssetRule{
			{AssetID: "a-bypass", AuditPolicy: AssetBypassAllowed, Hosts: []string{"shared.example.com"}},
			{AssetID: "b-audit", AuditPolicy: AssetAuditRequired, Hosts: []string{"shared.example.com"}},
			{AssetID: "c-block", AuditPolicy: AssetBlock, Hosts: []string{"shared.example.com"}},
		},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	decision := AssetDecisionForTarget(
		&policy, "", "", "", "shared.example.com:443", "192.0.2.10:443",
	)
	if decision.AssetID != "c-block" || decision.Action != AssetBlock {
		t.Fatalf("precedence decision = %#v", decision)
	}
}

func TestAssetRuleLatestManagementActionOverridesStaleConflict(t *testing.T) {
	stale := time.Date(2026, 12, 8, 20, 11, 0, 0, time.UTC)
	current := time.Date(2026, 12, 9, 8, 5, 0, 0, time.UTC)
	policy := Policy{
		Configured:         true,
		AssetDefaultAction: AssetAuditRequired,
		Assets: []AssetRule{
			{
				AssetID: "audit-public-ai", AuditPolicy: AssetAuditRequired,
				Hosts: []string{"api.deepseek.com"}, Ports: []int{443},
				UpdatedAt: stale,
			},
			{
				AssetID: "network:deepseek", AuditPolicy: AssetBypassAllowed,
				Hosts: []string{"api.deepseek.com"}, UpdatedAt: current,
			},
		},
	}
	decision := AssetDecisionForTarget(
		&policy, "", "", "", "api.deepseek.com:443", "203.0.113.10:443",
	)
	if decision.AssetID != "network:deepseek" || decision.Action != AssetBypassAllowed {
		t.Fatalf("latest asset rule did not override stale conflict: %#v", decision)
	}
}

func TestAssetPortRuleUsesTargetPortWhenHostHasNoPort(t *testing.T) {
	policy, err := Normalize(Policy{
		Configured:          true,
		TrafficEnabled:      true,
		SyncIntervalSeconds: 2,
		AssetDefaultAction:  AssetAuditRequired,
		Assets: []AssetRule{{
			AssetID:     "known-non-ai",
			AuditPolicy: AssetBypassAllowed,
			Hosts:       []string{"example.org"},
			Ports:       []int{443},
		}},
	}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	decision := AssetDecisionForTarget(
		&policy, "", "", "", "example.org", "203.0.113.10:443",
	)
	if !decision.Matched || decision.Action != AssetBypassAllowed {
		t.Fatalf("decision = %#v", decision)
	}
}

func TestAssetPolicyRejectsAmbiguousOrInvalidRules(t *testing.T) {
	now := time.Now().UTC()
	for name, policy := range map[string]Policy{
		"missing mapping": {
			Configured: true, TrafficEnabled: true, SyncIntervalSeconds: 2,
			Assets: []AssetRule{{AssetID: "asset", AuditPolicy: AssetAuditRequired}},
		},
		"duplicate asset": {
			Configured: true, TrafficEnabled: true, SyncIntervalSeconds: 2,
			Assets: []AssetRule{
				{AssetID: "asset", AuditPolicy: AssetAuditRequired, Hosts: []string{"a.example.com"}},
				{AssetID: "asset", AuditPolicy: AssetBypassAllowed, Hosts: []string{"b.example.com"}},
			},
		},
		"invalid action": {
			Configured: true, TrafficEnabled: true, SyncIntervalSeconds: 2,
			Assets: []AssetRule{{AssetID: "asset", AuditPolicy: "allow", Hosts: []string{"a.example.com"}}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Normalize(policy, now); err == nil {
				t.Fatal("Normalize succeeded")
			}
		})
	}
}
