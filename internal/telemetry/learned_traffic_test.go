package telemetry

import (
	"testing"
	"time"

	"agentic-agent/internal/proxypolicy"
)

func TestLearnedTrafficDecisionRequiresMatchingAppHostPortAndFreshState(t *testing.T) {
	now := time.Now().UTC()
	policy, err := proxypolicy.Normalize(proxypolicy.Policy{
		Configured: false,
		LearnedTrafficTargets: []proxypolicy.LearnedTrafficTarget{
			{
				AppID: "browser", Host: "www.baidu.com", Port: 443,
				Decision: "direct", Confidence: "confirmed",
				ExpiresAt: now.Add(time.Minute), UpdatedAt: now,
			},
			{
				AppID: "browser", Host: "mixed.example.com", Port: 443,
				Decision: "audit", Confidence: "mixed",
				ExpiresAt: now.Add(time.Minute), UpdatedAt: now,
			},
			{
				AppID: "browser", Host: "expired.example.com", Port: 443,
				Decision: "direct", Confidence: "confirmed",
				ExpiresAt: now.Add(-time.Second), UpdatedAt: now.Add(-time.Minute),
			},
		},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	store := NewStore(1, now, "", "", "", "", nil)
	store.ApplyGatewayPolicy(policy)

	decision, confidence, _, ok := store.LearnedTrafficDecision(
		ProcessInfo{AppID: "browser"}, "www.baidu.com", 443,
	)
	if !ok || decision != "direct" || confidence != "confirmed" {
		t.Fatalf("direct learned decision = %q %q %t", decision, confidence, ok)
	}
	if decision, confidence, _, ok = store.LearnedTrafficDecision(
		ProcessInfo{AppID: "browser"}, "mixed.example.com", 443,
	); !ok || decision != "audit" || confidence != "mixed" {
		t.Fatalf("mixed learned decision = %q %q %t", decision, confidence, ok)
	}
	if _, _, _, ok = store.LearnedTrafficDecision(
		ProcessInfo{AppID: "other"}, "www.baidu.com", 443,
	); ok {
		t.Fatal("learned state matched a different application")
	}
	if _, _, _, ok = store.LearnedTrafficDecision(
		ProcessInfo{AppID: "browser"}, "www.baidu.com", 8443,
	); ok {
		t.Fatal("learned state matched a different destination port")
	}
	if _, _, _, ok = store.LearnedTrafficDecision(
		ProcessInfo{AppID: "browser"}, "expired.example.com", 443,
	); ok {
		t.Fatal("expired learned state remained usable")
	}
	if store.GatewayPolicyRevision() == "" {
		t.Fatal("learned-only policy did not produce a revision")
	}
}

func TestLearnedTrafficDecisionNeverDowngradesMixedAudit(t *testing.T) {
	now := time.Now().UTC()
	policy, err := proxypolicy.Normalize(proxypolicy.Policy{
		LearnedTrafficTargets: []proxypolicy.LearnedTrafficTarget{
			{
				AppID: "browser", Host: "mixed.example.com", Port: 443,
				Decision: "direct", Confidence: "confirmed",
				ExpiresAt: now.Add(time.Minute),
			},
			{
				AppID: "browser", Host: "mixed.example.com", Port: 443,
				Decision: "audit", Confidence: "mixed",
				ExpiresAt: now.Add(time.Minute),
			},
		},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	store := NewStore(1, now, "", "", "", "", nil)
	store.ApplyGatewayPolicy(policy)
	decision, confidence, _, ok := store.LearnedTrafficDecision(
		ProcessInfo{AppID: "browser"}, "mixed.example.com", 443,
	)
	if !ok || decision != "audit" || confidence != "mixed" {
		t.Fatalf("strongest learned state = %q %q %t", decision, confidence, ok)
	}
}

func TestLearnedTrafficDecisionSharesByAppAcrossHelperPaths(t *testing.T) {
	now := time.Now().UTC()
	policy, err := proxypolicy.Normalize(proxypolicy.Policy{
		LearnedTrafficTargets: []proxypolicy.LearnedTrafficTarget{
			{
				AppID:       "com.example.agent",
				ProcessPath: "/Applications/Agent.app/Contents/MacOS/Agent",
				Host:        "www.example.com", Port: 443,
				Decision: "direct", Confidence: "confirmed",
				ExpiresAt: now.Add(time.Minute),
			},
			{
				AppID:       "com.example.agent",
				ProcessPath: "/Applications/Agent.app/Contents/Frameworks/Helper.app/Contents/MacOS/Helper",
				Host:        "api.ai.example", Port: 443,
				Decision: "audit", Confidence: "confirmed",
				ExpiresAt: now.Add(time.Minute),
			},
		},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	store := NewStore(1, now, "", "", "", "", nil)
	store.ApplyGatewayPolicy(policy)

	helper := ProcessInfo{
		AppID:      "com.example.agent",
		Executable: "/Applications/Agent.app/Contents/Frameworks/Helper.app/Contents/MacOS/Helper",
	}
	if decision, _, _, ok := store.LearnedTrafficDecision(
		helper, "www.example.com", 443,
	); !ok || decision != "direct" {
		t.Fatalf("helper direct decision = %q, ok=%t", decision, ok)
	}
	main := ProcessInfo{
		AppID:      "com.example.agent",
		Executable: "/Applications/Agent.app/Contents/MacOS/Agent",
	}
	if decision, _, _, ok := store.LearnedTrafficDecision(
		main, "api.ai.example", 443,
	); !ok || decision != "audit" {
		t.Fatalf("main audit decision = %q, ok=%t", decision, ok)
	}
}
