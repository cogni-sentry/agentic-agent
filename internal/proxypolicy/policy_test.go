package proxypolicy

import (
	"testing"
	"time"
)

func TestNormalizeAndDecideProxyPolicy(t *testing.T) {
	policy, err := Normalize(Policy{
		Configured: true, TrafficEnabled: true,
		Domains: []DomainRule{
			{Pattern: "*.Example.com", Enabled: false},
			{Pattern: "API.example.com:443", Enabled: true},
		},
		Processes: []ProcessRule{
			{Path: "/Applications/Agent.app", Enabled: true},
			{Name: "worker", Enabled: false},
		},
	}, time.Unix(1, 0))
	if err != nil {
		t.Fatal(err)
	}
	if policy.Revision == "" || len(policy.Domains) != 2 || len(policy.Processes) != 2 {
		t.Fatalf("policy = %#v", policy)
	}
	if policy.QUICDowngradeEnabled() ||
		policy.DowngradeQUIC == nil || *policy.DowngradeQUIC {
		t.Fatalf("QUIC downgrade did not default off: %#v", policy.DowngradeQUIC)
	}
	if enabled, matched := ProcessDecision(&policy, "/Applications/Agent.app/Contents/MacOS/agent", "agent", "app"); !matched || !enabled {
		t.Fatalf("process decision = enabled %v matched %v", enabled, matched)
	}
	if enabled, matched := DomainDecision(&policy, "api.example.com:443"); !matched || !enabled {
		t.Fatalf("domain exact decision = enabled %v matched %v", enabled, matched)
	}
	if enabled, matched := DomainDecision(&policy, "www.example.com:443"); !matched || enabled {
		t.Fatalf("domain wildcard decision = enabled %v matched %v", enabled, matched)
	}
}

func TestNormalizePreservesExplicitQUICDowngradeDisable(t *testing.T) {
	disabled := false
	policy, err := Normalize(Policy{
		Configured: true, TrafficEnabled: true,
		DowngradeQUIC: &disabled,
	}, time.Unix(1, 0))
	if err != nil {
		t.Fatal(err)
	}
	if policy.QUICDowngradeEnabled() || policy.DowngradeQUIC == nil ||
		*policy.DowngradeQUIC {
		t.Fatalf("explicit QUIC downgrade disable was lost: %#v", policy.DowngradeQUIC)
	}
}

func TestNormalizePreservesExplicitQUICDowngradeEnable(t *testing.T) {
	enabled := true
	policy, err := Normalize(Policy{
		Configured: true, TrafficEnabled: true,
		DowngradeQUIC: &enabled,
	}, time.Unix(1, 0))
	if err != nil {
		t.Fatal(err)
	}
	if !policy.QUICDowngradeEnabled() || policy.DowngradeQUIC == nil ||
		!*policy.DowngradeQUIC {
		t.Fatalf("explicit QUIC downgrade enable was lost: %#v", policy.DowngradeQUIC)
	}
}

func TestNormalizeNonAIBypassWhitelistIsExactAndApplicationScoped(t *testing.T) {
	rules, err := NormalizeNonAIBypassRules([]NonAIBypassRule{
		{
			AppID: "com.example.agent", Host: "Telemetry.Example.com.",
			Enabled: true,
		},
		{
			ProcessPath: "/Applications/Example.app",
			Host:        "cdn.example.com", Port: 8443, Enabled: true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 2 {
		t.Fatalf("normalized whitelist = %#v", rules)
	}
	foundDefaultPort := false
	for _, rule := range rules {
		if rule.AppID == "com.example.agent" && rule.Port == 443 {
			foundDefaultPort = true
		}
	}
	if !foundDefaultPort {
		t.Fatalf("default port was not normalized: %#v", rules)
	}
	if !NonAIBypassDecision(
		rules, "com.example.agent", "/Applications/Agent.app/bin/agent",
		"telemetry.example.com", 443,
	) {
		t.Fatal("exact app + host whitelist did not match")
	}
	for _, testCase := range []struct {
		app, path, host string
		port            int
	}{
		{"com.example.other", "/Applications/Other.app/bin/agent", "telemetry.example.com", 443},
		{"com.example.agent", "/Applications/Agent.app/bin/agent", "telemetry.example.com", 8443},
		{"com.example.agent", "/Applications/Agent.app/bin/agent", "telemetry.example.com.evil", 443},
	} {
		if NonAIBypassDecision(
			rules, testCase.app, testCase.path, testCase.host, testCase.port,
		) {
			t.Fatalf("over-broad whitelist match: %#v", testCase)
		}
	}
	if _, err := NormalizeNonAIBypassRules([]NonAIBypassRule{{
		AppID: "com.example.agent", Host: "*.example.com", Enabled: true,
	}}); err == nil {
		t.Fatal("wildcard provider domain was accepted for non-AI bypass")
	}
	strict, err := NormalizeNonAIBypassRules([]NonAIBypassRule{{
		AppID: "com.example.agent", ProcessPath: "/Applications/Example.app",
		Host: "telemetry.example.com", Enabled: true,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if NonAIBypassDecision(
		strict, "com.example.agent", "/Applications/Other.app/bin/helper",
		"telemetry.example.com", 443,
	) {
		t.Fatal("matching only one of two populated application identity constraints bypassed MITM")
	}
}

func TestNormalizeDecodesURLSerializedWildcard(t *testing.T) {
	policy, err := Normalize(Policy{
		Configured: true, TrafficEnabled: true,
		Domains: []DomainRule{{Pattern: "%2a.qianwen.com", Enabled: true}},
	}, time.Unix(1, 0))
	if err != nil {
		t.Fatal(err)
	}
	if len(policy.Domains) != 1 || policy.Domains[0].Pattern != "*.qianwen.com" {
		t.Fatalf("normalized domains = %#v", policy.Domains)
	}
	if enabled, matched := DomainDecision(&policy, "chat2-api.qianwen.com:443"); !matched || !enabled {
		t.Fatalf("wildcard decision = enabled %v matched %v", enabled, matched)
	}
}

func TestExactDomainRuleOutranksWildcardEvenWhenShorter(t *testing.T) {
	policy, err := Normalize(Policy{
		Configured: true, TrafficEnabled: true,
		Domains: []DomainRule{
			{Pattern: "a.com", Enabled: true},
			{Pattern: "*.a.com", Enabled: false},
		},
	}, time.Unix(1, 0))
	if err != nil {
		t.Fatal(err)
	}
	enabled, pattern, matched := DomainDecisionWithPattern(&policy, "a.com:443")
	if !matched || !enabled || pattern != "a.com" {
		t.Fatalf("exact decision = enabled %v pattern %q matched %v", enabled, pattern, matched)
	}
}

func TestDisabledPolicyIsNotApplied(t *testing.T) {
	policy, err := Normalize(Policy{
		Configured: false,
		Domains:    []DomainRule{{Pattern: "example.com", Enabled: true}},
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if policy.Configured || policy.Revision != "" || len(policy.Domains) != 0 {
		t.Fatalf("disabled policy = %#v", policy)
	}
	if enabled, matched := DomainDecision(&policy, "example.com"); enabled || matched {
		t.Fatalf("disabled decision = enabled %v matched %v", enabled, matched)
	}
}

func TestProcessProofRulesRemainActiveWithoutTrafficPolicy(t *testing.T) {
	policy, err := Normalize(Policy{
		Configured: false,
		ProcessProofRules: []ProcessProofRule{{
			AID: "ag:a:managed-codex", AppID: "com.openai.codex",
			ProcessPath: "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT", Enabled: true,
		}},
		UpdatedAt: time.Unix(10, 0),
	}, time.Unix(20, 0))
	if err != nil {
		t.Fatal(err)
	}
	if policy.Configured || policy.Revision == "" || len(policy.ProcessProofRules) != 1 {
		t.Fatalf("selective signing policy = %#v", policy)
	}
	aid, matched := ProcessProofDecision(
		&policy,
		"/Applications/ChatGPT.app/Contents/MacOS/ChatGPT",
		"com.openai.codex", "", "",
	)
	if !matched || aid != "ag:a:managed-codex" {
		t.Fatalf("managed process proof decision = aid %q matched %v", aid, matched)
	}
	if _, matched := ProcessProofDecision(
		&policy,
		"/Applications/Other.app/Contents/MacOS/Other",
		"com.openai.codex", "", "",
	); matched {
		t.Fatal("different executable path was signed by the managed App ID rule")
	}
	if _, matched := ProcessProofDecision(
		&policy,
		"/Applications/ChatGPT.app/Contents/MacOS/ChatGPT",
		"com.example.unmanaged", "", "",
	); matched {
		t.Fatal("unmanaged App ID was signed")
	}
}

func TestProcessProofRuleRequiresEveryPopulatedCriterion(t *testing.T) {
	policy, err := Normalize(Policy{
		ProcessProofRules: []ProcessProofRule{{
			AID: "ag:a:managed", AppID: "com.example.agent", TeamID: "TEAM-A",
			ExecutableHash: "abc123", Enabled: true,
		}},
		UpdatedAt: time.Unix(10, 0),
	}, time.Unix(20, 0))
	if err != nil {
		t.Fatal(err)
	}
	if _, matched := ProcessProofDecision(&policy, "", "com.example.agent", "TEAM-B", "abc123"); matched {
		t.Fatal("team mismatch was signed")
	}
	if _, matched := ProcessProofDecision(&policy, "", "com.example.agent", "TEAM-A", "different"); matched {
		t.Fatal("hash mismatch was signed")
	}
	if aid, matched := ProcessProofDecision(&policy, "", "com.example.agent", "TEAM-A", "abc123"); !matched || aid != "ag:a:managed" {
		t.Fatalf("matching process = aid %q matched %v", aid, matched)
	}
}

func TestPolicyRevisionIsStableAndSemantic(t *testing.T) {
	now := time.Unix(10, 0)
	first, err := Normalize(Policy{
		Configured: true, TrafficEnabled: true,
		Domains: []DomainRule{{Pattern: "b.example.com", Enabled: true}, {Pattern: "a.example.com", Enabled: false}},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Normalize(Policy{
		Configured: true, TrafficEnabled: true, UpdatedAt: now,
		Domains: []DomainRule{{Pattern: "a.example.com", Enabled: false}, {Pattern: "b.example.com", Enabled: true}},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if first.Revision != second.Revision {
		t.Fatalf("revision changed for equivalent policy: %s != %s", first.Revision, second.Revision)
	}
	second.TrafficEnabled = false
	third, err := Normalize(second, now)
	if err != nil {
		t.Fatal(err)
	}
	if third.Revision == first.Revision {
		t.Fatal("revision did not change after semantic update")
	}
}

func TestNormalizeAndMatchPrivateNetworks(t *testing.T) {
	policy, err := Normalize(Policy{
		Configured: true, TrafficEnabled: true,
		PrivateNetworks: []string{"10.20.4.8/16", "fc00::1/64", "10.20.4.8/16"},
	}, time.Unix(1, 0))
	if err != nil {
		t.Fatal(err)
	}
	if got := policy.PrivateNetworks; len(got) != 2 || got[0] != "10.20.0.0/16" || got[1] != "fc00::/64" {
		t.Fatalf("private networks = %#v", got)
	}
	for _, target := range []string{"10.20.1.9:443", "[10.20.1.9]:443"} {
		if enabled, matched := PrivateNetworkDecision(&policy, target); !matched || !enabled {
			t.Fatalf("private target %q = enabled %v matched %v", target, enabled, matched)
		}
	}
	if _, matched := PrivateNetworkDecision(&policy, "10.21.1.9:443"); matched {
		t.Fatal("unselected private target matched policy")
	}
	if _, err := Normalize(Policy{
		Configured: true, PrivateNetworks: []string{"8.8.8.0/24"},
	}, time.Unix(1, 0)); err == nil {
		t.Fatal("public network was accepted as a private proxy target")
	}
}

func TestProcessDecisionMatchesWindowsPathsOnAnyPlatform(t *testing.T) {
	policy, err := Normalize(Policy{
		Configured: true, TrafficEnabled: true,
		Processes: []ProcessRule{{
			Path: `C:\Program Files\Agent\agent.exe`, Enabled: true,
		}},
	}, time.Unix(1, 0))
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []string{
		`C:\Program Files\Agent\agent.exe`,
		`C:/Program Files/Agent/agent.exe`,
		`c:\program files\agent\agent.exe`,
	} {
		if enabled, matched := ProcessDecision(&policy, candidate, "", ""); !matched || !enabled {
			t.Fatalf("Windows process %q = enabled %v matched %v", candidate, enabled, matched)
		}
	}
}

func TestProcessDecisionSurvivesWindowsAppPackageUpgrade(t *testing.T) {
	oldPath := `C:\Program Files\WindowsApps\OpenAI.Codex_26.1103.7773.0_x64__2p2nqsd0c76g0\app\ChatGPT.exe`
	currentPath := `C:\Program Files\WindowsApps\OpenAI.Codex_26.1111.2228.0_x64__2p2nqsd0c76g0\app\ChatGPT.exe`
	if CanonicalProcessPath(oldPath) != CanonicalProcessPath(currentPath) {
		t.Fatalf("versioned WindowsApps paths did not normalize: %q != %q",
			CanonicalProcessPath(oldPath), CanonicalProcessPath(currentPath))
	}
	policy, err := Normalize(Policy{
		Configured: true, TrafficEnabled: true,
		Processes: []ProcessRule{
			{Path: oldPath, Enabled: false},
			{Path: currentPath, Enabled: true},
		},
	}, time.Unix(1, 0))
	if err != nil {
		t.Fatal(err)
	}
	if enabled, matched := ProcessDecision(&policy, currentPath, "ChatGPT", ""); !matched || !enabled {
		t.Fatalf("updated app = enabled %v matched %v", enabled, matched)
	}
	if len(policy.Processes) != 1 {
		t.Fatalf("equivalent package versions were not deduplicated: %#v", policy.Processes)
	}
}

func TestProcessDecisionSurvivesHashVersionedCliInstall(t *testing.T) {
	oldPath := `C:\Users\me\AppData\Local\OpenAI\Codex\bin\5449c1f0f26f1f98\codex.exe`
	currentPath := `C:\Users\me\AppData\Local\OpenAI\Codex\bin\c38161ad8494f88c\codex.exe`
	if CanonicalProcessPath(oldPath) != CanonicalProcessPath(currentPath) {
		t.Fatalf("hash-versioned paths did not normalize: %q != %q",
			CanonicalProcessPath(oldPath), CanonicalProcessPath(currentPath))
	}
	policy, err := Normalize(Policy{
		Configured: true, TrafficEnabled: true,
		Processes: []ProcessRule{{Path: oldPath, Enabled: true}},
	}, time.Unix(1, 0))
	if err != nil {
		t.Fatal(err)
	}
	if enabled, matched := ProcessDecision(&policy, currentPath, "codex", ""); !matched || !enabled {
		t.Fatalf("updated CLI = enabled %v matched %v", enabled, matched)
	}
}
