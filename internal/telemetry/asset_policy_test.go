package telemetry

import (
	"testing"
	"time"

	"agentic-agent/internal/proxypolicy"
)

func TestGatewayAssetPolicyDrivesRouteBeforeLegacyDomainRules(t *testing.T) {
	store := NewStore(1, time.Now(), "gateway:8443", "gateway", "", "", nil)
	now := time.Now().UTC()
	policy, err := proxypolicy.Normalize(proxypolicy.Policy{
		Configured:          true,
		TrafficEnabled:      true,
		SyncIntervalSeconds: 2,
		AssetDefaultAction:  proxypolicy.AssetAuditRequired,
		Assets: []proxypolicy.AssetRule{
			{
				AssetID: "audit-ai", AuditPolicy: proxypolicy.AssetAuditRequired,
				ProcessPaths: []string{"/Applications/Audit.app"},
				Hosts:        []string{"audit.example.com"},
			},
			{
				AssetID: "bypass-ai", AuditPolicy: proxypolicy.AssetBypassAllowed,
				Hosts: []string{"direct.example.com"},
			},
			{
				AssetID: "block-ai", AuditPolicy: proxypolicy.AssetBlock,
				Hosts: []string{"blocked.example.com"},
			},
		},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	store.ApplyGatewayPolicy(policy)

	process := ProcessInfo{
		Name:       "Audit",
		Executable: "/Applications/Audit.app/Contents/MacOS/Audit",
	}
	audit, ok := store.AssetDecisionForTarget(
		process, "audit.example.com:443", "203.0.113.10:443",
	)
	if !ok || audit.Action != proxypolicy.AssetAuditRequired {
		t.Fatalf("audit decision = %#v, ok=%v", audit, ok)
	}
	if enabled, source := store.ProxyEnabledForTarget(
		process, "audit.example.com:443", "203.0.113.10:443",
	); !enabled || source != "asset:audit-ai" {
		t.Fatalf("audit route = %v %q", enabled, source)
	}

	bypass, ok := store.AssetDecisionForTarget(
		ProcessInfo{}, "direct.example.com:443", "203.0.113.11:443",
	)
	if !ok || bypass.Action != proxypolicy.AssetBypassAllowed {
		t.Fatalf("bypass decision = %#v, ok=%v", bypass, ok)
	}
	if enabled, source := store.ProxyEnabledForTarget(
		ProcessInfo{}, "direct.example.com:443", "203.0.113.11:443",
	); enabled || source != "asset:bypass-ai" {
		t.Fatalf("bypass route = %v %q", enabled, source)
	}

	blocked, ok := store.AssetDecisionForTarget(
		ProcessInfo{}, "blocked.example.com:443", "203.0.113.12:443",
	)
	if !ok || blocked.Action != proxypolicy.AssetBlock {
		t.Fatalf("block decision = %#v, ok=%v", blocked, ok)
	}

	unknown, ok := store.AssetDecisionForTarget(
		ProcessInfo{}, "unknown.example.com:443", "203.0.113.13:443",
	)
	if !ok || unknown.Matched || unknown.Action != proxypolicy.AssetAuditRequired {
		t.Fatalf("default decision = %#v, ok=%v", unknown, ok)
	}
}

func TestLegacyDomainPolicyRemainsAvailableWithoutAssetDefault(t *testing.T) {
	store := NewStore(1, time.Now(), "gateway:8443", "gateway", "", "", nil)
	markAIAgentPrograms(store, "/Applications/Legacy.app/Contents/MacOS/Legacy")
	policy, err := proxypolicy.Normalize(proxypolicy.Policy{
		Configured:          true,
		TrafficEnabled:      true,
		SyncIntervalSeconds: 2,
		Domains:             []proxypolicy.DomainRule{{Pattern: "legacy.example.com", Enabled: true}},
		Processes:           []proxypolicy.ProcessRule{{Path: "/Applications/Legacy.app", Enabled: true}},
	}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	store.ApplyGatewayPolicy(policy)
	enabled, source := store.ProxyEnabledForTarget(
		ProcessInfo{Executable: "/Applications/Legacy.app/Contents/MacOS/Legacy"},
		"legacy.example.com:443",
		"203.0.113.20:443",
	)
	if !enabled || source != "agent" {
		t.Fatalf("legacy route = %v %q", enabled, source)
	}
}

func TestAssetPolicyOverridesLegacyAppAndDomainCondition(t *testing.T) {
	store := NewStore(1, time.Now(), "gateway:8443", "gateway", "", "", nil)
	policy, err := proxypolicy.Normalize(proxypolicy.Policy{
		Configured:          true,
		TrafficEnabled:      true,
		SyncIntervalSeconds: 2,
		Domains:             []proxypolicy.DomainRule{{Pattern: "api.example.com", Enabled: true}},
		Processes:           []proxypolicy.ProcessRule{{Path: "/Applications/Agent.app", Enabled: true}},
		Assets: []proxypolicy.AssetRule{{
			AssetID: "asset-bypass", AuditPolicy: proxypolicy.AssetBypassAllowed,
			Hosts: []string{"api.example.com"}, Ports: []int{443},
		}},
	}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	store.ApplyGatewayPolicy(policy)
	process := ProcessInfo{Executable: "/Applications/Agent.app/Contents/MacOS/agent"}
	enabled, source := store.ProxyEnabledForTarget(
		process, "api.example.com:443", "203.0.113.20:443",
	)
	if enabled || source != "asset:asset-bypass" {
		t.Fatalf("asset override route = %v %q", enabled, source)
	}
}
