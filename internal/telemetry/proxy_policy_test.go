package telemetry

import (
	"testing"
	"time"

	"agentic-agent/internal/proxypolicy"
)

// Operator-delivered policy selects agents independently from destinations.
func TestGatewayAgentSelectionDoesNotDependOnDomainRules(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	markAIAgentPrograms(store, "/Applications/Agent.app/Contents/MacOS/agent")
	if _, err := store.SetDomainProxy("local.example.com", true); err != nil {
		t.Fatal(err)
	}
	policy, err := proxypolicy.Normalize(proxypolicy.Policy{
		Configured: true, TrafficEnabled: false,
		Domains: []proxypolicy.DomainRule{
			{Pattern: "gateway.example.com", Enabled: true},
			{Pattern: "blocked.example.com", Enabled: false},
			{Pattern: "local.example.com", Enabled: false},
		},
		Processes: []proxypolicy.ProcessRule{
			{Path: "/Applications/Agent.app", Enabled: true},
		},
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	store.ApplyGatewayPolicy(policy)

	agent := ProcessInfo{Name: "agent", Executable: "/Applications/Agent.app/Contents/MacOS/agent"}
	if enabled, source := store.ProxyEnabledFor(agent, "unlisted.example.net:443"); !enabled || source != "agent" {
		t.Fatalf("selected agent must proxy an unlisted domain = enabled %v source %q", enabled, source)
	}
	other := ProcessInfo{Name: "other", Executable: "/Applications/Other.app/Contents/MacOS/other"}
	if enabled, source := store.ProxyEnabledFor(other, "gateway.example.com:443"); enabled || source != "app" {
		t.Fatalf("domain without selected agent must stay direct = enabled %v source %q", enabled, source)
	}
	for _, host := range []string{"gateway.example.com:443", "blocked.example.com:443", "local.example.com:443"} {
		if enabled, source := store.ProxyEnabledFor(agent, host); !enabled || source != "agent" {
			t.Fatalf("domain rule changed selected agent host %s = enabled %v source %q", host, enabled, source)
		}
	}
	if store.GatewayPolicyRevision() != policy.Revision {
		t.Fatalf("revision = %q", store.GatewayPolicyRevision())
	}

	store.ApplyGatewayPolicy(proxypolicy.Policy{Configured: false})
	if enabled, source := store.ProxyEnabledFor(agent, "local.example.com:443"); !enabled || source != "agent" {
		t.Fatalf("recognized agent must retain its default proxy route = enabled %v source %q", enabled, source)
	}
}
