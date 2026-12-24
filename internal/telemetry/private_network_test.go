package telemetry

import (
	"testing"
	"time"

	"agentic-agent/internal/proxypolicy"
)

func TestProxyEnabledForSelectedAgentIgnoresDestinationClass(t *testing.T) {
	policy, err := proxypolicy.Normalize(proxypolicy.Policy{
		Configured:     true,
		TrafficEnabled: true,
		Processes: []proxypolicy.ProcessRule{{
			Path:    "/Applications/Tool.app",
			Enabled: true,
		}},
		PrivateNetworks: []string{"10.20.0.0/16"},
	}, time.Unix(1, 0))
	if err != nil {
		t.Fatal(err)
	}
	store := NewStore(1, time.Now(), "gateway:8443", "gateway", "", "", nil)
	markAIAgentPrograms(store, "/Applications/Tool.app/Contents/MacOS/Tool")
	store.ApplyGatewayPolicy(policy)

	selected := ProcessInfo{Executable: "/Applications/Tool.app/Contents/MacOS/Tool"}
	if enabled, source := store.ProxyEnabledForTarget(selected, "internal.example", "10.20.4.8:443"); !enabled || source != "agent" {
		t.Fatalf("selected private route = enabled %v source %q", enabled, source)
	}
	if enabled, source := store.ProxyEnabledForTarget(selected, "public.example", "203.0.113.8:443"); !enabled || source != "agent" {
		t.Fatalf("selected agent public route = enabled %v source %q", enabled, source)
	}
	if enabled, source := store.ProxyEnabledForTarget(ProcessInfo{Executable: "/Applications/Other.app/Contents/MacOS/Other"}, "internal.example", "10.20.4.8:443"); enabled || source != "app" {
		t.Fatalf("private destination bypassed App condition: enabled %v source %q", enabled, source)
	}
}

func TestUpdateRouteChangesActiveSessionImmediately(t *testing.T) {
	store := NewStore(1, time.Now(), "gateway:8443", "gateway", "", "", nil)
	store.Begin(BeginOptions{ID: "flow-route", Route: "gateway"})
	store.UpdateRoute("flow-route", "fallback")

	snapshot := store.Snapshot(ResourceSnapshot{})
	if len(snapshot.Sessions) != 1 || snapshot.Sessions[0].Route != "fallback" || snapshot.Sessions[0].State != "active" {
		t.Fatalf("updated session = %#v", snapshot.Sessions)
	}
}
