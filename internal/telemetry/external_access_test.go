package telemetry

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"agentic-agent/internal/proxypolicy"
)

func TestExternalAccessObservesDecidesAndPersistsLocalPolicy(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	process := ProcessInfo{AppID: "com.example.agent", Name: "Example Agent", Executable: "/Applications/Example Agent"}
	store.ApplyGatewayPolicy(proxypolicy.Policy{
		Configured: true, TrafficEnabled: true,
		Processes: []proxypolicy.ProcessRule{{
			AgentID: "example", Enabled: true, Name: "Example Agent",
		}},
	})
	observe := store.EvaluateExternalAccess(process, "api.vendor.example", "POST", "/v1/files/123?secret=not-retained", 512)
	if observe.Action != proxypolicy.ExternalAccessObserve {
		t.Fatalf("observe decision = %#v", observe)
	}
	snapshot := store.ExternalAccessSnapshot()
	if len(snapshot.Observations) != 1 {
		t.Fatalf("observations = %#v", snapshot.Observations)
	}
	item := snapshot.Observations[0]
	if item.APIPath != "/v1/files/:id" || item.Host != "api.vendor.example" ||
		item.RequestCount != 1 || item.RequestBytes != 512 {
		t.Fatalf("observation = %#v", item)
	}

	database, err := OpenSQLite(filepath.Join(t.TempDir(), "guard.db"), SQLiteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	if err := store.AttachSQLite(database); err != nil {
		t.Fatal(err)
	}
	_, err = store.SetExternalAccessLocal(proxypolicy.ExternalAccessPolicy{
		Enabled: true, DefaultAction: proxypolicy.ExternalAccessAllow,
		Rules: []proxypolicy.ExternalAccessRule{{
			ID: "block-upload", AgentID: externalAgentID(process), Host: "api.vendor.example",
			Method: "POST", APIPath: "/v1/files/:id", Action: proxypolicy.ExternalAccessBlock, Enabled: true,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	decision := store.EvaluateExternalAccess(process, "api.vendor.example", "POST", "/v1/files/456", 8)
	if decision.Action != proxypolicy.ExternalAccessBlock {
		t.Fatalf("blocked decision = %#v", decision)
	}

	restored := NewStore(2, time.Now(), "", "", "", "", nil)
	if err := restored.AttachSQLite(database); err != nil {
		t.Fatal(err)
	}
	persisted := restored.ExternalAccessSnapshot()
	if !persisted.Enabled || persisted.PolicySource != "local" || len(persisted.Rules) != 1 {
		t.Fatalf("persisted policy = %#v", persisted)
	}
}

func TestExternalAccessUsesSynchronizedPlatformPolicyWithoutManagementConnection(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	process := ProcessInfo{AppID: "com.example.agent", Name: "Example Agent"}
	store.ApplyGatewayPolicy(proxypolicy.Policy{
		Configured: true, TrafficEnabled: true,
		Processes: []proxypolicy.ProcessRule{{AgentID: "example", Enabled: true, Name: process.Name}},
		ExternalAccess: proxypolicy.ExternalAccessPolicy{
			Enabled: true, DefaultAction: proxypolicy.ExternalAccessAllow, ForceOverride: true,
			Rules: []proxypolicy.ExternalAccessRule{{
				ID: "block-agent", AgentID: "app:com.example.agent", Host: "*",
				Action: proxypolicy.ExternalAccessBlock, Enabled: true,
			}},
		},
	})
	// ApplyGatewayPolicy models a policy already received over the optional
	// management connection. Evaluation remains entirely local and works in
	// standalone mode after Guard restarts or the platform becomes unreachable.
	decision := store.EvaluateExternalAccess(process, "new.vendor.example", "POST", "/v2/export", 64)
	if decision.Action != proxypolicy.ExternalAccessBlock ||
		decision.Source != "platform:external-access-agent" {
		t.Fatalf("decision = %#v", decision)
	}
}

func TestExternalAccessConnectionBlockMatchesAbsoluteFQDN(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	if _, err := store.SetExternalAccessLocal(proxypolicy.ExternalAccessPolicy{
		Enabled: true,
		Rules: []proxypolicy.ExternalAccessRule{{
			ID:      "block-example",
			AgentID: "app:com.example.agent",
			Host:    "api.example.test",
			Action:  proxypolicy.ExternalAccessBlock,
			Enabled: true,
		}},
	}); err != nil {
		t.Fatal(err)
	}
	process := ProcessInfo{AppID: "com.example.agent", Name: "Example Agent"}
	if !store.ExternalAccessConnectionBlocked(process, "API.EXAMPLE.TEST.") {
		t.Fatal("connection-time block missed the equivalent absolute FQDN")
	}
	decision := store.EvaluateExternalAccess(
		process, "API.EXAMPLE.TEST.", "GET", "/v1/data", 1,
	)
	if decision.Action != proxypolicy.ExternalAccessBlock {
		t.Fatalf("observable request decision = %#v", decision)
	}
	if !store.ExternalAccessConnectionBlocked(process, "api.example.test..") {
		t.Fatal("malformed root labels opened a bypass for the blocked domain")
	}
}

func TestPlatformPolicyOverridesLocalAndPersistsAuthoritativeMirror(t *testing.T) {
	database, err := OpenSQLite(filepath.Join(t.TempDir(), "guard.db"), SQLiteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	if err := store.AttachSQLite(database); err != nil {
		t.Fatal(err)
	}
	process := ProcessInfo{AppID: "com.example.agent", Name: "Example Agent"}
	store.ApplyGatewayPolicy(proxypolicy.Policy{
		Configured: true, TrafficEnabled: true,
		Processes: []proxypolicy.ProcessRule{{AgentID: "example", Enabled: true, Name: process.Name}},
		ExternalAccess: proxypolicy.ExternalAccessPolicy{
			Enabled: true, DefaultAction: proxypolicy.ExternalAccessAllow,
		},
	})
	_, err = store.SetExternalAccessLocal(proxypolicy.ExternalAccessPolicy{
		Enabled: true,
		Rules: []proxypolicy.ExternalAccessRule{{
			ID: "local-allow", AgentID: "app:com.example.agent", Host: "api.vendor.example",
			Method: "POST", APIPath: "/v1/chat", Action: proxypolicy.ExternalAccessAllow, Enabled: true,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if snapshot := store.ExternalAccessSnapshot(); snapshot.PolicySource != "local" {
		t.Fatalf("local policy source = %q", snapshot.PolicySource)
	}

	store.ApplyGatewayPolicy(proxypolicy.Policy{
		Configured: true, TrafficEnabled: true, Revision: "platform-not-forced",
		Processes: []proxypolicy.ProcessRule{{AgentID: "example", Enabled: true, Name: process.Name}},
		ExternalAccess: proxypolicy.ExternalAccessPolicy{
			Enabled: true, DefaultAction: proxypolicy.ExternalAccessAllow, ForceOverride: false,
			Rules: []proxypolicy.ExternalAccessRule{{
				ID: "platform-without-override", AgentID: "app:com.example.agent", Host: "*",
				Action: proxypolicy.ExternalAccessBlock, Enabled: true,
			}},
		},
	})
	if decision := store.EvaluateExternalAccess(process, "api.vendor.example", "POST", "/v1/chat", 32); decision.Action != proxypolicy.ExternalAccessAllow ||
		!strings.HasPrefix(decision.Source, "local:") {
		t.Fatalf("platform policy applied without force override: %#v", decision)
	}

	store.ApplyGatewayPolicy(proxypolicy.Policy{
		Configured: true, TrafficEnabled: true, Revision: "platform-revision",
		Processes: []proxypolicy.ProcessRule{{AgentID: "example", Enabled: true, Name: process.Name}},
		ExternalAccess: proxypolicy.ExternalAccessPolicy{
			Enabled: true, DefaultAction: proxypolicy.ExternalAccessAllow, ForceOverride: true,
			Rules: []proxypolicy.ExternalAccessRule{{
				ID: "platform-agent-block", AgentID: "app:com.example.agent", Host: "*",
				Action: proxypolicy.ExternalAccessBlock, Enabled: true,
			}},
		},
	})
	decision := store.EvaluateExternalAccess(process, "api.vendor.example", "POST", "/v1/chat", 32)
	if decision.Action != proxypolicy.ExternalAccessBlock ||
		decision.Source != "platform:external-access-agent" {
		t.Fatalf("platform did not override local decision: %#v", decision)
	}
	snapshot := store.ExternalAccessSnapshot()
	if snapshot.PolicySource != "platform" || len(snapshot.Rules) != 1 ||
		snapshot.Rules[0].ID != "platform-agent-block" {
		t.Fatalf("authoritative snapshot = %#v", snapshot)
	}

	restored := NewStore(2, time.Now(), "", "", "", "", nil)
	if err := restored.AttachSQLite(database); err != nil {
		t.Fatal(err)
	}
	persisted := restored.ExternalAccessSnapshot()
	if persisted.PolicySource != "platform" || len(persisted.Rules) != 1 ||
		persisted.Rules[0].Host != "*" || persisted.Rules[0].Action != proxypolicy.ExternalAccessBlock {
		t.Fatalf("persisted platform mirror = %#v", persisted)
	}
	restored.ApplyGatewayPolicy(proxypolicy.Policy{
		Configured: true, TrafficEnabled: true, Revision: "override-off",
		ExternalAccess: proxypolicy.ExternalAccessPolicy{
			Enabled: true, DefaultAction: proxypolicy.ExternalAccessAllow, ForceOverride: false,
			Rules: persisted.Rules,
		},
	})
	released := restored.ExternalAccessSnapshot()
	if released.PolicySource != "local" || released.ForceOverride ||
		len(released.Rules) != 1 || released.Rules[0].ID != "platform-agent-block" {
		t.Fatalf("released terminal policy = %#v", released)
	}
	restoredAgain := NewStore(3, time.Now(), "", "", "", "", nil)
	if err := restoredAgain.AttachSQLite(database); err != nil {
		t.Fatal(err)
	}
	reloaded := restoredAgain.ExternalAccessSnapshot()
	if reloaded.PolicySource != "local" || reloaded.ForceOverride ||
		len(reloaded.Rules) != 1 || reloaded.Rules[0].ID != "platform-agent-block" {
		t.Fatalf("persisted released policy = %#v", reloaded)
	}
}

func TestExternalAccessRecordsDomainOnlyOpaqueConnection(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	process := ProcessInfo{AppID: "com.example.agent", Name: "Example Agent"}
	store.ApplyGatewayPolicy(proxypolicy.Policy{
		Configured: true, TrafficEnabled: true,
		Processes: []proxypolicy.ProcessRule{{AgentID: "example", Enabled: true, Name: process.Name}},
		ExternalAccess: proxypolicy.ExternalAccessPolicy{
			Enabled: true, DefaultAction: proxypolicy.ExternalAccessBlock, ForceOverride: true,
			Rules: []proxypolicy.ExternalAccessRule{{
				ID: "allow-pinned-domain", AgentID: "app:com.example.agent",
				Host: "pinned.vendor.example", Action: proxypolicy.ExternalAccessAllow, Enabled: true,
			}},
		},
	})
	decision := store.ObserveExternalAccessDomain(process, "pinned.vendor.example:443")
	if decision.Action != proxypolicy.ExternalAccessAllow ||
		decision.RuleID != "allow-pinned-domain" {
		t.Fatalf("decision = %#v", decision)
	}
	observations := store.ExternalAccessSnapshot().Observations
	if len(observations) != 1 ||
		observations[0].Host != "pinned.vendor.example" ||
		observations[0].Method != "CONNECT" ||
		observations[0].APIPath != "/" {
		t.Fatalf("domain-only observations = %#v", observations)
	}
	// A later API-only policy update must not reinterpret an opaque CONNECT as
	// an inspectable API request or apply the default action to it.
	store.ApplyGatewayPolicy(proxypolicy.Policy{
		Configured: true, TrafficEnabled: true,
		Processes: []proxypolicy.ProcessRule{{AgentID: "example", Enabled: true, Name: process.Name}},
		ExternalAccess: proxypolicy.ExternalAccessPolicy{
			Enabled: true, DefaultAction: proxypolicy.ExternalAccessBlock, ForceOverride: true,
		},
	})
	observations = store.ExternalAccessSnapshot().Observations
	if observations[0].Action != proxypolicy.ExternalAccessObserve ||
		observations[0].RuleID != "" ||
		observations[0].DecisionSource != "domain-only:no-domain-rule" {
		t.Fatalf("domain-only decision was reinterpreted after policy sync: %#v", observations[0])
	}
}

func TestExternalAccessAppliesToOrdinaryNetworkProcesses(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	process := ProcessInfo{
		Name: "curl", Executable: "/usr/bin/curl",
	}
	_, err := store.SetExternalAccessLocal(proxypolicy.ExternalAccessPolicy{
		Enabled: true,
		Rules: []proxypolicy.ExternalAccessRule{{
			ID: "block-curl", AgentID: "path:/usr/bin/curl", Host: "*",
			Action: proxypolicy.ExternalAccessBlock, Enabled: true,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	decision := store.EvaluateExternalAccess(process, "example.com", "GET", "/", 0)
	if decision.Action != proxypolicy.ExternalAccessBlock ||
		decision.Source != "local:external-access-agent" {
		t.Fatalf("ordinary network process was not controlled: %#v", decision)
	}
}
