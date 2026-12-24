package telemetry

import (
	"testing"
	"time"

	"agentic-agent/internal/proxypolicy"
)

func TestProxyDefaultsRecognizedAgentIndependentOfDestination(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	process := ProcessInfo{Name: "agent", Executable: "/Applications/Test.app/Contents/MacOS/agent"}
	markAIAgentPrograms(store, process.Executable)

	if enabled, source := store.ProxyEnabledFor(process, "api.example.com:443"); !enabled || source != "agent" {
		t.Fatalf("recognized agent must proxy by default: enabled = %v source = %q", enabled, source)
	}
	if _, err := store.SetDomainProxy("*.example.com", true); err != nil {
		t.Fatal(err)
	}
	other := ProcessInfo{Name: "other", Executable: "/Applications/Other.app/Contents/MacOS/other"}
	if enabled, source := store.ProxyEnabledFor(other, "api.example.com:443"); enabled || source != "app" {
		t.Fatalf("a domain alone must not select a non-agent App: enabled = %v source = %q", enabled, source)
	}
	store.ConfigureProcessPolicy([]string{"/Applications/Test.app/"}, nil, true)
	for _, host := range []string{"api.example.com:443", "unlisted.example.net:443", "example.org:8443"} {
		if enabled, source := store.ProxyEnabledFor(process, host); !enabled || source != "agent" {
			t.Fatalf("default agent host %s = enabled %v source %q", host, enabled, source)
		}
	}
	if _, err := store.SetDomainProxy("api.example.com", false); err != nil {
		t.Fatal(err)
	}
	if enabled, source := store.ProxyEnabledFor(process, "api.example.com:443"); !enabled || source != "agent" {
		t.Fatalf("domain deny must not disable the selected agent: enabled = %v source = %q", enabled, source)
	}
}

func TestAIApplicationsAreProtectedByDefaultAndCanBeStoppedExplicitly(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	executable := "/Applications/DeepSeek Harness.app/Contents/MacOS/DeepSeek Harness"
	store.ReplaceAssets([]AssetSummary{{
		ID: "deepseek-harness", Name: "DeepSeek Harness",
		DisplayName: "DeepSeek Harness", AssetClass: "ai_application",
		AssetType: "process", Category: "desktop_assistant",
		Executable: executable, Confidence: "possible",
	}}, time.Now())
	process := ProcessInfo{Name: "DeepSeek Harness", Executable: executable}
	if !store.ProcessProxyEnabled(process) {
		t.Fatal("recognized AI application was not protected by default")
	}
	policyID := processPolicyID(process)
	if err := store.SetProcessProxy(policyID, false); err != nil {
		t.Fatal(err)
	}
	if store.ProcessProxyEnabled(process) {
		t.Fatal("explicit stop-protection decision was ignored")
	}
	snapshot := store.Snapshot(ResourceSnapshot{})
	if len(snapshot.Assets) != 1 || snapshot.Assets[0].ProxyEnabled {
		t.Fatalf("asset did not expose the explicit opt-out: %#v", snapshot.Assets)
	}
}

func TestLocalDomainPolicyDecodesURLSerializedWildcard(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	domain, err := store.SetDomainProxy("%2a.qianwen.com", true)
	if err != nil {
		t.Fatal(err)
	}
	if domain.Pattern != "*.qianwen.com" || domain.MatchType != "wildcard" {
		t.Fatalf("domain = %#v", domain)
	}
	if enabled, matched := store.DomainDecision("chat2-api.qianwen.com:443"); !matched || !enabled {
		t.Fatalf("domain decision = enabled %v matched %v", enabled, matched)
	}
}

func TestSelectedAgentProxiesWithoutDomainAndCanBeDisabled(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	markAIAgentPrograms(store, "/Applications/Test.app/Contents/MacOS/agent")
	store.ConfigureProcessPolicy([]string{"/Applications/Test.app/"}, nil, true)
	process := ProcessInfo{Name: "agent", Executable: "/Applications/Test.app/Contents/MacOS/agent"}
	if enabled, source := store.ProxyEnabledFor(process, "api.example.com:443"); !enabled || source != "agent" {
		t.Fatalf("selected App must proxy without a domain: enabled = %v source = %q", enabled, source)
	}
	if err := store.SetProcessProxy(processPolicyID(process), false); err != nil {
		t.Fatal(err)
	}
	if enabled, source := store.ProxyEnabledFor(process, "api.example.com:443"); enabled || source != "agent" {
		t.Fatalf("allowed domain without selected App must stay direct: enabled = %v source = %q", enabled, source)
	}
}

func TestGatewayAgentIdentityConfirmsProcessWithoutLocalInventory(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	policy, err := proxypolicy.Normalize(proxypolicy.Policy{
		Configured: true,
		Processes: []proxypolicy.ProcessRule{{
			AgentID: "gateway-confirmed-agent",
			Path:    "/opt/agent/bin/agent",
			Enabled: true,
		}},
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	store.ApplyGatewayPolicy(policy)
	process := ProcessInfo{PID: 10, Name: "agent", Executable: "/opt/agent/bin/agent"}
	if enabled, source := store.ProxyEnabledFor(process, "unlisted.example.net:443"); !enabled || source != "agent" {
		t.Fatalf("gateway-confirmed agent route = enabled %v source %q", enabled, source)
	}
	store.ReplaceRunningProcesses([]ProcessInfo{process}, time.Now())
	if targets := store.RuntimeCaptureTargets(); len(targets) != 1 || targets[0].Executable != process.Executable {
		t.Fatalf("gateway-confirmed runtime target = %#v", targets)
	}
}

func TestChildProcessInheritsNearestAppPolicy(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	parent := ProcessInfo{
		Name:       "desktop",
		Executable: `C:\Program Files\WindowsApps\OpenAI.Codex\app\ChatGPT.exe`,
	}
	child := ProcessInfo{
		Name:       "codex",
		Executable: `C:\Users\test\AppData\Local\OpenAI\Codex\bin\codex.exe`,
		Ancestors:  []ProcessInfo{parent},
	}
	markAIAgentPrograms(store, parent.Executable)
	store.ConfigureProcessPolicy([]string{parent.Executable}, nil, true)
	if _, err := store.SetDomainProxy("api.deepseek.com", true); err != nil {
		t.Fatal(err)
	}
	if enabled, source := store.ProxyEnabledFor(child, "api.deepseek.com:443"); !enabled || source != "agent" {
		t.Fatalf("child should inherit selected App: enabled = %v source = %q", enabled, source)
	}
	if enabled, source := store.ProxyEnabledFor(child, "unlisted.deepseek.com:443"); !enabled || source != "agent" {
		t.Fatalf("child must proxy all destinations: enabled = %v source = %q", enabled, source)
	}
	if !store.ProcessManaged(child) {
		t.Fatal("child process should be managed through its App root")
	}
}

func TestDomainAllowDoesNotSelectAnAgent(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	store.ConfigureProcessPolicy([]string{"/Applications/Other.app/"}, nil, true)
	if _, err := store.SetDomainProxy("*.example.com", true); err != nil {
		t.Fatal(err)
	}
	process := ProcessInfo{Name: "agent", Executable: "/Applications/Test.app/Contents/MacOS/agent"}
	if enabled, source := store.ProxyEnabledFor(process, "api.example.com:443"); enabled || source != "app" {
		t.Fatalf("allowed domain without selected App must stay direct: enabled = %v source = %q", enabled, source)
	}
}

func TestGatewayAgentSelectionIgnoresDomainDeny(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	markAIAgentPrograms(store, `C:\Agents\codex.exe`)
	if _, err := store.SetDomainProxy("*.deepseek.com", false); err != nil {
		t.Fatal(err)
	}
	policy, err := proxypolicy.Normalize(proxypolicy.Policy{
		Configured: true, TrafficEnabled: true,
		Domains: []proxypolicy.DomainRule{
			{Pattern: "api.deepseek.com", Enabled: true},
		},
		Processes: []proxypolicy.ProcessRule{
			{Path: `C:\Agents\codex.exe`, Enabled: true},
		},
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	store.ApplyGatewayPolicy(policy)
	process := ProcessInfo{Name: "codex", Executable: `C:\Agents\codex.exe`}
	if enabled, source := store.ProxyEnabledFor(process, "api.deepseek.com:443"); !enabled || source != "agent" {
		t.Fatalf("gateway agent selection was not applied = enabled %v source %q", enabled, source)
	}
	if enabled, source := store.ProxyEnabledFor(process, "other.deepseek.com:443"); !enabled || source != "agent" {
		t.Fatalf("domain deny disabled selected agent = enabled %v source %q", enabled, source)
	}
	page := store.DomainSummaries("deepseek.com", 1, 20)
	foundExact := false
	for _, item := range page.Items {
		if item.Pattern == "api.deepseek.com" && item.ProxyEnabled && item.Status == "proxied" {
			foundExact = true
		}
	}
	if !foundExact {
		t.Fatalf("gateway exact rule missing from domain summary: %#v", page.Items)
	}
}

func TestGatewayAgentSelectionSurvivesDomainWildcard(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	markAIAgentPrograms(store, `C:\Agents\codex.exe`)
	if _, err := store.SetDomainProxy("api.deepseek.com", true); err != nil {
		t.Fatal(err)
	}
	policy, err := proxypolicy.Normalize(proxypolicy.Policy{
		Configured: true, TrafficEnabled: true,
		Domains: []proxypolicy.DomainRule{
			{Pattern: "*.deepseek.com", Enabled: false},
		},
		Processes: []proxypolicy.ProcessRule{
			{Path: `C:\Agents\codex.exe`, Enabled: true},
		},
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	store.ApplyGatewayPolicy(policy)
	process := ProcessInfo{Name: "codex", Executable: `C:\Agents\codex.exe`}
	if enabled, source := store.ProxyEnabledFor(process, "api.deepseek.com:443"); !enabled || source != "agent" {
		t.Fatalf("gateway wildcard disabled selected agent = enabled %v source %q", enabled, source)
	}
	page := store.DomainSummaries("deepseek.com", 1, 20)
	for _, item := range page.Items {
		if item.Pattern == "api.deepseek.com" && item.ProxyEnabled {
			t.Fatalf("local exact allow remained effective in summary: %#v", item)
		}
	}
}

func TestDomainSummariesIncludeObservedAndConfiguredDomains(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	if _, err := store.SetDomainProxy("*.example.com", true); err != nil {
		t.Fatal(err)
	}
	store.Begin(BeginOptions{
		ID: "domain-flow", Mode: "pf_uid", Route: "gateway",
		Host: "api.example.com:443", Destination: "203.0.113.1:443",
	})
	store.End("domain-flow", EndOptions{State: "closed", Route: "gateway"})
	page := store.DomainSummaries("example.com", 1, 20)
	if page.Total < 1 {
		t.Fatalf("domain page = %#v", page)
	}
	if _, err := store.SetDomainProxy("a.example.com", true); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SetDomainProxy("z.example.com", false); err != nil {
		t.Fatal(err)
	}
	sorted := store.DomainSummariesSorted("example.com", 1, 20, "pattern", "desc")
	if len(sorted.Items) < 3 || sorted.Items[0].Pattern != "z.example.com" {
		t.Fatalf("pattern-sorted domains = %#v", sorted)
	}
}
