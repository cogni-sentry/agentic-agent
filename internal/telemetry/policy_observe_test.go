package telemetry

import (
	"path/filepath"
	"testing"
	"time"

	"agentic-agent/internal/proxypolicy"
)

func TestObserveProcessDoesNotBlockOnDatabaseWriter(t *testing.T) {
	database, err := OpenSQLite(
		filepath.Join(t.TempDir(), "guard.db"),
		SQLiteOptions{Retention: time.Hour},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	if err := store.AttachSQLite(database); err != nil {
		t.Fatal(err)
	}
	database.mu.Lock()
	done := make(chan struct{})
	go func() {
		store.ObserveProcess(ProcessInfo{
			PID: 42, Name: "policy-client", Executable: "/usr/bin/policy-client",
		})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		database.mu.Unlock()
		t.Fatal("policy observation waited for the database writer")
	}
	database.mu.Unlock()

	deadline := time.Now().Add(2 * time.Second)
	for {
		observations, err := database.LoadProcessObservations()
		if err != nil {
			t.Fatal(err)
		}
		if len(observations) == 1 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("asynchronous process observation was not persisted")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestObserveProcessesSkipsUnchangedEntries(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	applications := []ProcessInfo{
		{PID: 10, Name: "app", Executable: `C:\App\app.exe`},
	}
	if count := store.ObserveProcesses(applications, time.Minute); count != 1 {
		t.Fatalf("first observation count = %d, want 1", count)
	}
	if count := store.ObserveProcesses(applications, time.Minute); count != 0 {
		t.Fatalf("unchanged observation count = %d, want 0", count)
	}
	// Once the refresh interval has elapsed the same program is written again.
	policyID := processPolicyID(ProcessInfo{Executable: `C:\App\app.exe`})
	store.mu.Lock()
	observation := store.observations[policyID]
	observation.LastSeen = time.Now().Add(-time.Hour).UTC()
	store.observations[policyID] = observation
	store.mu.Unlock()
	if count := store.ObserveProcesses(applications, time.Minute); count != 1 {
		t.Fatalf("refreshed observation count = %d, want 1", count)
	}
	// A new program in the same batch is always written.
	count := store.ObserveProcesses([]ProcessInfo{
		{PID: 10, Name: "app", Executable: `C:\App\app.exe`},
		{PID: 11, Name: "other", Executable: `C:\App\other.exe`},
	}, time.Minute)
	if count != 1 {
		t.Fatalf("batch count = %d, want 1", count)
	}
}

func TestObserveProcessesIgnoresEmptyEntries(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	if count := store.ObserveProcesses([]ProcessInfo{{}, {PID: 5}}, time.Minute); count != 0 {
		t.Fatalf("empty observation count = %d, want 0", count)
	}
}

func TestObserveProcessNotifiesOnlyForNewApplicationIdentity(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	notifications := make(chan ProcessInfo, 4)
	store.SetProcessObserver(func(process ProcessInfo) {
		notifications <- process
	})
	process := ProcessInfo{
		PID: 77, Name: "client", Executable: "/Applications/Client.app/Contents/MacOS/Client",
	}
	store.ObserveProcess(process)
	store.ObserveProcess(process)
	select {
	case observed := <-notifications:
		if observed.PID != process.PID {
			t.Fatalf("observed process = %+v", observed)
		}
	case <-time.After(time.Second):
		t.Fatal("new process did not notify the asset refresh observer")
	}
	select {
	case duplicate := <-notifications:
		t.Fatalf("unchanged process notified the asset refresh observer again: %+v", duplicate)
	case <-time.After(20 * time.Millisecond):
	}
	process.Name = "client-v2"
	store.ObserveProcess(process)
	select {
	case observed := <-notifications:
		if observed.Name != "client-v2" {
			t.Fatalf("changed process = %+v", observed)
		}
	case <-time.After(time.Second):
		t.Fatal("changed process identity did not notify the asset refresh observer")
	}
}

func TestProxiedProgramsFollowPrefixPolicy(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	markAIAgentPrograms(store, `C:\App\app.exe`)
	store.ConfigureProcessPolicy([]string{`C:\App\`}, nil, true)
	store.ObserveProcesses([]ProcessInfo{
		{PID: 1, Name: "app", Executable: `C:\App\app.exe`},
		{PID: 2, Name: "other", Executable: `C:\Other\other.exe`},
	}, time.Nanosecond)
	programs := store.ProxiedPrograms()
	if len(programs) != 1 || programs[0].Executable != `C:\App\app.exe` {
		t.Fatalf("proxied programs = %#v", programs)
	}

	// A dashboard override disables the program and must remove it from the set
	// the Windows fence derives its rules from.
	policyID := processPolicyID(ProcessInfo{Executable: `C:\App\app.exe`})
	if err := store.SetProcessProxy(policyID, false); err != nil {
		t.Fatal(err)
	}
	if programs := store.ProxiedPrograms(); len(programs) != 0 {
		t.Fatalf("proxied programs after opt-out = %#v", programs)
	}
	if err := store.SetProcessProxy(policyID, true); err != nil {
		t.Fatal(err)
	}
	if programs := store.ProxiedPrograms(); len(programs) != 1 {
		t.Fatalf("proxied programs after opt-in = %#v", programs)
	}
}

func TestRuntimeCaptureTargetsRequireAIAgentAndProxyPolicy(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	store.ReplaceAssets([]AssetSummary{
		{ID: "agent", Name: "Agent", AssetClass: "agent", Category: "cli_agent", Executable: "/opt/agent/bin/agent"},
		{ID: "tool", Name: "Tool", AssetClass: "tool", Category: "model_runtime", Executable: "/opt/tool/bin/tool"},
	}, time.Now())
	store.ReplaceRunningProcesses([]ProcessInfo{
		{PID: 10, Name: "agent", Executable: "/opt/agent/bin/agent"},
		{PID: 11, Name: "helper", Executable: "/opt/agent/bin/helper", Ancestors: []ProcessInfo{{PID: 10, Name: "agent", Executable: "/opt/agent/bin/agent"}}},
		{PID: 20, Name: "tool", Executable: "/opt/tool/bin/tool"},
	}, time.Now())
	policy, err := proxypolicy.Normalize(proxypolicy.Policy{
		Configured: true,
		Processes: []proxypolicy.ProcessRule{
			{Path: "/opt/agent/bin/agent", Enabled: true},
			{Path: "/opt/tool/bin/tool", Enabled: true},
		},
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	store.ApplyGatewayPolicy(policy)
	targets := store.RuntimeCaptureTargets()
	if len(targets) != 2 || targets[0].PID != 10 || targets[1].PID != 11 {
		t.Fatalf("runtime capture targets = %#v", targets)
	}
	agentPolicyID := processPolicyID(ProcessInfo{Executable: "/opt/agent/bin/agent"})
	if err := store.SetProcessProxy(agentPolicyID, false); err != nil {
		t.Fatal(err)
	}
	if targets := store.RuntimeCaptureTargets(); len(targets) != 0 {
		t.Fatalf("disabled AI agent remained a runtime capture target: %#v", targets)
	}
	if err := store.SetProcessProxy(agentPolicyID, true); err != nil {
		t.Fatal(err)
	}
	store.SetProxyEnabled(false)
	if targets := store.RuntimeCaptureTargets(); len(targets) != 0 {
		t.Fatalf("global traffic pause did not pause runtime capture targets: %#v", targets)
	}
}

func TestRecognizedAIAgentsDefaultToProxyAndRuntimeCapture(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	store.ReplaceAssets([]AssetSummary{
		{ID: "agent", Name: "Agent", AssetClass: "agent", Category: "cli_agent", Executable: "/opt/agent/bin/agent"},
		{ID: "tool", Name: "Tool", AssetClass: "tool", Category: "model_runtime", Executable: "/opt/tool/bin/tool"},
	}, time.Now())
	store.ReplaceRunningProcesses([]ProcessInfo{
		{PID: 10, Name: "agent", Executable: "/opt/agent/bin/agent"},
		{PID: 11, Name: "helper", Executable: "/opt/agent/bin/helper", Ancestors: []ProcessInfo{{PID: 10, Name: "agent", Executable: "/opt/agent/bin/agent"}}},
		{PID: 20, Name: "tool", Executable: "/opt/tool/bin/tool"},
	}, time.Now())

	targets := store.RuntimeCaptureTargets()
	if len(targets) != 2 || targets[0].PID != 10 || targets[1].PID != 11 {
		t.Fatalf("default runtime capture targets = %#v", targets)
	}
	proxied := store.ProxiedPrograms()
	if len(proxied) != 2 || proxied[0].Executable != "/opt/agent/bin/agent" || proxied[1].Executable != "/opt/agent/bin/helper" {
		t.Fatalf("default proxied programs = %#v", proxied)
	}

	agentPolicyID := processPolicyID(ProcessInfo{Executable: "/opt/agent/bin/agent"})
	if err := store.SetProcessProxy(agentPolicyID, false); err != nil {
		t.Fatal(err)
	}
	if targets := store.RuntimeCaptureTargets(); len(targets) != 0 {
		t.Fatalf("disabled AI agent remained an ADR target: %#v", targets)
	}
}

func TestRuntimeCaptureExcludesNonAgentAIApplications(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	store.ReplaceAssets([]AssetSummary{
		{ID: "web-app", Name: "ChatGPT Web", AssetClass: "ai_application", Category: "browser_web_app", Executable: "/opt/browser/chrome"},
		{ID: "extension", Name: "AI Extension", AssetClass: "browser_extension", Category: "ai_browser_extension", Executable: "/opt/browser/chrome"},
		{ID: "agent", Name: "Agent", AssetClass: "agent", Category: "cli_agent", Executable: "/opt/agent/bin/agent"},
	}, time.Now())
	store.ReplaceRunningProcesses([]ProcessInfo{
		{PID: 10, Name: "chrome", Executable: "/opt/browser/chrome"},
		{PID: 20, Name: "agent", Executable: "/opt/agent/bin/agent"},
	}, time.Now())
	policy, err := proxypolicy.Normalize(proxypolicy.Policy{
		Configured: true,
		Processes: []proxypolicy.ProcessRule{
			{Path: "/opt/browser/chrome", Enabled: true},
			{Path: "/opt/agent/bin/agent", Enabled: true},
		},
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	store.ApplyGatewayPolicy(policy)
	targets := store.RuntimeCaptureTargets()
	if len(targets) != 1 || targets[0].PID != 20 {
		t.Fatalf("runtime capture included non-agent AI applications: %#v", targets)
	}
}

func TestRuntimeCaptureExcludesAgenticGuardProcessTree(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	agent := ProcessInfo{
		PID: 10, Name: "agent", Executable: "/opt/agent/bin/agent",
	}
	guard := ProcessInfo{
		PID: 11, Name: "guard", Executable: "/usr/local/agenticguard/bin/guard",
		Ancestors: []ProcessInfo{agent},
	}
	desktop := ProcessInfo{
		PID: 14, Name: "AgenticGuard", Executable: "/opt/agenticguard/desktop/AgenticGuard",
		Ancestors: []ProcessInfo{agent},
	}
	store.ReplaceAssets([]AssetSummary{{
		ID: "agent", Name: "Agent", AssetClass: "agent",
		Category: "cli_agent", Executable: agent.Executable,
	}}, time.Now())
	store.ReplaceRunningProcesses([]ProcessInfo{
		agent,
		guard,
		{
			PID: 12, Name: "adr", Executable: "/usr/local/agenticguard/bin/adr",
			Ancestors: []ProcessInfo{guard, agent},
		},
		{
			PID: 13, Name: "helper", Executable: "/opt/agent/bin/helper",
			Ancestors: []ProcessInfo{agent},
		},
		desktop,
		{
			PID: 15, Name: "WebKitWebProcess",
			Executable: "/usr/libexec/webkit2gtk/WebKitWebProcess",
			Ancestors:  []ProcessInfo{desktop, agent},
		},
	}, time.Now())

	targets := store.RuntimeCaptureTargets()
	if len(targets) != 2 || targets[0].PID != 10 || targets[1].PID != 13 {
		t.Fatalf("runtime capture targets included AgenticGuard processes: %#v", targets)
	}
}

// TestObservedProgramsListsEverythingDiscovered backs the Windows "observed"
// fence scope: all discovered applications are returned, regardless of policy.
func TestObservedProgramsListsEverythingDiscovered(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	markAIAgentPrograms(store, `C:\App\app.exe`)
	store.ConfigureProcessPolicy([]string{`C:\App\`}, nil, true)
	store.ObserveProcesses([]ProcessInfo{
		{PID: 1, Name: "app", Executable: `C:\App\app.exe`},
		{PID: 2, Name: "other", Executable: `C:\Other\other.exe`},
		{PID: 3, Name: "nopath"},
	}, time.Nanosecond)
	observed := store.ObservedPrograms()
	if len(observed) != 2 {
		t.Fatalf("observed = %#v", observed)
	}
	if observed[0].Executable != `C:\App\app.exe` || observed[1].Executable != `C:\Other\other.exe` {
		t.Fatalf("observed order = %#v", observed)
	}
	proxied := store.ProxiedPrograms()
	if len(proxied) != 1 || proxied[0].Executable != `C:\App\app.exe` {
		t.Fatalf("proxied = %#v", proxied)
	}
}

func TestReplaceRunningProcessesDropsExitedApplications(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	store.ObserveProcesses([]ProcessInfo{
		{PID: 1, Name: "app", Executable: `C:\App\app.exe`},
		{PID: 2, Name: "exited", Executable: `C:\App\exited.exe`},
	}, time.Nanosecond)
	snapshotAt := time.Now().UTC()
	store.ReplaceRunningProcesses([]ProcessInfo{
		{PID: 3, Name: "app", Executable: `C:\App\app.exe`},
		{PID: 4, Name: "app", Executable: `C:\App\app.exe`},
	}, snapshotAt)
	current := store.CurrentProcesses()
	if len(current) != 2 || current[0].PID != 3 || current[1].PID != 4 {
		t.Fatalf("current processes = %#v", current)
	}
	if !store.ProcessSnapshotAt().Equal(snapshotAt) {
		t.Fatalf("snapshot time = %s, want %s", store.ProcessSnapshotAt(), snapshotAt)
	}
	observed := store.ObservedPrograms()
	if len(observed) != 1 || observed[0].Executable != `C:\App\app.exe` {
		t.Fatalf("observed programs after exit = %#v", observed)
	}
}

func TestLiveObservationAddsProgramMissingFromPreviousSnapshot(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	store.ReplaceRunningProcesses([]ProcessInfo{
		{PID: 1, Name: "shell", Executable: "/usr/bin/bash"},
	}, time.Now().UTC())
	store.ObserveProcesses([]ProcessInfo{
		{PID: 2, Name: "curl", Executable: "/usr/bin/curl"},
	}, time.Minute)
	observed := store.ObservedPrograms()
	if len(observed) != 2 {
		t.Fatalf("observed programs = %#v", observed)
	}
	found := false
	for _, process := range observed {
		if process.Executable == "/usr/bin/curl" && process.PID == 2 {
			found = true
		}
	}
	if !found {
		t.Fatalf("live process missing from current observations: %#v", observed)
	}
}

func TestProxiedProgramsFollowGatewayPolicy(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	markAIAgentPrograms(store, `C:\Agents\agent.exe`, `C:\Browsers\browser.exe`)
	store.ObserveProcesses([]ProcessInfo{
		{PID: 1, Name: "agent", Executable: `C:\Agents\agent.exe`},
		{PID: 2, Name: "browser", Executable: `C:\Browsers\browser.exe`},
	}, time.Nanosecond)
	policy, err := proxypolicy.Normalize(proxypolicy.Policy{
		Configured: true,
		Processes: []proxypolicy.ProcessRule{
			{Path: `C:\Agents\agent.exe`, Enabled: true},
			{Path: `C:\Browsers\browser.exe`, Enabled: true},
			{Path: `C:\Other\other.exe`, Enabled: false},
		},
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	store.ApplyGatewayPolicy(policy)
	programs := store.ProxiedPrograms()
	if len(programs) != 2 {
		t.Fatalf("proxied programs = %#v", programs)
	}
	// Central policy with a matching but disabled rule must not fence the app.
	if programs[0].Executable != `C:\Agents\agent.exe` || programs[1].Executable != `C:\Browsers\browser.exe` {
		t.Fatalf("proxied programs = %#v", programs)
	}
}
