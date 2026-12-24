package telemetry

import (
	"testing"
	"time"

	"agentic-agent/internal/proxypolicy"
)

func TestAgenticGuardProcessesAreAlwaysDirect(t *testing.T) {
	hosts := []ProcessInfo{
		{Name: "guard", Executable: "/usr/local/lib/agenticguard/guard"},
		{Name: "AgenticGuard", Executable: "/Applications/AgenticGuard.app/Contents/MacOS/AgenticGuard"},
		{Name: "AgenticGuard", Executable: `C:\ProgramData\AgenticGuard\AgenticGuard.exe`},
		{Name: "agenticguard-se", Executable: "/usr/bin/dash"},
	}
	for _, host := range hosts {
		if !IsAgenticGuardHostProcess(host) {
			t.Fatalf("AgenticGuard host process was not recognized: %#v", host)
		}
	}

	store := NewStore(1, time.Now(), "", "", "", "", nil)
	store.ConfigureProcessPolicy([]string{"/usr/local/lib/agenticguard/", `C:\ProgramData\AgenticGuard\`}, nil, true)
	for _, host := range hosts {
		if enabled := store.ProcessProxyEnabled(host); enabled {
			t.Fatalf("AgenticGuard process was proxy-enabled: %#v", host)
		}
		policyID := processPolicyID(host)
		if err := store.SetProcessProxy(policyID, true); err != nil {
			t.Fatal(err)
		}
		if enabled := store.ProcessProxyEnabled(host); enabled {
			t.Fatalf("AgenticGuard process override bypassed the direct boundary: %#v", host)
		}
	}

	child := ProcessInfo{
		Name:       "helper",
		Executable: "/usr/local/lib/agenticguard/helper",
		Ancestors: []ProcessInfo{{
			Name:       "guard",
			Executable: "/usr/local/lib/agenticguard/guard",
		}},
	}
	if enabled := store.ProcessProxyEnabled(child); enabled {
		t.Fatal("AgenticGuard child inherited a proxy route")
	}
}

func TestAgenticGuardBoundaryOverridesGatewayPolicy(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	store.ApplyGatewayPolicy(proxypolicy.Policy{
		Configured: true,
		Processes: []proxypolicy.ProcessRule{{
			Path:    "/usr/local/lib/agenticguard/guard",
			Enabled: true,
		}},
		Domains: []proxypolicy.DomainRule{{
			Pattern: "api.example.com",
			Enabled: true,
		}},
	})
	host := ProcessInfo{Name: "guard", Executable: "/usr/local/lib/agenticguard/guard"}
	if enabled, source := store.ProxyEnabledFor(host, "api.example.com:443"); enabled || source != "app" {
		t.Fatalf("AgenticGuard gateway route = enabled:%t source:%q", enabled, source)
	}
}

func TestNonAgenticGuardProcessNamedGuardRemainsEligible(t *testing.T) {
	process := ProcessInfo{Name: "guard", Executable: "/opt/vendor/guard"}
	if IsAgenticGuardHostProcess(process) {
		t.Fatal("an unrelated process named guard was classified as AgenticGuard")
	}
}

func TestAgenticGuardDesktopIdentityIsSeparateFromGuard(t *testing.T) {
	desktops := []ProcessInfo{
		{Name: "agenticguard-desktop", Executable: "/usr/bin/agenticguard-desktop"},
		{Name: "AgenticGuard", Executable: "/opt/agenticguard/desktop/AgenticGuard"},
		{Name: "AgenticGuard", Executable: `C:\ProgramData\AgenticGuard\desktop\AgenticGuard.exe`},
		{Name: "agenticguard-desktop", Executable: "/Applications/AgenticGuard.app/Contents/MacOS/agenticguard-desktop"},
	}
	for _, desktop := range desktops {
		if !IsAgenticGuardDesktopProcess(desktop) {
			t.Fatalf("AgenticGuard Desktop was not recognized: %#v", desktop)
		}
	}
	for _, other := range []ProcessInfo{
		{Name: "guard", Executable: "/usr/local/lib/agenticguard/guard"},
		{Name: "AgenticGuard", Executable: "/opt/vendor/AgenticGuard"},
		{Name: "adr", Executable: "/usr/local/agenticguard/bin/adr"},
	} {
		if IsAgenticGuardDesktopProcess(other) {
			t.Fatalf("non-Desktop process was classified as AgenticGuard Desktop: %#v", other)
		}
	}

	child := ProcessInfo{
		PID:        102,
		Executable: "/usr/libexec/webkit2gtk/WebKitWebProcess",
		Ancestors:  []ProcessInfo{desktops[1]},
	}
	if !ProcessTreeContainsAgenticGuardDesktop(child) {
		t.Fatalf("Desktop descendant was not recognized: %#v", child)
	}
}

func TestAgenticGuardProcessesAreNeverRuntimeTargets(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	desktopPath := `C:\ProgramData\AgenticGuard\desktop\AgenticGuard.exe`
	guardPath := `C:\ProgramData\AgenticGuard\guard.exe`
	store.ReplaceAssets([]AssetSummary{{
		ID: "self", Name: "AgenticGuard", AssetClass: "agent",
		Category: "desktop_assistant", Executable: desktopPath,
	}}, time.Now())
	store.ReplaceRunningProcesses([]ProcessInfo{
		{PID: 10, Name: "AgenticGuard", Executable: desktopPath},
		{PID: 11, Name: "guard", Executable: guardPath},
		{PID: 12, Name: "renderer", Executable: `C:\Program Files\AgenticGuard Helper\renderer.exe`, Ancestors: []ProcessInfo{{
			PID: 10, Name: "AgenticGuard", Executable: desktopPath,
		}}},
	}, time.Now())
	for _, policyID := range []string{processPolicyID(ProcessInfo{Executable: desktopPath}), processPolicyID(ProcessInfo{Executable: guardPath})} {
		if err := store.SetProcessProxy(policyID, true); err != nil {
			t.Fatal(err)
		}
	}
	if targets := store.RuntimeCaptureTargets(); len(targets) != 0 {
		t.Fatalf("AgenticGuard processes became runtime capture targets: %#v", targets)
	}
}
