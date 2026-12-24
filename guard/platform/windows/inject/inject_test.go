//go:build windows

package inject

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"
	"time"

	"agentic-agent/guard/platform/windows/netstat"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func TestDLLNameMatchesArchitecture(t *testing.T) {
	cases := map[Architecture]string{
		ArchX86: hook32Name,
		ArchX64: hook64Name,
	}
	for arch, expected := range cases {
		name, err := DLLName(arch)
		if err != nil {
			t.Fatalf("DLLName(%s): %v", arch, err)
		}
		if name != expected {
			t.Fatalf("DLLName(%s) = %q, want %q", arch, name, expected)
		}
	}
	if _, err := DLLName(ArchARM64); err == nil {
		t.Fatal("expected arm64 to be reported as unsupported")
	}
}

func TestArchitectureOfSelf(t *testing.T) {
	arch, err := ArchitectureOf(uint32(ownProcessID()))
	if err != nil {
		t.Fatal(err)
	}
	if arch != ArchX64 && arch != ArchX86 {
		t.Fatalf("unexpected architecture %s", arch)
	}
}

func TestSelectTargetsHonoursConfiguredAndPolicyLists(t *testing.T) {
	apps := []netstat.ProcessInfo{
		{PID: 100, Name: "alpha", Path: `C:\App\alpha.exe`},
		{PID: 200, Name: "beta", Path: `C:\App\beta.exe`},
		{PID: 300, Name: "gamma", Path: `C:\Other\gamma.exe`},
		{PID: 4, Name: "system", Path: `C:\Windows\System32\ntoskrnl.exe`},
		{PID: 500, Name: "nopath"},
	}
	targets := SelectTargets(apps, []string{`c:\app\alpha.exe`}, []string{`C:\App\beta.exe`}, false, nil, 999)
	if len(targets) != 2 || targets[0].PID != 100 || targets[1].PID != 200 {
		t.Fatalf("targets = %#v", targets)
	}
}

func TestSelectTargetsSkipsInjectedAndOwnProcess(t *testing.T) {
	apps := []netstat.ProcessInfo{
		{PID: 100, Name: "alpha", Path: `C:\App\alpha.exe`, CreateTime: 1000},
		{PID: 101, Name: "guard", Path: `C:\App\guard.exe`},
	}
	injected := map[ProcessIdentity]struct{}{identityOf(apps[0]): {}}
	targets := SelectTargets(apps, []string{`C:\App\alpha.exe`, `C:\App\guard.exe`}, nil, false, injected, 101)
	if len(targets) != 0 {
		t.Fatalf("targets = %#v", targets)
	}
}

func TestSelectTargetsNeverInjectsAgenticGuardHosts(t *testing.T) {
	apps := []netstat.ProcessInfo{
		{PID: 100, Name: "codex", Path: `C:\Apps\codex.exe`},
		{PID: 110, Name: "AgenticGuard", Path: `C:\ProgramData\AgenticGuard\desktop\AgenticGuard.exe`, ParentPID: 100},
		{PID: 111, Name: "agenticguard-desktop", Path: `C:\Build\agenticguard-desktop.exe`, ParentPID: 100},
		{PID: 112, Name: "guard", Path: `C:\ProgramData\AgenticGuard\guard.exe`, ParentPID: 100},
		{PID: 120, Name: "helper", Path: `C:\Apps\helper.exe`, ParentPID: 100},
	}
	injected := map[ProcessIdentity]struct{}{identityOf(apps[0]): {}}
	targets := SelectTargets(
		apps,
		[]string{`C:\Apps\codex.exe`, `C:\ProgramData\AgenticGuard\desktop\AgenticGuard.exe`},
		[]string{`C:\Build\agenticguard-desktop.exe`, `C:\ProgramData\AgenticGuard\guard.exe`},
		true,
		injected,
		999,
	)
	if len(targets) != 1 || targets[0].PID != 120 {
		t.Fatalf("Guard host processes must never be injected: %#v", targets)
	}
}

// TestSelectTargetsInjectsChildren covers ProxyLane's child inheritance: a child
// of an injected process is picked up even when its own path is not listed.
func TestSelectTargetsInjectsChildren(t *testing.T) {
	apps := []netstat.ProcessInfo{
		{PID: 100, Name: "shell", Path: `C:\Windows\System32\cmd.exe`},
		{PID: 110, Name: "child", Path: `C:\Tools\child.exe`, ParentPID: 100},
		{PID: 111, Name: "conhost", Path: `C:\Windows\System32\conhost.exe`, ParentPID: 110},
		{PID: 120, Name: "grandchild", Path: `C:\Tools\grand.exe`, ParentPID: 110},
		{PID: 130, Name: "unrelated", Path: `C:\Tools\other.exe`, ParentPID: 999},
	}
	injected := map[ProcessIdentity]struct{}{{PID: 100}: {}}
	targets := SelectTargets(apps, []string{`C:\Windows\System32\cmd.exe`}, nil, true, injected, 999)
	if len(targets) != 2 || targets[0].PID != 110 || targets[1].PID != 120 {
		t.Fatalf("targets = %#v", targets)
	}
	if targets := SelectTargets(apps, nil, nil, false, injected, 999); len(targets) != 0 {
		t.Fatalf("children injected with include-children disabled: %#v", targets)
	}
}

func TestSelectTargetsInjectsChildrenOfSelectedRootInSameScan(t *testing.T) {
	apps := []netstat.ProcessInfo{
		{PID: 100, Name: "desktop", Path: `C:\Apps\desktop.exe`},
		{PID: 110, Name: "agent", Path: `C:\Tools\agent.exe`, ParentPID: 100},
		{PID: 120, Name: "helper", Path: `C:\Tools\helper.exe`, ParentPID: 110},
		{PID: 130, Name: "unrelated", Path: `C:\Tools\other.exe`, ParentPID: 999},
	}
	targets := SelectTargets(apps, []string{`C:\Apps\desktop.exe`}, nil, true, nil, 999)
	if len(targets) != 3 || targets[0].PID != 100 || targets[1].PID != 110 || targets[2].PID != 120 {
		t.Fatalf("selected root descendants were not covered in the same scan: %#v", targets)
	}
}

func TestSelectTargetsDetectsPIDReuseByCreationTime(t *testing.T) {
	apps := []netstat.ProcessInfo{
		{PID: 100, Name: "chrome", Path: `C:\Chrome\chrome.exe`, CreateTime: 2000},
	}
	injected := map[ProcessIdentity]struct{}{{PID: 100, CreateTime: 1000}: {}}
	targets := SelectTargets(apps, []string{`C:\Chrome\chrome.exe`}, nil, false, injected, 999)
	if len(targets) != 1 || targets[0].PID != 100 || targets[0].CreateTime != 2000 {
		t.Fatalf("reused PID was not selected as a new process lifetime: %#v", targets)
	}
}

// TestNetworkServiceCandidatesFindsEveryHelper is the regression guard for the
// double recycle: a browser may own more than one Chromium child (Chrome
// relaunches its network service, several profiles share the browser process),
// and each unprotected one must be recycled in the same pass instead of one per
// scan ten seconds apart.
func TestNetworkServiceCandidatesFindsEveryHelper(t *testing.T) {
	apps := []netstat.ProcessInfo{
		{PID: 100, Name: "chrome", Path: `C:\Program Files\Google\Chrome\Application\chrome.exe`},
		{PID: 200, Name: "chrome", Path: `C:\Program Files\Google\Chrome\Application\chrome.exe`, ParentPID: 100},
		{PID: 201, Name: "chrome", Path: `C:\Program Files\Google\Chrome\Application\chrome.exe`, ParentPID: 100},
		{PID: 204, Name: "chrome", Path: `C:\Program Files\Google\Chrome\Application\chrome.exe`, ParentPID: 110},
		{PID: 110, Name: "chrome", Path: `C:\Program Files\Google\Chrome\Application\chrome.exe`, ParentPID: 100},
		{PID: 202, Name: "notepad", Path: `C:\Windows\System32\notepad.exe`, ParentPID: 100},
		{PID: 203, Name: "chrome", Path: `C:\Program Files\Google\Chrome\Application\chrome.exe`, ParentPID: 999},
	}
	candidates := networkServiceCandidates(100, apps)
	if len(candidates) != 4 || candidates[0].PID != 200 || candidates[1].PID != 201 ||
		candidates[2].PID != 204 || candidates[3].PID != 110 {
		t.Fatalf("candidates = %#v", candidates)
	}
}

func TestUnprotectedNetworkServicesRecyclesAllAtOnce(t *testing.T) {
	loadedAt := map[uint32]bool{200: true, 201: false, 202: false}
	loaded := func(pid uint32) bool { return loadedAt[pid] }
	services := []netstat.ProcessInfo{{PID: 200}, {PID: 201}, {PID: 202}}
	unprotected := unprotectedNetworkServices(services, loaded)
	if !reflect.DeepEqual(processPIDs(unprotected), []int{201, 202}) {
		t.Fatalf("unprotected = %v", unprotected)
	}
	if unprotected := unprotectedNetworkServices(services[:1], loaded); unprotected != nil {
		t.Fatalf("protected helper reported as unprotected: %v", unprotected)
	}
}

func TestBrowserExitAfterInjectionOpensAndExpiresCircuit(t *testing.T) {
	now := time.Now()
	identity := ProcessIdentity{PID: 101, CreateTime: 202}
	path := `C:\Program Files\Google\Chrome\Application\chrome.exe`
	supervisor := &Supervisor{
		injectedAt:      map[ProcessIdentity]time.Time{identity: now.Add(-5 * time.Second)},
		browserPaths:    map[ProcessIdentity]string{identity: path},
		browserCircuits: make(map[string]time.Time),
	}
	supervisor.recordBrowserExit(identity, now)
	if !supervisor.browserCircuitOpen(path, now.Add(time.Minute)) {
		t.Fatal("early browser exit did not open the injection circuit")
	}
	if supervisor.browserCircuitOpen(path, now.Add(browserCrashCooldown+time.Second)) {
		t.Fatal("browser injection circuit did not expire")
	}
}

func TestLongRunningBrowserExitDoesNotOpenCircuit(t *testing.T) {
	now := time.Now()
	identity := ProcessIdentity{PID: 101, CreateTime: 202}
	path := `C:\Program Files\Google\Chrome\Application\chrome.exe`
	supervisor := &Supervisor{
		injectedAt:      map[ProcessIdentity]time.Time{identity: now.Add(-browserCrashWindow - time.Second)},
		browserPaths:    map[ProcessIdentity]string{identity: path},
		browserCircuits: make(map[string]time.Time),
	}
	supervisor.recordBrowserExit(identity, now)
	if supervisor.browserCircuitOpen(path, now) {
		t.Fatal("normal long-running browser exit opened the injection circuit")
	}
}

func TestNetworkServiceClassificationIgnoresURLAndCase(t *testing.T) {
	valid := `"C:\Chrome\chrome.exe" --type=utility --utility-sub-type=network.mojom.NetworkService --lang=en`
	if !isNetworkServiceCommand(valid) {
		t.Fatal("valid network-service command was not recognized")
	}
	urlOnly := `"C:\Chrome\chrome.exe" https://example.test/--type=utility/--utility-sub-type=network.mojom.NetworkService`
	if isNetworkServiceCommand(urlOnly) {
		t.Fatal("URL text was mistaken for Chromium switches")
	}
}

func TestHookConfigRoundTrip(t *testing.T) {
	useTestConfigKey(t)
	t.Cleanup(func() { _ = ClearHookConfig() })
	config := DefaultHookConfig("127.0.0.1:18080", []int{443, 80}, `C:\Temp\hook.log`)
	config.RequireHostname443 = true
	config.LocalProxyPorts = []int{7897}
	if err := WriteHookConfig(config); err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			t.Skip("current process policy denies HKCU test writes")
		}
		t.Fatal(err)
	}
	config, err := ReadHookConfig()
	if err != nil {
		t.Fatal(err)
	}
	if config.GuardAddress != "127.0.0.1:18080" || !config.Enabled || !config.RequireHostname443 {
		t.Fatalf("config = %#v", config)
	}
	if !reflect.DeepEqual(config.Ports, []int{80, 443}) {
		t.Fatalf("ports = %v", config.Ports)
	}
	if !reflect.DeepEqual(config.LocalProxyPorts, []int{7897}) {
		t.Fatalf("local proxy ports = %v", config.LocalProxyPorts)
	}
	if err := ClearHookConfig(); err != nil {
		t.Fatal(err)
	}
	cleared, err := ReadHookConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cleared.Enabled || cleared.GuardAddress != "" {
		t.Fatalf("config not cleared: %#v", cleared)
	}
}

func useTestConfigKey(t *testing.T) {
	t.Helper()
	original := configKeyPath
	testPath := `Software\AgenticGuardTests\Hook-` + strconv.Itoa(os.Getpid())
	configKeyPath = testPath
	t.Cleanup(func() {
		_ = registry.DeleteKey(registry.CURRENT_USER, testPath)
		configKeyPath = original
	})
}

func TestHookConfigRejectsInvalidInput(t *testing.T) {
	if err := WriteHookConfig(HookConfig{}); err == nil {
		t.Fatal("expected empty guard address to fail")
	}
	if err := WriteHookConfig(HookConfig{GuardAddress: "127.0.0.1", Ports: []int{80}}); err == nil {
		t.Fatal("expected missing port to fail")
	}
	if err := WriteHookConfig(HookConfig{GuardAddress: "127.0.0.1:18080", Ports: []int{70000}}); err == nil {
		t.Fatal("expected invalid port to fail")
	}
}

func TestWriteLocalProxyFile(t *testing.T) {
	root := t.TempDir()
	if err := WriteLocalProxyFile(root, []int{7897, 7897, 8080}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(root, "hook.local-proxy"))
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "7897,8080\n" {
		t.Fatalf("local proxy file = %q", data)
	}
	if err := WriteLocalProxyFile(root, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "hook.local-proxy")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("empty proxy ports did not remove file: %v", err)
	}
}

func TestSupervisorValidation(t *testing.T) {
	if _, err := NewSupervisor(SteerOptions{}); err == nil {
		t.Fatal("expected empty options to fail")
	}
	if _, err := NewSupervisor(SteerOptions{
		GuardAddress: "127.0.0.1:18080",
		DLLDirectory: t.TempDir(),
		Applications: []string{"relative.exe"},
	}); err == nil {
		t.Fatal("expected relative application path to fail")
	}
	supervisor, err := NewSupervisor(SteerOptions{
		GuardAddress:    "127.0.0.1:18080",
		DLLDirectory:    t.TempDir(),
		Applications:    []string{`C:\App\app.exe`},
		IncludeChildren: true,
		PollInterval:    time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if supervisor == nil {
		t.Fatal("supervisor is nil")
	}
}
