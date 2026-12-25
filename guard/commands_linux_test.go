//go:build linux

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestLinuxDefaultsUseNativeNetworkInterception(t *testing.T) {
	options := defaultLinuxInstallOptions()
	if options.NetworkInterceptMode != "auto" {
		t.Fatalf("NetworkInterceptMode = %q, want auto", options.NetworkInterceptMode)
	}
	if options.NetworkInterceptCgroup != "/sys/fs/cgroup" {
		t.Fatalf("NetworkInterceptCgroup = %q", options.NetworkInterceptCgroup)
	}
	if options.RuntimeCaptureCgroup != "/sys/fs/cgroup/agenticguard.slice/adr" {
		t.Fatalf("RuntimeCaptureCgroup = %q", options.RuntimeCaptureCgroup)
	}
}

func TestLinuxGuardRunArgumentsIncludeNativeInterceptionAndAssets(t *testing.T) {
	options := defaultLinuxInstallOptions()
	options.TerminalID = "linux-terminal"
	options.AssetHomes = directoryListFlag{"/home/alice", "/home/bob"}
	args := linuxGuardRunArguments(options, "/etc/agenticguard/certs")
	joined := strings.Join(args, "\n")
	for _, expected := range []string{
		"--gateway\ngateway.example:8443",
		"--network-intercept-mode\nauto",
		"--network-intercept-cgroup\n/sys/fs/cgroup",
		"--pass-through-tcp-ports\n22,3389",
		"--runtime-capture=false",
		"--asset-home\n/home/alice",
		"--asset-home\n/home/bob",
		"--runtime-capture-cgroup\n/sys/fs/cgroup/agenticguard.slice/adr",
		"--state-file\n/var/lib/agenticguard/guard-state.json",
	} {
		if !strings.Contains(joined, expected) {
			t.Fatalf("arguments do not contain %q:\n%s", expected, joined)
		}
	}
	if strings.Contains(joined, "--origin-relay") {
		t.Fatalf("arguments unexpectedly enable gateway reinjection:\n%s", joined)
	}
}

func TestLinuxDefaultsKeepOriginRelayOptionalAndProtectRemoteAccess(t *testing.T) {
	options := defaultLinuxInstallOptions()
	if options.RuntimeCaptureEnabled {
		t.Fatal("Linux ADR runtime capture must be disabled until the management platform distributes it")
	}
	if options.OriginRelayEnabled {
		t.Fatal("Linux origin relay must be disabled; AI messages use audit decisions without reinjection")
	}
	if ports, err := parsePassThroughTCPPorts(options.PassThroughTCPPorts); err != nil {
		t.Fatal(err)
	} else if !containsPort(ports, 22) || !containsPort(ports, 3389) {
		t.Fatalf("protected TCP ports = %#v", ports)
	}
}

func TestLinuxGuardRunArgumentsHonorDisabledRuntimeCapture(t *testing.T) {
	options := defaultLinuxInstallOptions()
	options.RuntimeCaptureEnabled = false
	args := linuxGuardRunArguments(options, "/etc/agenticguard/certs")
	joined := strings.Join(args, "\n")
	if !strings.Contains(joined, "--runtime-capture=false") {
		t.Fatalf("disabled runtime capture was not propagated:\n%s", joined)
	}
}

func TestLinuxLocalOriginProxyDoesNotEnableLegacyOriginRelay(t *testing.T) {
	options := defaultLinuxInstallOptions()
	options.OriginRelayEnabled = false
	options.OriginRelayEgress = "http://127.0.0.1:7890"
	args := linuxGuardRunArguments(options, "/etc/agenticguard/certs")
	joined := strings.Join(args, "\n")
	if !strings.Contains(joined, "--origin-relay-egress-proxy\nhttp://127.0.0.1:7890") {
		t.Fatalf("local origin proxy was not propagated:\n%s", joined)
	}
	for _, value := range args {
		if value == "--origin-relay" || value == "--origin-relay-all-ports" {
			t.Fatalf("local origin proxy unexpectedly enabled legacy relay:\n%s", joined)
		}
	}
}

func TestRenderLinuxSystemdUnitQuotesArguments(t *testing.T) {
	unit := renderLinuxSystemdUnit(
		"/var/lib/agenticguard",
		[]string{"run", "--asset-home", "/home/a b", "--app-id", "100%"},
	)
	for _, expected := range []string{
		"User=root",
		"Environment=GOMAXPROCS=4",
		"CPUWeight=9000",
		"Slice=agenticguard-guard.slice",
		"WorkingDirectory=/var/lib/agenticguard",
		"ExecStart=\"run\" \"--asset-home\" \"/home/a b\" \"--app-id\" \"100%%\"",
		"Restart=on-failure",
		"ExecStopPost=-/bin/sh -c 'command -v nft >/dev/null 2>&1 && nft list table inet agenticguard_guard >/dev/null 2>&1 && nft delete table inet agenticguard_guard'",
		"ExecStopPost=-/usr/local/agenticguard/bin/agenticguard-cgroup-release",
	} {
		if !strings.Contains(unit, expected) {
			t.Fatalf("unit does not contain %q:\n%s", expected, unit)
		}
	}
}

func TestRenderLinuxProductSliceCapsDesktopAtOneTenthCPU(t *testing.T) {
	unit := renderLinuxSliceUnit()
	for _, expected := range []string{
		"CPUQuota=10%",
		"CPUQuotaPeriodSec=1s",
	} {
		if !strings.Contains(unit, expected) {
			t.Fatalf("slice unit does not contain %q:\n%s", expected, unit)
		}
	}
}

func TestRenderLinuxGuardSliceCapsGuardAtOneCore(t *testing.T) {
	unit := renderLinuxGuardSliceUnit()
	for _, expected := range []string{
		"CPUQuota=100%",
		"CPUQuotaPeriodSec=1s",
	} {
		if !strings.Contains(unit, expected) {
			t.Fatalf("Guard slice unit does not contain %q:\n%s", expected, unit)
		}
	}
}

func TestLinuxNativeInterceptionDefaultsToWholeSystemCgroup(t *testing.T) {
	directory := t.TempDir()
	file := filepath.Join(directory, "input")
	if err := os.WriteFile(file, []byte("test"), 0o600); err != nil {
		t.Fatal(err)
	}
	options := defaultLinuxInstallOptions()
	options.Executable = file
	options.GatewayCA = file
	options.ClientCert = file
	options.ClientKey = file

	for _, cgroup := range []string{"", "/tmp/agenticguard.slice"} {
		options.NetworkInterceptCgroup = cgroup
		if err := validateLinuxInstallOptions(&options); err == nil {
			t.Fatalf("full-TCP capture accepted cgroup %q", cgroup)
		}
	}
	options.NetworkInterceptCgroup = "/sys/fs/cgroup"
	if err := validateLinuxInstallOptions(&options); err != nil {
		t.Fatalf("whole-system Linux cgroup rejected: %v", err)
	}
	options.NetworkInterceptCgroup = "/sys/fs/cgroup/agenticguard.slice"
	options.RuntimeCaptureCgroup = "/sys/fs/cgroup/other.slice/adr"
	if err := validateLinuxInstallOptions(&options); err == nil {
		t.Fatal("runtime capture accepted a cgroup outside the native interception subtree")
	}
	options.RuntimeCaptureCgroup = "/sys/fs/cgroup/agenticguard.slice/adr"
	options.PassThroughTCPPorts = "443"
	if err := validateLinuxInstallOptions(&options); err == nil {
		t.Fatal("Linux install accepted protected TCP ports without SSH")
	}
	options.PassThroughTCPPorts = "22,3389"
	options.OriginRelayEnabled = true
	options.OriginRelayEgress = "not a proxy URL"
	if err := validateLinuxInstallOptions(&options); err == nil {
		t.Fatal("Linux install accepted an invalid origin relay proxy")
	}
}

func TestLinuxAutoNativeBackendPrefersEBPF(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("native backend integration requires root")
	}
	cgroup := filepath.Join("/sys/fs/cgroup", "agenticguard-backend-select-"+strconv.Itoa(os.Getpid()))
	if err := os.Mkdir(cgroup, 0o755); err != nil {
		t.Skipf("native backend integration requires a writable cgroup hierarchy: %v", err)
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("native backend integration requires nft")
	}
	t.Cleanup(func() { _ = os.Remove(cgroup) })
	options := linuxNativeBackendOptions{
		Mode:          "auto",
		CgroupPath:    cgroup,
		InterceptPort: 18082,
		EnableIPv6:    true,
	}
	backend, mode, fallback, err := newLinuxNativeBackend(options)
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	if mode != "ebpf" || fallback != "" {
		t.Fatalf("auto backend = mode %q fallback %q", mode, fallback)
	}
	options.Mode = "nftables"
	nft, nftMode, nftFallback, err := newLinuxNativeBackend(options)
	if err != nil {
		t.Fatal(err)
	}
	defer nft.Close()
	if nftMode != "nftables" || nftFallback != "" {
		t.Fatalf("nft backend = mode %q fallback %q", nftMode, nftFallback)
	}
}

func TestLinuxControlNetworkWatchKillsUnresponsiveGuard(t *testing.T) {
	_, sourceFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("resolve test source path")
	}
	control := filepath.Join(filepath.Dir(sourceFile), "..", "packaging", "linux", "agenticguard-control")
	control, err := filepath.Abs(control)
	if err != nil {
		t.Fatal(err)
	}
	runtimeDir := t.TempDir()
	envFile := filepath.Join(runtimeDir, "install.env")
	if err := os.WriteFile(envFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	guardProcess := exec.Command("sleep", "30")
	if err := guardProcess.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if guardProcess.Process != nil {
			_ = guardProcess.Process.Kill()
		}
	})
	pidFile := filepath.Join(runtimeDir, "guard.pid")
	if err := os.WriteFile(pidFile, []byte(strconv.Itoa(guardProcess.Process.Pid)), 0o600); err != nil {
		t.Fatal(err)
	}

	command := exec.Command("sh", control, "__network-watch", strings.TrimSpace(string(mustReadTestFile(t, pidFile))))
	command.Env = append(os.Environ(),
		"AGENTICGUARD_BIN=/bin/sleep",
		"AGENTICGUARD_CONTROL_BIN="+control,
		"AGENTICGUARD_ENV_FILE="+envFile,
		"AGENTICGUARD_RUNTIME_DIR="+runtimeDir,
		"AGENTICGUARD_LOG_FILE="+filepath.Join(runtimeDir, "guard.log"),
		"AGENTICGUARD_CONTROL_ALLOW_NONROOT=true",
		"GUARD_HEALTH_URL=http://127.0.0.1:1/livez",
	)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("network watchdog failed: %v: %s", err, output)
	}
	exited := make(chan error, 1)
	go func() { exited <- guardProcess.Wait() }()
	select {
	case err := <-exited:
		if err == nil {
			t.Fatal("unresponsive Guard exited without being signalled")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("network watchdog did not terminate the unresponsive Guard")
	}
}

func mustReadTestFile(t *testing.T, path string) []byte {
	t.Helper()
	value, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return value
}
