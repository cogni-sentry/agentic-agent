//go:build windows

package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestResolveLocalProxyPortsUsesOnlyLoopback(t *testing.T) {
	ports, err := resolveLocalProxyPorts([]string{
		"127.0.0.1:7897",
		"http://localhost:8080",
		"192.0.2.10:3128",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(ports, []int{7897, 8080}) {
		t.Fatalf("local proxy ports = %v", ports)
	}
}

func TestWindowsDefaultsDisableUndistributedSysmonRuntimeCapture(t *testing.T) {
	if defaultRuntimeCaptureEnabled() {
		t.Fatal("Windows Sysmon runtime capture must be disabled until the management platform distributes it")
	}
}

func TestDefaultUpgradeControlPathUsesWindowsLifecycleScript(t *testing.T) {
	t.Setenv("AGENTICGUARD_CONTROL_PATH", "")
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	got := defaultUpgradeControlPath()
	if filepath.Base(got) != "agenticguard-control.ps1" ||
		filepath.Dir(got) != filepath.Dir(executable) {
		t.Fatalf("defaultUpgradeControlPath() = %q, want lifecycle script beside %q", got, executable)
	}
}

func TestParseProxyEndpointOverrides(t *testing.T) {
	host, port, err := parseProxyEndpoint("http://127.0.0.1:8443")
	if err != nil || host != "127.0.0.1" || port != 8443 {
		t.Fatalf("parse endpoint = %q, %d, %v", host, port, err)
	}
}

func TestFindDesktopAppUsesConfiguredExecutable(t *testing.T) {
	app := filepath.Join(t.TempDir(), "AgenticGuard.exe")
	if err := os.WriteFile(app, []byte("fixture"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGENTICGUARD_DESKTOP_APP", app)
	if got := findDesktopApp(); got != app {
		t.Fatalf("findDesktopApp() = %q, want %q", got, app)
	}
}
