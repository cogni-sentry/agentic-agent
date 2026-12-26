package main

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"agentic-agent/internal/telemetry"
)

func TestNetworkInterceptActivationTransitionReconcilesEachReadyWindowOnce(t *testing.T) {
	var active atomic.Bool
	steps := []struct {
		ready bool
		want  bool
	}{
		{ready: false, want: false},
		{ready: true, want: true},
		{ready: true, want: false},
		{ready: true, want: false},
		{ready: false, want: false},
		{ready: false, want: false},
		{ready: true, want: true},
	}
	for index, step := range steps {
		if got := networkInterceptActivationTransition(&active, step.ready); got != step.want {
			t.Fatalf("step %d ready=%v: got %v, want %v", index, step.ready, got, step.want)
		}
	}
}

func TestDarwinDaemonLeavesUserInventoryToDesktop(t *testing.T) {
	if daemonAssetDiscoveryEnabled("darwin", true, false) {
		t.Fatal("macOS daemon process-only inventory could read user folders as the installer")
	}
	if !daemonAssetDiscoveryEnabled("darwin", true, true) {
		t.Fatal("explicit macOS full daemon inventory was disabled")
	}
	if !daemonAssetDiscoveryEnabled("linux", true, false) {
		t.Fatal("Linux daemon asset discovery was disabled")
	}
	if daemonAssetDiscoveryEnabled("linux", false, true) {
		t.Fatal("explicitly disabled asset discovery was enabled")
	}
}

func TestListenExtensionSocketRestrictsPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not expose unix permission bits; the socket is restricted by DACL inheritance instead")
	}
	path := filepath.Join(shortTempDir(t), "guard.sock")
	listener, err := listenBridgeSocket(path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode = %o, want 600", info.Mode().Perm())
	}
}

func TestListenExtensionSocketRejectsRegularFile(t *testing.T) {
	path := filepath.Join(shortTempDir(t), "guard.sock")
	if err := os.WriteFile(path, []byte("not a socket"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := listenBridgeSocket(path); err == nil {
		t.Fatal("expected a regular file to be rejected")
	}
}

func TestWaitForGuardReady(t *testing.T) {
	path := filepath.Join(shortTempDir(t), "guard.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/healthz" {
			http.NotFound(writer, request)
			return
		}
		writer.WriteHeader(http.StatusOK)
	})}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := waitForGuardReady(ctx, path); err != nil {
		t.Fatal(err)
	}
}

func TestPassThroughTCPPortsAreRestrictedToSSHAndRDP(t *testing.T) {
	for _, value := range []string{"", "22", "3389", "22,3389"} {
		ports, err := parsePassThroughTCPPorts(value)
		if err != nil {
			t.Fatalf("parse %q: %v", value, err)
		}
		if len(ports) != 2 || ports[0] != 22 || ports[1] != 3389 {
			t.Fatalf("ports for %q = %#v", value, ports)
		}
	}
	for _, value := range []string{"443", "22,8080", "3389,53"} {
		if _, err := parsePassThroughTCPPorts(value); err == nil {
			t.Fatalf("unsupported pass-through ports were accepted: %q", value)
		}
	}
}

func TestMITMRejectionIsVisibleInLocalSessions(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	recordMITMRejection(store, "drive.example.test:443", telemetry.ProcessInfo{
		Name: "ExampleApp", Executable: "/Applications/ExampleApp.app/Contents/MacOS/ExampleApp",
	})
	sessions := store.Snapshot(telemetry.ResourceSnapshot{}).Sessions
	if len(sessions) != 1 {
		t.Fatalf("sessions = %#v", sessions)
	}
	session := sessions[0]
	if session.Mode != "certificate_bypass" ||
		session.Route != "local_direct" ||
		session.TrafficClass != "non_ai" ||
		session.ClassificationConfidence != "confirmed" ||
		!strings.Contains(session.ClassificationReason, "MITM") ||
		!strings.Contains(session.ClassificationReason, "TLS 透传") {
		t.Fatalf("MITM rejection session = %#v", session)
	}
}

func TestOriginTLSIncompatibilityIsVisibleInLocalSessions(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	recordOriginTLSIncompatible(store, "vpn.example.test", telemetry.ProcessInfo{
		Name: "example-agent", Executable: "/Applications/ExampleAgent.app/Contents/Resources/bin/agent/example-agent",
	})
	sessions := store.Snapshot(telemetry.ResourceSnapshot{}).Sessions
	if len(sessions) != 1 {
		t.Fatalf("sessions = %#v", sessions)
	}
	session := sessions[0]
	if session.Mode != "certificate_bypass" ||
		session.Route != "local_direct" ||
		session.Protocol != "tls" ||
		session.TrafficClass != "non_ai" ||
		session.ClassificationConfidence != "confirmed" ||
		!strings.Contains(session.ClassificationReason, "原站 TLS") ||
		!strings.Contains(session.ClassificationReason, "原生 TLS 透传") {
		t.Fatalf("origin TLS incompatibility session = %#v", session)
	}
}

func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "agenticguard-socket-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(dir)
	})
	return dir
}
