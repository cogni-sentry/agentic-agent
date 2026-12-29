//go:build linux

package main

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"

	"agentic-agent/internal/telemetry"
)

func TestLinuxLocalProxyProcessHelper(t *testing.T) {
	if os.Getenv("AGENTICGUARD_TEST_PROXY_HELPER") != "1" {
		return
	}
	listener, err := net.Listen("tcp4", os.Getenv("AGENTICGUARD_TEST_PROXY_ADDRESS"))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	fmt.Fprintln(os.Stdout, "READY")
	for {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		_ = connection.Close()
	}
}

func TestLinuxManagementNetworksIncludeEveryManagementAddress(t *testing.T) {
	got := linuxManagementNetworks(context.Background(), []string{
		"198.51.100.92:8443",
		"198.51.100.92:443",
		"[2001:db8::1]:8443",
	})
	if len(got) != 2 || got[0] != "198.51.100.92" || got[1] != "2001:db8::1" {
		t.Fatalf("management networks = %#v", got)
	}
}

func TestLinuxLocalProxyEndpointsCaptureOnlyLoopbackProxies(t *testing.T) {
	t.Setenv("HTTP_PROXY", "")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:7897")
	t.Setenv("ALL_PROXY", "socks5://10.20.30.126:7898")
	t.Setenv("http_proxy", "")
	t.Setenv("https_proxy", "")
	t.Setenv("all_proxy", "")
	endpoints, err := linuxLocalProxyEndpoints(platformNetworkInterceptConfig{
		LocalProxyListenAddress: "127.0.0.1:18080",
		ExplicitLocalProxyEndpoints: []string{
			"http://localhost:7897",
			"127.0.0.1:18080",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(endpoints) != 1 || endpoints[0] != "127.0.0.1:7897" {
		t.Fatalf("local proxy endpoints = %#v", endpoints)
	}
	if _, err := linuxLocalProxyEndpoints(platformNetworkInterceptConfig{
		ExplicitLocalProxyEndpoints: []string{"http://10.20.30.126:7897"},
	}); err == nil {
		t.Fatal("explicit non-loopback local proxy was accepted")
	}
}

func TestLinuxLocalProxyListenerPIDsUseListeningOwner(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	pids, err := telemetry.LinuxListeningSocketProcessIDs(
		context.Background(),
		[]string{listener.Addr().String()},
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := pids[os.Getpid()]; !ok || len(pids) != 1 {
		t.Fatalf("local proxy PIDs = %#v, want only listener PID %d", pids, os.Getpid())
	}
}

func TestLinuxLocalProxyMatcherDetectsStartupListenerProcess(t *testing.T) {
	probe, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := probe.Addr().String()
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}
	helper := exec.Command(os.Args[0], "-test.run=^TestLinuxLocalProxyProcessHelper$")
	helper.Env = append(
		os.Environ(),
		"AGENTICGUARD_TEST_PROXY_HELPER=1",
		"AGENTICGUARD_TEST_PROXY_ADDRESS="+address,
	)
	stdout, err := helper.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := helper.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = helper.Process.Kill()
		_ = helper.Wait()
	})
	ready := bufio.NewScanner(stdout)
	readyResult := make(chan bool, 1)
	go func() {
		readyResult <- ready.Scan() && ready.Text() == "READY"
	}()
	select {
	case ok := <-readyResult:
		if !ok {
			t.Fatal("local proxy helper did not become ready")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for local proxy helper")
	}

	matcher := linuxLocalProxyProcessMatcher(context.Background(), []string{address})
	if !matcher(telemetry.ProcessInfo{PID: helper.Process.Pid}) {
		t.Fatalf("local proxy matcher did not identify helper PID %d at startup", helper.Process.Pid)
	}
}
