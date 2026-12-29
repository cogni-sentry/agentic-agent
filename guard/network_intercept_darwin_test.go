//go:build darwin

package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"agentic-agent/internal/transparent"
)

func TestDarwinDefaultsToPFNetworkIntercept(t *testing.T) {
	if mode := defaultNetworkInterceptMode(); mode != "pf" {
		t.Fatalf("default network intercept mode = %q, want pf", mode)
	}
}

func TestPFActivationWaitsForLoopbackProxy(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/livez" {
			http.NotFound(writer, request)
			return
		}
		writer.WriteHeader(http.StatusOK)
	}))
	address := strings.TrimPrefix(server.URL, "http://")
	if !loopbackProxyListening(address) {
		t.Fatal("ready loopback proxy was not accepted as an activation prerequisite")
	}
	server.Close()
	if loopbackProxyListening(address) {
		t.Fatal("closed loopback proxy passed the PF activation prerequisite")
	}
}

func TestDarwinVPNInterfaceNameFilter(t *testing.T) {
	for _, name := range []string{"utun10", "ipsec0", "tun1", "ppp0", "tap0"} {
		if !darwinVPNInterfaceNameCandidate(name) {
			t.Fatalf("VPN interface %q was rejected", name)
		}
	}
	for _, name := range []string{"en0", "lo0", "myutun0"} {
		if darwinVPNInterfaceNameCandidate(name) {
			t.Fatalf("ordinary interface %q was accepted", name)
		}
	}
}

func TestDynamicDarwinVPNControlEndpointsIgnoreApplicationTraffic(t *testing.T) {
	interfaces := map[string]darwinVPNInterfaceInfo{
		"utun10": {Addresses: map[string]struct{}{"10.20.30.41": {}}},
	}
	executables := map[int]string{
		1: "/usr/local/bin/mac_agent_lite/wireguard",
		2: "/usr/local/bin/mac_agent_lite/mac_agent_lite",
		3: "/Applications/Qianwen.app/Contents/MacOS/Qianwen",
	}
	arguments := map[int]string{
		1: "/usr/local/bin/mac_agent_lite/wireguard utun10 --mtu 1200",
		2: "/usr/local/bin/mac_agent_lite/mac_agent_lite",
		3: "/Applications/Qianwen.app/Contents/MacOS/Qianwen",
	}
	roots := darwinVPNProcessFamilyRoots(interfaces, executables, arguments)
	if len(roots) != 1 || roots[0] != "/usr/local/bin/mac_agent_lite" {
		t.Fatalf("VPN process roots = %v", roots)
	}
	got := parseDarwinVPNControlEndpoints(`
p1
cn/a
n10.20.30.41:9331
n10.20.30.41:50000->198.51.100.8:18004
p2
cn/a
n10.20.30.41:50001->198.51.100.9:18004
p3
cn/a
n10.20.30.41:50002->198.51.100.12:443
`, interfaces["utun10"].Addresses, executables, roots)
	want := "10.20.30.41:9331,198.51.100.8:18004,198.51.100.9:18004"
	if strings.Join(got, ",") != want {
		t.Fatalf("dynamic VPN control endpoints = %v, want %s", got, want)
	}
}

func TestPFInterceptionRemainsActiveWhenGatewayIsUnavailable(t *testing.T) {
	cases := []struct {
		name   string
		status transparent.BridgeStatus
		want   bool
	}{
		{
			name:   "starting",
			status: transparent.BridgeStatus{TrafficEnabled: true},
			want:   true,
		},
		{
			name:   "paused",
			status: transparent.BridgeStatus{Ready: true, GatewayAvailable: true},
		},
		{
			name:   "ready",
			status: transparent.BridgeStatus{TrafficEnabled: true, Ready: true, GatewayAvailable: true},
			want:   true,
		},
		{
			name:   "gateway unavailable local autonomy",
			status: transparent.BridgeStatus{TrafficEnabled: true},
			want:   true,
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			if got := networkInterceptEligible(testCase.status); got != testCase.want {
				t.Fatalf("networkInterceptEligible(%+v) = %t, want %t", testCase.status, got, testCase.want)
			}
		})
	}
}

func TestPFAnchorReloadsOnlyForChangesOrDrift(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name         string
		appliedRules string
		lastApplied  time.Time
		nextRules    string
		want         bool
	}{
		{
			name:         "initial",
			appliedRules: "",
			nextRules:    "pass out",
			want:         true,
		},
		{
			name:         "unchanged inside reconcile period",
			appliedRules: "pass out",
			lastApplied:  now.Add(-pfRuleReconcilePeriod / 2),
			nextRules:    "pass out",
		},
		{
			name:         "changed",
			appliedRules: "pass out",
			lastApplied:  now.Add(-time.Second),
			nextRules:    "block in",
			want:         true,
		},
		{
			name:         "periodic drift check",
			appliedRules: "pass out",
			lastApplied:  now.Add(-pfRuleReconcilePeriod),
			nextRules:    "pass out",
			want:         true,
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			got := shouldUpdatePFAnchor(
				testCase.appliedRules,
				testCase.lastApplied,
				testCase.nextRules,
				now,
			)
			if got != testCase.want {
				t.Fatalf("shouldUpdatePFAnchor() = %t, want %t", got, testCase.want)
			}
		})
	}
}

func TestExternalPFClearIsAuthoritativeFailOpenSignal(t *testing.T) {
	if !pfRulesWereExternallyCleared(false, nil) {
		t.Fatal("an externally cleared managed anchor was not treated as fail-open evidence")
	}
	if pfRulesWereExternallyCleared(true, nil) {
		t.Fatal("active managed rules were treated as an external clear")
	}
	if pfRulesWereExternallyCleared(false, errors.New("pfctl unavailable")) {
		t.Fatal("an inspection failure was mistaken for intentional external cleanup")
	}
}

func TestVPNRouteDetectionUsesInterfaceNotDestination(t *testing.T) {
	if !routeOutputUsesVPN([]byte(`
   route to: 203.0.113.16
destination: 203.0.113.16
    gateway: 10.20.30.41
  interface: utun10
`)) {
		t.Fatal("VPN route interface was not detected")
	}
	if routeOutputUsesVPN([]byte(`
   route to: 203.0.113.10
  interface: en0
`)) {
		t.Fatal("ordinary interface was classified as VPN")
	}
}

func TestDarwinVPNInterfacePartitionUsesOneDiscoverySnapshot(t *testing.T) {
	snapshot := map[string]darwinVPNInterfaceInfo{
		"utun4": {Addresses: map[string]struct{}{"10.20.30.41": {}}},
		"utun8": {Addresses: map[string]struct{}{"198.18.0.1": {}}},
	}
	names := darwinVPNInterfaceNamesFromInfo(snapshot)
	if len(names) != 1 || names[0] != "utun4" {
		t.Fatalf("VPN interface names = %#v, want [utun4]", names)
	}
	if len(snapshot) != 2 {
		t.Fatalf("interface discovery snapshot was mutated: %#v", snapshot)
	}
}

func TestDarwinVPNLsofQueryIsScopedToVPNFamilyPIDs(t *testing.T) {
	executables := map[int]string{
		10: "/Applications/CorpVPN.app/Contents/MacOS/CorpVPN",
		11: "/Applications/CorpVPN.app/Contents/Helpers/vpn-helper",
		20: "/Applications/Browser.app/Contents/MacOS/Browser",
	}
	got := darwinVPNFamilyPIDs(executables, []string{"/Applications/CorpVPN.app"})
	if len(got) != 2 || got[0] != 10 || got[1] != 11 {
		t.Fatalf("VPN family PIDs = %v, want [10 11]", got)
	}
}
