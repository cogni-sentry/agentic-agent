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

func TestParseDarwinIfconfigVPNAddresses(t *testing.T) {
	got := parseDarwinIfconfigAddresses(`
utun10: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1200
	inet 10.20.30.41 --> 10.20.30.41 netmask 0xffffe000
	inet6 fe80::1234%utun10 prefixlen 64 scopeid 0x19
	inet6 2001:db8:177::20 prefixlen 64
`)
	if _, ok := got["10.20.30.41"]; !ok {
		t.Fatalf("VPN IPv4 address missing: %v", got)
	}
	if _, ok := got["2001:db8:177::20"]; !ok {
		t.Fatalf("VPN global IPv6 address missing: %v", got)
	}
	if _, ok := got["fe80::1234"]; ok {
		t.Fatalf("link-local address should not define a VPN data route: %v", got)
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
