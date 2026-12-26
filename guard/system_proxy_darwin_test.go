//go:build darwin

package main

import (
	"context"
	"net"
	"reflect"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseDarwinSystemProxyEndpointsFindsLoopbackHTTPProxy(t *testing.T) {
	output := `<dictionary> {
  HTTPEnable : 1
  HTTPPort : 7890
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 1
  HTTPSPort : 7890
  HTTPSProxy : localhost
  SOCKSEnable : 1
  SOCKSPort : 7890
  SOCKSProxy : 127.0.0.1
}`
	got := parseDarwinSystemProxyEndpoints(output, "127.0.0.1:18080")
	want := []string{"127.0.0.1:7890"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("local proxy endpoints = %v, want %v", got, want)
	}
}

func TestParseDarwinProxyBypassPatterns(t *testing.T) {
	output := `<dictionary> {
  ExceptionsList : <array> {
    0 : *.internal.example, *.corp.example
    1 : 172.2*, 10.0.0.0/8
    2 : localhost
  }
  HTTPEnable : 1
  HTTPPort : 7890
  HTTPProxy : 127.0.0.1
}`
	got := parseDarwinProxyBypassPatterns(output)
	want := []string{"*.corp.example", "*.internal.example", "10.0.0.0/8", "172.2*", "localhost"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("proxy bypass patterns = %v, want %v", got, want)
	}
}

func TestDarwinProxyRoutePreservesOriginalPath(t *testing.T) {
	output := `<dictionary> {
  ExceptionsList : <array> {
    0 : *.internal.example
  }
  HTTPEnable : 1
  HTTPPort : 7890
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 1
  HTTPSPort : 7890
  HTTPSProxy : 127.0.0.1
}`
	enabled := parseDarwinLocalProxyRouteState(output, "127.0.0.1:7890")
	if !enabled.proxyEnabled {
		t.Fatal("enabled system proxy was not associated with the configured Guard egress")
	}
	if !darwinProxyBypassMatchesHost("tccommon.internal.example", enabled.bypassDomains) {
		t.Fatal("internal host should restore the proxy-free route")
	}
	if darwinProxyBypassMatchesHost("api.openai.com", enabled.bypassDomains) {
		t.Fatal("non-bypassed host should keep using the configured local proxy")
	}
	disabled := parseDarwinLocalProxyRouteState(`<dictionary> {
  ExceptionsList : <array> {
    0 : *.internal.example
  }
  HTTPEnable : 0
  HTTPSEnable : 0
}`, "127.0.0.1:7890")
	if disabled.proxyEnabled {
		t.Fatal("disabled system proxy must restore the proxy-free route")
	}
}

func TestDarwinLocalProxyRouteDisablesStaleUnreachableProxy(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var reachable atomic.Bool
	reachable.Store(true)
	useProxy, fallbackAllowed := monitorDarwinLocalProxyRoute(
		ctx,
		"127.0.0.1:7890",
		10*time.Millisecond,
		func(context.Context) (darwinLocalProxyRouteState, bool) {
			return darwinLocalProxyRouteState{proxyEnabled: true}, true
		},
		func(context.Context, string) bool {
			return reachable.Load()
		},
	)
	if !useProxy("vpn.example.test", "203.0.113.10:443") ||
		!fallbackAllowed() {
		t.Fatal("reachable configured proxy was not selected")
	}

	reachable.Store(false)
	deadline := time.Now().Add(time.Second)
	for useProxy("vpn.example.test", "203.0.113.10:443") ||
		fallbackAllowed() {
		if time.Now().After(deadline) {
			t.Fatal("stale configured proxy remained active after its listener disappeared")
		}
		time.Sleep(5 * time.Millisecond)
	}

	reachable.Store(true)
	deadline = time.Now().Add(time.Second)
	for !useProxy("vpn.example.test", "203.0.113.10:443") ||
		!fallbackAllowed() {
		if time.Now().After(deadline) {
			t.Fatal("restored proxy listener was not selected again")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestDarwinProxyBypassMatchesConfiguredHosts(t *testing.T) {
	patterns := []string{
		"*.internal.example",
		"172.2*",
		"10.0.0.0/8",
		"exact.internal",
	}
	for _, host := range []string{
		"tccommon.internal.example",
		"git.internal.example:443",
		"10.20.10.17",
		"10.20.30.82",
		"exact.internal",
	} {
		if !darwinProxyBypassMatchesHost(host, patterns) {
			t.Errorf("host %q did not match proxy bypass list", host)
		}
	}
	for _, host := range []string{"api.openai.com", "172.30.1.1", "notexact.internal"} {
		if darwinProxyBypassMatchesHost(host, patterns) {
			t.Errorf("host %q unexpectedly matched proxy bypass list", host)
		}
	}
	for _, host := range []string{"localhost", "localhost:8080", "127.0.0.1", "127.0.0.1:38123", "[::1]:38124"} {
		if !darwinProxyBypassMatchesHost(host, patterns) {
			t.Errorf("loopback host %q should use the native direct path after capture", host)
		}
	}
}

func TestParseDarwinSystemProxyEndpointsSkipsDirectAndGuard(t *testing.T) {
	output := `<dictionary> {
  HTTPEnable : 1
  HTTPPort : 18080
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 0
  HTTPSPort : 7890
  HTTPSProxy : 127.0.0.1
}`
	if got := parseDarwinSystemProxyEndpoints(output, "127.0.0.1:18080"); len(got) != 0 {
		t.Fatalf("unexpected local proxy endpoints = %v", got)
	}
}

func TestParseDarwinSystemProxyEndpointsFindsSOCKSOnlyProxy(t *testing.T) {
	output := `<dictionary> {
  HTTPEnable : 0
  HTTPSEnable : 0
  SOCKSEnable : 1
  SOCKSPort : 7890
  SOCKSProxy : 127.0.0.1
}`
	got := parseDarwinSystemProxyEndpoints(output, "127.0.0.1:18080")
	want := []string{"127.0.0.1:7890"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("SOCKS local proxy endpoints = %v, want %v", got, want)
	}
}

func TestLocalHTTPProxyEndpointNormalizesLocalhost(t *testing.T) {
	if got := localHTTPProxyEndpoint("http://localhost:7890", "127.0.0.1:18080"); got != "127.0.0.1:7890" {
		t.Fatalf("local proxy endpoint = %q", got)
	}
	if got := localHTTPProxyEndpoint("127.0.0.1:7890", "127.0.0.1:18080"); got != "127.0.0.1:7890" {
		t.Fatalf("scheme-less runtime proxy endpoint = %q", got)
	}
	if got := localHTTPProxyEndpoint("https://localhost:7890", "127.0.0.1:18080"); got != "" {
		t.Fatalf("TLS-wrapped proxy was accepted as plain HTTP CONNECT: %q", got)
	}
}

func TestDetectDarwinLocalProxyEndpointsRejectsStaleSystemConfiguration(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	if !darwinProxyEndpointReachable(context.Background(), listener.Addr().String()) {
		t.Fatal("live loopback proxy endpoint was not reachable")
	}
	closed, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddress := closed.Addr().String()
	_ = closed.Close()
	if darwinProxyEndpointReachable(context.Background(), closedAddress) {
		t.Fatal("closed loopback proxy endpoint was accepted")
	}
}

func TestExplicitLocalProxyEndpointIsAddedWithoutSystemProxyDiscovery(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			connection, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			_ = connection.Close()
		}
	}()
	endpoint := "http://" + listener.Addr().String()
	got, err := appendDarwinExplicitLocalProxyEndpoint(
		context.Background(),
		nil,
		endpoint,
		"127.0.0.1:18080",
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != listener.Addr().String() {
		t.Fatalf("explicit local proxy endpoints = %v", got)
	}
	if _, err := appendDarwinExplicitLocalProxyEndpoint(
		context.Background(),
		got,
		"http://10.0.0.8:7890",
		"127.0.0.1:18080",
	); err == nil {
		t.Fatal("non-loopback explicit proxy was accepted")
	}
}

func TestParseLsofListeningPIDs(t *testing.T) {
	got := parseLsofListeningPIDs("p123\np456\nn127.0.0.1:7890\npnot-a-pid\n")
	want := map[int]struct{}{123: {}, 456: {}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("listening PIDs = %v, want %v", got, want)
	}
}

func TestLsofOutputContainsEndpointMatchesBothSides(t *testing.T) {
	output := "p123\nf7\nn192.0.2.96:52551->203.0.113.3:443\nn127.0.0.1:52926\n"
	if !lsofOutputContainsEndpoint(output, "192.0.2.96:52551") {
		t.Fatal("established endpoint was not matched")
	}
	if !lsofOutputContainsEndpoint(output, "127.0.0.1:52926") {
		t.Fatal("listening endpoint was not matched")
	}
	if lsofOutputContainsEndpoint(output, "192.0.2.96:1") {
		t.Fatal("unrelated endpoint was matched")
	}
}

func TestDarwinIPv4SourceAddressesIncludesCurrentPrimary(t *testing.T) {
	primary := darwinPrimaryIPv4Source()
	if primary == "" {
		t.Skip("the current network has no non-loopback IPv4 route")
	}
	if sources := darwinIPv4SourceAddresses(); !slices.Contains(sources, primary) {
		t.Fatalf("current primary source %q missing from %v", primary, sources)
	}
}

func TestDarwinSourceInterfacesExcludeVPNInterfaces(t *testing.T) {
	for _, name := range []string{"en0", "en1", "bridge0"} {
		if !darwinSourceInterfaceAllowed(name) {
			t.Fatalf("physical interface %q was excluded", name)
		}
	}
	for _, name := range []string{"utun0", "utun10", "ipsec0", "ppp0", "tun0", "tap0"} {
		if darwinSourceInterfaceAllowed(name) {
			t.Fatalf("VPN interface %q was included in the PF source set", name)
		}
	}
}
