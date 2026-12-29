//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"agentic-agent/guard/platform/windows/netstat"
	"agentic-agent/internal/protocol"
	"agentic-agent/internal/telemetry"
	"agentic-agent/internal/transparent"
	"agentic-agent/internal/windivert"
)

func TestWindowsFullTCPCaptureOnlyBypassesPortsManagementAndUnproxyableNetworks(t *testing.T) {
	filter, err := newWindivertTargetFilter(platformNetworkInterceptConfig{
		GatewayAddress:              "198.51.100.65:8443",
		ManagementEndpoints:         []string{"198.51.100.92:8443"},
		EnableIPv6:                  true,
		DestPorts:                   "1:65535",
		DestHosts:                   "any",
		PassThroughPorts:            []int{22, 3389},
		ExplicitLocalProxyEndpoints: []string{"127.0.0.1:7897"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if expression := filter.handleFilter(18082); expression != "(tcp and outbound) or (udp and outbound and udp.DstPort == 443)" {
		t.Fatalf("address-agnostic kernel filter = %q; must cover physical and VPN interfaces", expression)
	}
	cases := []struct {
		packet windivert.Packet
		want   bool
	}{
		{packet: windivert.Packet{Dest: netip.MustParseAddr("203.0.113.10"), DestPort: 443}, want: true},
		{packet: windivert.Packet{Dest: netip.MustParseAddr("203.0.113.10"), DestPort: 53}, want: true},
		{packet: windivert.Packet{Dest: netip.MustParseAddr("203.0.113.10"), DestPort: 22}, want: false},
		{packet: windivert.Packet{Dest: netip.MustParseAddr("203.0.113.10"), DestPort: 3389}, want: false},
		{packet: windivert.Packet{Dest: netip.MustParseAddr("10.20.0.1"), DestPort: 443}, want: true},
		{packet: windivert.Packet{Dest: netip.MustParseAddr("100.64.0.1"), DestPort: 443}, want: true},
		{packet: windivert.Packet{IPv6: true, Dest: netip.MustParseAddr("fd00::1"), DestPort: 443}, want: true},
		{packet: windivert.Packet{Dest: netip.MustParseAddr("198.51.100.65"), DestPort: 8443}, want: false},
		{packet: windivert.Packet{Dest: netip.MustParseAddr("198.51.100.92"), DestPort: 8443}, want: false},
		{packet: windivert.Packet{Dest: netip.MustParseAddr("127.0.0.1"), DestPort: 7897}, want: true},
		{packet: windivert.Packet{Dest: netip.MustParseAddr("127.0.0.1"), DestPort: 7898}, want: false},
		{packet: windivert.Packet{IPv6: true, Dest: netip.MustParseAddr("::1"), DestPort: 7897}, want: false},
	}
	for _, testCase := range cases {
		if got := filter.intercept(testCase.packet); got != testCase.want {
			t.Fatalf("intercept(%s:%d) = %t, want %t",
				testCase.packet.Dest, testCase.packet.DestPort, got, testCase.want)
		}
	}
}

func TestWindowsNetworkSafetyHeartbeatFreshness(t *testing.T) {
	path := filepath.Join(t.TempDir(), "network-safety-heartbeat.json")
	write := func(updated time.Time) {
		t.Helper()
		payload := append([]byte{0xef, 0xbb, 0xbf}, []byte(fmt.Sprintf(
			`{"updated_at":%q}`, updated.UTC().Format(time.RFC3339Nano),
		))...)
		if err := os.WriteFile(path, payload, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(time.Now().UTC())
	if !windowsNetworkSafetyHealthy(path, 10*time.Second) {
		t.Fatal("fresh independent watchdog heartbeat was rejected")
	}
	write(time.Now().UTC().Add(-20 * time.Second))
	if windowsNetworkSafetyHealthy(path, 10*time.Second) {
		t.Fatal("stale independent watchdog heartbeat was accepted")
	}
}

func TestWindowsLocalProxyEndpointNormalization(t *testing.T) {
	endpoints, err := windowsLocalProxyEndpoints(platformNetworkInterceptConfig{
		DisableLocalProxyDiscovery:  true,
		ExplicitLocalProxyEndpoints: []string{"http://localhost:7897", "127.0.0.1:7897"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(endpoints) != 1 || endpoints[0] != "127.0.0.1:7897" {
		t.Fatalf("local proxy endpoints = %#v", endpoints)
	}
	if _, err := windowsLocalProxyEndpoints(platformNetworkInterceptConfig{
		DisableLocalProxyDiscovery:  true,
		ExplicitLocalProxyEndpoints: []string{"192.0.2.20:7897"},
	}); err == nil {
		t.Fatal("non-loopback local proxy endpoint was accepted")
	}
}

func TestWindowsLocalProxyEndpointIncludesSavedVPNUpstream(t *testing.T) {
	endpoints, err := windowsLocalProxyEndpoints(platformNetworkInterceptConfig{
		DisableLocalProxyDiscovery: true,
		OriginRelayEgressProxy:     "http://127.0.0.1:7897",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(endpoints) != 1 || endpoints[0] != "127.0.0.1:7897" {
		t.Fatalf("local proxy endpoints = %#v", endpoints)
	}
}

func TestWindowsLocalProxyEndpointsExcludeGuardListener(t *testing.T) {
	endpoints, err := windowsLocalProxyEndpoints(platformNetworkInterceptConfig{
		DisableLocalProxyDiscovery: true,
		LocalProxyListenAddress:    "127.0.0.1:18080",
		ExplicitLocalProxyEndpoints: []string{
			"127.0.0.1:18080",
			"127.0.0.1:7897",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(endpoints) != 1 || endpoints[0] != "127.0.0.1:7897" {
		t.Fatalf("local proxy endpoints = %#v, want only original upstream", endpoints)
	}
}

func TestWindowsLocalProxyProcessIDsUseListeningOwner(t *testing.T) {
	connections := []netstat.Connection{
		{Local: "127.0.0.1:7897", State: 2, PID: 42},
		{Local: "127.0.0.1:7897", State: 5, PID: 43},
		{Local: "127.0.0.1:7898", State: 2, PID: 44},
	}
	pids := windowsLocalProxyProcessIDs([]string{"127.0.0.1:7897"}, connections)
	if _, ok := pids[42]; !ok || len(pids) != 1 {
		t.Fatalf("local proxy PIDs = %#v, want only listener PID 42", pids)
	}
}

func TestWindowsInterceptRemainsActiveDuringManagementOutage(t *testing.T) {
	ready := transparent.BridgeStatus{
		TrafficEnabled:   true,
		Ready:            true,
		GatewayAvailable: true,
	}
	if !windivertInterceptEligible(ready, true, func() bool { return false }) {
		t.Fatal("WinDivert capture stopped during a management-plane outage")
	}
	if !windivertInterceptEligible(ready, true, func() bool { return true }) {
		t.Fatal("WinDivert did not enable while the origin relay was ready")
	}
	if !windivertInterceptEligible(ready, false, nil) {
		t.Fatal("WinDivert required an optional disabled relay")
	}
}

func TestWindowsInterceptKernelFilterIsDestinationScoped(t *testing.T) {
	filter, err := newWindivertTargetFilter(platformNetworkInterceptConfig{
		EnableIPv6: true,
		DestPorts:  "80,443",
		DestHosts:  "203.0.113.0/24,2001:db8::10/128",
	})
	if err != nil {
		t.Fatal(err)
	}
	expression := filter.handleFilter(18082)
	for _, expected := range []string{
		"tcp and outbound",
		"ip.DstAddr >= 203.0.113.0 and ip.DstAddr <= 203.0.113.255",
		"ipv6.DstAddr == 2001:db8::10",
		"tcp.SrcPort == 18082",
		"udp and outbound and udp.DstPort == 443",
	} {
		if !strings.Contains(expression, expected) {
			t.Fatalf("kernel filter %q does not contain %q", expression, expected)
		}
	}
}

func TestWindowsInterceptRoutesPreserveOriginalDestination(t *testing.T) {
	routes := newWindivertRoutes()
	source := "[2001:db8::10]:50000"
	reflected := "[2001:db8::20]:50000"
	target := "[2001:db8::20]:443"
	process := telemetry.ProcessInfo{PID: 42, Name: "agent.exe", Executable: `C:\Agent\agent.exe`}
	routes.add(source, reflected, target, 50000, 443, process)

	resolver := &windivertBridgeResolver{routes: routes}
	if got, err := resolver.Resolve(t.Context(), stringAddr(reflected)); err != nil || got != target {
		t.Fatalf("Resolve() = %q, %v; want %q", got, err, target)
	}
	got, err := resolver.Lookup(t.Context(), reflected)
	if err != nil {
		t.Fatal(err)
	}
	if got.PID != 42 || got.Executable != process.Executable ||
		got.AppID != protocol.NetworkWideAppID {
		t.Fatalf("Lookup() = %#v", got)
	}
}

type stringAddr string

func (address stringAddr) Network() string { return "tcp" }
func (address stringAddr) String() string  { return string(address) }

type failingWindivertHandle struct {
	mu      sync.Mutex
	closed  bool
	enabled bool
}

func (handle *failingWindivertHandle) Receive([]byte) (int, windivert.Address, error) {
	return 0, windivert.Address{}, errors.New("injected packet engine failure")
}

func (handle *failingWindivertHandle) Send([]byte, *windivert.Address) error { return nil }
func (handle *failingWindivertHandle) CalcChecksums([]byte, *windivert.Address) error {
	return nil
}
func (handle *failingWindivertHandle) Shutdown() error { return nil }
func (handle *failingWindivertHandle) Close() error {
	handle.mu.Lock()
	handle.closed = true
	handle.mu.Unlock()
	return nil
}
func (handle *failingWindivertHandle) SetEnabled(enabled bool) {
	handle.mu.Lock()
	handle.enabled = enabled
	handle.mu.Unlock()
}
func (handle *failingWindivertHandle) Enabled() bool {
	handle.mu.Lock()
	defer handle.mu.Unlock()
	return handle.enabled
}
func (handle *failingWindivertHandle) isClosed() bool {
	handle.mu.Lock()
	defer handle.mu.Unlock()
	return handle.closed
}

func TestWindivertEngineFailureAlwaysClosesCaptureHandle(t *testing.T) {
	filter, err := newWindivertTargetFilter(platformNetworkInterceptConfig{
		EnableIPv6: true, DestPorts: "1:65535", DestHosts: "any",
		PassThroughPorts: []int{22, 3389},
	})
	if err != nil {
		t.Fatal(err)
	}
	handle := &failingWindivertHandle{enabled: true}
	reflector := newWindivertReflectorFromHandle(
		handle, 18082, newWindivertRoutes(), netstat.NewResolver(), filter, nil, nil,
	)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := reflector.Serve(ctx); err == nil {
		t.Fatal("injected engine failure was not returned")
	}
	if !handle.isClosed() {
		t.Fatal("engine failure left the WinDivert handle open")
	}
}
