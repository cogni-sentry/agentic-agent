//go:build darwin

package main

import "testing"

func TestRelayIPNetworkPrefersIPv4(t *testing.T) {
	if got := relayIPNetwork("tcp"); got != "tcp4" {
		t.Fatalf("relay network = %q, want tcp4", got)
	}
	if got := relayIPNetwork("udp"); got != "udp" {
		t.Fatalf("non-TCP relay network changed to %q", got)
	}
}

func TestRouteHelpersDistinguishProxyTunnel(t *testing.T) {
	route := []byte("   route to: 198.51.100.92\n")
	route = append(route, []byte("  interface: utun10\n")...)
	if name := routeInterfaceName(route); name != "utun10" {
		t.Fatalf("route interface = %q", name)
	}
	proxyInterface := []byte("utun4: flags=8051<UP>\n\tinet 198.18.0.1 --> 198.18.0.1 netmask 0xfffffffc\n")
	corporateInterface := []byte("utun10: flags=8051<UP>\n\tinet 10.20.30.41 --> 10.20.30.41 netmask 0xffffe000\n")
	if !interfaceIPv4IsProxyTunnel(proxyInterface) {
		t.Fatal("198.18 proxy tunnel was not recognized")
	}
	if interfaceIPv4IsProxyTunnel(corporateInterface) {
		t.Fatal("corporate VPN interface was misclassified as a proxy tunnel")
	}
}
