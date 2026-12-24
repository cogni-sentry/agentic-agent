//go:build linux

package linuxnet

import "testing"

func TestNormalizeManagementNetworks(t *testing.T) {
	networks, err := normalizeManagementNetworks([]string{
		"198.51.100.92",
		"198.51.100.92/32",
		"2001:db8::/64",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(networks) != 2 ||
		networks[0].String() != "198.51.100.92/32" ||
		networks[1].String() != "2001:db8::/64" {
		t.Fatalf("management networks = %#v", networks)
	}
	if _, err := normalizeManagementNetworks([]string{"not-an-address"}); err == nil {
		t.Fatal("invalid management network was accepted")
	}
}

func TestNormalizeLocalProxyEndpoints(t *testing.T) {
	endpoints, err := normalizeLocalProxyEndpoints([]string{
		"localhost:7897",
		"http://127.0.0.1:7897",
		"socks5://127.0.0.1:7898",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(endpoints) != 2 ||
		endpoints[0].String() != "127.0.0.1:7897" ||
		endpoints[1].String() != "127.0.0.1:7898" {
		t.Fatalf("local proxy endpoints = %#v", endpoints)
	}
}
