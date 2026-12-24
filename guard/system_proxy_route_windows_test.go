//go:build windows

package main

import (
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func TestWindowsProxyBypassMatchesResolvedPrivateAddress(t *testing.T) {
	patterns := parseWindowsProxyBypassPatterns(
		"localhost;127.*;192.168.*;10.*;<local>",
	)
	if !windowsProxyBypassMatchesHost(
		"chat.deepseek.com",
		"203.0.113.181:443",
		patterns,
	) {
		t.Fatal("10.* proxy bypass did not match the resolved VPN destination")
	}
	if windowsProxyBypassMatchesHost(
		"chat.deepseek.com",
		"203.0.113.114:443",
		patterns,
	) {
		t.Fatal("public destination unexpectedly matched the private-address bypass")
	}
	if !windowsProxyBypassMatchesHost(
		"",
		"203.0.113.221:443",
		patterns,
	) {
		t.Fatal("IP-only native bypass did not match the resolved private destination")
	}
}

func TestWindowsProxyBypassMatchesDomainAndLocalPatterns(t *testing.T) {
	patterns := parseWindowsProxyBypassPatterns("*.example.com;.internal.test;<local>")
	for _, host := range []string{
		"api.example.com",
		"example.com",
		"service.internal.test",
		"intranet",
	} {
		if !windowsProxyBypassMatchesHost(host, host+":443", patterns) {
			t.Errorf("%q did not match Windows proxy bypass", host)
		}
	}
	if windowsProxyBypassMatchesHost("example.org", "example.org:443", patterns) {
		t.Fatal("unrelated domain matched Windows proxy bypass")
	}
}

func TestWindowsLocalProxyRouteFollowsManagedOriginalProxy(t *testing.T) {
	configured := "127.0.0.1:7897"
	restoreState := &windowsSystemProxyRestoreState{
		UserSID:             "S-1-5-21-1",
		OriginalProxyEnable: 1,
		OriginalProxyServer: configured,
		GuardProxyServer:    "127.0.0.1:18080",
		Managed:             true,
		Active:              true,
	}
	settings := windowsSystemProxySettings{
		UserSID:     restoreState.UserSID,
		ProxyEnable: 1,
		ProxyServer: "127.0.0.1:18080",
	}
	if !windowsLocalProxyRouteEnabled(settings, restoreState, configured) {
		t.Fatal("managed Guard proxy did not preserve the original enabled proxy route")
	}
	settings.ProxyEnable = 0
	if windowsLocalProxyRouteEnabled(settings, restoreState, configured) {
		t.Fatal("disabled proxy route was treated as enabled")
	}
	settings.ProxyEnable = 1
	settings.ProxyServer = "127.0.0.1:8888"
	if windowsLocalProxyRouteEnabled(settings, restoreState, configured) {
		t.Fatal("user-changed proxy was replaced by the stale original route")
	}
	settings.ProxyServer = "127.0.0.1:18080"
	settings.UserSID = "S-1-5-21-2"
	if windowsLocalProxyRouteEnabled(settings, restoreState, configured) {
		t.Fatal("original proxy state was applied to a different Windows user")
	}
}

func TestWindowsDynamicNativeDestinationMatcher(t *testing.T) {
	address := netip.MustParseAddr("203.0.113.221")
	const port = uint16(443)

	t.Run("configured bypass", func(t *testing.T) {
		var probes atomic.Int32
		matcher := windowsDynamicNativeDestinationMatcher(
			func(netip.Addr, uint16) bool { return true },
			func(netip.Addr, uint16) bool {
				probes.Add(1)
				return true
			},
			time.Minute,
			5*time.Minute,
		)
		if !matcher(address, port) {
			t.Fatal("configured IP bypass was not preserved natively")
		}
		if probes.Load() != 0 {
			t.Fatal("configured bypass unexpectedly ran a reachability probe")
		}
	})

	for _, testCase := range []struct {
		name       string
		probe      bool
		wantNative bool
	}{
		{name: "guard can reach", probe: true, wantNative: false},
		{name: "guard cannot reach", probe: false, wantNative: true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			var probes atomic.Int32
			probed := make(chan struct{})
			matcher := windowsDynamicNativeDestinationMatcher(
				nil,
				func(netip.Addr, uint16) bool {
					probes.Add(1)
					close(probed)
					return testCase.probe
				},
				time.Minute,
				5*time.Minute,
			)
			if matcher(address, port) {
				t.Fatal("first connection was bypassed before its background probe completed")
			}
			<-probed
			time.Sleep(10 * time.Millisecond)
			if got := matcher(address, port); got != testCase.wantNative {
				t.Fatalf("cached native=%t, want %t", got, testCase.wantNative)
			}
			_ = matcher(address, port)
			if probes.Load() != 1 {
				t.Fatalf("probes=%d, want one cached decision", probes.Load())
			}
		})
	}
}
