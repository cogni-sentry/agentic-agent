package pfuid

import (
	"net"
	"os/exec"
	"runtime"
	"strings"
	"testing"
)

func TestRenderRulesInterceptsNonLoopbackTCPAndExemptsRecursion(t *testing.T) {
	rules, err := RenderRules(RuleConfig{
		RedirectPort:     18082,
		AllUsers:         true,
		EnableIPv6:       true,
		PassThroughPorts: []int{3389, 22, 22},
		LocalProxyEndpoints: []string{
			"127.0.0.1:7890",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		`no rdr on lo0 inet proto tcp from any port 33000:37095 to 127.0.0.1 port { 7890 }`,
		`no rdr on lo0 inet proto tcp from any to 127.0.0.1 port 18082`,
		`no rdr on lo0 inet proto tcp from any port 33000:37095 to any`,
		`pass out quick inet proto tcp from any to 127.0.0.1 port 18082`,
		`pass out quick inet proto tcp from any port 33000:37095 to any`,
		`no rdr on lo0 inet6 proto tcp from any to ::1 port 18082`,
		`no rdr inet proto tcp from any to any port { 22, 3389 }`,
		`pass out quick inet proto tcp from any to any port { 22, 3389 }`,
		`rdr pass on lo0 inet proto tcp from any to ! 127.0.0.0/8 port 1:65535`,
		`pass out quick route-to lo0 inet proto tcp from any to ! 127.0.0.0/8 port 1:65535`,
		`no rdr inet6 proto tcp from any to any port { 22, 3389 }`,
		`no rdr on lo0 inet6 proto tcp from any port 33000:37095 to any`,
		`pass out quick inet6 proto tcp from any port 33000:37095 to any`,
		`pass out quick inet6 proto tcp from any to any port { 22, 3389 }`,
		`pass out quick inet6 proto tcp from any to ::1 port 18082`,
		`rdr pass on lo0 inet6 proto tcp from any to ! ::1 port 1:65535`,
		`pass out quick route-to (lo0 ::1) inet6 proto tcp from any to ! ::1 port 1:65535`,
	} {
		if !strings.Contains(rules, expected) {
			t.Errorf("rules do not contain %q:\n%s", expected, rules)
		}
	}
	if strings.Contains(rules, " user 0") {
		t.Fatalf("full TCP capture must not exempt every root process:\n%s", rules)
	}
	for _, forbidden := range []string{
		"rdr pass on lo0 inet proto tcp from any to any port 1:65535",
		"pass out quick route-to lo0 inet proto tcp from any to any port 1:65535",
		"rdr pass on lo0 inet6 proto tcp from any to any port 1:65535",
		"pass out quick route-to (lo0 ::1) inet6 proto tcp from any to any port 1:65535",
		"proto udp",
	} {
		if strings.Contains(rules, forbidden) {
			t.Fatalf("rules contain forbidden default rule %q:\n%s", forbidden, rules)
		}
	}
}

func TestRenderRulesDowngradesQUICWithICMPPortUnreachable(t *testing.T) {
	rules, err := RenderRules(RuleConfig{
		RedirectPort:  18082,
		DowngradeQUIC: true,
		AllUsers:      true,
		EnableIPv6:    true,
		RedirectIPv4:  "127.0.0.2",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		"block return-icmp(port-unr) out quick inet proto udp from any to ! 127.0.0.0/8 port 443",
		"block return-icmp6(port-unr) out quick inet6 proto udp from any to ! ::1 port 443",
	} {
		if !strings.Contains(rules, expected) {
			t.Fatalf("QUIC downgrade PF rules missing %q:\n%s", expected, rules)
		}
	}
	for _, forbidden := range []string{
		"rdr pass on lo0 inet proto udp",
		"rdr pass on lo0 inet6 proto udp",
		"route-to lo0 inet proto udp",
		"route-to (lo0 ::1) inet6 proto udp",
	} {
		if strings.Contains(rules, forbidden) {
			t.Fatalf("QUIC downgrade rules still redirect UDP via %q:\n%s", forbidden, rules)
		}
	}
}

func TestRenderRulesRejectsProcessScopedPFCapture(t *testing.T) {
	if _, err := RenderRules(RuleConfig{
		RedirectPort: 18082,
		AllUsers:     false,
	}); err == nil {
		t.Fatal("PF accepted a process-scoped rule configuration for full-TCP capture")
	}
}

func TestRenderRulesNormalizesDestinationPortLists(t *testing.T) {
	rules, err := RenderRules(RuleConfig{
		RedirectPort:     18082,
		AllUsers:         true,
		DestinationPorts: "443, 80,80,8000",
	})
	if err != nil {
		t.Fatal(err)
	}
	expected := `rdr pass on lo0 inet proto tcp from any to ! 127.0.0.0/8 port { 443, 80, 8000 } -> 127.0.0.1 port 18082`
	if !strings.Contains(rules, expected) {
		t.Fatalf("normalized destination ports missing:\n%s", rules)
	}
	for _, invalid := range []string{"0", "65536", "443,", "443:80", "80-443"} {
		if _, err := RenderRules(RuleConfig{
			RedirectPort:     18082,
			AllUsers:         true,
			DestinationPorts: invalid,
		}); err == nil {
			t.Fatalf("RenderRules accepted invalid destination ports %q", invalid)
		}
	}
}

func TestRenderRulesPassesNonLLMPortsBeforeRouting(t *testing.T) {
	rules, err := RenderRules(RuleConfig{
		RedirectPort:     18082,
		AllUsers:         true,
		EnableIPv6:       true,
		PassThroughPorts: []int{22, 3389},
	})
	if err != nil {
		t.Fatal(err)
	}
	for family, routePrefix := range map[string]string{
		"inet":  "pass out quick route-to lo0 inet",
		"inet6": "pass out quick route-to (lo0 ::1) inet6",
	} {
		noRedirect := strings.Index(rules, "no rdr "+family+" proto tcp from any to any port { 22, 3389 }")
		translation := strings.Index(rules, "rdr pass on lo0 "+family+" proto tcp")
		if noRedirect < 0 || translation < 0 || noRedirect > translation {
			t.Fatalf("%s no-rdr rule must precede translation:\n%s", family, rules)
		}
		pass := strings.Index(rules, "pass out quick "+family+" proto tcp from any to any port { 22, 3389 }")
		route := strings.Index(rules, routePrefix)
		if pass < 0 || route < 0 || pass > route {
			t.Fatalf("%s pass-through rule must precede route-to:\n%s", family, rules)
		}
	}
}

func TestRenderRulesOrdersManagementBypassBeforeCatchAll(t *testing.T) {
	rules, err := RenderRules(RuleConfig{
		RedirectPort:        18082,
		DowngradeQUIC:       true,
		AllUsers:            true,
		EnableIPv6:          true,
		ManagementAddresses: []string{"198.51.100.92", "2001:db8::1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	management4 := strings.Index(rules, "no rdr inet proto tcp from any to { 198.51.100.92/32 }")
	management6 := strings.Index(rules, "no rdr inet6 proto tcp from any to { 2001:db8::1/128 }")
	catchall4 := strings.Index(rules, "rdr pass on lo0 inet proto tcp from any to ! 127.0.0.0/8 port 1:65535")
	catchall6 := strings.Index(rules, "rdr pass on lo0 inet6 proto tcp from any to ! ::1 port 1:65535")
	if management4 < 0 || management6 < 0 || catchall4 < 0 || catchall6 < 0 ||
		management4 > catchall4 || management6 > catchall6 {
		t.Fatalf("unexpected rule order:\n%s", rules)
	}
}

func TestRenderRulesBypassesVPNRouteDestinationsBeforeCatchAll(t *testing.T) {
	rules, err := RenderRules(RuleConfig{
		RedirectPort:        18082,
		AllUsers:            true,
		EnableIPv6:          true,
		PassThroughNetworks: []string{"198.51.100.8/32", "10.20.0.0/16", "fd00:177::/48"},
		PassThroughEndpoints: []string{
			"198.51.100.8:18004",
			"198.51.100.9:18004",
			"198.51.100.8:18004",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		`no rdr inet proto tcp from any to { 10.20.0.0/16, 198.51.100.8/32 }`,
		`pass out quick inet proto tcp from any to { 10.20.0.0/16, 198.51.100.8/32 }`,
		`no rdr inet6 proto tcp from any to { fd00:177::/48 }`,
		`pass out quick inet6 proto tcp from any to { fd00:177::/48 }`,
		`no rdr inet proto tcp from any to 198.51.100.8 port = 18004`,
		`no rdr inet proto tcp from any to 198.51.100.9 port = 18004`,
		`pass out quick inet proto tcp from any to 198.51.100.8 port = 18004`,
		`pass out quick inet proto tcp from any to 198.51.100.9 port = 18004`,
	} {
		if !strings.Contains(rules, expected) {
			t.Errorf("VPN pass-through rule missing %q:\n%s", expected, rules)
		}
	}
	for _, pair := range [][2]string{
		{
			"no rdr inet proto tcp from any to { 10.20.0.0/16, 198.51.100.8/32 }",
			"rdr pass on lo0 inet proto tcp from any to ! 127.0.0.0/8",
		},
		{
			"pass out quick inet proto tcp from any to { 10.20.0.0/16, 198.51.100.8/32 }",
			"pass out quick route-to lo0 inet proto tcp from any to ! 127.0.0.0/8",
		},
		{
			"no rdr inet6 proto tcp from any to { fd00:177::/48 }",
			"rdr pass on lo0 inet6 proto tcp from any to ! ::1",
		},
		{
			"no rdr inet proto tcp from any to 198.51.100.8 port = 18004",
			"rdr pass on lo0 inet proto tcp from any to ! 127.0.0.0/8",
		},
		{
			"pass out quick inet6 proto tcp from any to { fd00:177::/48 }",
			"pass out quick route-to (lo0 ::1) inet6 proto tcp from any to ! ::1",
		},
		{
			"pass out quick inet proto tcp from any to 198.51.100.8 port = 18004",
			"pass out quick route-to lo0 inet proto tcp from any to ! 127.0.0.0/8",
		},
	} {
		bypass := strings.Index(rules, pair[0])
		catchAll := strings.Index(rules, pair[1])
		if bypass < 0 || catchAll < 0 || bypass > catchAll {
			t.Fatalf("VPN pass-through must precede catch-all interception:\n%s", rules)
		}
	}
	for _, invalid := range []string{"0.0.0.0/0", "::/0", "127.0.0.0/8", "fe80::/10", "not-a-prefix"} {
		if _, err := RenderRules(RuleConfig{
			RedirectPort:        18082,
			AllUsers:            true,
			PassThroughNetworks: []string{invalid},
		}); err == nil {
			t.Fatalf("RenderRules accepted invalid pass-through network %q", invalid)
		}
	}
	for _, invalid := range []string{"not-an-endpoint", "198.51.100.8:0", "::1:443", "198.51.100.8:70000"} {
		if _, err := RenderRules(RuleConfig{
			RedirectPort:         18082,
			AllUsers:             true,
			PassThroughEndpoints: []string{invalid},
		}); err == nil {
			t.Fatalf("RenderRules accepted invalid pass-through endpoint %q", invalid)
		}
	}
}

func TestRenderRulesSupportsScopedCanary(t *testing.T) {
	rules, err := RenderRules(RuleConfig{
		RedirectPort:     18082,
		AllUsers:         true,
		DestinationPorts: "443",
		DestinationHosts: "203.0.113.154",
	})
	if err != nil {
		t.Fatal(err)
	}
	expected := `pass out quick route-to lo0 inet proto tcp from any to 203.0.113.154 port 443`
	if !strings.Contains(rules, expected) {
		t.Fatalf("scoped canary rule missing:\n%s", rules)
	}
}

func TestRenderRulesUsesDedicatedRedirectAddressForBothTranslationAndRoute(t *testing.T) {
	rules, err := RenderRules(RuleConfig{
		RedirectPort:     18082,
		RedirectIPv4:     "127.0.0.2",
		AllUsers:         true,
		DestinationPorts: "443",
		DestinationHosts: "203.0.113.10",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		`rdr pass on lo0 inet proto tcp from any to 203.0.113.10 port 443 -> 127.0.0.2 port 18082`,
		`pass out quick route-to lo0 inet proto tcp from any to 203.0.113.10 port 443`,
	} {
		if !strings.Contains(rules, expected) {
			t.Errorf("rules do not contain %q:\n%s", expected, rules)
		}
	}
	if strings.Contains(rules, `route-to (lo0 `) {
		t.Fatalf("route-to pinned an address instead of using lo0 directly:\n%s", rules)
	}
}

func TestOrdinaryLoopbackTCPBypassesCatchAllInterception(t *testing.T) {
	rules, err := RenderRules(RuleConfig{
		RedirectPort:     18082,
		AllUsers:         true,
		EnableIPv6:       true,
		PassThroughPorts: []int{22, 3389},
	})
	if err != nil {
		t.Fatal(err)
	}
	ipv4Exemption := strings.Index(rules, "no rdr on lo0 inet proto tcp from any to 127.0.0.1 port 18082")
	ipv6Exemption := strings.Index(rules, "no rdr on lo0 inet6 proto tcp from any to ::1 port 18082")
	ipv4Translation := strings.Index(rules, "rdr pass on lo0 inet proto tcp")
	ipv6Translation := strings.Index(rules, "rdr pass on lo0 inet6 proto tcp")
	if ipv4Exemption < 0 || ipv6Exemption < 0 ||
		ipv4Translation < 0 || ipv6Translation < 0 ||
		ipv4Exemption > ipv4Translation || ipv6Exemption > ipv6Translation {
		t.Fatalf("the Guard listener exemption must precede translation:\n%s", rules)
	}
	for _, expected := range []string{
		"rdr pass on lo0 inet proto tcp from any to ! 127.0.0.0/8 port 1:65535",
		"pass out quick route-to lo0 inet proto tcp from any to ! 127.0.0.0/8 port 1:65535",
		"rdr pass on lo0 inet6 proto tcp from any to ! ::1 port 1:65535",
		"pass out quick route-to (lo0 ::1) inet6 proto tcp from any to ! ::1 port 1:65535",
	} {
		if !strings.Contains(rules, expected) {
			t.Errorf("ordinary loopback traffic is not excluded from %q:\n%s", expected, rules)
		}
	}
}

func TestVPNInterfaceSourcesAreMappedBeforeLoopbackRedirection(t *testing.T) {
	rules, err := RenderRules(RuleConfig{
		RedirectPort:     18082,
		RedirectIPv4:     "127.0.0.2",
		AllUsers:         true,
		EnableIPv6:       true,
		VPNInterfaces:    []string{"utun10", "utun4", "utun4"},
		VPNNATAddress:    "192.0.2.10",
		PassThroughPorts: []int{22, 3389},
		ManagementAddresses: []string{
			"198.51.100.50",
		},
		PassThroughEndpoints: []string{"10.20.30.1:18004"},
		DestinationPorts:     "443",
		DestinationHosts:     "203.0.113.10",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		"no nat inet proto tcp from any port 33000:37095 to any",
		"no nat inet proto tcp from any to any port { 22, 3389 }",
		"no nat inet proto tcp from any to { 198.51.100.50/32 }",
		"no nat inet proto tcp from any to 10.20.30.1 port = 18004",
		"nat inet proto tcp from (utun10) to 203.0.113.10 port 443 -> 192.0.2.10 static-port",
		"nat inet proto tcp from (utun4) to 203.0.113.10 port 443 -> 192.0.2.10 static-port",
	} {
		if !strings.Contains(rules, expected) {
			t.Errorf("VPN source mapping rule missing %q:\n%s", expected, rules)
		}
	}
	for _, before := range []string{
		"no nat inet proto tcp from any port 33000:37095 to any",
		"no nat inet proto tcp from any to any port { 22, 3389 }",
		"no nat inet proto tcp from any to { 198.51.100.50/32 }",
	} {
		exemption := strings.Index(rules, before)
		sourceMapping := strings.Index(rules, "\nnat inet proto tcp from (utun4)")
		if exemption < 0 || sourceMapping < 0 || exemption > sourceMapping {
			t.Fatalf("VPN source mapping exemption %q is missing or out of order:\n%s", before, rules)
		}
	}
	if strings.Contains(rules, "nat pass inet proto tcp") {
		t.Fatalf("VPN source mapping must continue through filter evaluation:\n%s", rules)
	}
	if !strings.Contains(rules, "pass out quick route-to lo0 inet proto tcp from any to 203.0.113.10 port 443") {
		t.Fatalf("VPN traffic bypassed transparent redirection:\n%s", rules)
	}
	for _, invalid := range []string{"utun", "utun4;pass", "en0", "utun4x"} {
		if _, err := RenderRules(RuleConfig{
			RedirectPort:  18082,
			AllUsers:      true,
			VPNInterfaces: []string{invalid},
			VPNNATAddress: "192.0.2.10",
		}); err == nil {
			t.Fatalf("RenderRules accepted invalid VPN interface %q", invalid)
		}
	}
	for _, invalid := range []string{"", "127.0.0.1", "::1", "not-an-address"} {
		if _, err := RenderRules(RuleConfig{
			RedirectPort:  18082,
			AllUsers:      true,
			VPNInterfaces: []string{"utun4"},
			VPNNATAddress: invalid,
		}); err == nil {
			t.Fatalf("RenderRules accepted invalid VPN NAT address %q", invalid)
		}
	}
}

func TestRenderRulesCapturesLoopbackHTTPProxyWithoutLoop(t *testing.T) {
	rules, err := RenderRules(RuleConfig{
		RedirectPort:        18082,
		AllUsers:            true,
		LocalProxyEndpoints: []string{"127.0.0.1:7890", "localhost:7890"},
		GuardEgressSources:  []string{"10.20.30.185"},
	})
	if err != nil {
		t.Fatal(err)
	}
	translation := `rdr pass on lo0 inet proto tcp from { ! 10.20.30.185 } to 127.0.0.1 port { 7890 } -> 127.0.0.1 port 18082`
	directFallbackExemption := `no rdr on lo0 inet proto tcp from any port 33000:37095 to 127.0.0.1 port { 7890 }`
	loopbackTranslation := `rdr pass on lo0 inet proto tcp from any to ! 127.0.0.0/8 port 1:65535`
	translationIndex := strings.Index(rules, translation)
	directFallbackIndex := strings.Index(rules, directFallbackExemption)
	loopbackTranslationIndex := strings.Index(rules, loopbackTranslation)
	if translationIndex < 0 || directFallbackIndex < 0 || loopbackTranslationIndex < 0 ||
		directFallbackIndex > translationIndex || translationIndex > loopbackTranslationIndex {
		t.Fatalf("local proxy rules are missing or out of order:\n%s", rules)
	}
}

func TestInternalLoopbackEndpointsAreExemptWithoutOpeningLoopbackRange(t *testing.T) {
	rules, err := RenderRules(RuleConfig{
		RedirectPort:    18082,
		AllUsers:        true,
		ExemptEndpoints: []string{"127.0.0.1:18080", "127.0.0.1:18081"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		`no rdr on lo0 inet proto tcp from any to 127.0.0.1 port 18080`,
		`no rdr on lo0 inet proto tcp from any to 127.0.0.1 port 18081`,
		`pass out quick inet proto tcp from any to 127.0.0.1 port 18080`,
		`pass out quick inet proto tcp from any to 127.0.0.1 port 18081`,
	} {
		if !strings.Contains(rules, expected) {
			t.Errorf("rules do not contain %q:\n%s", expected, rules)
		}
	}
	if _, err := RenderRules(RuleConfig{
		RedirectPort:    18082,
		AllUsers:        true,
		ExemptEndpoints: []string{"10.0.0.1:18080"},
	}); err == nil {
		t.Fatal("non-loopback internal endpoint was accepted")
	}
}

func TestRenderRulesRejectsUnsafeLoopbackProxyConfiguration(t *testing.T) {
	for _, config := range []RuleConfig{
		{RedirectPort: 18082, AllUsers: true, LocalProxyEndpoints: []string{"10.0.0.1:7890"}},
		{RedirectPort: 18082, AllUsers: true, GuardEgressSources: []string{"127.0.0.1"}},
	} {
		if _, err := RenderRules(config); err == nil {
			t.Fatalf("unsafe local proxy configuration was accepted: %+v", config)
		}
	}
}

func TestRenderRulesParseWithPFCTL(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("pfctl is only available on macOS")
	}
	var vpnInterfaces []string
	if interfaces, interfacesErr := net.Interfaces(); interfacesErr == nil {
		for _, networkInterface := range interfaces {
			if strings.HasPrefix(networkInterface.Name, "utun") {
				vpnInterfaces = append(vpnInterfaces, networkInterface.Name)
			}
		}
	}
	rules, err := RenderRules(RuleConfig{
		RedirectPort:        18082,
		AllUsers:            true,
		EnableIPv6:          true,
		DestinationPorts:    "80,443",
		LocalProxyEndpoints: []string{"127.0.0.1:7890"},
		GuardEgressSources:  []string{"10.20.30.185"},
		ExemptEndpoints:     []string{"127.0.0.1:18080", "127.0.0.1:18081"},
		VPNInterfaces:       vpnInterfaces,
		VPNNATAddress:       "192.0.2.10",
	})
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command("/sbin/pfctl", "-n", "-a", "com.apple/agenticguard", "-f", "-")
	command.Stdin = strings.NewReader(rules)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("pfctl rejected rules: %v\n%s", err, output)
	}
}
