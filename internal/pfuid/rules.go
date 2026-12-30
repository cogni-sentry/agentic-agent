package pfuid

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"agentic-agent/internal/protocol"
)

const (
	// A dedicated loopback address lets cleanup terminate stale PF states
	// produced by transparent redirection without resetting unrelated local
	// services that use 127.0.0.1.
	DefaultRedirectListen = "127.0.0.2:18082"
)

type RuleConfig struct {
	RedirectPort        int
	DowngradeQUIC       bool
	RedirectIPv4        string
	AllUsers            bool
	EnableIPv6          bool
	ManagementAddresses []string
	LocalProxyEndpoints []string
	GuardEgressSources  []string
	ExemptEndpoints     []string
	DestinationPorts    string
	DestinationHosts    string
	PassThroughPorts    []int
	// PassThroughNetworks are destinations routed through local VPN or tunnel
	// interfaces. Rewriting that traffic into the terminal loopback bridge
	// breaks the tunnel's own control sessions, so these routes must remain on
	// their original path.
	PassThroughNetworks []string
	// PassThroughEndpoints are dynamically discovered VPN control-plane
	// destinations. They are narrower than PassThroughNetworks and leave AI
	// traffic on the same VPN route available for transparent interception.
	PassThroughEndpoints []string
	VPNInterfaces        []string
	VPNNATAddress        string
	MaxDestinationPort   int
}

func RenderRules(config RuleConfig) (string, error) {
	if config.RedirectPort <= 0 || config.RedirectPort > 65535 {
		return "", errors.New("redirect port must be between 1 and 65535")
	}
	if !config.AllUsers {
		return "", errors.New("network-wide PF interception requires all-users mode")
	}
	if config.MaxDestinationPort <= 0 || config.MaxDestinationPort > 65535 {
		config.MaxDestinationPort = 65535
	}
	redirectIPv4 := strings.TrimSpace(config.RedirectIPv4)
	if redirectIPv4 == "" {
		redirectIPv4 = "127.0.0.1"
	}
	redirectAddress, err := netip.ParseAddr(redirectIPv4)
	if err != nil || !redirectAddress.Is4() || !redirectAddress.IsLoopback() {
		return "", fmt.Errorf("PF redirect IPv4 address must be loopback, got %q", config.RedirectIPv4)
	}
	managementAddresses, err := normalizeManagementAddresses(config.ManagementAddresses)
	if err != nil {
		return "", err
	}
	management4, management6 := splitAddressFamilies(managementAddresses)
	management4Set := renderedSet(management4)
	management6Set := renderedSet(management6)
	passThroughNetworks, err := normalizePassThroughNetworks(config.PassThroughNetworks)
	if err != nil {
		return "", err
	}
	vpnInterfaces, err := normalizeVPNInterfaces(config.VPNInterfaces)
	if err != nil {
		return "", err
	}
	vpnNATAddress := strings.TrimSpace(config.VPNNATAddress)
	if len(vpnInterfaces) > 0 {
		address, parseErr := netip.ParseAddr(vpnNATAddress)
		if parseErr != nil || !address.Is4() || address.IsLoopback() || address.IsUnspecified() {
			return "", fmt.Errorf(
				"VPN source mapping requires a non-loopback IPv4 address, got %q",
				config.VPNNATAddress,
			)
		}
		vpnNATAddress = address.String()
	}
	passThrough4, passThrough6 := splitAddressFamilies(passThroughNetworks)
	passThrough4Set := renderedSet(passThrough4)
	passThrough6Set := renderedSet(passThrough6)
	passThroughEndpoints, err := normalizePassThroughEndpoints(config.PassThroughEndpoints)
	if err != nil {
		return "", err
	}
	localProxyPorts, err := normalizeLocalProxyEndpoints(config.LocalProxyEndpoints)
	if err != nil {
		return "", err
	}
	localProxyPortSet := renderedPortSet(localProxyPorts)
	exemptEndpoints, err := normalizeExemptEndpoints(config.ExemptEndpoints)
	if err != nil {
		return "", err
	}
	guardEgressSources, err := normalizeGuardEgressSources(config.GuardEgressSources)
	if err != nil {
		return "", err
	}
	guardEgressSourceSet := renderedSet(guardEgressSources)
	dstPorts := strings.TrimSpace(config.DestinationPorts)
	if dstPorts == "" {
		dstPorts = "1:" + strconv.Itoa(config.MaxDestinationPort)
	}
	dstPorts, err = normalizeDestinationPorts(dstPorts)
	if err != nil {
		return "", err
	}
	dstHosts := strings.TrimSpace(config.DestinationHosts)
	if dstHosts == "" {
		dstHosts = "any"
	}
	// The catch-all rule must not capture ordinary loopback services. Local
	// VPN helpers, DNS agents, and application IPC commonly use loopback TCP;
	// redirecting them through the transparent bridge can reset their control
	// connections even though the bridge later decides to forward directly.
	// Explicit local proxy endpoints are still translated by the dedicated
	// rules above, so AI traffic through a configured HTTP proxy remains
	// observable.
	redirectDestination4 := dstHosts
	redirectDestination6 := "any"
	if strings.EqualFold(dstHosts, "any") {
		redirectDestination4 = "! 127.0.0.0/8"
		redirectDestination6 = "! ::1"
	}
	passPorts, err := normalizePortList(config.PassThroughPorts)
	if err != nil {
		return "", err
	}
	passPortSet := renderedPortSet(passPorts)
	var rules strings.Builder
	rules.WriteString("# Managed by AgenticGuard. Removed automatically when Guard stops.\n")
	if len(vpnInterfaces) > 0 {
		fmt.Fprintf(
			&rules,
			"no nat inet proto tcp from any port %d:%d to any\n",
			protocol.GuardInternalSourcePortMin,
			protocol.GuardInternalSourcePortMax,
		)
		if passPortSet != "" {
			fmt.Fprintf(
				&rules,
				"no nat inet proto tcp from any to any port %s\n",
				passPortSet,
			)
		}
		if management4Set != "" {
			fmt.Fprintf(&rules, "no nat inet proto tcp from any to %s\n", management4Set)
		}
		if passThrough4Set != "" {
			fmt.Fprintf(&rules, "no nat inet proto tcp from any to %s\n", passThrough4Set)
		}
		for _, endpoint := range passThroughEndpoints {
			host, port, _ := net.SplitHostPort(endpoint)
			fmt.Fprintf(
				&rules,
				"no nat inet proto tcp from any to %s port = %s\n",
				host,
				port,
			)
		}
		for _, interfaceName := range vpnInterfaces {
			// Preserve the client's ephemeral source port. The NAT is only a
			// VPN-loop guard; remapping a client flow into Guard's reserved
			// egress-port range would make the later loopback exemption skip
			// redirection, so the connection would bypass Guard and can hang
			// at VPN admission.
			fmt.Fprintf(
				&rules,
				"nat inet proto tcp from (%s) to %s port %s -> %s static-port\n",
				interfaceName,
				redirectDestination4,
				dstPorts,
				vpnNATAddress,
			)
		}
	}
	if localProxyPortSet != "" {
		// Browser network services commonly honor a loopback HTTP proxy before
		// any origin connection exists. Capture that endpoint explicitly while
		// leaving all other loopback business services under the same rule.
		redirectSource := "any"
		if guardEgressSourceSet != "" {
			// Guard must still be able to dial the same local proxy for Gateway
			// origin egress. Exclude its configured source during translation;
			// a later filter exemption cannot undo an already-applied rdr rule.
			redirectSource = "{ ! " + strings.Join(guardEgressSources, ", ") + " }"
		}
		// Both reserved ranges must bypass proxy translation: one is used
		// for Guard's origin-relay egress and the other for direct fallback.
		// Omitting the fallback range sends a bypass dial back into Guard and
		// creates a loop exactly when the terminal is trying to recover.
		fmt.Fprintf(
			&rules,
			"no rdr on lo0 inet proto tcp from any port %d:%d to 127.0.0.1 port %s\n",
			protocol.GuardInternalSourcePortMin,
			protocol.GuardInternalSourcePortMax,
			localProxyPortSet,
		)
		fmt.Fprintf(
			&rules,
			"rdr pass on lo0 inet proto tcp from %s to 127.0.0.1 port %s -> %s port %d\n",
			redirectSource,
			localProxyPortSet,
			redirectIPv4,
			config.RedirectPort,
		)
	}
	for _, endpoint := range exemptEndpoints {
		host, port, _ := net.SplitHostPort(endpoint)
		fmt.Fprintf(
			&rules,
			"no rdr on lo0 inet proto tcp from any to %s port %s\n",
			host,
			port,
		)
	}
	fmt.Fprintf(
		&rules,
		"no rdr on lo0 inet proto tcp from any to %s port %d\n",
		redirectIPv4,
		config.RedirectPort,
	)
	if passPortSet != "" {
		fmt.Fprintf(
			&rules,
			"no rdr inet proto tcp from any to any port %s\n",
			passPortSet,
		)
	}
	if management4Set != "" {
		fmt.Fprintf(&rules, "no rdr inet proto tcp from any to %s\n", management4Set)
	}
	if passThrough4Set != "" {
		fmt.Fprintf(&rules, "no rdr inet proto tcp from any to %s\n", passThrough4Set)
	}
	for _, endpoint := range passThroughEndpoints {
		host, port, _ := net.SplitHostPort(endpoint)
		fmt.Fprintf(
			&rules,
			"no rdr inet proto tcp from any to %s port = %s\n",
			host,
			port,
		)
	}
	fmt.Fprintf(
		&rules,
		"no rdr on lo0 inet proto tcp from any port %d:%d to any\n",
		protocol.GuardInternalSourcePortMin,
		protocol.GuardInternalSourcePortMax,
	)
	// The lower range is used for Guard's original-proxy upstream and the
	// upper range for native direct fallback. Exempt both globally, not only
	// when dialing the loopback proxy, otherwise an egress connection to the
	// proxy's remote server is redirected back into the transparent bridge.
	fmt.Fprintf(
		&rules,
		"rdr pass on lo0 inet proto tcp from any to %s port %s -> %s port %d\n",
		redirectDestination4, dstPorts, redirectIPv4, config.RedirectPort,
	)
	if config.EnableIPv6 {
		fmt.Fprintf(
			&rules,
			"no rdr on lo0 inet6 proto tcp from any to ::1 port %d\n",
			config.RedirectPort,
		)
		if passPortSet != "" {
			fmt.Fprintf(
				&rules,
				"no rdr inet6 proto tcp from any to any port %s\n",
				passPortSet,
			)
		}
		if management6Set != "" {
			fmt.Fprintf(&rules, "no rdr inet6 proto tcp from any to %s\n", management6Set)
		}
		if passThrough6Set != "" {
			fmt.Fprintf(&rules, "no rdr inet6 proto tcp from any to %s\n", passThrough6Set)
		}
		fmt.Fprintf(
			&rules,
			"no rdr on lo0 inet6 proto tcp from any port %d:%d to any\n",
			protocol.GuardInternalSourcePortMin,
			protocol.GuardInternalSourcePortMax,
		)
		fmt.Fprintf(
			&rules,
			"rdr pass on lo0 inet6 proto tcp from any to %s port %s -> ::1 port %d\n",
			redirectDestination6, dstPorts, config.RedirectPort,
		)
	}
	if passPortSet != "" {
		fmt.Fprintf(
			&rules,
			"pass out quick inet proto tcp from any to any port %s\n",
			passPortSet,
		)
	}
	if management4Set != "" {
		fmt.Fprintf(
			&rules,
			"pass out quick inet proto tcp from any to %s\n",
			management4Set,
		)
	}
	if passThrough4Set != "" {
		fmt.Fprintf(
			&rules,
			"pass out quick inet proto tcp from any to %s\n",
			passThrough4Set,
		)
	}
	for _, endpoint := range passThroughEndpoints {
		host, port, _ := net.SplitHostPort(endpoint)
		fmt.Fprintf(
			&rules,
			"pass out quick inet proto tcp from any to %s port = %s\n",
			host,
			port,
		)
	}
	for _, endpoint := range exemptEndpoints {
		host, port, _ := net.SplitHostPort(endpoint)
		fmt.Fprintf(
			&rules,
			"pass out quick inet proto tcp from any to %s port %s\n",
			host,
			port,
		)
	}
	fmt.Fprintf(
		&rules,
		"pass out quick inet proto tcp from any to %s port %d\n",
		redirectIPv4,
		config.RedirectPort,
	)
	fmt.Fprintf(
		&rules,
		"pass out quick inet proto tcp from any port %d:%d to any\n",
		protocol.GuardInternalSourcePortMin,
		protocol.GuardInternalSourcePortMax,
	)
	fmt.Fprintf(
		&rules,
		"pass out quick route-to lo0 inet proto tcp from any to %s port %s\n",
		redirectDestination4, dstPorts,
	)
	if config.EnableIPv6 {
		if passPortSet != "" {
			fmt.Fprintf(
				&rules,
				"pass out quick inet6 proto tcp from any to any port %s\n",
				passPortSet,
			)
		}
		if management6Set != "" {
			fmt.Fprintf(
				&rules,
				"pass out quick inet6 proto tcp from any to %s\n",
				management6Set,
			)
		}
		if passThrough6Set != "" {
			fmt.Fprintf(
				&rules,
				"pass out quick inet6 proto tcp from any to %s\n",
				passThrough6Set,
			)
		}
		fmt.Fprintf(
			&rules,
			"pass out quick inet6 proto tcp from any to ::1 port %d\n",
			config.RedirectPort,
		)
		fmt.Fprintf(
			&rules,
			"pass out quick inet6 proto tcp from any port %d:%d to any\n",
			protocol.GuardInternalSourcePortMin,
			protocol.GuardInternalSourcePortMax,
		)
		fmt.Fprintf(
			&rules,
			"pass out quick route-to (lo0 ::1) inet6 proto tcp from any to %s port %s\n",
			redirectDestination6, dstPorts,
		)
	}
	if config.DowngradeQUIC {
		// QUIC is unreliable over an intercepting TCP-only proxy. Return a
		// real ICMP port-unreachable response so compatible clients promptly
		// retry over TCP/TLS, where the normal local MITM path can inspect it.
		fmt.Fprintf(
			&rules,
			"block return-icmp(port-unr) out quick inet proto udp from any to %s port 443\n",
			redirectDestination4,
		)
		if config.EnableIPv6 {
			fmt.Fprintf(
				&rules,
				"block return-icmp6(port-unr) out quick inet6 proto udp from any to %s port 443\n",
				redirectDestination6,
			)
		}
	}
	return rules.String(), nil
}

func normalizeLocalProxyEndpoints(values []string) ([]int, error) {
	seen := make(map[int]struct{}, len(values))
	ports := make([]int, 0, len(values))
	for _, value := range values {
		host, portValue, err := net.SplitHostPort(strings.TrimSpace(value))
		if err != nil {
			return nil, fmt.Errorf("parse local proxy endpoint %q: %w", value, err)
		}
		address, err := netip.ParseAddr(strings.Trim(host, "[]"))
		if host != "localhost" && (err != nil || !address.IsLoopback() || !address.Is4()) {
			return nil, fmt.Errorf("local proxy endpoint %q must use IPv4 loopback", value)
		}
		portNumber, err := strconv.Atoi(portValue)
		if err != nil || portNumber <= 0 || portNumber > 65535 {
			return nil, fmt.Errorf("local proxy endpoint %q has an invalid port", value)
		}
		port := portNumber
		if _, exists := seen[port]; exists {
			continue
		}
		seen[port] = struct{}{}
		ports = append(ports, port)
	}
	sort.Ints(ports)
	return ports, nil
}

func normalizeGuardEgressSources(values []string) ([]string, error) {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		address, err := netip.ParseAddr(strings.TrimSpace(value))
		if err != nil || !address.Is4() || address.IsLoopback() || address.IsUnspecified() {
			return nil, fmt.Errorf("Guard egress source %q must be a non-loopback IPv4 address", value)
		}
		normalized := address.String()
		if _, exists := seen[normalized]; exists {
			continue
		}
		seen[normalized] = struct{}{}
		result = append(result, normalized)
	}
	sort.Strings(result)
	return result, nil
}

func normalizeExemptEndpoints(values []string) ([]string, error) {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		host, portValue, err := net.SplitHostPort(strings.TrimSpace(value))
		if err != nil {
			return nil, fmt.Errorf("parse exempt endpoint %q: %w", value, err)
		}
		address, err := netip.ParseAddr(strings.Trim(host, "[]"))
		if err != nil || !address.Is4() || !address.IsLoopback() {
			return nil, fmt.Errorf("exempt endpoint %q must use an IPv4 loopback address", value)
		}
		portNumber, err := strconv.Atoi(portValue)
		if err != nil || portNumber <= 0 || portNumber > 65535 {
			return nil, fmt.Errorf("exempt endpoint %q has an invalid port", value)
		}
		normalized := net.JoinHostPort(address.String(), strconv.Itoa(portNumber))
		if _, exists := seen[normalized]; exists {
			continue
		}
		seen[normalized] = struct{}{}
		result = append(result, normalized)
	}
	sort.Strings(result)
	return result, nil
}

func normalizePortList(values []int) ([]int, error) {
	seen := make(map[int]struct{}, len(values))
	ports := make([]int, 0, len(values))
	for _, port := range values {
		if port <= 0 || port > 65535 {
			return nil, fmt.Errorf("pass-through port %d must be between 1 and 65535", port)
		}
		if _, exists := seen[port]; exists {
			continue
		}
		seen[port] = struct{}{}
		ports = append(ports, port)
	}
	sort.Ints(ports)
	return ports, nil
}

func normalizeDestinationPorts(value string) (string, error) {
	value = strings.TrimSpace(value)
	value = strings.TrimSpace(strings.TrimPrefix(strings.TrimSuffix(value, "}"), "{"))
	if value == "" {
		return "", errors.New("destination port list is empty")
	}
	seen := make(map[string]bool)
	ports := make([]string, 0, 4)
	for _, raw := range strings.Split(value, ",") {
		port := strings.TrimSpace(raw)
		if port == "" {
			return "", fmt.Errorf("destination port list contains an empty item")
		}
		bounds := strings.Split(port, ":")
		if len(bounds) > 2 {
			return "", fmt.Errorf("invalid destination port or range %q", port)
		}
		numbers := make([]int, len(bounds))
		for index, bound := range bounds {
			number, parseErr := strconv.Atoi(strings.TrimSpace(bound))
			if parseErr != nil || number <= 0 || number > 65535 {
				return "", fmt.Errorf("invalid destination port %q", port)
			}
			numbers[index] = number
		}
		if len(numbers) == 2 && numbers[0] > numbers[1] {
			return "", fmt.Errorf("destination port range %q is reversed", port)
		}
		normalized := strconv.Itoa(numbers[0])
		if len(numbers) == 2 {
			normalized += ":" + strconv.Itoa(numbers[1])
		}
		if seen[normalized] {
			continue
		}
		seen[normalized] = true
		ports = append(ports, normalized)
	}
	if len(ports) == 1 {
		return ports[0], nil
	}
	return "{ " + strings.Join(ports, ", ") + " }", nil
}

func renderedPortSet(values []int) string {
	if len(values) == 0 {
		return ""
	}
	rendered := make([]string, 0, len(values))
	for _, port := range values {
		rendered = append(rendered, strconv.Itoa(port))
	}
	return "{ " + strings.Join(rendered, ", ") + " }"
}

func normalizeManagementAddresses(values []string) ([]string, error) {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			address, addressErr := netip.ParseAddr(strings.Trim(value, "[]"))
			if addressErr != nil {
				return nil, fmt.Errorf("parse management address %q: %w", value, addressErr)
			}
			bits := 128
			if address.Is4() {
				bits = 32
			}
			prefix = netip.PrefixFrom(address.Unmap().WithZone(""), bits)
		}
		prefix = prefix.Masked()
		address := prefix.Addr()
		if !address.IsValid() || address.IsUnspecified() || address.IsMulticast() {
			return nil, fmt.Errorf("invalid management address %q", value)
		}
		normalized := prefix.String()
		if _, ok := seen[normalized]; ok {
			continue
		}
		seen[normalized] = struct{}{}
		result = append(result, normalized)
	}
	sort.Strings(result)
	return result, nil
}

func normalizePassThroughNetworks(values []string) ([]string, error) {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return nil, fmt.Errorf("parse network pass-through destination %q: %w", value, err)
		}
		prefix = prefix.Masked()
		address := prefix.Addr()
		if !address.IsValid() || address.IsUnspecified() ||
			address.IsLoopback() || address.IsLinkLocalUnicast() ||
			address.IsMulticast() || prefix.Bits() == 0 {
			return nil, fmt.Errorf("invalid network pass-through destination %q", value)
		}
		normalized := prefix.String()
		if _, ok := seen[normalized]; ok {
			continue
		}
		seen[normalized] = struct{}{}
		result = append(result, normalized)
	}
	sort.Strings(result)
	return result, nil
}

func normalizeVPNInterfaces(values []string) ([]string, error) {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		name := strings.TrimSpace(value)
		prefixLength := 0
		for _, prefix := range []string{"utun", "ipsec", "ppp", "tun", "tap"} {
			if strings.HasPrefix(name, prefix) {
				prefixLength = len(prefix)
				break
			}
		}
		if prefixLength == 0 || prefixLength == len(name) {
			return nil, fmt.Errorf("invalid VPN interface %q", value)
		}
		for _, digit := range name[prefixLength:] {
			if digit < '0' || digit > '9' {
				return nil, fmt.Errorf("invalid VPN interface %q", value)
			}
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		result = append(result, name)
	}
	sort.Strings(result)
	return result, nil
}

func normalizePassThroughEndpoints(values []string) ([]string, error) {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		host, portValue, err := net.SplitHostPort(strings.TrimSpace(value))
		if err != nil {
			return nil, fmt.Errorf("parse pass-through endpoint %q: %w", value, err)
		}
		address, err := netip.ParseAddr(strings.Trim(host, "[]"))
		if err != nil || !address.Is4() || address.IsUnspecified() ||
			address.IsMulticast() {
			return nil, fmt.Errorf("invalid pass-through endpoint %q", value)
		}
		portNumber, err := strconv.Atoi(portValue)
		if err != nil || portNumber <= 0 || portNumber > 65535 {
			return nil, fmt.Errorf("invalid pass-through endpoint port in %q", value)
		}
		normalized := net.JoinHostPort(address.String(), strconv.Itoa(portNumber))
		if _, ok := seen[normalized]; ok {
			continue
		}
		seen[normalized] = struct{}{}
		result = append(result, normalized)
	}
	sort.Strings(result)
	return result, nil
}

func splitAddressFamilies(values []string) ([]string, []string) {
	var ipv4, ipv6 []string
	for _, value := range values {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			continue
		}
		if prefix.Addr().Is4() {
			ipv4 = append(ipv4, value)
		} else {
			ipv6 = append(ipv6, value)
		}
	}
	return ipv4, ipv6
}

func renderedSet(values []string) string {
	if len(values) == 0 {
		return ""
	}
	return "{ " + strings.Join(values, ", ") + " }"
}
