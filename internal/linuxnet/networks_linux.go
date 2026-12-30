//go:build linux

package linuxnet

import (
	"fmt"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

func normalizeManagementNetworks(values []string) ([]netip.Prefix, error) {
	return normalizeNetworkPrefixes(values)
}

func normalizeNetworkPrefixes(values []string) ([]netip.Prefix, error) {
	seen := make(map[netip.Prefix]struct{}, len(values))
	result := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			address, addressErr := netip.ParseAddr(strings.Trim(value, "[]"))
			if addressErr != nil {
				return nil, fmt.Errorf("parse management network %q: %w", value, addressErr)
			}
			bits := 128
			if address.Is4() {
				bits = 32
			}
			prefix = netip.PrefixFrom(address, bits)
		}
		prefix = prefix.Masked()
		address := prefix.Addr()
		if !address.IsValid() || address.IsUnspecified() || address.IsMulticast() {
			return nil, fmt.Errorf("invalid management network %q", value)
		}
		if _, exists := seen[prefix]; exists {
			continue
		}
		seen[prefix] = struct{}{}
		result = append(result, prefix)
	}
	sort.Slice(result, func(left, right int) bool {
		return result[left].String() < result[right].String()
	})
	return result, nil
}

func normalizeLocalProxyEndpoints(values []string) ([]netip.AddrPort, error) {
	seen := make(map[netip.AddrPort]struct{}, len(values))
	result := make([]netip.AddrPort, 0, len(values))
	for _, value := range values {
		endpoint, err := ParseLocalProxyEndpoint(value)
		if err != nil {
			return nil, err
		}
		if _, exists := seen[endpoint]; exists {
			continue
		}
		seen[endpoint] = struct{}{}
		result = append(result, endpoint)
	}
	sort.Slice(result, func(left, right int) bool {
		return result[left].String() < result[right].String()
	})
	return result, nil
}

func ParseLocalProxyEndpoint(value string) (netip.AddrPort, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return netip.AddrPort{}, fmt.Errorf("local proxy endpoint is empty")
	}
	if !strings.Contains(value, "://") {
		value = "http://" + value
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host == "" {
		return netip.AddrPort{}, fmt.Errorf("parse local proxy endpoint %q", value)
	}
	if parsed.User != nil {
		return netip.AddrPort{}, fmt.Errorf("authenticated local proxy %q is not supported", value)
	}
	host := parsed.Hostname()
	portText := parsed.Port()
	port, err := strconv.Atoi(portText)
	if err != nil || port <= 0 || port > 65535 {
		return netip.AddrPort{}, fmt.Errorf("local proxy endpoint %q has an invalid port", value)
	}
	if strings.EqualFold(host, "localhost") {
		host = "127.0.0.1"
	}
	address, err := netip.ParseAddr(host)
	if err != nil || !address.Is4() || !address.IsLoopback() {
		return netip.AddrPort{}, fmt.Errorf("local proxy endpoint %q must use an IPv4 loopback address", value)
	}
	return netip.AddrPortFrom(address.Unmap(), uint16(port)), nil
}
