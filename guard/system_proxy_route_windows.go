//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type windowsSystemProxyRestoreState struct {
	UserSID             string `json:"user_sid"`
	OriginalProxyEnable int64  `json:"original_proxy_enable"`
	OriginalProxyServer string `json:"original_proxy_server"`
	GuardProxyServer    string `json:"guard_proxy_server"`
	Managed             bool   `json:"managed"`
	Active              bool   `json:"active"`
}

type windowsLocalProxyRouteState struct {
	proxyEnabled  bool
	bypassDomains []string
}

type windowsNativeDestinationEntry struct {
	native  bool
	expires time.Time
	probing bool
}

const windowsNativeProbeTimeout = time.Second

// windowsNativeDestinationMatcher decides whether WinDivert should preserve
// the application's original socket instead of reflecting the connection to
// Guard. OS proxy bypasses are an immediate hint, but the decision is also
// learned dynamically: a target that Guard cannot reach from its own network
// context is temporarily passed natively so the original process can use the
// route, token and socket policy that its OS path requires.
func windowsNativeDestinationMatcher(ctx context.Context) func(netip.Addr, uint16) bool {
	var mu sync.RWMutex
	detect := func() []string {
		settings, found, err := detectWindowsSystemProxySettings()
		if err != nil || !found {
			return nil
		}
		return parseWindowsProxyBypassPatterns(settings.ProxyOverride)
	}
	patterns := detect()
	go func() {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				next := detect()
				mu.Lock()
				patterns = next
				mu.Unlock()
			}
		}
	}()
	configuredBypass := func(address netip.Addr, port uint16) bool {
		if !address.IsValid() {
			return false
		}
		mu.RLock()
		current := append([]string(nil), patterns...)
		mu.RUnlock()
		return windowsProxyBypassMatchesHost(
			"",
			net.JoinHostPort(address.Unmap().String(), strconv.Itoa(int(port))),
			current,
		)
	}
	probe := func(address netip.Addr, port uint16) bool {
		probeContext, cancel := context.WithTimeout(ctx, windowsNativeProbeTimeout)
		defer cancel()
		connection, err := (&net.Dialer{}).DialContext(
			probeContext,
			"tcp",
			net.JoinHostPort(address.Unmap().String(), strconv.Itoa(int(port))),
		)
		if err != nil {
			return false
		}
		_ = connection.Close()
		return true
	}
	return windowsDynamicNativeDestinationMatcher(
		configuredBypass,
		probe,
		time.Minute,
		5*time.Minute,
	)
}

func windowsDynamicNativeDestinationMatcher(
	configuredBypass func(netip.Addr, uint16) bool,
	probe func(netip.Addr, uint16) bool,
	nativeTTL time.Duration,
	reachableTTL time.Duration,
) func(netip.Addr, uint16) bool {
	var mu sync.Mutex
	entries := make(map[string]windowsNativeDestinationEntry)
	return func(address netip.Addr, port uint16) bool {
		if !address.IsValid() || port == 0 {
			return false
		}
		address = address.Unmap()
		key := net.JoinHostPort(address.String(), strconv.Itoa(int(port)))
		if configuredBypass != nil && configuredBypass(address, port) {
			return true
		}
		now := time.Now()
		mu.Lock()
		cached, ok := entries[key]
		if ok && now.Before(cached.expires) {
			mu.Unlock()
			return cached.native
		}
		if cached.probing {
			mu.Unlock()
			return false
		}
		entries[key] = windowsNativeDestinationEntry{probing: true}
		mu.Unlock()

		go func() {
			reachable := probe != nil && probe(address, port)
			ttl := reachableTTL
			if !reachable {
				ttl = nativeTTL
			}
			completed := time.Now()
			mu.Lock()
			entries[key] = windowsNativeDestinationEntry{
				native:  !reachable,
				expires: completed.Add(ttl),
			}
			for destination, entry := range entries {
				if !entry.probing && !completed.Before(entry.expires) {
					delete(entries, destination)
				}
			}
			mu.Unlock()
		}()
		// Never block the WinDivert receive loop on a probe. The current first
		// connection follows the audited path; a failed background probe makes
		// its retry use the original socket, without a target allowlist.
		return false
	}
}

// platformLocalProxyRouteMatcher preserves the application's original Windows
// network path after interception. A target is sent through the configured
// local proxy only when Windows would have used that proxy. ProxyOverride
// matches and a disabled user proxy use Guard's proxy-free transport, which
// still follows the OS/VPN routing table.
func platformLocalProxyRouteMatcher(
	ctx context.Context,
	originRelayEgressProxy string,
	guardStateFile string,
) (func(string, string) bool, func() bool) {
	configuredEndpoint, ok := selectRuntimeLocalProxy(
		[]string{originRelayEgressProxy},
		"",
	)
	if !ok {
		return nil, nil
	}
	detect := func() (windowsLocalProxyRouteState, bool) {
		settings, found, err := detectWindowsSystemProxySettings()
		if err != nil || !found {
			return windowsLocalProxyRouteState{}, err == nil
		}
		restoreState, _ := readWindowsSystemProxyRestoreState(guardStateFile)
		return windowsLocalProxyRouteState{
			proxyEnabled: windowsLocalProxyRouteEnabled(
				settings,
				restoreState,
				configuredEndpoint,
			),
			bypassDomains: parseWindowsProxyBypassPatterns(settings.ProxyOverride),
		}, true
	}

	var mu sync.RWMutex
	state, detected := detect()
	if !detected {
		state = windowsLocalProxyRouteState{}
	}
	go func() {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				next, ok := detect()
				if !ok {
					continue
				}
				mu.Lock()
				state = next
				mu.Unlock()
			}
		}
	}()
	useProxy := func(host, destination string) bool {
		mu.RLock()
		current := state
		mu.RUnlock()
		return current.proxyEnabled &&
			!windowsProxyBypassMatchesHost(host, destination, current.bypassDomains)
	}
	fallbackAllowed := func() bool {
		mu.RLock()
		defer mu.RUnlock()
		return state.proxyEnabled
	}
	return useProxy, fallbackAllowed
}

func readWindowsSystemProxyRestoreState(path string) (*windowsSystemProxyRestoreState, error) {
	if strings.TrimSpace(path) == "" {
		return nil, os.ErrNotExist
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	data = bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	var state windowsSystemProxyRestoreState
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, err
	}
	return &state, nil
}

func windowsLocalProxyRouteEnabled(
	settings windowsSystemProxySettings,
	restoreState *windowsSystemProxyRestoreState,
	configuredEndpoint string,
) bool {
	if settings.ProxyEnable == 0 {
		return false
	}
	current := windowsNormalizedProxyEndpoints(settings.ProxyServer)
	if _, ok := current[configuredEndpoint]; ok {
		return true
	}
	if restoreState == nil ||
		!restoreState.Managed ||
		!restoreState.Active ||
		restoreState.OriginalProxyEnable == 0 {
		return false
	}
	if restoreState.UserSID != "" &&
		settings.UserSID != "" &&
		!strings.EqualFold(restoreState.UserSID, settings.UserSID) {
		return false
	}
	originalEndpoint, ok := normalizeWindowsProxyEndpoint(restoreState.OriginalProxyServer)
	if !ok || !strings.EqualFold(originalEndpoint, configuredEndpoint) {
		return false
	}
	guardEndpoint, ok := normalizeWindowsProxyEndpoint(restoreState.GuardProxyServer)
	if !ok {
		return false
	}
	_, usingGuard := current[guardEndpoint]
	return usingGuard
}

func windowsNormalizedProxyEndpoints(value string) map[string]struct{} {
	endpoints := make(map[string]struct{})
	for _, raw := range windowsProxyServerAddresses(value) {
		if endpoint, ok := normalizeWindowsProxyEndpoint(raw); ok {
			endpoints[endpoint] = struct{}{}
		}
	}
	return endpoints
}

func normalizeWindowsProxyEndpoint(raw string) (string, bool) {
	host, port, err := parseProxyEndpoint(raw)
	if err != nil || port <= 0 || port > 65535 || !loopsBack(host) {
		return "", false
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if strings.EqualFold(host, "localhost") {
		host = "127.0.0.1"
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() == nil {
		return "", false
	}
	return net.JoinHostPort(ip.To4().String(), strconv.Itoa(port)), true
}

func parseWindowsProxyBypassPatterns(value string) []string {
	seen := make(map[string]struct{})
	var result []string
	for _, raw := range strings.FieldsFunc(value, func(character rune) bool {
		return character == ';'
	}) {
		pattern := normalizeWindowsProxyBypassPattern(raw)
		if pattern == "" {
			continue
		}
		if _, duplicate := seen[pattern]; duplicate {
			continue
		}
		seen[pattern] = struct{}{}
		result = append(result, pattern)
	}
	return result
}

func normalizeWindowsProxyBypassPattern(value string) string {
	value = strings.TrimSpace(value)
	value = strings.Trim(value, `"`)
	value = strings.ToLower(strings.TrimSuffix(value, "."))
	return value
}

func windowsProxyBypassMatchesHost(
	host string,
	destination string,
	patterns []string,
) bool {
	host = normalizeWindowsProxyRouteHost(host)
	destination = normalizeWindowsProxyRouteHost(destination)
	if host == "" && destination == "" {
		return false
	}
	hostAddress, hostAddressErr := netip.ParseAddr(host)
	destinationAddress, destinationAddressErr := netip.ParseAddr(destination)
	for _, pattern := range patterns {
		pattern = normalizeWindowsProxyBypassPattern(pattern)
		if pattern == "" {
			continue
		}
		if pattern == "<local>" {
			if host != "" && hostAddressErr != nil && !strings.Contains(host, ".") {
				return true
			}
			if destination != "" &&
				destinationAddressErr != nil &&
				!strings.Contains(destination, ".") {
				return true
			}
			continue
		}
		if strings.Contains(pattern, "/") {
			prefix, err := netip.ParsePrefix(pattern)
			if err == nil &&
				((hostAddressErr == nil && prefix.Contains(hostAddress)) ||
					(destinationAddressErr == nil && prefix.Contains(destinationAddress))) {
				return true
			}
		}
		if hostAddressErr == nil && windowsProxyWildcardMatch(pattern, host) {
			return true
		}
		if destinationAddressErr == nil && windowsProxyWildcardMatch(pattern, destination) {
			return true
		}
		for _, candidate := range []string{host, destination} {
			if candidate == "" || strings.HasPrefix(candidate, "*") {
				continue
			}
			domainPattern := strings.TrimPrefix(pattern, "*.")
			if strings.HasPrefix(pattern, ".") || strings.HasPrefix(pattern, "*.") {
				base := strings.TrimPrefix(strings.TrimPrefix(pattern, "*"), ".")
				if candidate == base || strings.HasSuffix(candidate, "."+base) {
					return true
				}
			}
			if windowsProxyWildcardMatch(domainPattern, candidate) {
				return true
			}
		}
	}
	return false
}

func normalizeWindowsProxyRouteHost(value string) string {
	value = strings.TrimSpace(value)
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	value = strings.Trim(value, "[]")
	value = strings.ToLower(strings.TrimSuffix(value, "."))
	return value
}

func windowsProxyWildcardMatch(pattern, value string) bool {
	patternIndex, valueIndex := 0, 0
	starIndex, matchIndex := -1, 0
	for valueIndex < len(value) {
		if patternIndex < len(pattern) && pattern[patternIndex] == value[valueIndex] {
			patternIndex++
			valueIndex++
			continue
		}
		if patternIndex < len(pattern) && pattern[patternIndex] == '*' {
			starIndex = patternIndex
			matchIndex = valueIndex
			patternIndex++
			continue
		}
		if starIndex >= 0 {
			patternIndex = starIndex + 1
			matchIndex++
			valueIndex = matchIndex
			continue
		}
		return false
	}
	for patternIndex < len(pattern) && pattern[patternIndex] == '*' {
		patternIndex++
	}
	return patternIndex == len(pattern)
}
