//go:build darwin

package main

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os/exec"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"agentic-agent/internal/telemetry"
)

type darwinSystemProxyEntry struct {
	enabled int
	host    string
	port    int
}

type darwinLocalProxyRouteState struct {
	proxyEnabled  bool
	bypassDomains []string
}

func platformLocalProxyRouteMatcher(
	ctx context.Context,
	originRelayEgressProxy string,
	_ string,
) (func(string, string) bool, func() bool) {
	configuredEndpoint := localHTTPProxyEndpoint(originRelayEgressProxy, "")
	if configuredEndpoint == "" {
		return nil, nil
	}
	return monitorDarwinLocalProxyRoute(
		ctx,
		configuredEndpoint,
		2*time.Second,
		func(probeContext context.Context) (darwinLocalProxyRouteState, bool) {
			return detectDarwinLocalProxyRouteState(probeContext, configuredEndpoint)
		},
		darwinProxyEndpointReachable,
	)
}

// monitorDarwinLocalProxyRoute combines the operating-system proxy choice
// with live listener reachability. A stopped local VPN/proxy can leave stale
// system proxy settings behind. Continuing to dial that dead loopback endpoint
// turns a working intercepted connection into a local 502 until Guard is
// disabled. Keep the configured route only while its proxy listener is
// reachable; when it disappears, fall back to the original direct/VPN route.
func monitorDarwinLocalProxyRoute(
	ctx context.Context,
	configuredEndpoint string,
	interval time.Duration,
	detect func(context.Context) (darwinLocalProxyRouteState, bool),
	reachable func(context.Context, string) bool,
) (func(string, string) bool, func() bool) {
	if interval <= 0 {
		interval = 2 * time.Second
	}
	var mu sync.RWMutex
	var state darwinLocalProxyRouteState
	update := func() {
		next, detected := detect(ctx)
		if !detected {
			return
		}
		next.proxyEnabled = next.proxyEnabled &&
			reachable != nil &&
			reachable(ctx, configuredEndpoint)
		mu.Lock()
		state = next
		mu.Unlock()
	}
	update()
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				update()
			}
		}
	}()
	useProxy := func(host, _ string) bool {
		mu.RLock()
		current := state
		mu.RUnlock()
		return current.proxyEnabled &&
			!darwinProxyBypassMatchesHost(host, current.bypassDomains)
	}
	fallbackAllowed := func() bool {
		mu.RLock()
		defer mu.RUnlock()
		return state.proxyEnabled
	}
	return useProxy, fallbackAllowed
}

func detectDarwinLocalProxyRouteState(
	ctx context.Context,
	configuredEndpoint string,
) (darwinLocalProxyRouteState, bool) {
	outputContext, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	output, err := exec.CommandContext(outputContext, "/usr/sbin/scutil", "--proxy").Output()
	if err != nil {
		return darwinLocalProxyRouteState{}, false
	}
	return parseDarwinLocalProxyRouteState(string(output), configuredEndpoint), true
}

func parseDarwinLocalProxyRouteState(
	output string,
	configuredEndpoint string,
) darwinLocalProxyRouteState {
	return darwinLocalProxyRouteState{
		proxyEnabled: slices.Contains(
			parseDarwinSystemProxyEndpoints(output, ""),
			configuredEndpoint,
		),
		bypassDomains: parseDarwinProxyBypassPatterns(output),
	}
}

func parseDarwinProxyBypassPatterns(output string) []string {
	seen := make(map[string]struct{})
	inExceptions := false
	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !inExceptions {
			if strings.HasPrefix(line, "ExceptionsList") &&
				strings.Contains(line, "<array>") {
				inExceptions = true
			}
			continue
		}
		if line == "}" {
			break
		}
		_, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		for _, raw := range strings.Split(value, ",") {
			pattern := normalizeDarwinProxyBypassPattern(raw)
			if pattern != "" {
				seen[pattern] = struct{}{}
			}
		}
	}
	result := make([]string, 0, len(seen))
	for pattern := range seen {
		result = append(result, pattern)
	}
	sort.Strings(result)
	return result
}

func normalizeDarwinProxyBypassPattern(value string) string {
	value = strings.TrimSpace(value)
	value = strings.Trim(value, `"`)
	value = strings.ToLower(strings.TrimRight(value, "."))
	return value
}

func darwinProxyBypassMatchesHost(host string, patterns []string) bool {
	host = normalizeDarwinProxyBypassPattern(host)
	if host == "" {
		return false
	}
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		host = strings.Trim(parsedHost, "[]")
	} else {
		host = strings.Trim(host, "[]")
	}
	host = strings.TrimRight(host, ".")
	if host == "" {
		return false
	}
	hostAddress, hostAddressErr := netip.ParseAddr(host)
	// HTTP proxy clients bypass the proxy for localhost by convention even
	// when the system exceptions list does not spell it out. Preserve that
	// native loopback path after Guard captures and classifies the connection.
	if host == "localhost" || (hostAddressErr == nil && hostAddress.IsLoopback()) {
		return true
	}
	for _, pattern := range patterns {
		pattern = normalizeDarwinProxyBypassPattern(pattern)
		if pattern == "" {
			continue
		}
		if hostAddressErr == nil && strings.Contains(pattern, "/") {
			prefix, err := netip.ParsePrefix(pattern)
			if err == nil && prefix.Contains(hostAddress) {
				return true
			}
		}
		if strings.HasPrefix(pattern, "*.") && host == strings.TrimPrefix(pattern, "*.") {
			return true
		}
		if darwinProxyWildcardMatch(pattern, host) {
			return true
		}
	}
	return false
}

func darwinProxyWildcardMatch(pattern, value string) bool {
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

func detectDarwinLocalProxyEndpoints(
	ctx context.Context,
	originRelayEgressProxy string,
	guardListen string,
) []string {
	seen := make(map[string]struct{})
	outputContext, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if output, err := exec.CommandContext(outputContext, "/usr/sbin/scutil", "--proxy").Output(); err == nil {
		for _, endpoint := range parseDarwinSystemProxyEndpoints(string(output), guardListen) {
			seen[endpoint] = struct{}{}
		}
	}
	if endpoint := localHTTPProxyEndpoint(originRelayEgressProxy, guardListen); endpoint != "" {
		seen[endpoint] = struct{}{}
	}
	result := make([]string, 0, len(seen))
	for endpoint := range seen {
		if darwinProxyEndpointReachable(ctx, endpoint) {
			result = append(result, endpoint)
		}
	}
	sort.Strings(result)
	return result
}

func darwinProxyEndpointReachable(ctx context.Context, endpoint string) bool {
	dialContext, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
	defer cancel()
	connection, err := (&net.Dialer{}).DialContext(dialContext, "tcp4", endpoint)
	if err != nil {
		return false
	}
	_ = connection.Close()
	return true
}

func appendDarwinExplicitLocalProxyEndpoint(
	ctx context.Context,
	endpoints []string,
	value string,
	guardListen string,
) ([]string, error) {
	endpoint := localHTTPProxyEndpoint(value, guardListen)
	if endpoint == "" {
		return nil, fmt.Errorf(
			"invalid explicit local proxy endpoint %q; expected loopback http(s) URL",
			value,
		)
	}
	if !darwinProxyEndpointReachable(ctx, endpoint) {
		return nil, fmt.Errorf("explicit local proxy endpoint %s is not reachable", endpoint)
	}
	if !slices.Contains(endpoints, endpoint) {
		endpoints = append(endpoints, endpoint)
	}
	sort.Strings(endpoints)
	return endpoints, nil
}

func detectDarwinLocalProxyProcessIDs(
	ctx context.Context,
	endpoints []string,
) map[int]struct{} {
	result := make(map[int]struct{})
	for _, endpoint := range endpoints {
		_, port, err := net.SplitHostPort(endpoint)
		if err != nil {
			continue
		}
		commandContext, cancel := context.WithTimeout(ctx, time.Second)
		output, outputErr := exec.CommandContext(
			commandContext,
			"/usr/sbin/lsof",
			"-nP",
			"-a",
			"-iTCP:"+port,
			"-sTCP:LISTEN",
			"-Fp",
		).Output()
		cancel()
		if outputErr != nil {
			continue
		}
		for pid := range parseLsofListeningPIDs(string(output)) {
			result[pid] = struct{}{}
		}
	}
	return result
}

func parseLsofListeningPIDs(output string) map[int]struct{} {
	result := make(map[int]struct{})
	for _, line := range strings.Split(output, "\n") {
		if !strings.HasPrefix(line, "p") {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "p")))
		if err == nil && pid > 0 {
			result[pid] = struct{}{}
		}
	}
	return result
}

func darwinLocalProxyProcessMatcher(
	ctx context.Context,
	currentEndpoints func() []string,
) func(telemetry.ProcessInfo) bool {
	var mu sync.RWMutex
	endpoints := currentDarwinLocalProxyEndpoints(currentEndpoints)
	pids := detectDarwinLocalProxyProcessIDs(ctx, endpoints)
	observed := time.Now()
	return func(process telemetry.ProcessInfo) bool {
		if process.PID <= 0 {
			return false
		}
		mu.Lock()
		nextEndpoints := currentDarwinLocalProxyEndpoints(currentEndpoints)
		if time.Since(observed) >= 2*time.Second ||
			!slices.Equal(endpoints, nextEndpoints) {
			endpoints = nextEndpoints
			pids = detectDarwinLocalProxyProcessIDs(ctx, endpoints)
			observed = time.Now()
		}
		_, matched := pids[process.PID]
		mu.Unlock()
		return matched
	}
}

func darwinLocalProxyConnectionMatcher(
	ctx context.Context,
	currentEndpoints func() []string,
) func(string) bool {
	var mu sync.RWMutex
	endpoints := currentDarwinLocalProxyEndpoints(currentEndpoints)
	pids := detectDarwinLocalProxyProcessIDs(ctx, endpoints)
	observed := time.Now()
	return func(sourceEndpoint string) bool {
		if strings.TrimSpace(sourceEndpoint) == "" {
			return false
		}
		mu.Lock()
		defer mu.Unlock()
		nextEndpoints := currentDarwinLocalProxyEndpoints(currentEndpoints)
		if time.Since(observed) >= 2*time.Second ||
			!slices.Equal(endpoints, nextEndpoints) {
			endpoints = nextEndpoints
			pids = detectDarwinLocalProxyProcessIDs(ctx, endpoints)
			observed = time.Now()
		}
		if len(pids) == 0 {
			return false
		}
		pidArguments := make([]string, 0, len(pids))
		for pid := range pids {
			pidArguments = append(pidArguments, strconv.Itoa(pid))
		}
		sort.Strings(pidArguments)
		commandContext, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		output, err := exec.CommandContext(
			commandContext,
			"/usr/sbin/lsof",
			"-nP",
			"-a",
			"-p", strings.Join(pidArguments, ","),
			"-iTCP",
			"-sTCP:ESTABLISHED",
			"-Fn",
		).Output()
		if err != nil {
			return false
		}
		return lsofOutputContainsEndpoint(string(output), sourceEndpoint)
	}
}

func currentDarwinLocalProxyEndpoints(provider func() []string) []string {
	if provider == nil {
		return nil
	}
	return canonicalDarwinLocalProxyEndpoints(provider())
}

func lsofOutputContainsEndpoint(output, endpoint string) bool {
	for _, line := range strings.Split(output, "\n") {
		if !strings.HasPrefix(line, "n") {
			continue
		}
		value := strings.TrimSpace(strings.TrimPrefix(line, "n"))
		if local, _, found := strings.Cut(value, "->"); found {
			value = local
		}
		if value == endpoint {
			return true
		}
	}
	return false
}

func parseDarwinSystemProxyEndpoints(output, guardListen string) []string {
	return parseDarwinProxyEndpoints(output, guardListen, true)
}

func parseDarwinRuntimeLocalProxyEndpoints(output, guardListen string) []string {
	return parseDarwinProxyEndpoints(output, guardListen, false)
}

func parseDarwinProxyEndpoints(output, guardListen string, includeSOCKS bool) []string {
	entries := map[string]*darwinSystemProxyEntry{
		"HTTP":  {},
		"HTTPS": {},
		"SOCKS": {},
	}
	if !includeSOCKS {
		delete(entries, "SOCKS")
	}
	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		name, value, ok := strings.Cut(strings.TrimSpace(scanner.Text()), ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		value = strings.TrimSpace(value)
		for prefix, entry := range entries {
			switch name {
			case prefix + "Enable":
				entry.enabled, _ = strconv.Atoi(value)
			case prefix + "Proxy":
				entry.host = value
			case prefix + "Port":
				entry.port, _ = strconv.Atoi(value)
			}
		}
	}
	seen := make(map[string]struct{})
	for _, entry := range entries {
		if entry.enabled != 1 || entry.port <= 0 || entry.port > 65535 {
			continue
		}
		host := strings.ToLower(strings.TrimSpace(entry.host))
		if host != "127.0.0.1" && host != "localhost" {
			continue
		}
		endpoint := net.JoinHostPort("127.0.0.1", strconv.Itoa(entry.port))
		if endpoint == guardListen {
			continue
		}
		seen[endpoint] = struct{}{}
	}
	result := make([]string, 0, len(seen))
	for endpoint := range seen {
		result = append(result, endpoint)
	}
	sort.Strings(result)
	return result
}

func localHTTPProxyEndpoint(value, guardListen string) string {
	value = strings.TrimSpace(value)
	if value != "" && !strings.Contains(value, "://") {
		value = "http://" + value
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "http" {
		return ""
	}
	host := strings.ToLower(parsed.Hostname())
	if host != "127.0.0.1" && host != "localhost" {
		return ""
	}
	port, err := strconv.Atoi(parsed.Port())
	if err != nil || port <= 0 || port > 65535 {
		return ""
	}
	endpoint := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	if endpoint == guardListen {
		return ""
	}
	return endpoint
}

func darwinIPv4SourceAddresses() []string {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	seen := make(map[string]struct{})
	result := make([]string, 0, len(interfaces))
	for _, networkInterface := range interfaces {
		if !darwinSourceInterfaceAllowed(networkInterface.Name) ||
			networkInterface.Flags&net.FlagUp == 0 {
			continue
		}
		addresses, addressErr := networkInterface.Addrs()
		if addressErr != nil {
			continue
		}
		for _, address := range addresses {
			ip, _, splitErr := net.ParseCIDR(address.String())
			if splitErr != nil || ip == nil || ip.To4() == nil || ip.IsLoopback() || ip.IsUnspecified() {
				continue
			}
			value := ip.String()
			if _, exists := seen[value]; exists {
				continue
			}
			seen[value] = struct{}{}
			result = append(result, value)
		}
	}
	sort.Strings(result)
	return result
}

func darwinSourceInterfaceAllowed(name string) bool {
	// VPN interfaces come and go while normal protection is running. Feeding
	// their addresses into the PF rule source set causes rule churn and can
	// reset the tunnel that just came up. Keep interception unchanged; this
	// function only controls which local source addresses Guard reserves for
	// its own proxy-origin dials.
	return !routeVPNInterfacePattern.MatchString("interface: " + strings.TrimSpace(name))
}

func darwinManagementAddresses(ctx context.Context, endpoints []string) []string {
	seen := make(map[string]struct{})
	result := make([]string, 0, len(endpoints))
	add := func(address net.IP) {
		if address == nil {
			return
		}
		value := address.String()
		if _, exists := seen[value]; exists {
			return
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	for _, endpoint := range endpoints {
		host := strings.TrimSpace(endpoint)
		if parsedHost, _, err := net.SplitHostPort(host); err == nil {
			host = parsedHost
		}
		host = strings.Trim(host, "[]")
		if host == "" {
			continue
		}
		if address := net.ParseIP(host); address != nil {
			add(address)
			continue
		}
		lookupContext, cancel := context.WithTimeout(ctx, 2*time.Second)
		addresses, err := net.DefaultResolver.LookupIP(lookupContext, "ip", host)
		cancel()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			add(address)
		}
	}
	sort.Strings(result)
	return result
}

func darwinPrimaryIPv4Source() string {
	connection, err := net.DialTimeout("udp4", "1.1.1.1:53", time.Second)
	if err != nil {
		return ""
	}
	defer connection.Close()
	if address, ok := connection.LocalAddr().(*net.UDPAddr); ok &&
		address.IP != nil && address.IP.To4() != nil && !address.IP.IsLoopback() {
		return address.IP.String()
	}
	return ""
}

func validateDarwinProxyRedirectSources(endpoints, sources []string) error {
	if len(endpoints) == 0 {
		return nil
	}
	if len(sources) == 0 {
		return fmt.Errorf("local proxy endpoints require a non-loopback Guard egress source")
	}
	return nil
}
