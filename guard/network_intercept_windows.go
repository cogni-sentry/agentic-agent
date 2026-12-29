//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"agentic-agent/guard/platform/windows/netstat"
	"agentic-agent/internal/protocol"
	"agentic-agent/internal/telemetry"
	"agentic-agent/internal/transparent"
	"agentic-agent/internal/windivert"
)

const (
	networkSafetyCooldown        = 30 * time.Second
	networkSafetyHeartbeatMaxAge = 10 * time.Second

	windowsDivertQueueTime = 1000
	windivertRouteTTL      = 30 * time.Minute
)

type platformNetworkInterceptConfig struct {
	QUICDowngradeEnabled        func() bool
	GuardSocket                 string
	ListenAddress               string
	LocalProxyListenAddress     string
	InternalLoopbackEndpoints   []string
	Mode                        string
	CgroupPath                  string
	Store                       *telemetry.Store
	GatewayAddress              string
	EnableIPv6                  bool
	DestPorts                   string
	DestHosts                   string
	PassThroughPorts            []int
	ManagementEndpoints         []string
	OriginRelayRequired         bool
	OriginRelayReady            func() bool
	ActivationReady             func() bool
	ActivationIssue             func() (string, string)
	OriginRelayEgressProxy      string
	NetworkFailureSignals       chan string
	PFAnchor                    string
	PFAnchorFile                string
	NetworkSafetyHeartbeatFile  string
	SystemProxyGuardPath        string
	DisableLocalProxyDiscovery  bool
	ExplicitLocalProxyEndpoints []string
	CertificateBypass           *transparent.CertificateBypass
	ExternalAccessBlocked       func(telemetry.ProcessInfo, string) bool
	Status                      func(telemetry.NetworkInterceptSnapshot)
}

func defaultNetworkInterceptMode() string {
	return "windivert"
}

func networkInterceptEligible(status transparent.BridgeStatus) bool {
	return status.TrafficEnabled
}

func windivertInterceptEligible(status transparent.BridgeStatus, relayRequired bool, relayReady func() bool) bool {
	// Management-plane reachability is not a capture prerequisite. The local
	// proxy keeps MITM/classification active and sends only confirmed AI requests
	// directly while Gateway/origin relay reconnect.
	return networkInterceptEligible(status)
}

type windivertRoute struct {
	Source     string
	Reflected  string
	Target     string
	DestPort   uint16
	Process    telemetry.ProcessInfo
	LastActive time.Time
}

type windivertRoutes struct {
	mu        sync.RWMutex
	bySource  map[string]*windivertRoute
	byReflect map[string]*windivertRoute
}

func newWindivertRoutes() *windivertRoutes {
	return &windivertRoutes{
		bySource:  make(map[string]*windivertRoute),
		byReflect: make(map[string]*windivertRoute),
	}
}

func (routes *windivertRoutes) add(source, reflected, target string, sourcePort, destPort uint16, process telemetry.ProcessInfo) {
	now := time.Now()
	route := &windivertRoute{
		Source: source, Reflected: reflected, Target: target,
		DestPort: destPort, Process: process, LastActive: now,
	}
	routes.mu.Lock()
	if previous := routes.bySource[source]; previous != nil {
		delete(routes.byReflect, previous.Reflected)
	}
	routes.bySource[source] = route
	routes.byReflect[reflected] = route
	routes.mu.Unlock()
}

func (routes *windivertRoutes) bySourceEndpoint(endpoint string) *windivertRoute {
	routes.mu.Lock()
	defer routes.mu.Unlock()
	route := routes.bySource[endpoint]
	if route != nil {
		route.LastActive = time.Now()
	}
	return route
}

func (routes *windivertRoutes) byReflectedEndpoint(endpoint string) *windivertRoute {
	routes.mu.Lock()
	defer routes.mu.Unlock()
	route := routes.byReflect[endpoint]
	if route != nil {
		route.LastActive = time.Now()
	}
	return route
}

func (routes *windivertRoutes) setProcess(endpoint string, process telemetry.ProcessInfo) {
	routes.mu.Lock()
	if route := routes.byReflect[endpoint]; route != nil {
		route.Process = process
		route.LastActive = time.Now()
	}
	routes.mu.Unlock()
}

func (routes *windivertRoutes) prune() {
	cutoff := time.Now().Add(-windivertRouteTTL)
	routes.mu.Lock()
	for source, route := range routes.bySource {
		if route.LastActive.Before(cutoff) {
			delete(routes.bySource, source)
			if routes.byReflect[route.Reflected] == route {
				delete(routes.byReflect, route.Reflected)
			}
		}
	}
	routes.mu.Unlock()
}

type windivertBridgeResolver struct {
	routes *windivertRoutes
	base   *netstat.Resolver
}

func (resolver *windivertBridgeResolver) Resolve(_ context.Context, source net.Addr) (string, error) {
	if source == nil {
		return "", errors.New("WinDivert reflected source address is unavailable")
	}
	if route := resolver.routes.byReflectedEndpoint(source.String()); route != nil {
		return route.Target, nil
	}
	return "", fmt.Errorf("no WinDivert route for reflected endpoint %s", source)
}

func (resolver *windivertBridgeResolver) Lookup(ctx context.Context, endpoint string) (telemetry.ProcessInfo, error) {
	route := resolver.routes.byReflectedEndpoint(endpoint)
	if route == nil {
		return networkWideProcess(), errors.New("no WinDivert route for reflected endpoint")
	}
	process := route.Process
	if process.PID <= 0 {
		lookupContext, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
		observed, err := resolver.base.Lookup(lookupContext, route.Source)
		cancel()
		if err != nil {
			if process.PID > 0 || process.Executable != "" {
				return networkWideIdentity(process), nil
			}
			return networkWideProcess(), err
		}
		process = observed
		resolver.routes.setProcess(endpoint, process)
	}
	return networkWideIdentity(process), nil
}

func networkWideProcess() telemetry.ProcessInfo {
	return telemetry.ProcessInfo{Name: "network-wide", AppID: protocol.NetworkWideAppID}
}

func networkWideIdentity(process telemetry.ProcessInfo) telemetry.ProcessInfo {
	if strings.TrimSpace(process.AppID) == "" {
		process.AppID = protocol.NetworkWideAppID
	}
	if strings.TrimSpace(process.Name) == "" {
		process.Name = "network-wide"
	}
	return process
}

type windivertTargetFilter struct {
	ports       []portRange
	networks    []netip.Prefix
	passThrough map[uint16]struct{}
	bypass      []netip.Addr
	localProxy  map[netip.AddrPort]struct{}
	enableIPv6  bool
}

func (filter *windivertTargetFilter) handleFilter(proxyPort uint16) string {
	response := fmt.Sprintf("tcp.SrcPort == %d", proxyPort)
	udpFilter := "udp and outbound and udp.DstPort == 443"
	if len(filter.networks) == 0 {
		return "(tcp and outbound) or (" + udpFilter + ")"
	}
	var destinations []string
	for _, network := range filter.networks {
		first := network.Addr().Unmap()
		last := prefixLastAddress(network)
		if !first.IsValid() || !last.IsValid() {
			continue
		}
		field := "ip.DstAddr"
		if first.Is6() {
			if !filter.enableIPv6 {
				continue
			}
			field = "ipv6.DstAddr"
		}
		if first == last {
			destinations = append(destinations, fmt.Sprintf("%s == %s", field, first))
		} else {
			destinations = append(destinations,
				fmt.Sprintf("(%s >= %s and %s <= %s)", field, first, field, last))
		}
	}
	if len(destinations) == 0 {
		return "false"
	}
	destinationExpression := strings.Join(destinations, " or ")
	return fmt.Sprintf(
		"(tcp and outbound and ((%s) or %s)) or "+
			"(udp and outbound and udp.DstPort == 443 and ((%s)))",
		destinationExpression,
		response,
		destinationExpression,
	)
}

func prefixLastAddress(prefix netip.Prefix) netip.Addr {
	prefix = prefix.Masked()
	address := prefix.Addr().Unmap()
	if !address.IsValid() {
		return netip.Addr{}
	}
	bytes := address.AsSlice()
	bits := prefix.Bits()
	if address.Is4() {
		for index := bits; index < 32; index++ {
			bytes[index/8] |= 1 << (7 - index%8)
		}
		return netip.AddrFrom4([4]byte(bytes))
	}
	for index := bits; index < 128; index++ {
		bytes[index/8] |= 1 << (7 - index%8)
	}
	return netip.AddrFrom16([16]byte(bytes))
}

type portRange struct {
	first uint16
	last  uint16
}

func newWindivertTargetFilter(config platformNetworkInterceptConfig) (*windivertTargetFilter, error) {
	filter := &windivertTargetFilter{
		passThrough: make(map[uint16]struct{}),
		localProxy:  make(map[netip.AddrPort]struct{}),
		enableIPv6:  config.EnableIPv6,
	}
	for _, endpoint := range config.ExplicitLocalProxyEndpoints {
		host, port, parseErr := parseProxyEndpoint(endpoint)
		if parseErr != nil || !loopsBack(host) || port <= 0 || port > 65535 {
			continue
		}
		if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
			filter.localProxy[netip.AddrPortFrom(netip.AddrFrom4([4]byte(ip.To4())), uint16(port))] = struct{}{}
		}
		if strings.EqualFold(host, "localhost") {
			filter.localProxy[netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", port))] = struct{}{}
		}
	}
	for _, port := range config.PassThroughPorts {
		if port > 0 && port <= 65535 {
			filter.passThrough[uint16(port)] = struct{}{}
		}
	}
	var err error
	filter.ports, err = parsePortRanges(config.DestPorts)
	if err != nil {
		return nil, err
	}
	hosts := strings.TrimSpace(config.DestHosts)
	if hosts != "" && !strings.EqualFold(hosts, "any") {
		for _, item := range splitCommaValues(hosts) {
			prefix, parseErr := netip.ParsePrefix(item)
			if parseErr != nil {
				return nil, fmt.Errorf("WinDivert destination host %q must be a CIDR", item)
			}
			filter.networks = append(filter.networks, prefix.Masked())
		}
	}
	for _, endpoint := range append(config.ManagementEndpoints, config.GatewayAddress) {
		host := strings.TrimSpace(endpoint)
		if host == "" {
			continue
		}
		if parsedHost, _, splitErr := net.SplitHostPort(host); splitErr == nil {
			host = parsedHost
		}
		if address, parseErr := netip.ParseAddr(strings.Trim(host, "[]")); parseErr == nil {
			filter.bypass = append(filter.bypass, address.Unmap())
			continue
		}
		addresses, lookupErr := net.LookupIP(host)
		if lookupErr != nil {
			continue
		}
		for _, address := range addresses {
			parsed, ok := netip.AddrFromSlice(address)
			if ok {
				filter.bypass = append(filter.bypass, parsed.Unmap())
			}
		}
	}
	return filter, nil
}

func parsePortRanges(value string) ([]portRange, error) {
	value = strings.TrimSpace(value)
	if value == "" || value == "1:65535" {
		return []portRange{{first: 1, last: 65535}}, nil
	}
	var ranges []portRange
	for _, item := range splitCommaValues(value) {
		parts := strings.Split(item, ":")
		if len(parts) > 2 {
			return nil, fmt.Errorf("invalid WinDivert port range %q", item)
		}
		first, err := strconv.Atoi(strings.TrimSpace(parts[0]))
		if err != nil || first < 1 || first > 65535 {
			return nil, fmt.Errorf("invalid WinDivert port %q", item)
		}
		last := first
		if len(parts) == 2 {
			last, err = strconv.Atoi(strings.TrimSpace(parts[1]))
			if err != nil || last < first || last > 65535 {
				return nil, fmt.Errorf("invalid WinDivert port range %q", item)
			}
		}
		ranges = append(ranges, portRange{first: uint16(first), last: uint16(last)})
	}
	return ranges, nil
}

func splitCommaValues(value string) []string {
	var result []string
	for _, item := range strings.Split(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			result = append(result, item)
		}
	}
	return result
}

func (filter *windivertTargetFilter) intercept(packet windivert.Packet) bool {
	if packet.IPv6 && !filter.enableIPv6 {
		return false
	}
	if _, exists := filter.passThrough[packet.DestPort]; exists {
		return false
	}
	if isNonInterceptableNetwork(packet.Dest) {
		if !packet.Dest.IsLoopback() {
			return false
		}
		if _, allowed := filter.localProxy[netip.AddrPortFrom(packet.Dest.Unmap(), packet.DestPort)]; !allowed {
			return false
		}
	}
	for _, address := range filter.bypass {
		if packet.Dest.Unmap() == address {
			return false
		}
	}
	portMatched := len(filter.ports) == 0
	for _, candidate := range filter.ports {
		if packet.DestPort >= candidate.first && packet.DestPort <= candidate.last {
			portMatched = true
			break
		}
	}
	if !portMatched {
		return false
	}
	if len(filter.networks) == 0 {
		return true
	}
	for _, network := range filter.networks {
		if network.Contains(packet.Dest) {
			return true
		}
	}
	return false
}

func isNonInterceptableNetwork(address netip.Addr) bool {
	address = address.Unmap()
	if !address.IsValid() || address.IsUnspecified() || address.IsLoopback() ||
		address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() ||
		address.IsMulticast() {
		return true
	}
	return false
}

func windowsLocalProxyEndpoints(
	config platformNetworkInterceptConfig,
) ([]string, error) {
	type candidate struct {
		value    string
		explicit bool
	}
	candidates := make([]candidate, 0, len(config.ExplicitLocalProxyEndpoints)+1)
	if !config.DisableLocalProxyDiscovery {
		detected, err := detectWindowsSystemProxyAddresses()
		if err != nil {
			log.Printf("WinDivert local proxy discovery failed: %v", err)
		}
		for _, value := range detected {
			candidates = append(candidates, candidate{value: value})
		}
	}
	if value := strings.TrimSpace(config.OriginRelayEgressProxy); value != "" {
		// Guard has already handed the user's system proxy to its own listener
		// by the time WinDivert starts. Include the saved original upstream
		// endpoint explicitly so it is still recognized as the local proxy
		// path that must be captured and returned to safely.
		candidates = append(candidates, candidate{value: value, explicit: true})
	}
	for _, value := range config.ExplicitLocalProxyEndpoints {
		candidates = append(candidates, candidate{value: value, explicit: true})
	}
	seen := make(map[string]bool)
	endpoints := make([]string, 0, len(candidates))
	for _, item := range candidates {
		host, port, err := parseProxyEndpoint(item.value)
		if err != nil {
			if item.explicit {
				return nil, fmt.Errorf("resolve Windows local proxy %q: %w", item.value, err)
			}
			log.Printf("WinDivert ignored invalid system proxy %q: %v", item.value, err)
			continue
		}
		if !loopsBack(host) {
			if item.explicit {
				return nil, fmt.Errorf("Windows local proxy %q must use a loopback address", item.value)
			}
			continue
		}
		host = strings.Trim(host, "[]")
		if strings.EqualFold(host, "localhost") {
			host = "127.0.0.1"
		}
		ip := net.ParseIP(host)
		if ip == nil || ip.To4() == nil {
			log.Printf("WinDivert ignored unsupported non-IPv4 local proxy %q", item.value)
			continue
		}
		endpoint := net.JoinHostPort(ip.To4().String(), strconv.Itoa(port))
		if guardEndpoint, ok := normalizeWindowsProxyEndpoint(config.LocalProxyListenAddress); ok &&
			strings.EqualFold(endpoint, guardEndpoint) {
			// Clients using the Windows system proxy connect directly to
			// Guard's own HTTP listener. Reflecting those loopback connections
			// back into Guard double-processes the traffic and can also capture
			// the independent watchdog's local health probe.
			continue
		}
		if !seen[endpoint] {
			seen[endpoint] = true
			endpoints = append(endpoints, endpoint)
		}
	}
	return endpoints, nil
}

func windowsLocalProxyProcessMatcher(endpoints []string) func(telemetry.ProcessInfo) bool {
	var mu sync.RWMutex
	pids := detectWindowsLocalProxyProcessIDs(endpoints)
	refreshedAt := time.Now()
	return func(process telemetry.ProcessInfo) bool {
		if process.PID <= 0 {
			return false
		}
		mu.Lock()
		if time.Since(refreshedAt) >= 2*time.Second {
			pids = detectWindowsLocalProxyProcessIDs(endpoints)
			refreshedAt = time.Now()
		}
		_, matched := pids[process.PID]
		mu.Unlock()
		return matched
	}
}

func detectWindowsLocalProxyProcessIDs(endpoints []string) map[int]struct{} {
	connections, err := netstat.Connections()
	if err != nil {
		log.Printf("WinDivert local proxy process discovery failed: %v", err)
		return map[int]struct{}{}
	}
	return windowsLocalProxyProcessIDs(endpoints, connections)
}

func windowsLocalProxyProcessIDs(
	endpoints []string,
	connections []netstat.Connection,
) map[int]struct{} {
	ports := make(map[string]struct{}, len(endpoints))
	for _, endpoint := range endpoints {
		_, port, err := parseProxyEndpoint(endpoint)
		if err != nil || port <= 0 || port > 65535 {
			continue
		}
		ports[strconv.Itoa(port)] = struct{}{}
	}
	pids := make(map[int]struct{})
	for _, connection := range connections {
		// MIB_TCP_STATE_LISTEN. Only the owner of the configured local proxy
		// listener is the upstream process; ordinary clients for this port
		// must continue through the normal interception path.
		if connection.State != 2 || connection.PID <= 0 {
			continue
		}
		_, port, err := net.SplitHostPort(connection.Local)
		if err != nil {
			continue
		}
		if _, listening := ports[port]; listening {
			pids[connection.PID] = struct{}{}
		}
	}
	return pids
}

func windowsNetworkSafetyHealthy(path string, maxAge time.Duration) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	data = bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	var heartbeat struct {
		UpdatedAt time.Time `json:"updated_at"`
	}
	if json.Unmarshal(data, &heartbeat) != nil || heartbeat.UpdatedAt.IsZero() {
		return false
	}
	age := time.Since(heartbeat.UpdatedAt)
	return age >= -2*time.Second && age <= maxAge
}

func restoreSystemProxyWithoutWatchdog(
	ctx context.Context,
	heartbeatFile string,
	guardPath string,
) {
	if strings.TrimSpace(guardPath) == "" {
		return
	}
	restoreContext, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	output, err := exec.CommandContext(
		restoreContext,
		"powershell.exe",
		"-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden",
		"-ExecutionPolicy", "Bypass", "-File", guardPath,
		"-Action", "restore", "-GuardState", "unhealthy",
		"-InstallDir", filepath.Dir(heartbeatFile),
	).CombinedOutput()
	if err != nil {
		log.Printf("restore system proxy without network watchdog failed: %v: %s",
			err, strings.TrimSpace(string(output)))
		return
	}
	log.Printf("independent network watchdog unavailable; WinDivert disabled and original system proxy restored")
}

func reconcileSystemProxyAfterWatchdog(
	ctx context.Context,
	heartbeatFile string,
	guardPath string,
) bool {
	if strings.TrimSpace(guardPath) == "" {
		return true
	}
	reconcileContext, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	output, err := exec.CommandContext(
		reconcileContext,
		"powershell.exe",
		"-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden",
		"-ExecutionPolicy", "Bypass", "-File", guardPath,
		"-Action", "reconcile", "-GuardState", "healthy",
		"-InstallDir", filepath.Dir(heartbeatFile),
	).CombinedOutput()
	if err != nil {
		log.Printf("reconcile system proxy after network watchdog recovery failed: %v: %s",
			err, strings.TrimSpace(string(output)))
		return false
	}
	log.Printf("network safety watchdog recovered; system proxy reconciliation completed")
	return true
}

type windivertPacketHandle interface {
	Receive([]byte) (int, windivert.Address, error)
	Send([]byte, *windivert.Address) error
	CalcChecksums([]byte, *windivert.Address) error
	Shutdown() error
	Close() error
	SetEnabled(bool)
	Enabled() bool
}

type windivertReflector struct {
	handle        windivertPacketHandle
	proxyPort     uint16
	routes        *windivertRoutes
	processes     *netstat.Resolver
	filter        *windivertTargetFilter
	nativePass    func(netip.Addr, uint16) bool
	selfPID       int
	selfPath      string
	onFailure     func(string)
	done          chan struct{}
	debug         bool
	quicDowngrade func() bool
}

func openWindivertReflector(
	proxyPort uint16,
	routes *windivertRoutes,
	processes *netstat.Resolver,
	filter *windivertTargetFilter,
	nativePass func(netip.Addr, uint16) bool,
	onFailure func(string),
) (*windivertReflector, error) {
	handle, err := windivert.Open(
		windivert.DefaultPath(),
		filter.handleFilter(proxyPort),
		false,
	)
	if err != nil {
		return nil, err
	}
	return newWindivertReflectorFromHandle(
		handle, proxyPort, routes, processes, filter, nativePass, onFailure,
	), nil
}

func newWindivertReflectorFromHandle(
	handle windivertPacketHandle,
	proxyPort uint16,
	routes *windivertRoutes,
	processes *netstat.Resolver,
	filter *windivertTargetFilter,
	nativePass func(netip.Addr, uint16) bool,
	onFailure func(string),
) *windivertReflector {
	selfPath, _ := os.Executable()
	return &windivertReflector{
		handle: handle, proxyPort: proxyPort, routes: routes, processes: processes,
		filter: filter, nativePass: nativePass, selfPID: os.Getpid(), selfPath: selfPath,
		onFailure: onFailure, done: make(chan struct{}),
		debug: os.Getenv("AGENTICGUARD_WINDIVERT_DEBUG") == "1",
	}
}

func (reflector *windivertReflector) SetEnabled(enabled bool) {
	reflector.handle.SetEnabled(enabled)
}

func (reflector *windivertReflector) Enabled() bool {
	return reflector.handle.Enabled()
}

func (reflector *windivertReflector) Serve(ctx context.Context) error {
	defer close(reflector.done)
	// A WinDivert handle that remains open without a receive loop blackholes
	// every matched outbound TCP packet. Closing here is the final fail-open
	// guarantee for parser, lookup, checksum, and reinjection failures.
	defer reflector.Close()
	buffer := make([]byte, windivert.MaxPacketSize)
	go func() {
		<-ctx.Done()
		_ = reflector.handle.Shutdown()
	}()
	maintenance := time.NewTicker(30 * time.Second)
	defer maintenance.Stop()
	for {
		packetLength, address, err := reflector.handle.Receive(buffer)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("receive WinDivert packet: %w", err)
		}
		packet := buffer[:packetLength]
		if !address.Outbound() {
			if err := reflector.handle.Send(packet, &address); err != nil {
				return fmt.Errorf("reinject bypass packet: %w", err)
			}
			continue
		}
		decoded, parseErr := windivert.ParseTCP(packet)
		if parseErr != nil {
			udpPacket, udpErr := windivert.ParseUDP(packet)
			if udpErr != nil {
				if sendErr := reflector.handle.Send(packet, &address); sendErr != nil {
					return fmt.Errorf("reinject unparsed packet: %w", sendErr)
				}
				continue
			}
			downgrade := reflector.quicDowngrade != nil && reflector.quicDowngrade()
			if downgrade && udpPacket.DestPort == 443 &&
				reflector.handle.Enabled() &&
				reflector.filter.intercept(udpPacket) {
				response, rejectErr := windivert.RejectUDPWithICMP(packet, &address)
				if rejectErr != nil {
					return fmt.Errorf("build ICMP port-unreachable: %w", rejectErr)
				}
				if sendErr := reflector.handle.Send(response, &address); sendErr != nil {
					return fmt.Errorf("send ICMP port-unreachable: %w", sendErr)
				}
				continue
			}
			if sendErr := reflector.handle.Send(packet, &address); sendErr != nil {
				return fmt.Errorf("reinject bypass UDP packet: %w", sendErr)
			}
			continue
		}
		if address.Loopback() && !reflector.isProxyResponse(packet) &&
			(!isInitialSYN(packet, decoded) || !reflector.handle.Enabled() ||
				!reflector.filter.intercept(decoded)) {
			if err := reflector.handle.Send(packet, &address); err != nil {
				return fmt.Errorf("reinject loopback bypass packet: %w", err)
			}
			continue
		}
		if decoded.SourcePort == reflector.proxyPort {
			clientEndpoint := net.JoinHostPort(decoded.Dest.String(), strconv.Itoa(int(decoded.DestPort)))
			route := reflector.routes.byReflectedEndpoint(clientEndpoint)
			if route == nil {
				if reflector.debug {
					log.Printf("windivert debug: unmatched proxy response %s", clientEndpoint)
				}
				if sendErr := reflector.handle.Send(packet, &address); sendErr != nil {
					return fmt.Errorf("reinject unmatched proxy response: %w", sendErr)
				}
				continue
			}
			if err := windivert.ReflectFromProxy(packet, route.DestPort, &address); err != nil {
				return err
			}
			if reflector.debug {
				log.Printf("windivert debug: restored response for %s -> %s", clientEndpoint, route.Target)
			}
		} else {
			sourceEndpoint := net.JoinHostPort(decoded.Source.String(), strconv.Itoa(int(decoded.SourcePort)))
			route := reflector.routes.bySourceEndpoint(sourceEndpoint)
			if route == nil {
				if !isInitialSYN(packet, decoded) || !reflector.handle.Enabled() || !reflector.filter.intercept(decoded) {
					if reflector.debug && isInitialSYN(packet, decoded) {
						log.Printf("windivert debug: bypass SYN %s -> %s", sourceEndpoint, net.JoinHostPort(decoded.Dest.String(), strconv.Itoa(int(decoded.DestPort))))
					}
					if sendErr := reflector.handle.Send(packet, &address); sendErr != nil {
						return fmt.Errorf("reinject direct packet: %w", sendErr)
					}
					continue
				}
				if reflector.nativePass != nil &&
					reflector.nativePass(decoded.Dest, decoded.DestPort) {
					if reflector.debug {
						log.Printf(
							"windivert debug: preserve native bypass route %s",
							net.JoinHostPort(decoded.Dest.String(), strconv.Itoa(int(decoded.DestPort))),
						)
					}
					if sendErr := reflector.handle.Send(packet, &address); sendErr != nil {
						return fmt.Errorf("reinject native proxy-bypass packet: %w", sendErr)
					}
					continue
				}
				process := telemetry.ProcessInfo{}
				lookupContext, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
				observed, lookupErr := reflector.processes.Lookup(lookupContext, sourceEndpoint)
				cancel()
				if lookupErr != nil {
					if reflector.debug {
						log.Printf("windivert debug: pid lookup failed for %s: %v", sourceEndpoint, lookupErr)
					}
					// A missed process lookup must not turn Guard's own egress into
					// another reflected connection. This connection remains direct;
					// subsequent retries can still enter the audited path.
					if sendErr := reflector.handle.Send(packet, &address); sendErr != nil {
						return fmt.Errorf("reinject unowned packet: %w", sendErr)
					}
					continue
				}
				process = observed
				if process.PID == reflector.selfPID ||
					(reflector.selfPath != "" && strings.EqualFold(filepath.Clean(process.Executable), filepath.Clean(reflector.selfPath))) {
					if sendErr := reflector.handle.Send(packet, &address); sendErr != nil {
						return fmt.Errorf("reinject Guard packet: %w", sendErr)
					}
					continue
				}
				if reflector.debug {
					log.Printf("windivert debug: reflect SYN %s -> %s pid=%d process=%q", sourceEndpoint, net.JoinHostPort(decoded.Dest.String(), strconv.Itoa(int(decoded.DestPort))), process.PID, process.Executable)
				}
				reflected := net.JoinHostPort(decoded.Dest.String(), strconv.Itoa(int(decoded.SourcePort)))
				target := net.JoinHostPort(decoded.Dest.String(), strconv.Itoa(int(decoded.DestPort)))
				reflector.routes.add(sourceEndpoint, reflected, target, decoded.SourcePort, decoded.DestPort, process)
				route = reflector.routes.bySourceEndpoint(sourceEndpoint)
			}
			if route == nil || route.Process.PID == reflector.selfPID {
				if sendErr := reflector.handle.Send(packet, &address); sendErr != nil {
					return fmt.Errorf("reinject unroutable packet: %w", sendErr)
				}
				continue
			}
			if err := windivert.ReflectToProxy(packet, reflector.proxyPort, &address); err != nil {
				return err
			}
			if reflector.debug {
				log.Printf("windivert debug: redirected packet for %s target=%s", route.Source, route.Target)
			}
		}
		if err := reflector.handle.CalcChecksums(packet, &address); err != nil {
			return fmt.Errorf("calculate reflected packet checksums: %w", err)
		}
		if err := reflector.handle.Send(packet, &address); err != nil {
			return fmt.Errorf("send reflected packet: %w", err)
		}
		select {
		case <-maintenance.C:
			reflector.routes.prune()
		default:
		}
	}
}

func (reflector *windivertReflector) isProxyResponse(packet []byte) bool {
	decoded, err := windivert.ParseTCP(packet)
	return err == nil && decoded.SourcePort == reflector.proxyPort
}

func (reflector *windivertReflector) Close() error {
	_ = reflector.handle.Shutdown()
	return reflector.handle.Close()
}

func isInitialSYN(packet []byte, decoded windivert.Packet) bool {
	if len(packet) < decoded.TCPOffset+14 {
		return false
	}
	flags := packet[decoded.TCPOffset+13]
	return flags&0x02 != 0 && flags&0x10 == 0
}

func startPlatformNetworkIntercept(
	ctx context.Context,
	config platformNetworkInterceptConfig,
) (func(), error) {
	localProxyEndpoints, err := windowsLocalProxyEndpoints(config)
	if err != nil {
		return nil, err
	}
	config.ExplicitLocalProxyEndpoints = localProxyEndpoints
	displayListen := config.ListenAddress
	setStatus := func(ready bool, state, message string) {
		if config.Status == nil {
			return
		}
		config.Status(telemetry.NetworkInterceptSnapshot{
			Configured: true, Enabled: ready, Ready: ready, Mode: "windivert",
			State: state, Message: message, Listen: displayListen,
			DestinationHosts: config.DestHosts, DestinationPorts: config.DestPorts,
			PassThroughPorts: append([]int(nil), config.PassThroughPorts...),
			IPv6:             config.EnableIPv6,
		})
	}
	setStatus(false, "starting", "Loading WinDivert network interception")
	address := strings.TrimSpace(config.ListenAddress)
	if address == "" {
		address = "127.0.0.1:18082"
	}
	_, portValue, err := net.SplitHostPort(address)
	if err != nil {
		setStatus(false, "error", err.Error())
		return nil, fmt.Errorf("parse WinDivert bridge listen address: %w", err)
	}
	proxyPort, err := strconv.Atoi(portValue)
	if err != nil || proxyPort <= 0 || proxyPort > 65535 {
		return nil, fmt.Errorf("invalid WinDivert bridge port %q", portValue)
	}
	displayListen = fmt.Sprintf("0.0.0.0:%d", proxyPort)
	if config.EnableIPv6 {
		displayListen += fmt.Sprintf(", [::]:%d", proxyPort)
	}
	targetFilter, err := newWindivertTargetFilter(config)
	if err != nil {
		setStatus(false, "error", err.Error())
		return nil, err
	}
	// WinDivert reflects the original local source address as the destination.
	// A wildcard listener is therefore required; the route table rejects every
	// TCP stream that was not first observed and approved by the reflector.
	listeners, err := listenWindivertBridge(uint16(proxyPort), config.EnableIPv6)
	if err != nil {
		setStatus(false, "error", err.Error())
		return nil, fmt.Errorf("listen for WinDivert transparent bridge: %w", err)
	}
	policyClient, err := transparent.NewGuardProcessPolicyClient(config.GuardSocket)
	if err != nil {
		closeListeners(listeners)
		return nil, err
	}
	routes := newWindivertRoutes()
	processResolver := netstat.NewResolver()
	networkSafetyFailure := config.NetworkFailureSignals
	if networkSafetyFailure == nil {
		networkSafetyFailure = make(chan string, 1)
	}
	notifyFailure := func(reason string) {
		select {
		case networkSafetyFailure <- reason:
		default:
		}
	}
	bridge, err := transparent.NewBridge(transparent.BridgeConfig{
		GuardSocket:         config.GuardSocket,
		Resolver:            &windivertBridgeResolver{routes: routes, base: processResolver},
		ProcessResolver:     &windivertBridgeResolver{routes: routes, base: processResolver},
		LocalProxyEndpoints: append([]string(nil), localProxyEndpoints...),
		IsLocalProxyProcess: windowsLocalProxyProcessMatcher(localProxyEndpoints),
		PolicyResolver:      policyClient,
		BypassOnPolicyError: true,
		PeekTimeout:         150 * time.Millisecond,
		FlowTimeout:         10 * time.Second,
		DirectSourcePortMin: protocol.GuardDirectSourcePortMin,
		DirectSourcePortMax: protocol.GuardDirectSourcePortMax,
		CertificateBypass:   config.CertificateBypass,
		NonAIBypass: func(process telemetry.ProcessInfo, host string, port int) bool {
			return config.Store != nil &&
				config.Store.NonAIBypassAllowed(process, host, port)
		},
		ExternalAccessBlocked: config.ExternalAccessBlocked,
		Telemetry:             config.Store,
		OnNetworkFailure: func(reason string) {
			notifyFailure(reason)
		},
	})
	if err != nil {
		policyClient.Close()
		closeListeners(listeners)
		return nil, err
	}
	reflector, err := openWindivertReflector(
		uint16(proxyPort),
		routes,
		processResolver,
		targetFilter,
		windowsNativeDestinationMatcher(ctx),
		notifyFailure,
	)
	if err != nil {
		setStatus(false, "error", err.Error())
		policyClient.Close()
		closeListeners(listeners)
		return nil, err
	}
	reflector.quicDowngrade = config.QUICDowngradeEnabled
	serveContext, cancelServe := context.WithCancel(ctx)
	bridgeDone := make(chan struct{})
	go func() {
		defer close(bridgeDone)
		if serveErr := bridge.ServeAll(serveContext, listeners); serveErr != nil && serveContext.Err() == nil {
			log.Printf("WinDivert transparent bridge stopped: %v", serveErr)
			reflector.SetEnabled(false)
			_ = reflector.Close()
			notifyFailure(serveErr.Error())
		}
	}()
	engineDone := make(chan error, 1)
	go func() {
		engineDone <- reflector.Serve(serveContext)
	}()
	setStatus(false, "waiting", "WinDivert is waiting for gateway policy readiness")
	syncDone := make(chan struct{})
	go func() {
		defer close(syncDone)
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		active := false
		var safetyHoldUntil time.Time
		proxyRestoredForMissingWatchdog := false
		for {
			select {
			case reason := <-networkSafetyFailure:
				safetyHoldUntil = time.Now().Add(networkSafetyCooldown)
				if active {
					reflector.SetEnabled(false)
					active = false
				}
				log.Printf("network capture failure triggered WinDivert direct-routing downgrade: %s", reason)
				setStatus(false, "degraded", "WinDivert capture failed; routing directly")
			case serveErr := <-engineDone:
				reflector.SetEnabled(false)
				_ = reflector.Close()
				if serveErr != nil && serveContext.Err() == nil {
					log.Printf("WinDivert packet engine stopped: %v", serveErr)
					setStatus(false, "error", "WinDivert packet engine stopped; network returned to direct routing")
				}
				return
			case <-serveContext.Done():
				return
			case <-ticker.C:
			}
			if time.Now().Before(safetyHoldUntil) {
				if active {
					reflector.SetEnabled(false)
					active = false
				}
				setStatus(false, "degraded", "Repeated network failures; direct-routing safety cooldown is active")
				continue
			}
			if !windowsNetworkSafetyHealthy(
				config.NetworkSafetyHeartbeatFile,
				networkSafetyHeartbeatMaxAge,
			) {
				if active {
					reflector.SetEnabled(false)
					active = false
				}
				if !proxyRestoredForMissingWatchdog {
					restoreSystemProxyWithoutWatchdog(
						serveContext,
						config.NetworkSafetyHeartbeatFile,
						config.SystemProxyGuardPath,
					)
					proxyRestoredForMissingWatchdog = true
				}
				setStatus(
					false,
					"degraded",
					"Independent network safety watchdog heartbeat is unavailable; routing directly",
				)
				continue
			}
			if proxyRestoredForMissingWatchdog {
				if !reconcileSystemProxyAfterWatchdog(
					serveContext,
					config.NetworkSafetyHeartbeatFile,
					config.SystemProxyGuardPath,
				) {
					setStatus(
						false,
						"degraded",
						"Network safety watchdog recovered, but system proxy reconciliation failed; routing directly",
					)
					continue
				}
				proxyRestoredForMissingWatchdog = false
			}
			if config.ActivationReady != nil && !config.ActivationReady() {
				if active {
					reflector.SetEnabled(false)
					active = false
				}
				setStatus(
					false,
					"waiting",
					"Local proxy and matching components are not ready; routing directly",
				)
				continue
			}
			statusContext, cancelStatus := context.WithTimeout(serveContext, 1500*time.Millisecond)
			status, statusErr := policyClient.Status(statusContext)
			cancelStatus()
			relayReady := !config.OriginRelayRequired ||
				(config.OriginRelayReady != nil && config.OriginRelayReady())
			if statusErr == nil && !windivertInterceptEligible(
				status, config.OriginRelayRequired, config.OriginRelayReady,
			) {
				if active {
					reflector.SetEnabled(false)
					active = false
				}
				state := "degraded"
				message := "Guard or Gateway data plane is not ready; routing directly"
				if statusErr == nil && !status.TrafficEnabled {
					state = "paused"
					message = "Traffic auditing is paused; WinDivert interception is disabled"
				} else if statusErr == nil && !relayReady {
					message = "Terminal origin relay is not registered; WinDivert interception is disabled"
				}
				setStatus(false, state, message)
				continue
			}
			if !active {
				reflector.SetEnabled(true)
				active = true
			}
			setStatus(true, "ready", "Network-wide WinDivert TCP interception is active")
		}
	}()
	stop := func() {
		setStatus(false, "stopped", "Network-wide WinDivert TCP interception stopped")
		reflector.SetEnabled(false)
		cancelServe()
		_ = reflector.Close()
		closeListeners(listeners)
		<-bridgeDone
		<-syncDone
		policyClient.Close()
	}
	return stop, nil
}

func listenWindivertBridge(port uint16, enableIPv6 bool) ([]net.Listener, error) {
	ipv4, err := net.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		return nil, err
	}
	listeners := []net.Listener{ipv4}
	if enableIPv6 {
		ipv6, ipv6Err := net.Listen("tcp6", fmt.Sprintf("[::]:%d", port))
		if ipv6Err != nil {
			log.Printf("WinDivert IPv6 bridge listener unavailable: %v", ipv6Err)
		} else {
			listeners = append(listeners, ipv6)
		}
	}
	return listeners, nil
}

func closeListeners(listeners []net.Listener) {
	for _, listener := range listeners {
		if listener != nil {
			_ = listener.Close()
		}
	}
}

func packetTCPFlags(packet []byte, decoded windivert.Packet) byte {
	if len(packet) < decoded.TCPOffset+14 {
		return 0
	}
	return packet[decoded.TCPOffset+13]
}

func packetDestinationPort(packet []byte, decoded windivert.Packet) uint16 {
	if len(packet) < decoded.TCPOffset+4 {
		return 0
	}
	return binary.BigEndian.Uint16(packet[decoded.TCPOffset+2 : decoded.TCPOffset+4])
}
