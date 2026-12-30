//go:build linux

package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"agentic-agent/internal/linuxnet"
	"agentic-agent/internal/telemetry"
	"agentic-agent/internal/transparent"
)

const linuxNetworkSafetyCooldown = 30 * time.Second

type platformNetworkInterceptConfig struct {
	GuardSocket                 string
	ListenAddress               string
	LocalProxyListenAddress     string
	InternalLoopbackEndpoints   []string
	Mode                        string
	Store                       *telemetry.Store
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
	QUICDowngradeEnabled        func() bool
}

type linuxNativeBackend interface {
	transparent.DestinationResolver
	SetEnabled(bool) error
	SetQUICDowngrade(bool) error
	Close() error
}

type linuxNativeBackendOptions struct {
	Mode                string
	InterceptPort       uint16
	DowngradeQUIC       bool
	EnableIPv6          bool
	PassThroughPorts    []int
	ManagementNetworks  []string
	LocalContainerSources []string
	LocalProxyEndpoints []string
}

type localNetworkInterface struct {
	name  string
	addrs []net.Addr
}

func defaultNetworkInterceptMode() string {
	return "auto"
}

func startPlatformNetworkIntercept(
	ctx context.Context,
	config platformNetworkInterceptConfig,
) (func(), error) {
	mode := strings.ToLower(strings.TrimSpace(config.Mode))
	if mode == "" {
		mode = "auto"
	}
	address := strings.TrimSpace(config.ListenAddress)
	if address == "" {
		address = "127.0.0.1:18082"
	}
	_, portValue, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("parse native Linux intercept address: %w", err)
	}
	port, err := strconv.Atoi(portValue)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid native Linux intercept port %q", portValue)
	}
	downgradeQUIC := false
	if config.QUICDowngradeEnabled != nil {
		downgradeQUIC = config.QUICDowngradeEnabled()
	}
	listeners, ipv6Available, err := listenNativeInterceptors(port)
	if err != nil {
		return nil, err
	}
	closeListeners := func() {
		for _, listener := range listeners {
			_ = listener.Close()
		}
	}

	localProxyEndpoints, err := linuxLocalProxyEndpoints(config)
	if err != nil {
		closeListeners()
		return nil, err
	}
	managementNetworks := linuxManagementNetworks(ctx, config.ManagementEndpoints)
	localContainerSources := linuxLocalContainerSourceAddresses()
	backend, selectedMode, err := newLinuxNativeBackend(linuxNativeBackendOptions{
		Mode:                mode,
		InterceptPort:       uint16(port),
		DowngradeQUIC:       downgradeQUIC,
		EnableIPv6:          ipv6Available,
		PassThroughPorts:    config.PassThroughPorts,
		ManagementNetworks:  managementNetworks,
		LocalContainerSources: localContainerSources,
		LocalProxyEndpoints: localProxyEndpoints,
	})
	if err != nil {
		closeListeners()
		return nil, err
	}
	policyClient, err := transparent.NewGuardProcessPolicyClient(config.GuardSocket)
	if err != nil {
		backend.Close()
		closeListeners()
		return nil, err
	}
	setStatus := func(ready bool, state, message string) {
		if config.Status == nil {
			return
		}
		config.Status(telemetry.NetworkInterceptSnapshot{
			Configured: true, Enabled: true, Ready: ready, Mode: selectedMode,
			State: state, Message: message, Listen: address,
			DestinationHosts: "any", DestinationPorts: "1:65535",
			PassThroughPorts:    append([]int(nil), config.PassThroughPorts...),
			LocalProxyEndpoints: append([]string(nil), localProxyEndpoints...),
			IPv6:                ipv6Available,
		})
	}
	if err := backend.SetEnabled(false); err != nil {
		backend.Close()
		policyClient.Close()
		closeListeners()
		return nil, fmt.Errorf("disable native backend before readiness: %w", err)
	}
	processResolver := newProcessResolver()
	if _, ok := backend.(interface {
		LookupTransparentConnection(
			context.Context,
			string,
			string,
			string,
		) (telemetry.ProcessInfo, error)
	}); ok {
		processResolver = telemetry.NewProcessResolverChain(backend, processResolver)
	}
	onNetworkFailure := func(reason string) {
		select {
		case config.NetworkFailureSignals <- reason:
		default:
		}
	}
	bridge, err := transparent.NewBridge(transparent.BridgeConfig{
		GuardSocket:          config.GuardSocket,
		LocalProxyEndpoints:  append([]string(nil), localProxyEndpoints...),
		IsLocalProxyProcess:  linuxLocalProxyProcessMatcher(ctx, localProxyEndpoints),
		Resolver:             backend,
		ProcessResolver:      processResolver,
		PolicyResolver:       policyClient,
		PolicyTimeout:        3 * time.Second,
		RevalidateInterval:   10 * time.Second,
		ProcessLookupTimeout: 2 * time.Second,
		BypassOnPolicyError:  true,
		PeekTimeout:          150 * time.Millisecond,
		FlowTimeout:          10 * time.Second,
		CertificateBypass:    config.CertificateBypass,
		NonAIBypass: func(process telemetry.ProcessInfo, host string, port int) bool {
			return config.Store != nil &&
				config.Store.NonAIBypassAllowed(process, host, port)
		},
		ExternalAccessBlocked: config.ExternalAccessBlocked,
		Telemetry:             config.Store,
		OnNetworkFailure:      onNetworkFailure,
	})
	if err != nil {
		backend.Close()
		policyClient.Close()
		closeListeners()
		return nil, err
	}
	serveContext, cancelServe := context.WithCancel(ctx)
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		if serveErr := bridge.ServeAll(serveContext, listeners); serveErr != nil && serveContext.Err() == nil {
			log.Printf("native Linux transparent bridge stopped: %v", serveErr)
			_ = backend.SetEnabled(false)
			setStatus(false, "degraded", "Native Linux interception stopped; routing directly")
		}
	}()
	setStatus(false, "starting", "Waiting for Guard and Gateway readiness")

	syncDone := make(chan struct{})
	go func() {
		defer close(syncDone)
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		var safetyHoldUntil time.Time
		active := false
		for {
			select {
			case <-serveContext.Done():
				return
			case reason := <-config.NetworkFailureSignals:
				safetyHoldUntil = time.Now().Add(linuxNetworkSafetyCooldown)
				if err := backend.SetEnabled(false); err == nil {
					active = false
				}
				log.Printf("native Linux capture failure triggered direct-routing downgrade: %s", reason)
				setStatus(false, "degraded", "Native Linux capture failed; routing directly")
				continue
			case <-ticker.C:
			}
			if updater, ok := backend.(interface {
				SetLocalContainerSources([]string) error
			}); ok {
				if err := updater.SetLocalContainerSources(
					linuxLocalContainerSourceAddresses(),
				); err != nil {
					_ = backend.SetEnabled(false)
					active = false
					setStatus(
						false,
						"degraded",
						"Local container routing update failed; routing directly",
					)
					continue
				}
			}
			if config.QUICDowngradeEnabled != nil {
				if err := backend.SetQUICDowngrade(config.QUICDowngradeEnabled()); err != nil {
					_ = backend.SetEnabled(false)
					active = false
					setStatus(false, "degraded", "QUIC downgrade update failed; routing directly")
					continue
				}
			}
			if time.Now().Before(safetyHoldUntil) {
				if active {
					_ = backend.SetEnabled(false)
					active = false
				}
				setStatus(false, "degraded", "Repeated native capture failures; direct-routing safety cooldown is active")
				continue
			}
			if config.ActivationReady != nil && !config.ActivationReady() {
				if active {
					_ = backend.SetEnabled(false)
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
			if statusErr == nil && !relayInterceptEligible(
				status,
				config.OriginRelayRequired,
				config.OriginRelayReady,
			) {
				if active {
					_ = backend.SetEnabled(false)
					active = false
				}
				state := "degraded"
				message := "Gateway policy or data plane is not ready; routing directly"
				if statusErr == nil && !status.TrafficEnabled {
					state = "paused"
					message = "Traffic auditing is paused; native interception is disabled"
				} else if statusErr == nil && !relayReady {
					message = "Terminal origin relay is not registered; native interception is disabled"
				}
				setStatus(false, state, message)
				continue
			}
			if err := backend.SetEnabled(true); err != nil {
				_ = backend.SetEnabled(false)
				active = false
				setStatus(false, "degraded", err.Error())
				continue
			}
			active = true
			setStatus(true, "ready", "Network-wide Linux TCP interception is active using "+selectedMode)
		}
	}()
	stop := func() {
		started := time.Now()
		setStatus(false, "stopped", "Native Linux TCP interception stopped")
		cancelServe()
		closeListeners()
		_ = backend.SetEnabled(false)
		stopped := make(chan struct{})
		go func() {
			<-serveDone
			<-syncDone
			close(stopped)
		}()
		select {
		case <-stopped:
		case <-time.After(4 * time.Second):
			log.Printf(
				"native Linux network intercept stop exceeded 4s after %s; process exit will release remaining kernel resources",
				time.Since(started).Round(time.Millisecond),
			)
			return
		}
		_ = backend.Close()
		policyClient.Close()
		log.Printf(
			"native Linux network intercept stopped in %s",
			time.Since(started).Round(time.Millisecond),
		)
	}
	return stop, nil
}

func newLinuxNativeBackend(
	options linuxNativeBackendOptions,
) (linuxNativeBackend, string, error) {
	tryNftables := func() (linuxNativeBackend, error) {
		return linuxnet.NewNftBackendWithConfig(linuxnet.NftBackendConfig{
			InterceptPort:       options.InterceptPort,
			DowngradeQUIC:       options.DowngradeQUIC,
			EnableIPv6:          options.EnableIPv6,
			PassThroughPorts:    append([]int(nil), options.PassThroughPorts...),
			ManagementNetworks:  append([]string(nil), options.ManagementNetworks...),
			LocalContainerSources: append([]string(nil), options.LocalContainerSources...),
			LocalProxyEndpoints: append([]string(nil), options.LocalProxyEndpoints...),
			GuardCgroupPath:     currentLinuxProcessCgroup(),
		})
	}
	switch strings.ToLower(strings.TrimSpace(options.Mode)) {
	case "auto", "nftables":
		backend, err := tryNftables()
		return backend, "nftables", err
	default:
		return nil, "", fmt.Errorf("unsupported native Linux interception mode %q; use nftables or auto", options.Mode)
	}
}

func currentLinuxProcessCgroup() string {
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if value, ok := strings.CutPrefix(line, "0::"); ok {
			return filepath.Clean(value)
		}
	}
	return ""
}

func linuxLocalContainerSourceAddresses() []string {
	interfaces, err := net.Interfaces()
	if err != nil {
		log.Printf("enumerate local container interfaces: %v", err)
		return nil
	}
	observed := make([]localNetworkInterface, 0, len(interfaces))
	for _, networkInterface := range interfaces {
		if !dockerBridgeInterface(networkInterface.Name) {
			continue
		}
		addrs, err := networkInterface.Addrs()
		if err != nil {
			log.Printf(
				"read local container interface %q addresses: %v",
				networkInterface.Name,
				err,
			)
			continue
		}
		observed = append(observed, localNetworkInterface{
			name: networkInterface.Name, addrs: addrs,
		})
	}
	return containerSourceAddresses(observed)
}

func containerSourceAddresses(interfaces []localNetworkInterface) []string {
	seen := make(map[string]struct{})
	result := make([]string, 0, len(interfaces))
	for _, networkInterface := range interfaces {
		if !dockerBridgeInterface(networkInterface.name) {
			continue
		}
		for _, value := range networkInterface.addrs {
			network, ok := value.(*net.IPNet)
			if !ok {
				continue
			}
			var address netip.Addr
			var valid bool
			if ipv4 := network.IP.To4(); ipv4 != nil {
				address, valid = netip.AddrFromSlice(ipv4)
			} else if ipv6 := network.IP.To16(); ipv6 != nil {
				address, valid = netip.AddrFromSlice(ipv6)
			}
			if !valid || address.IsLoopback() || address.IsLinkLocalUnicast() ||
				address.IsLinkLocalMulticast() || address.IsMulticast() ||
				address.IsUnspecified() {
				continue
			}
			prefix := netip.PrefixFrom(address, address.BitLen()).String()
			if _, exists := seen[prefix]; exists {
				continue
			}
			seen[prefix] = struct{}{}
			result = append(result, prefix)
		}
	}
	sort.Strings(result)
	return result
}

func dockerBridgeInterface(name string) bool {
	if name == "docker0" {
		return true
	}
	const dockerBridgePrefix = "br-"
	const dockerBridgeIDLength = 12
	if !strings.HasPrefix(name, dockerBridgePrefix) ||
		len(name) != len(dockerBridgePrefix)+dockerBridgeIDLength {
		return false
	}
	for _, character := range name[len(dockerBridgePrefix):] {
		if (character < '0' || character > '9') &&
			(character < 'a' || character > 'f') {
			return false
		}
	}
	return true
}

func linuxManagementNetworks(ctx context.Context, endpoints []string) []string {
	seen := make(map[string]struct{})
	lookedUpHosts := make(map[string]struct{})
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
		if _, alreadyLookedUp := lookedUpHosts[host]; alreadyLookedUp {
			continue
		}
		lookedUpHosts[host] = struct{}{}
		lookupContext, cancel := context.WithTimeout(ctx, 2*time.Second)
		addresses, err := net.DefaultResolver.LookupIP(lookupContext, "ip", host)
		cancel()
		if err != nil {
			log.Printf("native Linux management endpoint %q did not resolve: %v", host, err)
			continue
		}
		for _, address := range addresses {
			add(address)
		}
	}
	return result
}

func linuxLocalProxyEndpoints(config platformNetworkInterceptConfig) ([]string, error) {
	type candidate struct {
		value    string
		required bool
	}
	candidates := make([]candidate, 0, len(config.ExplicitLocalProxyEndpoints)+5)
	for _, value := range config.ExplicitLocalProxyEndpoints {
		candidates = append(candidates, candidate{value: value, required: true})
	}
	if !config.DisableLocalProxyDiscovery {
		for _, name := range []string{
			"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
			"http_proxy", "https_proxy", "all_proxy",
		} {
			if value, ok := os.LookupEnv(name); ok && strings.TrimSpace(value) != "" {
				candidates = append(candidates, candidate{value: value})
			}
		}
	}
	if value := strings.TrimSpace(config.OriginRelayEgressProxy); value != "" &&
		!strings.EqualFold(value, "auto") && !strings.EqualFold(value, "direct") {
		candidates = append(candidates, candidate{value: value})
	}
	var guardEndpoint string
	if parsed, err := linuxnet.ParseLocalProxyEndpoint(config.LocalProxyListenAddress); err == nil {
		guardEndpoint = parsed.String()
	}
	seen := make(map[string]struct{}, len(candidates))
	result := make([]string, 0, len(candidates))
	for _, item := range candidates {
		endpoint, err := linuxnet.ParseLocalProxyEndpoint(item.value)
		if err != nil {
			if item.required {
				return nil, fmt.Errorf("configure Linux local proxy %q: %w", item.value, err)
			}
			continue
		}
		normalized := endpoint.String()
		if normalized == guardEndpoint {
			continue
		}
		if _, exists := seen[normalized]; exists {
			continue
		}
		seen[normalized] = struct{}{}
		result = append(result, normalized)
	}
	sort.Strings(result)
	return result, nil
}

func linuxLocalProxyProcessMatcher(
	ctx context.Context,
	endpoints []string,
) func(telemetry.ProcessInfo) bool {
	var mu sync.RWMutex
	pids := detectLinuxLocalProxyProcessIDs(ctx, endpoints)
	refreshedAt := time.Now()
	return func(process telemetry.ProcessInfo) bool {
		if process.PID <= 0 {
			return false
		}
		mu.Lock()
		defer mu.Unlock()
		if time.Since(refreshedAt) >= 5*time.Second {
			pids = detectLinuxLocalProxyProcessIDs(ctx, endpoints)
			refreshedAt = time.Now()
		}
		_, matched := pids[process.PID]
		return matched
	}
}

func detectLinuxLocalProxyProcessIDs(ctx context.Context, endpoints []string) map[int]struct{} {
	if len(endpoints) == 0 {
		return make(map[int]struct{})
	}
	lookupContext, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
	defer cancel()
	result, err := telemetry.LinuxListeningSocketProcessIDs(lookupContext, endpoints)
	if err != nil {
		log.Printf("native Linux local proxy process discovery failed: %v", err)
		return make(map[int]struct{})
	}
	return result
}

func listenNativeInterceptors(port int) ([]net.Listener, bool, error) {
	ipv4, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return nil, false, fmt.Errorf("listen on IPv4 native intercept: %w", err)
	}
	listeners := []net.Listener{ipv4}
	ipv6, err := net.Listen("tcp6", net.JoinHostPort("::1", strconv.Itoa(port)))
	if err == nil {
		listeners = append(listeners, ipv6)
	} else {
		log.Printf("native IPv6 intercept listener is unavailable: %v", err)
	}
	return listeners, ipv6 != nil, nil
}
