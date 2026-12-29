//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"agentic-agent/internal/linuxnet"
	"agentic-agent/internal/telemetry"
	"agentic-agent/internal/transparent"
)

const linuxNetworkSafetyCooldown = 30 * time.Second

const linuxNativeProcessesCgroup = "processes"

type platformNetworkInterceptConfig struct {
	GuardSocket                 string
	ListenAddress               string
	LocalProxyListenAddress     string
	InternalLoopbackEndpoints   []string
	Mode                        string
	CgroupPath                  string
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
	Close() error
}

type linuxNativeBackendOptions struct {
	Mode                 string
	CgroupPath           string
	InterceptPort        uint16
	DowngradeQUIC        bool
	DynamicQUICDowngrade bool
	EnableIPv6           bool
	PassThroughPorts     []int
	ManagementNetworks   []string
	LocalProxyEndpoints  []string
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
	dynamicQUICDowngrade := config.QUICDowngradeEnabled != nil
	if dynamicQUICDowngrade {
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
	backend, selectedMode, fallbackReason, err := newLinuxNativeBackend(linuxNativeBackendOptions{
		Mode:                 mode,
		CgroupPath:           config.CgroupPath,
		InterceptPort:        uint16(port),
		DowngradeQUIC:        downgradeQUIC,
		DynamicQUICDowngrade: dynamicQUICDowngrade,
		EnableIPv6:           ipv6Available,
		PassThroughPorts:     config.PassThroughPorts,
		ManagementNetworks:   managementNetworks,
		LocalProxyEndpoints:  localProxyEndpoints,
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
	if fallbackReason != "" {
		log.Printf("native Linux interception fell back to %s: %s", selectedMode, fallbackReason)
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
			if config.QUICDowngradeEnabled != nil {
				if updater, ok := backend.(interface{ SetQUICDowngrade(bool) error }); ok {
					if err := updater.SetQUICDowngrade(config.QUICDowngradeEnabled()); err != nil {
						_ = backend.SetEnabled(false)
						active = false
						setStatus(false, "degraded", "QUIC downgrade update failed; routing directly")
						continue
					}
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
			if selectedMode == "ebpf" && !linuxSystemWideInterceptCgroup(config.CgroupPath) {
				if _, moveErr := moveNativeProcessesToCgroup(config.CgroupPath, config.Store); moveErr != nil {
					log.Printf("native eBPF cgroup reconciliation failed: %v", moveErr)
					_ = backend.SetEnabled(false)
					active = false
					setStatus(false, "degraded", "eBPF cgroup reconciliation failed; routing directly")
					continue
				}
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
) (linuxNativeBackend, string, string, error) {
	tryEBPF := func() (linuxNativeBackend, error) {
		if err := linuxnet.Supported(); err != nil {
			return nil, err
		}
		return linuxnet.NewBackend(linuxnet.BackendConfig{
			CgroupPath:          options.CgroupPath,
			InterceptPort:       options.InterceptPort,
			StartDisabled:       true,
			ManagementNetworks:  append([]string(nil), options.ManagementNetworks...),
			LocalProxyEndpoints: append([]string(nil), options.LocalProxyEndpoints...),
		})
	}
	tryNftables := func() (linuxNativeBackend, error) {
		return linuxnet.NewNftBackendWithConfig(linuxnet.NftBackendConfig{
			InterceptPort:       options.InterceptPort,
			DowngradeQUIC:       options.DowngradeQUIC,
			EnableIPv6:          options.EnableIPv6,
			PassThroughPorts:    append([]int(nil), options.PassThroughPorts...),
			ManagementNetworks:  append([]string(nil), options.ManagementNetworks...),
			LocalProxyEndpoints: append([]string(nil), options.LocalProxyEndpoints...),
			GuardCgroupPath:     currentLinuxProcessCgroup(),
		})
	}
	switch strings.ToLower(strings.TrimSpace(options.Mode)) {
	case "ebpf":
		if options.DynamicQUICDowngrade {
			return nil, "", "", errors.New("eBPF backend cannot emit UDP/443 ICMP port-unreachable; use nftables or auto")
		}
		backend, err := tryEBPF()
		return backend, "ebpf", "", err
	case "nftables":
		backend, err := tryNftables()
		return backend, "nftables", "", err
	case "auto":
		var backend linuxNativeBackend
		var ebpfErr error
		if !options.DynamicQUICDowngrade {
			backend, ebpfErr = tryEBPF()
		} else {
			ebpfErr = errors.New("eBPF backend cannot dynamically apply UDP/443 ICMP port-unreachable")
		}
		if ebpfErr == nil {
			return backend, "ebpf", "", nil
		}
		backend, nftErr := tryNftables()
		if nftErr != nil {
			return nil, "", "", fmt.Errorf("native interception unavailable: eBPF: %v; nftables: %w", ebpfErr, nftErr)
		}
		return backend, "nftables", ebpfErr.Error(), nil
	default:
		return nil, "", "", fmt.Errorf("unsupported native Linux interception mode %q", options.Mode)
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

func linuxSystemWideInterceptCgroup(path string) bool {
	return filepath.Clean(strings.TrimSpace(path)) == "/sys/fs/cgroup"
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

// moveNativeProcessesToCgroup moves only interactive users and explicitly
// selected root processes; Guard and its descendants are always excluded.
func moveNativeProcessesToCgroup(cgroupPath string, store *telemetry.Store) (int, error) {
	if store == nil {
		return 0, errors.New("process inventory store is unavailable")
	}
	if err := os.MkdirAll(cgroupPath, 0o755); err != nil {
		return 0, fmt.Errorf("create native cgroup: %w", err)
	}
	// The interception root cannot accept member processes after runtime
	// capture enables controllers for its ADR child (the cgroup v2 no-internal-
	// processes rule). Keep the eBPF links on the root so they apply to all
	// descendants, and place intercepted processes in a leaf below it.
	processCgroup := nativeProcessCgroupPath(cgroupPath)
	if err := os.MkdirAll(processCgroup, 0o755); err != nil {
		return 0, fmt.Errorf("create native process cgroup: %w", err)
	}
	target := filepath.Join(processCgroup, "cgroup.procs")
	scope := strings.TrimPrefix(filepath.Clean(cgroupPath), "/sys/fs/cgroup")
	moved := 0
	var failures []string
	for _, process := range store.CurrentProcesses() {
		if process.PID <= 0 || process.PID == os.Getpid() ||
			(process.UID < 1000 && !store.ProcessProxyEnabled(process)) ||
			telemetry.IsAgenticGuardHostProcess(process) ||
			nativeProcessInCgroup(process.PID, scope) {
			continue
		}
		file, err := os.OpenFile(target, os.O_WRONLY|os.O_APPEND, 0)
		if err == nil {
			_, err = file.WriteString(strconv.Itoa(process.PID))
		}
		if file != nil {
			closeErr := file.Close()
			if err == nil {
				err = closeErr
			}
		}
		if err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
				continue
			}
			// A process can temporarily have threads that the kernel cannot
			// migrate together. Retry it on the next reconciliation instead of
			// disabling interception for the entire host.
			if errors.Is(err, syscall.EBUSY) {
				continue
			}
			failures = append(failures, fmt.Sprintf("pid %d: %v", process.PID, err))
			continue
		}
		moved++
	}
	if len(failures) > 0 {
		return moved, errors.New(strings.Join(failures, "; "))
	}
	return moved, nil
}

func nativeProcessCgroupPath(cgroupPath string) string {
	return filepath.Join(filepath.Clean(cgroupPath), linuxNativeProcessesCgroup)
}

func nativeProcessInCgroup(pid int, scope string) bool {
	data, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "cgroup"))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		value, ok := strings.CutPrefix(line, "0::")
		if !ok {
			continue
		}
		return value == scope || strings.HasPrefix(value, strings.TrimSuffix(scope, "/")+"/")
	}
	return false
}
