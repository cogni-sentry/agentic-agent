//go:build darwin

package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"os/exec"
	"strings"
	"sync"
	"time"

	"agentic-agent/internal/pfuid"
	"agentic-agent/internal/protocol"
	"agentic-agent/internal/telemetry"
	"agentic-agent/internal/transparent"
)

const (
	networkSafetyCooldown  = 30 * time.Second
	pfRuleReconcilePeriod  = 30 * time.Second
	pfRuleOperationTimeout = 5 * time.Second
)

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

func defaultNetworkInterceptMode() string {
	return "pf"
}

func darwinVPNNATAddress(guardEgressSources []string) string {
	primary := darwinPrimaryIPv4Source()
	for _, source := range guardEgressSources {
		if source == primary {
			return source
		}
	}
	for _, source := range guardEgressSources {
		address := net.ParseIP(source)
		if address != nil && address.To4() != nil && !address.IsLinkLocalUnicast() {
			return source
		}
	}
	return ""
}

func networkInterceptEligible(status transparent.BridgeStatus) bool {
	// Terminal-local classification and direct forwarding remain functional
	// when the management platform is unavailable. Capture is only paused by an
	// explicit local traffic pause; internal data-plane failures trigger the
	// independent network-safety circuit instead.
	return status.TrafficEnabled
}

func shouldUpdatePFAnchor(
	appliedRules string,
	lastApplied time.Time,
	nextRules string,
	now time.Time,
) bool {
	if appliedRules == "" || lastApplied.IsZero() || appliedRules != nextRules {
		return true
	}
	return now.Sub(lastApplied) >= pfRuleReconcilePeriod
}

func pfRulesWereExternallyCleared(rulesActive bool, verifyErr error) bool {
	return verifyErr == nil && !rulesActive
}

func startPlatformNetworkIntercept(
	ctx context.Context,
	config platformNetworkInterceptConfig,
) (func(), error) {
	localProxyEndpoints := []string{}
	if !config.DisableLocalProxyDiscovery {
		localProxyEndpoints = detectDarwinLocalProxyEndpoints(
			ctx,
			config.OriginRelayEgressProxy,
			config.ListenAddress,
		)
	}
	for _, value := range config.ExplicitLocalProxyEndpoints {
		var explicitErr error
		localProxyEndpoints, explicitErr = appendDarwinExplicitLocalProxyEndpoint(
			ctx,
			localProxyEndpoints,
			value,
			config.ListenAddress,
		)
		if explicitErr != nil {
			return nil, explicitErr
		}
	}
	localProxyEndpoints = canonicalDarwinLocalProxyEndpoints(localProxyEndpoints)
	localProxyRegistry := newDarwinLocalProxyEndpointRegistry(localProxyEndpoints)
	pinnedExplicitLocalProxies := make([]string, 0, len(config.ExplicitLocalProxyEndpoints))
	for _, value := range config.ExplicitLocalProxyEndpoints {
		if endpoint := localHTTPProxyEndpoint(value, config.ListenAddress); endpoint != "" {
			pinnedExplicitLocalProxies = append(pinnedExplicitLocalProxies, endpoint)
		}
	}
	var guardEgressSourcesMu sync.RWMutex
	guardEgressSources := darwinIPv4SourceAddresses()
	managementAddresses := darwinManagementAddresses(ctx, config.ManagementEndpoints)
	vpnInterfaces := darwinVPNInterfaceNames(ctx)
	vpnNATAddress := darwinVPNNATAddress(guardEgressSources)
	vpnControlEndpoints := discoverDarwinVPNControlEndpoints(ctx)
	if err := validateDarwinProxyRedirectSources(localProxyEndpoints, guardEgressSources); err != nil {
		log.Printf("local proxy paths will start disabled until Guard has a non-loopback IPv4 source: %v", err)
	}
	currentGuardEgressSources := func() []string {
		guardEgressSourcesMu.RLock()
		defer guardEgressSourcesMu.RUnlock()
		return append([]string(nil), guardEgressSources...)
	}
	updateGuardEgressSources := func(sources []string) (previous, current []string) {
		guardEgressSourcesMu.Lock()
		defer guardEgressSourcesMu.Unlock()
		previous = append([]string(nil), guardEgressSources...)
		guardEgressSources = append(guardEgressSources[:0], sources...)
		current = append([]string(nil), guardEgressSources...)
		return previous, current
	}
	setStatus := func(ready bool, state, message string) {
		if config.Status == nil {
			return
		}
		guardEgressSources := currentGuardEgressSources()
		config.Status(telemetry.NetworkInterceptSnapshot{
			Configured: true, Enabled: true, Ready: ready, Mode: "pf",
			State: state, Message: message, Listen: config.ListenAddress,
			DestinationHosts: config.DestHosts, DestinationPorts: config.DestPorts,
			PassThroughPorts:    append([]int(nil), config.PassThroughPorts...),
			LocalProxyEndpoints: localProxyRegistry.Snapshot(),
			GuardEgressSources:  append([]string(nil), guardEgressSources...),
			IPv6:                config.EnableIPv6,
		})
	}
	setStatus(false, "starting", "Loading network-wide PF interception")
	address := strings.TrimSpace(config.ListenAddress)
	if address == "" {
		address = pfuid.DefaultRedirectListen
	}
	_, portValue, err := net.SplitHostPort(address)
	if err != nil {
		setStatus(false, "error", err.Error())
		return nil, fmt.Errorf("parse PF intercept listen address: %w", err)
	}
	redirectPort := 0
	if _, err := fmt.Sscanf(portValue, "%d", &redirectPort); err != nil ||
		redirectPort <= 0 || redirectPort > 65535 {
		return nil, fmt.Errorf("invalid PF intercept port %q", portValue)
	}
	redirectHost, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("parse PF intercept host: %w", err)
	}
	if strings.EqualFold(redirectHost, "localhost") {
		redirectHost = "127.0.0.1"
	}
	loopbackAliasCleanup, err := ensureDarwinLoopbackAlias(ctx, redirectHost)
	if err != nil {
		return nil, err
	}
	keepLoopbackAlias := false
	defer func() {
		if !keepLoopbackAlias {
			loopbackAliasCleanup()
		}
	}()
	listeners, err := transparent.ListenLoopbackFamilies(address, config.EnableIPv6)
	if err != nil {
		setStatus(false, "error", err.Error())
		return nil, fmt.Errorf("listen for PF transparent bridge: %w", err)
	}
	closeListeners := func() {
		for _, listener := range listeners {
			_ = listener.Close()
		}
	}
	policyClient, err := transparent.NewGuardProcessPolicyClient(config.GuardSocket)
	if err != nil {
		closeListeners()
		return nil, err
	}
	manager, err := pfuid.NewManager(pfuid.ManagerConfig{
		EnableIPv6:   config.EnableIPv6,
		RedirectIPv4: redirectHost,
		Anchor:       config.PFAnchor,
	})
	if err != nil {
		setStatus(false, "error", err.Error())
		policyClient.Close()
		closeListeners()
		return nil, err
	}
	networkSafetyFailure := config.NetworkFailureSignals
	if networkSafetyFailure == nil {
		networkSafetyFailure = make(chan string, 1)
	}
	notifyNetworkFailure := func(reason string) {
		select {
		case networkSafetyFailure <- reason:
		default:
		}
	}
	stateResolver := &pfuid.CachedPFStateResolver{TTL: 100 * time.Millisecond}
	bridge, err := transparent.NewBridge(transparent.BridgeConfig{
		GuardSocket:            config.GuardSocket,
		IsLocalProxyEndpoint:   localProxyRegistry.Matches,
		IsLocalProxyProcess:    darwinLocalProxyProcessMatcher(ctx, localProxyRegistry.Snapshot),
		IsLocalProxyConnection: darwinLocalProxyConnectionMatcher(ctx, localProxyRegistry.Snapshot),
		Resolver:               stateResolver,
		PolicyResolver:         policyClient,
		DirectDialContext:      platformOriginRelayDialer,
		BypassOnPolicyError:    true,
		PeekTimeout:            150 * time.Millisecond,
		FlowTimeout:            10 * time.Second,
		DirectSourcePortMin:    protocol.GuardDirectSourcePortMin,
		DirectSourcePortMax:    protocol.GuardDirectSourcePortMax,
		CertificateBypass:      config.CertificateBypass,
		NonAIBypass: func(process telemetry.ProcessInfo, host string, port int) bool {
			return config.Store != nil &&
				config.Store.NonAIBypassAllowed(process, host, port)
		},
		ExternalAccessBlocked: config.ExternalAccessBlocked,
		Telemetry:             config.Store,
		OnNetworkFailure: func(reason string) {
			notifyNetworkFailure(reason)
		},
	})
	if err != nil {
		setStatus(false, "error", err.Error())
		policyClient.Close()
		closeListeners()
		return nil, err
	}
	renderRules := func(
		managementAddresses, guardEgressSources, localProxyEndpoints, vpnInterfaces, vpnControlEndpoints []string,
		vpnNATAddress string,
	) (string, error) {
		downgradeQUIC := false
		if config.QUICDowngradeEnabled != nil {
			downgradeQUIC = config.QUICDowngradeEnabled()
		}
		return pfuid.RenderRules(pfuid.RuleConfig{
			RedirectPort:         redirectPort,
			DowngradeQUIC:        downgradeQUIC,
			RedirectIPv4:         redirectHost,
			AllUsers:             true,
			EnableIPv6:           config.EnableIPv6,
			DestinationPorts:     config.DestPorts,
			DestinationHosts:     config.DestHosts,
			ManagementAddresses:  managementAddresses,
			PassThroughPorts:     config.PassThroughPorts,
			LocalProxyEndpoints:  localProxyEndpoints,
			GuardEgressSources:   guardEgressSources,
			ExemptEndpoints:      config.InternalLoopbackEndpoints,
			PassThroughEndpoints: vpnControlEndpoints,
			VPNInterfaces:        vpnInterfaces,
			VPNNATAddress:        vpnNATAddress,
		})
	}
	initialGuardSources := currentGuardEgressSources()
	initialLocalProxies := localProxyEndpoints
	if len(initialGuardSources) == 0 {
		initialLocalProxies = nil
	}
	_, err = renderRules(
		managementAddresses,
		initialGuardSources,
		initialLocalProxies,
		vpnInterfaces,
		vpnControlEndpoints,
		vpnNATAddress,
	)
	if err != nil {
		setStatus(false, "error", err.Error())
		policyClient.Close()
		closeListeners()
		return nil, err
	}
	if err := writePFAnchorFile(config.PFAnchorFile, config.PFAnchor); err != nil {
		policyClient.Close()
		closeListeners()
		return nil, err
	}
	anchorLeaseWritten := true
	serveContext, cancelServe := context.WithCancel(ctx)
	go monitorDarwinLocalProxyEndpoints(
		serveContext,
		localProxyRegistry,
		darwinLocalProxyRefreshInterval,
		func(refreshContext context.Context) ([]string, error) {
			next := []string{}
			if !config.DisableLocalProxyDiscovery {
				next = detectDarwinLocalProxyEndpoints(
					refreshContext,
					config.OriginRelayEgressProxy,
					config.ListenAddress,
				)
			}
			next = append(next, pinnedExplicitLocalProxies...)
			return canonicalDarwinLocalProxyEndpoints(next), nil
		},
	)
	clearPF := func() {
		clearContext, cancelClear := context.WithTimeout(context.Background(), pfRuleOperationTimeout)
		defer cancelClear()
		if err := manager.ClearRules(clearContext); err != nil {
			log.Printf("service exit could not clear PF rules: %v", err)
		}
	}
	go func() {
		<-serveContext.Done()
		clearPF()
	}()
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		if serveErr := bridge.ServeAll(serveContext, listeners); serveErr != nil && serveContext.Err() == nil {
			log.Printf("pf transparent bridge stopped: %v", serveErr)
			_ = manager.Close(context.Background())
			setStatus(false, "error", "PF transparent bridge stopped; network returned to direct routing")
		}
	}()
	log.Printf(
		"pf transparent bridge ready; waiting for gateway policy readiness listen=%s destination_hosts=%q destination_ports=%q local_proxies=%v guard_egress_sources=%v ipv6=%t",
		address,
		config.DestHosts,
		config.DestPorts,
		localProxyEndpoints,
		guardEgressSources,
		config.EnableIPv6,
	)
	setStatus(false, "waiting", "Transparent bridge is waiting for gateway policy readiness")
	syncDone := make(chan struct{})
	go func() {
		defer close(syncDone)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		initialized := false
		active := false
		appliedRules := ""
		lastAppliedAt := time.Time{}
		var safetyHoldUntil time.Time
		externallyCleared := false
		clearPFAnchor := func() error {
			clearContext, cancelClear := context.WithTimeout(serveContext, pfRuleOperationTimeout)
			defer cancelClear()
			err := manager.ClearRules(clearContext)
			if err == nil {
				appliedRules = ""
				lastAppliedAt = time.Time{}
			}
			return err
		}
		for {
			select {
			case reason := <-networkSafetyFailure:
				safetyHoldUntil = time.Now().Add(networkSafetyCooldown)
				if active {
					if clearErr := clearPFAnchor(); clearErr != nil {
						log.Printf("network capture failure could not clear PF rules: %v", clearErr)
					} else {
						active = false
					}
				}
				log.Printf("network capture failure triggered direct-routing downgrade: %s", reason)
				setStatus(false, "degraded", "PF capture failed; routing directly")
				select {
				case <-serveContext.Done():
					return
				case <-ticker.C:
					continue
				}
			default:
			}
			if time.Now().Before(safetyHoldUntil) {
				if active {
					if clearErr := clearPFAnchor(); clearErr != nil {
						log.Printf("network safety cooldown could not clear PF rules: %v", clearErr)
					} else {
						active = false
					}
				}
				setStatus(false, "degraded", "Repeated network failures; direct-routing safety cooldown is active")
				select {
				case <-serveContext.Done():
					return
				case <-ticker.C:
					continue
				}
			}
			if externallyCleared {
				setStatus(false, "degraded", "PF rules were cleared by an independent safety component; direct routing remains active until Guard restarts")
				select {
				case <-serveContext.Done():
					return
				case <-ticker.C:
					continue
				}
			}
			statusContext, cancelStatus := context.WithTimeout(serveContext, 1500*time.Millisecond)
			status, statusErr := policyClient.Status(statusContext)
			cancelStatus()
			relayReady := !config.OriginRelayRequired ||
				(config.OriginRelayReady != nil && config.OriginRelayReady())
			activationReady := config.ActivationReady == nil || config.ActivationReady()
			interceptReady, gateState, gateMessage := networkInterceptGateDecision(
				status,
				statusErr,
				activationReady,
				config.OriginRelayRequired,
				relayReady,
			)
			if !interceptReady && !activationReady && config.ActivationIssue != nil {
				if issueState, issueMessage := config.ActivationIssue(); issueState != "" && issueMessage != "" {
					gateState = "error"
					gateMessage = issueMessage
				}
			}
			if !interceptReady {
				if active {
					if clearErr := clearPFAnchor(); clearErr != nil {
						log.Printf("pf readiness gate could not clear rules: %v", clearErr)
					} else {
						active = false
						log.Printf(
							"pf interception paused until gateway data plane is ready: traffic_enabled=%t ready=%t",
							status.TrafficEnabled,
							status.Ready,
						)
					}
				}
				setStatus(false, gateState, gateMessage)
				select {
				case <-serveContext.Done():
					return
				case <-ticker.C:
					continue
				}
			}
			previousSources, currentSources := updateGuardEgressSources(darwinIPv4SourceAddresses())
			if !sameStringSet(previousSources, currentSources) {
				log.Printf("pf Guard egress sources updated: %v -> %v", previousSources, currentSources)
			}
			currentVPNNATAddress := darwinVPNNATAddress(currentSources)
			if currentVPNNATAddress != vpnNATAddress {
				log.Printf(
					"pf VPN source mapping address updated: %q -> %q",
					vpnNATAddress,
					currentVPNNATAddress,
				)
				vpnNATAddress = currentVPNNATAddress
			}
			currentManagementAddresses := darwinManagementAddresses(ctx, config.ManagementEndpoints)
			if !sameStringSet(managementAddresses, currentManagementAddresses) {
				log.Printf(
					"pf management endpoints updated: %v -> %v",
					managementAddresses,
					currentManagementAddresses,
				)
				managementAddresses = currentManagementAddresses
			}
			vpnInterfaceInfo := discoverDarwinVPNInterfaceInfo(serveContext)
			discoveredVPNInterfaces := darwinVPNInterfaceNamesFromInfo(vpnInterfaceInfo)
			mergedVPNInterfaces := mergeDarwinStringSet(vpnInterfaces, discoveredVPNInterfaces)
			if !sameStringSet(vpnInterfaces, mergedVPNInterfaces) {
				log.Printf(
					"pf VPN source interfaces updated: previous=%d discovered=%d total=%d",
					len(vpnInterfaces),
					len(discoveredVPNInterfaces),
					len(mergedVPNInterfaces),
				)
			}
			vpnInterfaces = mergedVPNInterfaces
			discoveredVPNControlEndpoints := discoverDarwinVPNControlEndpointsFromInfo(
				serveContext,
				vpnInterfaceInfo,
			)
			mergedVPNControlEndpoints := mergeDarwinStringSet(
				vpnControlEndpoints,
				discoveredVPNControlEndpoints,
			)
			if !sameStringSet(vpnControlEndpoints, mergedVPNControlEndpoints) {
				log.Printf(
					"pf VPN control endpoints updated: previous=%d discovered=%d total=%d",
					len(vpnControlEndpoints),
					len(discoveredVPNControlEndpoints),
					len(mergedVPNControlEndpoints),
				)
			}
			vpnControlEndpoints = mergedVPNControlEndpoints
			currentLocalProxyEndpoints := localProxyRegistry.Pending()
			if !sameStringSet(localProxyEndpoints, currentLocalProxyEndpoints) {
				log.Printf(
					"pf local proxy endpoints updated: %v -> %v",
					localProxyEndpoints,
					currentLocalProxyEndpoints,
				)
				localProxyEndpoints = currentLocalProxyEndpoints
			}
			effectiveLocalProxies := localProxyEndpoints
			if len(currentSources) == 0 {
				// Without a non-loopback source PF cannot distinguish Guard's
				// loopback-proxy dial from client traffic. Keep the local proxy
				// path direct until the interface receives an address.
				effectiveLocalProxies = nil
			}
			nextRules, renderErr := renderRules(
				managementAddresses,
				currentSources,
				effectiveLocalProxies,
				vpnInterfaces,
				vpnControlEndpoints,
				vpnNATAddress,
			)
			if renderErr != nil {
				log.Printf("pf private-network policy rejected: %v", renderErr)
				select {
				case <-serveContext.Done():
					return
				case <-ticker.C:
					continue
				}
			}
			if !initialized {
				applyContext, cancelApply := context.WithTimeout(serveContext, 15*time.Second)
				applyErr := manager.Apply(applyContext, nextRules)
				cancelApply()
				if applyErr != nil {
					if clearErr := manager.ClearRules(context.Background()); clearErr != nil {
						log.Printf("pf enable failure could not clear partial rules: %v", clearErr)
					}
					log.Printf("pf interception could not be enabled: %v; routing directly", applyErr)
					setStatus(false, "degraded", "PF interception could not be enabled; routing directly")
					select {
					case <-serveContext.Done():
						return
					case <-ticker.C:
						continue
					}
				}
				initialized = true
				active = true
				appliedRules = nextRules
				lastAppliedAt = time.Now()
				localProxyRegistry.CommitPending()
			} else {
				if active {
					verifyContext, cancelVerify := context.WithTimeout(
						serveContext,
						pfRuleOperationTimeout,
					)
					rulesActive, verifyErr := manager.RulesActive(verifyContext)
					if pfRulesWereExternallyCleared(rulesActive, verifyErr) {
						_ = manager.ClearRules(verifyContext)
						cancelVerify()
						active = false
						appliedRules = ""
						lastAppliedAt = time.Time{}
						// An independent safety controller or the lifecycle
						// manager may clear this exact terminal anchor to
						// restore connectivity. Reinstalling it from the
						// drift loop defeats that fail-open action and can
						// trap applications in a broken data path. Only an
						// explicit process restart may activate PF again.
						externallyCleared = true
						log.Printf("pf rules were cleared externally; keeping direct routing until Guard restarts")
						setStatus(false, "degraded", "PF rules were cleared by an independent safety component; routing directly")
						continue
					}
					cancelVerify()
					if verifyErr != nil {
						if clearErr := clearPFAnchor(); clearErr != nil {
							log.Printf("pf drift repair failed and rules could not be cleared: %v", clearErr)
						}
						active = false
						externallyCleared = true
						setStatus(false, "degraded", "PF drift verification failed; routing directly")
						continue
					}
				}
				// Reload only when the rendered policy changes, or periodically as
				// a drift check after the independent safety daemon may have
				// cleared the anchor. Avoid rewriting PF every two seconds.
				if shouldUpdatePFAnchor(appliedRules, lastAppliedAt, nextRules, time.Now()) {
					updateContext, cancelUpdate := context.WithTimeout(
						serveContext,
						pfRuleOperationTimeout,
					)
					updateErr := manager.UpdateRules(updateContext, nextRules)
					cancelUpdate()
					if updateErr != nil {
						log.Printf("pf policy update failed: %v; routing directly", updateErr)
						if clearErr := clearPFAnchor(); clearErr != nil {
							log.Printf("pf policy update failure could not clear rules: %v", clearErr)
						}
						active = false
						setStatus(false, "degraded", "PF policy update failed; routing directly")
						select {
						case <-serveContext.Done():
							return
						case <-ticker.C:
							continue
						}
					}
					appliedRules = nextRules
					lastAppliedAt = time.Now()
					localProxyRegistry.CommitPending()
				}
				active = true
			}
			setStatus(true, "ready", "Network-wide TCP interception is active")
			select {
			case <-serveContext.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	stop := func() {
		setStatus(false, "stopped", "Network-wide TCP interception stopped")
		cancelServe()
		clearPF()
		closeContext, cancelClose := context.WithTimeout(context.Background(), pfRuleOperationTimeout)
		_ = manager.Close(closeContext)
		cancelClose()
		loopbackAliasCleanup()
		closeListeners()
		<-serveDone
		<-syncDone
		policyClient.Close()
		if anchorLeaseWritten {
			removePFAnchorFile(config.PFAnchorFile, config.PFAnchor)
			anchorLeaseWritten = false
		}
	}
	keepLoopbackAlias = true
	return stop, nil
}

func ensureDarwinLoopbackAlias(ctx context.Context, address string) (func(), error) {
	if address == "" || address == "127.0.0.1" {
		return func() {}, nil
	}
	output, err := exec.CommandContext(ctx, "/sbin/ifconfig", "lo0").CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("inspect loopback aliases: %w: %s", err, strings.TrimSpace(string(output)))
	}
	configured := false
	for _, line := range strings.Split(string(output), "\n") {
		if strings.Contains(line, " inet "+address+" ") {
			configured = true
			break
		}
	}
	if !configured {
		output, err = exec.CommandContext(
			ctx,
			"/sbin/ifconfig",
			"lo0",
			"alias",
			address,
			"up",
		).CombinedOutput()
		if err != nil {
			return nil, fmt.Errorf("add loopback alias %s: %w: %s", address, err, strings.TrimSpace(string(output)))
		}
	}
	return func() {
		cleanupContext, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, _ = exec.CommandContext(
			cleanupContext,
			"/sbin/ifconfig",
			"lo0",
			"-alias",
			address,
		).CombinedOutput()
	}, nil
}

func sameStringSet(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func splitCSV(value string) []string {
	result := make([]string, 0, 4)
	for _, item := range strings.Split(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			result = append(result, item)
		}
	}
	return result
}
