// Package main implements the AgenticGuard endpoint agent. This file holds the
// platform-neutral daemon wiring; the command surface lives in
// commands_darwin.go (launchd + PF) and commands_windows.go (Task Scheduler +
// WFP), and the process resolver is selected per platform.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"agentic-agent/internal/assets"
	"agentic-agent/internal/assets/assetdiscovery"
	"agentic-agent/internal/explicit"
	"agentic-agent/internal/flowid"
	"agentic-agent/internal/lease"
	"agentic-agent/internal/pfuid"
	"agentic-agent/internal/pki"
	"agentic-agent/internal/platformaudit"
	"agentic-agent/internal/plugins"
	"agentic-agent/internal/protocol"
	"agentic-agent/internal/reproxy"
	"agentic-agent/internal/runtimecapture"
	"agentic-agent/internal/runtimeplugin"
	"agentic-agent/internal/skillscan"
	"agentic-agent/internal/telemetry"
	"agentic-agent/internal/transparent"
	"agentic-agent/internal/ui"
	"agentic-agent/internal/upgrade"
)

var Version = "dev"

const (
	defaultListen          = "127.0.0.1:18080"
	defaultUIListen        = "127.0.0.1:18081"
	defaultGateway         = "127.0.0.1:8443"
	defaultStateLabel      = "com.agenticguard.guard"
	legacyTransparentLabel = "com.agenticguard.transparent"
	defaultBridgeSocket    = "/Library/Application Support/AgenticGuard/guard.sock"
	systemLaunchAgentDir   = "/Library/LaunchDaemons"
	systemSupportDirectory = "/Library/Application Support/AgenticGuard"
	systemLogDirectory     = "/Library/Logs/AgenticGuard"
)

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	telemetry.ApplyRuntimeMemoryLimit()
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "run":
		err = runDaemon(os.Args[2:])
	case "asset-scan":
		if limitErr := limitAssetScanRuntimeCPU(); limitErr != nil {
			err = limitErr
			break
		}
		err = runUserAssetScan(os.Args[2:])
	case "product-cpu-sync":
		err = runProductCPUSync()
	case "status":
		err = runStatus(os.Args[2:])
	case "gateway-check":
		err = runGatewayCheck(os.Args[2:])
	case "install":
		err = runInstall(os.Args[2:])
	case "uninstall", "--uninstall", "-uninstall":
		err = runUninstall(os.Args[2:])
	case "steer":
		err = runSteer(os.Args[2:])
	case "ui":
		err = runUI(os.Args[2:])
	case "ca":
		err = runCA(os.Args[2:])
	case "credentials":
		err = runCredentials(os.Args[2:])
	case "local-mitm":
		err = runLocalMITMCommand(os.Args[2:])
	case "upgrade":
		err = runUpgrade(os.Args[2:])
	case "help", "-h", "--help":
		usage()
		return
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		log.Printf("guard: %v", err)
		os.Exit(1)
	}
}

func runDaemon(arguments []string) error {
	if err := limitGuardRuntimeCPU(); err != nil {
		log.Printf("resource governance: Guard CPU rate control is unavailable: %v", err)
	}
	flags := flag.NewFlagSet("guard run", flag.ContinueOnError)
	listenAddress := flags.String("listen", defaultListen, "local HTTP proxy listen address")
	uiListenAddress := flags.String("ui-listen", defaultUIListen, "local dashboard listen address; empty disables the dashboard")
	gatewayAddress := flags.String("gateway", defaultGateway, "gateway host:port")
	gatewayServerName := flags.String("gateway-server-name", "", "gateway TLS server name")
	gatewayConnectRetries := flags.Int("gateway-connect-retries", 2, "retries for transient gateway CONNECT failures")
	transportCA := flags.String("gateway-ca", "./gateway-pki/transport-ca.crt", "gateway transport CA certificate")
	localOriginCA := flags.String(
		"local-origin-ca",
		envOrDefault("AGENTICGUARD_LOCAL_ORIGIN_CA_FILE", ""),
		"optional PEM CA file added to trusted roots for terminal-local upstream HTTPS",
	)
	clientCert := flags.String("client-cert", "./gateway-pki/guard-client.crt", "guard mTLS certificate")
	clientKey := flags.String("client-key", "./gateway-pki/guard-client.key", "guard mTLS private key")
	localMITMDirectory := flags.String(
		"local-mitm-dir",
		envOrDefault("AGENTICGUARD_LOCAL_MITM_DIR", ""),
		"directory for the terminal-specific local MITM CA; empty disables local TLS termination",
	)
	appID := flags.String(
		"app-id",
		"",
		"AgenticGuard management identity for audit attribution; never used as a process identity fallback",
	)
	teamID := flags.String("team-id", "", "target application team identifier")
	environment := flags.String("environment", envOrDefault("AGENTICGUARD_ENVIRONMENT", "production"), "deployment environment used by access policy conditions")
	processPath := flags.String("process-path", "", "optional target executable path")
	noExplicitIdentity := flags.Bool(
		"no-explicit-client-identity",
		false,
		"do not resolve the socket owner for explicit/system-proxy requests (disables per-application routing for them)",
	)
	var pfProcessPrefixes []string
	flags.Func("pf-process-prefix", "allow PF bridge traffic only for executable prefixes; repeatable", func(value string) error {
		if strings.TrimSpace(value) == "" {
			return errors.New("PF process prefix must not be empty")
		}
		pfProcessPrefixes = append(pfProcessPrefixes, value)
		return nil
	})
	var pfProcessNames []string
	flags.Func("pf-process-name", "allow PF bridge traffic for process-name prefixes; repeatable", func(value string) error {
		if strings.TrimSpace(value) == "" {
			return errors.New("PF process name must not be empty")
		}
		pfProcessNames = append(pfProcessNames, value)
		return nil
	})
	pfBypassUnmatched := flags.Bool("pf-bypass-unmatched", true, "send unmatched PF UID connections directly to their destination")
	_ = flags.Bool("pf-direct-fallback", true, "deprecated compatibility flag; direct fallback is always enabled")
	terminalID := flags.String("terminal-id", envOrDefault("AGENTICGUARD_TERMINAL_ID", ""), "stable terminal identity used by gateway management")
	stateFile := flags.String("state-file", "./guard-state.json", "circuit-breaker lease file")
	pfAnchorFile := flags.String("pf-anchor-file", "", "per-terminal PF anchor lease file with mode 0600")
	pfAnchorScope := flags.String("pf-anchor-scope", "", "optional isolated scope used to derive the macOS PF anchor; defaults to the terminal ID")
	stateDB := flags.String("state-db", "", "SQLite database for sessions and process policy")
	dbMaxBytes := flags.Int64("db-max-bytes", telemetry.DefaultDatabaseMaxBytes, "maximum combined bytes retained by terminal SQLite databases (hard limit 768 MiB)")
	dbRetention := flags.Duration("db-retention", telemetry.DefaultRetention, "maximum age of terminal SQLite telemetry and analytics (default 168 hours)")
	dbRetainSessions := flags.Int("db-retain-sessions", telemetry.DefaultDatabaseRetainSessions, "optional hard cap on closed sessions; 0 uses time and size limits only")
	bridgeSocket := flags.String("bridge-socket", "", "trusted local bridge Unix socket (defaults next to state file)")
	assetDiscovery := flags.Bool("asset-discovery", true, "discover and synchronize local AI agent assets")
	productAppCPUGovernance := flags.Bool(
		"product-app-cpu-governance",
		true,
		"place AgenticGuard Desktop processes into the product application CPU quota",
	)
	assetFullScan := flags.Bool("asset-full-scan", true, "scan filesystem metadata during AI asset discovery; process discovery remains enabled")
	assetInterval := flags.Duration("asset-interval", 30*time.Second, "AI asset process-state refresh interval")
	assetFullInterval := flags.Duration("asset-full-interval", 15*time.Minute, "full AI asset metadata discovery interval")
	assetTimeout := flags.Duration("asset-timeout", assets.DefaultAssetScanTimeout, "maximum duration of one AI asset discovery scan")
	assetCPUBudget := flags.Float64("asset-cpu-budget", assets.DefaultCPUBudgetPercent, "maximum average CPU budget percentage for continuous AI asset discovery")
	var assetHomes directoryListFlag
	flags.Var(&assetHomes, "asset-home", "user home directory to inventory; repeatable (default: detected platform user profiles)")
	var assetExports assetExportFlags
	flags.Var(&assetExports, "asset-export", "authorized platform export as surface=directory; repeatable")
	var assetAPISources stringListFlag
	flags.Var(&assetAPISources, "asset-api-source", "authorized platform inventory API source JSON; repeatable")
	skillScanEnabled := flags.Bool("skill-scan", true, "scan discovered skills through the gateway")
	skillScanState := flags.String("skill-scan-state", "", "skill scan text state path (default: next to --state-file)")
	skillScanInterval := flags.Duration("skill-scan-interval", time.Minute, "skill scan status tracking interval")
	skillScanAutoLimit := flags.Int64("skill-scan-auto-limit", skillscan.DefaultAutoUploadLimit, "maximum compressed automatic skill upload size")
	adrEnabled := flags.Bool("adr", false, "deprecated alias for --runtime-capture")
	runtimeCaptureEnabled := flags.Bool(
		"runtime-capture", defaultRuntimeCaptureEnabled(),
		"enable AI Agent runtime behavior collection (ADR on Linux, Sysmon on Windows)",
	)
	adrBinary := flags.String(
		"adr-binary",
		defaultADRBinaryPath(),
		"ADR collector executable (default: management-distributed plugin directory)",
	)
	adrConfig := flags.String(
		"adr-config",
		defaultADRConfigPath(),
		"ADR collector YAML config (default: management-distributed plugin directory)",
	)
	adrWorkDirectory := flags.String("adr-work-dir", "", "ADR batch work directory (default: next to --state-db)")
	runtimeCaptureBatchDuration := flags.Duration("runtime-capture-batch-duration", runtimecapture.DefaultBatchDuration, "runtime capture window before zstd upload")
	runtimeCaptureCgroup := flags.String("runtime-capture-cgroup", "", "absolute cgroup v2 directory used to scope continuous ADR capture")
	runtimeCaptureTargetSync := flags.Duration("runtime-capture-target-sync", time.Second, "ADR cgroup target reconciliation interval")
	legacyADRBatchDuration := flags.Duration("adr-batch-duration", runtimecapture.DefaultBatchDuration, "deprecated alias for --runtime-capture-batch-duration")
	heartbeatInterval := flags.Duration("heartbeat-interval", explicit.DefaultHeartbeatInterval, "gateway heartbeat interval")
	heartbeatTimeout := flags.Duration("heartbeat-timeout", explicit.DefaultHeartbeatTimeout, "gateway heartbeat probe timeout")
	heartbeatFailures := flags.Int("heartbeat-failures", explicit.DefaultHeartbeatFailureThreshold, "failed reconnect probes between repeated circuit status updates; routing breaks on the first failure")
	allowRemoteClients := flags.Bool("allow-remote-clients", false, "allow a non-loopback local proxy listener")
	networkIntercept := flags.Bool("network-intercept", true, "intercept all eligible TCP at the terminal; known non-AI assets may still use policy bypass")
	networkInterceptCapture := flags.Bool(
		"network-intercept-capture",
		true,
		"install OS network redirection; disable for explicit-proxy data-path preflight",
	)
	networkInterceptProbe := flags.Bool(
		"network-intercept-probe",
		false,
		"preflight the explicit proxy without installing OS capture or forcing unclassified traffic through the Gateway",
	)
	networkInterceptMode := flags.String("network-intercept-mode", envOrDefault("AGENTICGUARD_NETWORK_INTERCEPT_MODE", defaultNetworkInterceptMode()), "network-wide TCP interception backend: auto, nftables, pf, or windivert")
	networkInterceptListen := flags.String("network-intercept-listen", pfuid.DefaultRedirectListen, "loopback listener used by the macOS PF transparent bridge")
	networkInterceptIPv6 := flags.Bool("network-intercept-ipv6", true, "intercept IPv6 TCP when the platform backend supports it")
	networkInterceptPorts := flags.String("network-intercept-ports", envOrDefault("AGENTICGUARD_NETWORK_INTERCEPT_PORTS", "1:65535"), "PF destination TCP port range or list")
	networkInterceptHosts := flags.String("network-intercept-hosts", envOrDefault("AGENTICGUARD_NETWORK_INTERCEPT_HOSTS", "any"), "PF destination host, table, or CIDR selector; any captures all non-exempt traffic")
	disableLocalProxyDiscovery := flags.Bool("disable-local-proxy-discovery", false, "diagnostic safety switch: do not redirect detected loopback proxy endpoints into the transparent bridge")
	var networkInterceptLocalProxies []string
	flags.Func(
		"network-intercept-local-proxy",
		"explicit loopback HTTP proxy URL to test or manage in addition to discovered system proxies; repeatable",
		func(value string) error {
			value = strings.TrimSpace(value)
			if value == "" {
				return errors.New("network-intercept local proxy must not be empty")
			}
			networkInterceptLocalProxies = append(networkInterceptLocalProxies, value)
			return nil
		},
	)
	var networkInterceptBypassProcesses []string
	flags.Func(
		"network-intercept-bypass-process",
		"process name/executable to keep on its native upstream path; repeatable",
		func(value string) error {
			value = strings.TrimSpace(value)
			if value == "" {
				return errors.New("network-intercept bypass process must not be empty")
			}
			networkInterceptBypassProcesses = append(networkInterceptBypassProcesses, value)
			return nil
		},
	)
	gatewayFailureMode := flags.String("gateway-failure-mode", explicit.GatewayFailureModeFailOpen, "legacy policy-blocking compatibility switch; management-platform network loss always uses terminal direct fallback")
	originRelayEnabled := flags.Bool("origin-relay", false, "register terminal origin egress relay with the gateway")
	originRelayEgressProxy := flags.String("origin-relay-egress-proxy", "", "HTTP CONNECT proxy used for relayed origin connections, for example the VPN local proxy")
	originRelayAllPorts := flags.Bool("origin-relay-all-ports", false, "allow arbitrary TCP ports and IP-literal targets through the origin relay")
	passThroughTCPPortsValue := flags.String(
		"pass-through-tcp-ports",
		envOrDefault("AGENTICGUARD_PASS_THROUGH_TCP_PORTS", "22,3389"),
		"comma-separated known non-LLM TCP destination ports that bypass gateway proxying",
	)
	var originRelayDomains []string
	var originRelayPorts []int
	var originRelayCIDRs []string
	flags.Func("origin-relay-domain", "domain authorized for gateway-to-terminal origin relay; repeatable", func(value string) error {
		for _, domain := range strings.Split(value, ",") {
			domain = strings.ToLower(strings.TrimSpace(domain))
			domain = strings.TrimPrefix(domain, "*.")
			domain = strings.TrimPrefix(domain, ".")
			if domain != "" {
				originRelayDomains = append(originRelayDomains, domain)
			}
		}
		return nil
	})
	flags.Func("origin-relay-port", "destination port authorized for origin relay; repeatable or comma-separated (default 443)", func(value string) error {
		for _, item := range strings.Split(value, ",") {
			port, parseErr := strconv.Atoi(strings.TrimSpace(item))
			if parseErr != nil || port <= 0 || port > 65535 {
				return fmt.Errorf("invalid origin relay port %q", item)
			}
			originRelayPorts = append(originRelayPorts, port)
		}
		return nil
	})
	flags.Func("origin-relay-cidr", "resolved destination CIDR authorized for origin relay; repeatable or comma-separated", func(value string) error {
		for _, item := range strings.Split(value, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			if _, _, parseErr := net.ParseCIDR(item); parseErr != nil {
				return fmt.Errorf("invalid origin relay CIDR %q", item)
			}
			originRelayCIDRs = append(originRelayCIDRs, item)
		}
		return nil
	})
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	if *appID == "" {
		return errors.New("--app-id is required for audit attribution")
	}
	*networkInterceptMode = strings.ToLower(strings.TrimSpace(*networkInterceptMode))
	if !validNetworkInterceptMode(*networkInterceptMode) {
		return errors.New("--network-intercept-mode must be pf, windivert, auto, or nftables")
	}
	if *networkIntercept {
		if err := requireLoopback(*networkInterceptListen); err != nil {
			return fmt.Errorf("invalid network intercept listen address: %w", err)
		}
	}
	if *terminalID == "" {
		*terminalID = defaultTerminalID(*appID)
	}
	if strings.TrimSpace(*pfAnchorFile) == "" {
		*pfAnchorFile = filepath.Join(filepath.Dir(*stateFile), "runtime", "pf-anchor")
	}
	anchorScope := strings.TrimSpace(*pfAnchorScope)
	if anchorScope == "" {
		anchorScope = *terminalID
	}
	pfAnchor := scopedPFAnchor(anchorScope)
	if *heartbeatInterval <= 0 {
		return errors.New("--heartbeat-interval must be positive")
	}
	if *heartbeatTimeout <= 0 {
		return errors.New("--heartbeat-timeout must be positive")
	}
	if *heartbeatFailures <= 0 {
		return errors.New("--heartbeat-failures must be positive")
	}
	if *gatewayConnectRetries < 0 {
		return errors.New("--gateway-connect-retries must not be negative")
	}
	if *assetInterval <= 0 || *assetFullInterval <= 0 || *assetTimeout <= 0 {
		return errors.New("asset discovery intervals and timeout must be positive")
	}
	if *assetCPUBudget <= 0 || *assetCPUBudget > assets.MaximumCPUBudgetPercent {
		return errors.New("asset CPU budget must be greater than zero and no more than 10 percent")
	}
	if err := assetExports.validate(); err != nil {
		return err
	}
	if *dbMaxBytes <= 0 {
		return errors.New("--db-max-bytes must be positive")
	}
	if *dbRetention <= 0 {
		return errors.New("--db-retention must be positive")
	}
	if *dbRetainSessions < 0 {
		return errors.New("--db-retain-sessions must not be negative")
	}
	if *bridgeSocket == "" {
		*bridgeSocket = filepath.Join(filepath.Dir(*stateFile), "guard.sock")
	}
	if *stateDB == "" {
		*stateDB = filepath.Join(filepath.Dir(*stateFile), "guard.db")
	}
	if *adrWorkDirectory == "" {
		name := "adr"
		if runtime.GOOS == "windows" {
			name = "runtime-capture"
		}
		*adrWorkDirectory = filepath.Join(filepath.Dir(*stateDB), name)
	}
	runtimePluginRoot := filepath.Join(
		filepath.Dir(*stateDB),
		"plugins",
		"runtime",
	)
	if strings.TrimSpace(*adrBinary) == "" {
		*adrBinary = filepath.Join(runtimePluginRoot, "adr", "adr")
	}
	if strings.TrimSpace(*adrConfig) == "" {
		*adrConfig = filepath.Join(
			runtimePluginRoot,
			"adr",
			"agenticguard-adr.yaml",
		)
	}
	if *skillScanState == "" {
		*skillScanState = filepath.Join(filepath.Dir(*stateFile), "skill-scan-state.jsonl")
	}
	if *skillScanInterval <= 0 || *skillScanAutoLimit <= 0 {
		return errors.New("--skill-scan-interval and --skill-scan-auto-limit must be positive")
	}
	if *runtimeCaptureBatchDuration <= 0 || *legacyADRBatchDuration <= 0 {
		return errors.New("runtime capture batch duration must be positive")
	}
	if *runtimeCaptureTargetSync <= 0 {
		return errors.New("runtime capture target sync interval must be positive")
	}
	if *legacyADRBatchDuration != runtimecapture.DefaultBatchDuration {
		*runtimeCaptureBatchDuration = *legacyADRBatchDuration
	}
	if runtime.GOOS == "linux" && strings.TrimSpace(*runtimeCaptureCgroup) == "" {
		*runtimeCaptureCgroup = defaultRuntimeCaptureCgroupPath()
	}
	if !*allowRemoteClients {
		if err := requireLoopback(*listenAddress); err != nil {
			return err
		}
	}
	if *uiListenAddress != "" {
		if err := requireLoopback(*uiListenAddress); err != nil {
			return fmt.Errorf("invalid UI listen address: %w", err)
		}
	}

	var transportCAs *x509.CertPool
	var certificate tls.Certificate
	managementConfigured := false
	managementConfigError := ""
	if strings.TrimSpace(*gatewayAddress) == "" {
		managementConfigError = "management gateway is not configured"
	} else {
		var loadErr error
		transportCAs, loadErr = loadCertPool(*transportCA)
		if loadErr != nil {
			managementConfigError = fmt.Sprintf("management transport CA is unavailable: %v", loadErr)
		} else {
			certificate, loadErr = tls.LoadX509KeyPair(*clientCert, *clientKey)
			if loadErr != nil {
				managementConfigError = fmt.Sprintf("management client credentials are unavailable: %v", loadErr)
			} else {
				managementConfigured = true
			}
		}
	}
	if !managementConfigured {
		log.Printf("management platform is not configured; starting local-only terminal mode: %s", managementConfigError)
		transportCAs = nil
		certificate = tls.Certificate{}
	}
	var localOriginCAs *x509.CertPool
	if path := strings.TrimSpace(*localOriginCA); path != "" {
		pool, poolErr := x509.SystemCertPool()
		if poolErr != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		pemData, readErr := os.ReadFile(path)
		if readErr != nil {
			return fmt.Errorf("read local origin CA: %w", readErr)
		}
		if !pool.AppendCertsFromPEM(pemData) {
			return fmt.Errorf("local origin CA file contains no certificates")
		}
		localOriginCAs = pool
	}
	var localAuthority *pki.LocalAuthority
	var err error
	if !managementConfigured && strings.TrimSpace(*localMITMDirectory) == "" {
		// A terminal without a management server still needs a per-terminal
		// leaf issuer for local AI/non-AI classification and content preview.
		*localMITMDirectory = filepath.Join(filepath.Dir(*stateDB), "local-mitm")
	}
	if strings.TrimSpace(*localMITMDirectory) != "" {
		localAuthority, err = pki.EnsureLocalAuthority(*localMITMDirectory, *terminalID)
		if err != nil {
			return fmt.Errorf("initialize local MITM authority: %w", err)
		}
	}
	startedAt := time.Now().UTC()
	resolvedGatewayServerName := *gatewayServerName
	if resolvedGatewayServerName == "" {
		resolvedGatewayServerName, _, _ = net.SplitHostPort(*gatewayAddress)
	}
	database, err := telemetry.OpenSQLite(*stateDB, telemetry.SQLiteOptions{
		MaxBytes:       *dbMaxBytes,
		Retention:      *dbRetention,
		RetainSessions: *dbRetainSessions,
	})
	if err != nil {
		return err
	}
	storeGatewayAddress := ""
	storeGatewayServerName := ""
	if managementConfigured {
		storeGatewayAddress = *gatewayAddress
		storeGatewayServerName = resolvedGatewayServerName
	}
	telemetryStore := telemetry.NewStore(
		os.Getpid(),
		startedAt,
		storeGatewayAddress,
		storeGatewayServerName,
		*listenAddress,
		*bridgeSocket,
		newProcessResolver(),
	)
	telemetryStore.SetGatewayConfiguration(
		managementConfigured,
		*gatewayAddress,
		resolvedGatewayServerName,
		managementConfigError,
	)
	if err := telemetryStore.AttachSQLite(database); err != nil {
		_ = database.Close()
		return err
	}
	defer telemetryStore.Close()
	var runtimeCapture runtimecapture.Controller
	networkSafetyFailures := make(chan string, 1)
	shutdownRequest := make(chan struct{}, 1)
	requestShutdown := func() {
		select {
		case shutdownRequest <- struct{}{}:
		default:
		}
	}
	requestNetworkSafety := func(reason string) {
		select {
		case networkSafetyFailures <- reason:
		default:
		}
	}
	// Local origin forwarding must preserve the application's original system
	// proxy/VPN route whether or not the optional legacy relay is enabled.
	if strings.TrimSpace(*originRelayEgressProxy) == "" {
		if endpoint, ok := discoverRuntimeLocalProxy(*listenAddress, *stateFile); ok {
			*originRelayEgressProxy = endpoint
			log.Printf("runtime local upstream proxy detected from system configuration: %s", endpoint)
		}
	}
	passThroughTCPPorts, err := parsePassThroughTCPPorts(*passThroughTCPPortsValue)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	certificateBypassFingerprint := ""
	var localMITMTrust *localMITMTrustMonitor
	if localAuthority != nil {
		certificateBypassFingerprint = pki.CertificateSHA256(localAuthority.Certificate)
		localMITMTrust = newPlatformLocalMITMTrustMonitor(
			localAuthority.CertPath,
			certificateBypassFingerprint,
			telemetryStore.SetLocalMITMHealth,
		)
		// Verify before installing PF rules. A trusted local CA is a runtime
		// prerequisite for MITM, not merely a package-install assumption.
		localMITMTrust.Refresh(ctx)
		go localMITMTrust.Run(ctx)
	}
	runtimeCollectorManager, err := runtimeplugin.NewManager(runtimeplugin.Options{
		Enabled:      managementConfigured,
		TerminalID:   *terminalID,
		Root:         runtimePluginRoot,
		Collector:    runtimeplugin.CurrentCollector(runtime.GOOS),
		Platform:     runtime.GOOS,
		Architecture: runtime.GOARCH,
	})
	if err != nil {
		return fmt.Errorf("configure runtime collector distribution: %w", err)
	}
	certificateBypass := transparent.LoadCertificateBypassForAuthority(
		30*time.Minute,
		filepath.Join(filepath.Dir(*stateFile), "certificate-bypass-state.json"),
		certificateBypassFingerprint,
	)
	localProxyRoute, localProxyFallbackAllowed := platformLocalProxyRouteMatcher(
		ctx,
		*originRelayEgressProxy,
		*stateFile,
	)
	if *disableLocalProxyDiscovery && strings.TrimSpace(*originRelayEgressProxy) != "" {
		// With discovery disabled, the explicitly supplied local proxy is the
		// original network path by definition. This is used by isolated tests
		// and embedded deployments that must not probe the workstation's
		// unrelated system proxy settings.
		localProxyRoute = func(string, string) bool { return true }
		localProxyFallbackAllowed = func() bool { return true }
	}
	proxy, err := explicit.NewProxy(explicit.Config{
		GatewayAddress:                  *gatewayAddress,
		GatewayServerName:               *gatewayServerName,
		GatewayOptional:                 true,
		GatewayFailureMode:              *gatewayFailureMode,
		GatewayCAs:                      transportCAs,
		LocalOriginCAs:                  localOriginCAs,
		ClientCertificate:               certificate,
		AppID:                           *appID,
		TeamID:                          *teamID,
		Environment:                     *environment,
		ProcessPath:                     *processPath,
		TerminalID:                      *terminalID,
		SoftwareVersion:                 Version,
		UpgradeStatePath:                *stateFile + ".upgrade.json",
		UpgradeInstallDir:               defaultUpgradeInstallDir(),
		UpgradeControlPath:              defaultUpgradeControlPath(),
		UpgradeCAFile:                   *transportCA,
		UpgradeClientCert:               *clientCert,
		UpgradeClientKey:                *clientKey,
		RuntimeCollectorManager:         runtimeCollectorManager,
		Telemetry:                       telemetryStore,
		ProcessResolver:                 newProcessResolver(),
		ReapplyExistingConnections:      reproxy.Reapply,
		PFUIDPrefixes:                   pfProcessPrefixes,
		PFUIDProcessNames:               pfProcessNames,
		PFUIDBypass:                     *pfBypassUnmatched,
		NetworkInterceptBypassProcesses: networkInterceptBypassProcesses,
		GatewayConnectRetries:           *gatewayConnectRetries,
		OriginRelayEnabled:              *originRelayEnabled,
		OriginRelayDomains:              originRelayDomains,
		OriginRelayEgressProxy:          *originRelayEgressProxy,
		LocalProxyRoute:                 localProxyRoute,
		LocalProxyFallbackAllowed:       localProxyFallbackAllowed,
		OriginRelayEgressLocalAddrFunc:  originRelayEgressLocalAddr,
		GuardDirectSourcePortMin:        protocol.GuardDirectSourcePortMin,
		GuardDirectSourcePortMax:        protocol.GuardDirectSourcePortMax,
		OriginRelayPorts:                originRelayPorts,
		OriginRelayAllPorts:             *originRelayAllPorts,
		OriginRelayCIDRs:                originRelayCIDRs,
		OriginRelayDial:                 platformOriginRelayDialer,
		LocalOriginDial:                 platformLocalOriginDialer(),
		PassThroughTCPPorts:             passThroughTCPPorts,
		LocalMITMCertificate: func() *x509.Certificate {
			if localAuthority == nil {
				return nil
			}
			return localAuthority.Certificate
		}(),
		LocalMITMKey: func() *ecdsa.PrivateKey {
			if localAuthority == nil {
				return nil
			}
			return localAuthority.PrivateKey
		}(),
		DisableExplicitClientIdentity: *noExplicitIdentity,
		NetworkWideIntercept: *networkIntercept && !*networkInterceptProbe &&
			(strings.EqualFold(strings.TrimSpace(*networkInterceptMode), "pf") ||
				runtime.GOOS == "windows" && strings.EqualFold(strings.TrimSpace(*networkInterceptMode), "windivert") ||
				runtime.GOOS == "linux" &&
					(strings.EqualFold(strings.TrimSpace(*networkInterceptMode), "auto") ||
						strings.EqualFold(strings.TrimSpace(*networkInterceptMode), "nftables"))),
		HookToken: readHookToken(*stateFile),
		CertificateRejectedHandler: func(target string, process telemetry.ProcessInfo) {
			certificateBypass.Record(process, target)
			recordMITMRejection(telemetryStore, target, process)
			log.Printf(
				"local MITM certificate rejected by client; bypassing later connections target=%q process=%q",
				target,
				process.Executable,
			)
		},
		OriginTLSIncompatibleHandler: func(target string, process telemetry.ProcessInfo) {
			certificateBypass.Record(process, target)
			recordOriginTLSIncompatible(telemetryStore, target, process)
			log.Printf(
				"local MITM origin certificate incompatible with standard verification; preserving raw TLS for later connections target=%q process=%q",
				target,
				process.Executable,
			)
		},
		OriginTransportIncompatibleHandler: func(target string, process telemetry.ProcessInfo, trafficClass string) {
			certificateBypass.RecordDynamic(process, target, 2*time.Minute)
			recordOriginTransportIncompatible(
				telemetryStore, target, process, trafficClass,
			)
			log.Printf(
				"client retried an identical request after a proxied transport failure; dynamically switching this app and target to raw transport for subsequent connections target=%q process=%q lease=2m",
				target,
				process.Executable,
			)
		},
		CertificateAcceptedHandler: func(target string, _ telemetry.ProcessInfo) {
			certificateBypass.InspectionSucceeded(target)
		},
		CertificateBypass: certificateBypass,
		PolicyChanged: func(reason string) {
			if runtimeCapture != nil {
				_ = runtimeCapture.SetGatewayPolicy(
					telemetryStore.GatewayRuntimeCaptureEnabled(),
					telemetryStore.GatewayPolicyRevision() != "",
				)
			}
		},
		NetworkFailureHandler: func(reason string) {
			log.Printf("network safety: %s; disabling managed capture and preserving direct connectivity", reason)
			requestNetworkSafety(reason)
			if runtime.GOOS == "darwin" {
				// The controller owns the macOS system-proxy handoff. Exiting
				// lets the independent launchd recovery job restore the
				// original proxy as well as clearing PF, instead of leaving
				// applications pointed at a degraded explicit endpoint.
				requestShutdown()
			}
		},
	})
	if err != nil {
		return err
	}
	runtimeCapture, err = newRuntimeCaptureController(runtimeCaptureOptions{
		Enabled:              managementConfigured && (*runtimeCaptureEnabled || *adrEnabled),
		RequireGatewayPolicy: telemetryStore.GatewayPolicyRevision() != "",
		GatewayPolicyEnabled: managementConfigured && telemetryStore.GatewayRuntimeCaptureEnabled(),
		BinaryPath:           *adrBinary,
		CollectorConfig:      *adrConfig,
		WorkDirectory:        *adrWorkDirectory,
		TerminalID:           *terminalID,
		AppID:                *appID,
		TeamID:               *teamID,
		SupportDirectory:     runtimePluginRoot,
		BatchDuration:        *runtimeCaptureBatchDuration,
		CgroupPath:           *runtimeCaptureCgroup,
		TargetSyncInterval:   *runtimeCaptureTargetSync,
		Remote:               proxy,
		Targets:              telemetryStore.RuntimeCaptureTargets,
	})
	if err != nil {
		return fmt.Errorf("configure ADR plugin: %w", err)
	}
	runtimeCapture = runtimeCaptureControllerForMode(runtimeCapture, managementConfigured)
	runtimeCollectorManager.SetActivate(func() error {
		if runtimeCapture == nil {
			return runtimecapture.ErrUnavailable
		}
		return runtimeCapture.SetEnabled(true)
	})
	runtimeCollectorManager.SetPrepare(func() error {
		if runtimeCapture == nil {
			return runtimecapture.ErrUnavailable
		}
		if preparer, ok := runtimeCapture.(interface {
			PreparePluginUpdate() error
		}); ok {
			return preparer.PreparePluginUpdate()
		}
		return runtimeCapture.SetEnabled(false)
	})
	if err := runtimeCollectorManager.ActivateInstalled(); err != nil {
		log.Printf(
			"activate previously distributed runtime collector: %v",
			err,
		)
	}

	pluginManager := plugins.NewManager()
	pluginManager.Register("runtime_capture", runtimeCapturePluginController{manager: runtimeCapture})
	pluginManager.RegisterAlias("adr", "runtime_capture")
	pluginManager.RegisterAlias("sysmon", "runtime_capture")

	if existing, err := lease.Load(*stateFile); err == nil && existing.PID != os.Getpid() && lease.Alive(existing.PID) {
		return fmt.Errorf("another guard instance is already running (pid %d, started %s, gateway %s); stop it first or use a different --state-file",
			existing.PID, existing.StartedAt.Format(time.RFC3339), existing.Gateway)
	}
	listener, err := net.Listen("tcp", *listenAddress)
	if err != nil {
		return fmt.Errorf("listen %s: %w (is another guard already running?)", *listenAddress, err)
	}
	defer listener.Close()
	bridgeListener, err := listenBridgeSocket(*bridgeSocket)
	if err != nil {
		return err
	}
	grantBridgeAccess(*bridgeSocket)
	defer bridgeListener.Close()

	currentLease := lease.Lease{
		PID:        os.Getpid(),
		StartedAt:  startedAt,
		Gateway:    *gatewayAddress,
		TerminalID: *terminalID,
		Platform:   runtime.GOOS,
	}
	if err := lease.Write(*stateFile, currentLease); err != nil {
		return err
	}
	defer lease.Remove(*stateFile)

	go telemetry.MaintainRuntimeMemory(ctx)
	runtimeCapture.Start(ctx)
	defer func() {
		started := time.Now()
		runtimeCapture.Stop()
		log.Printf("runtime capture stopped in %s", time.Since(started).Round(time.Millisecond))
	}()
	if managementConfigured {
		go proxy.RunOriginRelay(ctx)
	}
	var assetManager *assets.Manager
	if *assetDiscovery {
		daemonScanning := daemonAssetDiscoveryEnabled(runtime.GOOS, *assetDiscovery, *assetFullScan)
		var scanner assets.Scanner
		if daemonScanning {
			scanner = newAssetInventoryScanner(assetScannerOptions{
				Homes:      assetHomes,
				Exports:    assetExports,
				APISources: assetAPISources,
				CPUBudget:  *assetCPUBudget,
			})
		}
		// On macOS the root daemon does not walk the user's home. Desktop runs
		// the TCC-attributed user scan and submits it through Ingest, so the
		// manager must exist even when the daemon scanner is intentionally off.
		assetManager = assets.NewManager(
			scanner,
			telemetryStore,
			proxy,
			*assetInterval,
			*assetFullInterval,
			*assetTimeout,
		)
		assetManager.SetLocalConversationConsumer(proxy)
		assetManager.SetCPUBudget(*assetCPUBudget)
		if daemonScanning {
			assetManager.SetFullScanEnabled(*assetFullScan)
			telemetryStore.SetProcessObserver(func(telemetry.ProcessInfo) {
				assetManager.Trigger(assets.ScanProcesses)
			})
			go refreshLocalApplicationHistory(
				ctx,
				telemetryStore,
				assetHomes.values(),
				*assetFullInterval,
			)
		}
		// macOS delegates user-home scanning to Desktop, but Guard still owns
		// management publication. Start the publisher even when no daemon
		// scanner is present so a restart republishes the persisted inventory
		// instead of waiting for Desktop to complete another scan.
		assetManager.Start(ctx)
	}
	var skillManager *skillscan.Manager
	if *skillScanEnabled {
		skillManager, err = skillscan.NewManager(
			telemetryStore,
			proxy,
			*terminalID,
			*skillScanState,
			*skillScanInterval,
			*skillScanAutoLimit,
		)
		if err != nil {
			return fmt.Errorf("initialize skill scan: %w", err)
		}
		skillManager.Start(ctx)
	}
	if managementConfigured {
		platformaudit.NewManager(
			telemetryStore, proxy, *terminalID, 15*time.Second,
		).Start(ctx)
	}
	startPlatformObservers(ctx, telemetryStore, *assetInterval)
	if *productAppCPUGovernance {
		if stopCPUGovernor, err := startProductCPUGovernor(
			ctx, telemetryStore.CurrentProcesses,
		); err != nil {
			log.Printf("resource governance: shared Guard/Desktop CPU quota is unavailable: %v", err)
		} else {
			defer stopCPUGovernor()
		}
	}
	go database.RunMaintenance(ctx, 30*time.Second, func(result telemetry.MaintenanceResult, err error) {
		if err != nil {
			log.Printf("sqlite maintenance: %v", err)
			return
		}
		log.Printf(
			"sqlite maintenance: backup=%s before=%d after=%d deleted_sessions=%d deleted_messages=%d trimmed_sessions=%d",
			result.BackupPath,
			result.BeforeBytes,
			result.AfterBytes,
			result.DeletedSessions,
			result.DeletedMessages,
			result.TrimmedSessions,
		)
	})
	go func() {
		maintainCaptures := func() {
			if ctx.Err() != nil {
				return
			}
			result, err := proxy.PruneAICaptureStorage()
			if err != nil {
				log.Printf("AI capture maintenance: %v", err)
				return
			}
			if result.BeforeBytes == result.AfterBytes &&
				result.RemovedPending == 0 && result.RemovedStages == 0 {
				return
			}
			log.Printf(
				"AI capture maintenance: before=%d after=%d removed_captures=%d removed_pending=%d removed_stages=%d",
				result.BeforeBytes,
				result.AfterBytes,
				result.RemovedCapture,
				result.RemovedPending,
				result.RemovedStages,
			)
		}
		maintainCaptures()
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				maintainCaptures()
			}
		}
	}()
	if managementConfigured {
		go proxy.RunHealthMonitorWithTimeout(ctx, *heartbeatInterval, *heartbeatTimeout, *heartbeatFailures, func(healthErr error) {
			current := currentLease
			current.GatewayOK = healthErr == nil
			if healthErr != nil {
				current.GatewayErr = healthErr.Error()
				log.Printf("management platform unavailable; keeping terminal proxy active with local direct fallback: %v", healthErr)
			} else {
				current.GatewayErr = ""
			}
			if err := lease.Write(*stateFile, current); err != nil {
				log.Printf("write circuit-breaker lease: %v", err)
			}
		})
	}

	httpServer := &http.Server{
		Handler:           proxy,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	var uiServer *http.Server
	var uiListener net.Listener
	uiHandler := ui.NewServer(telemetryStore, os.Getpid(), proxy).SetShutdownHandler(func() {
		requestShutdown()
	}).SetRuntimeCapture(runtimeCapture.Snapshot, runtimeCapture.SetEnabled)
	uiHandler.SetPlugins(pluginManager.Snapshots, pluginManager.SetEnabled)
	if skillManager != nil {
		uiHandler.SetSkillScanEngine(skillManager)
	}
	if assetManager != nil {
		uiHandler.SetAssetIngest(assetManager.Ingest)
	}
	// Resource history is operational evidence, not a dashboard cache. Keep
	// recording it even when no Desktop window or browser tab is open.
	go uiHandler.RunResourceSampling(ctx, 15*time.Second)
	if *uiListenAddress != "" {
		uiListener, err = ui.ListenLoopback(*uiListenAddress)
		if err != nil {
			return fmt.Errorf("listen for guard UI: %w", err)
		}
		defer uiListener.Close()
		uiServer = &http.Server{
			Handler:           uiHandler.Handler(),
			ReadHeaderTimeout: 5 * time.Second,
		}
		go func() {
			if err := uiServer.Serve(uiListener); err != nil &&
				!errors.Is(err, http.ErrServerClosed) &&
				!errors.Is(err, net.ErrClosed) {
				log.Printf("guard UI stopped: %v", err)
			}
		}()
	}
	go func() {
		if err := httpServer.Serve(bridgeListener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("trusted bridge socket stopped: %v", err)
			cancel()
			_ = listener.Close()
		}
	}()
	proxyServeDone := make(chan error, 1)
	go func() {
		serveErr := httpServer.Serve(listener)
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) && !errors.Is(serveErr, net.ErrClosed) {
			log.Printf("guard proxy stopped: %v", serveErr)
			cancel()
			_ = listener.Close()
		}
		proxyServeDone <- serveErr
	}()
	var proxyAccepting atomic.Bool
	proxyActivationReady := func() bool {
		if !localMITMTrust.Ready() {
			return false
		}
		if proxyAccepting.Load() {
			return proxy.LocalActivationReady()
		}
		if loopbackProxyListening(*listenAddress) {
			proxyAccepting.Store(true)
			return proxy.LocalActivationReady()
		}
		return false
	}
	if proxy.LocalActivationReady() {
		// Local readiness is independent of Gateway reachability. Once the
		// loopback proxy and MITM issuer are initialized, a management outage
		// is only an autonomy status, not a terminal failure.
		telemetryStore.SetReady(true)
	}
	internalLoopbackEndpoints := []string{strings.TrimSpace(*listenAddress)}
	if strings.TrimSpace(*uiListenAddress) != "" {
		internalLoopbackEndpoints = append(
			internalLoopbackEndpoints,
			strings.TrimSpace(*uiListenAddress),
		)
	}
	var networkInterceptReady atomic.Bool
	networkInterceptStatus := func(snapshot telemetry.NetworkInterceptSnapshot) {
		telemetryStore.SetNetworkIntercept(snapshot)
		if !networkInterceptActivationTransition(&networkInterceptReady, snapshot.Ready) {
			return
		}
		go func() {
			reconcileContext, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			result, reconcileErr := proxy.ReconcileEstablishedConnections(reconcileContext)
			if reconcileErr != nil {
				log.Printf(
					"reconcile pre-existing connections after network interception became ready: inspected=%d matched=%d reset=%d network_services=%d error=%v",
					result.Inspected,
					result.Matched,
					result.Reset,
					result.NetworkServices,
					reconcileErr,
				)
				return
			}
			log.Printf(
				"reconciled pre-existing connections after network interception became ready: inspected=%d matched=%d reset=%d network_services=%d",
				result.Inspected,
				result.Matched,
				result.Reset,
				result.NetworkServices,
			)
		}()
	}
	if *networkIntercept && *networkInterceptCapture &&
		platformNetworkInterceptEnabled(*networkInterceptMode) {
		stopNetworkIntercept, interceptErr := startPlatformNetworkIntercept(ctx, platformNetworkInterceptConfig{
			GuardSocket:               *bridgeSocket,
			ListenAddress:             *networkInterceptListen,
			LocalProxyListenAddress:   *listenAddress,
			InternalLoopbackEndpoints: internalLoopbackEndpoints,
			Mode:                      *networkInterceptMode,
			Store:                     telemetryStore,
			EnableIPv6:                *networkInterceptIPv6,
			DestPorts:                 *networkInterceptPorts,
			DestHosts:                 *networkInterceptHosts,
			PassThroughPorts:          passThroughTCPPorts,
			ManagementEndpoints:       proxy.ManagementEndpoints(),
			// AI plaintext is reported for an allow/block decision while the
			// terminal handles origin traffic locally. Native capture must stay
			// available even when no reverse origin relay is registered.
			OriginRelayRequired:         false,
			OriginRelayReady:            proxy.OriginRelayReady,
			ActivationReady:             proxyActivationReady,
			ActivationIssue:             localMITMTrust.Issue,
			OriginRelayEgressProxy:      *originRelayEgressProxy,
			NetworkFailureSignals:       networkSafetyFailures,
			PFAnchor:                    pfAnchor,
			PFAnchorFile:                *pfAnchorFile,
			NetworkSafetyHeartbeatFile:  filepath.Join(filepath.Dir(*stateFile), "network-safety-heartbeat.json"),
			SystemProxyGuardPath:        filepath.Join(filepath.Dir(*stateFile), "system-proxy-guard.ps1"),
			DisableLocalProxyDiscovery:  *disableLocalProxyDiscovery,
			ExplicitLocalProxyEndpoints: networkInterceptLocalProxies,
			CertificateBypass:           certificateBypass,
			ExternalAccessBlocked: func(process telemetry.ProcessInfo, host string) bool {
				if !telemetryStore.ExternalAccessConnectionBlocked(process, host) {
					return false
				}
				_ = telemetryStore.ObserveExternalAccessDomain(process, host)
				return true
			},
			Status:               networkInterceptStatus,
			QUICDowngradeEnabled: proxy.QUICDowngradeEnabled,
		})
		if interceptErr != nil {
			// Stay in the same service and fail open when the native capture
			// backend cannot initialize. The local proxy remains healthy for
			// explicit proxy users, while ordinary traffic follows its direct
			// or system-proxy path without any partially installed rules.
			log.Printf(
				"network interception unavailable; continuing without native capture: %v",
				interceptErr,
			)
		} else {
			defer stopNetworkIntercept()
		}
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		select {
		case <-stop:
		case <-shutdownRequest:
			log.Printf("guard shutdown requested by local lifecycle controller")
		}
		cancel()
		shutdownContext, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer shutdownCancel()
		_ = httpServer.Shutdown(shutdownContext)
		if uiServer != nil {
			_ = uiServer.Shutdown(shutdownContext)
		}
	}()

	log.Printf("guard listening on %s and unix://%s; ui=%s; target app=%s team=%s gateway=%s", *listenAddress, *bridgeSocket, *uiListenAddress, *appID, *teamID, *gatewayAddress)
	err = <-proxyServeDone
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// User-profile inventory on macOS belongs to the signed-in Desktop process so
// TCC evaluates filesystem access against AgenticGuard.app. Enabling the root
// daemon's process-only scan here still reads home configuration and local
// transcripts, and inherits the installer as responsible process during a
// package transaction. Full filesystem scans remain available to desktop
// scans and to an explicit full-scan daemon configuration.
func daemonAssetDiscoveryEnabled(goos string, requested, fullScan bool) bool {
	if !requested {
		return false
	}
	return goos != "darwin" || fullScan
}

func refreshLocalApplicationHistory(
	ctx context.Context,
	store *telemetry.Store,
	homes []string,
	interval time.Duration,
) {
	if interval <= 0 {
		interval = 15 * time.Minute
	}
	refresh := func() {
		assets, changed := assetdiscovery.ApplyDeepSeekHarnessLocalHistory(
			ctx, store.Assets(), homes,
		)
		if changed {
			store.UpdateAssetMetadata(assets)
		}
	}
	refresh()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			refresh()
		}
	}
}

func recordMITMRejection(
	store *telemetry.Store,
	target string,
	process telemetry.ProcessInfo,
) {
	if store == nil {
		return
	}
	identity := telemetry.ApplicationIdentity(process)
	id := flowid.NewFallback()
	store.BeginWithOptions(id, telemetry.BeginOptions{
		Mode: "certificate_bypass", Route: "local_direct", Protocol: "tls",
		Destination: target, Process: identity, Host: target,
	})
	store.SetClassification(
		id,
		"non_ai",
		"confirmed",
		"客户端拒绝终端 MITM 证书；已降级为原生 TLS 透传，正文不可见",
		[]string{"TLS handshake rejected before application data"},
		"local_direct",
	)
	store.End(id, telemetry.EndOptions{State: "closed", Route: "local_direct"})
}

func recordOriginTLSIncompatible(
	store *telemetry.Store,
	target string,
	process telemetry.ProcessInfo,
) {
	if store == nil {
		return
	}
	identity := telemetry.ApplicationIdentity(process)
	id := flowid.NewFallback()
	store.BeginWithOptions(id, telemetry.BeginOptions{
		Mode: "certificate_bypass", Route: "local_direct", Protocol: "tls",
		Destination: target, Process: identity, Host: target,
	})
	store.SetClassification(
		id,
		"non_ai",
		"confirmed",
		"原站 TLS 证书不符合 Guard 的标准校验；已降级为原生 TLS 透传，正文不可见",
		[]string{"origin certificate verification incompatible"},
		"local_direct",
	)
	store.End(id, telemetry.EndOptions{State: "closed", Route: "local_direct"})
}

func recordOriginTransportIncompatible(
	store *telemetry.Store,
	target string,
	process telemetry.ProcessInfo,
	trafficClass string,
) {
	if store == nil {
		return
	}
	trafficClass = strings.ToLower(strings.TrimSpace(trafficClass))
	if trafficClass != "ai" {
		trafficClass = "non_ai"
	}
	identity := telemetry.ApplicationIdentity(process)
	id := flowid.NewFallback()
	store.BeginWithOptions(id, telemetry.BeginOptions{
		Mode: "transport_bypass", Route: "local_direct", Protocol: "tls",
		Destination: target, Process: identity, Host: target,
	})
	store.SetClassification(
		id,
		trafficClass,
		"confirmed",
		"客户端在代理出现传输协议或响应完整性错误后重试了相同请求；已动态切换到临时直连，租约到期后自动恢复代理检查",
		[]string{"proxied transport or response-integrity failure followed by an identical client retry"},
		"local_direct",
	)
	store.End(id, telemetry.EndOptions{State: "closed", Route: "local_direct"})
}

func waitForGuardReady(ctx context.Context, bridgeSocket string) error {
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", bridgeSocket)
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	var lastErr error
	for {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://guard/healthz", nil)
		if err != nil {
			return err
		}
		response, err := client.Do(request)
		if err == nil {
			_, _ = response.Body.Read(make([]byte, 1))
			_ = response.Body.Close()
			if response.StatusCode == http.StatusOK {
				return nil
			}
			lastErr = fmt.Errorf("guard health status %d", response.StatusCode)
		} else {
			lastErr = err
		}
		select {
		case <-ctx.Done():
			if lastErr != nil {
				return fmt.Errorf("wait for guard readiness: %w: %v", ctx.Err(), lastErr)
			}
			return fmt.Errorf("wait for guard readiness: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

func loopbackProxyListening(address string) bool {
	transport := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
	}
	client := &http.Client{Transport: transport, Timeout: 500 * time.Millisecond}
	defer transport.CloseIdleConnections()
	response, err := client.Get("http://" + address + "/livez")
	if err != nil {
		return false
	}
	_ = response.Body.Close()
	return response.StatusCode == http.StatusOK
}

func envOrDefault(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	return fallback
}

func parseInterceptPorts(value string) ([]int, error) {
	parts := strings.Split(value, ",")
	ports := make([]int, 0, len(parts))
	for _, part := range parts {
		port, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil {
			return nil, fmt.Errorf("parse intercept port %q: %w", part, err)
		}
		ports = append(ports, port)
	}
	return ports, nil
}

func networkInterceptActivationTransition(active *atomic.Bool, ready bool) bool {
	if !ready {
		active.Store(false)
		return false
	}
	return active.CompareAndSwap(false, true)
}

func validNetworkInterceptMode(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "pf", "windivert", "auto", "nftables":
		return true
	default:
		return false
	}
}

func platformNetworkInterceptEnabled(mode string) bool {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "pf" {
		return runtime.GOOS == "darwin"
	}
	if mode == "windivert" {
		return runtime.GOOS == "windows"
	}
	return runtime.GOOS == "linux" && (mode == "auto" || mode == "nftables")
}

func parsePassThroughTCPPorts(value string) ([]int, error) {
	seen := make(map[int]struct{})
	allowed := map[int]struct{}{22: {}, 3389: {}}
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		port, err := strconv.Atoi(part)
		if err != nil || port <= 0 || port > 65535 {
			return nil, fmt.Errorf("invalid pass-through TCP port %q", part)
		}
		if _, ok := allowed[port]; !ok {
			return nil, fmt.Errorf("pass-through TCP port %d is not allowed; only 22 and 3389 may bypass proxy", port)
		}
		seen[port] = struct{}{}
	}
	// SSH and RDP are the only protocol-level direct exceptions. Management
	// endpoints are bypassed separately and all other TCP is platform-routed.
	return []int{22, 3389}, nil
}

func loadCertPool(path string) (*x509.CertPool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read CA file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, errors.New("CA file contains no certificates")
	}
	return pool, nil
}

func requireLoopback(address string) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("parse listen address: %w", err)
	}
	ip := net.ParseIP(host)
	if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return errors.New("non-loopback listener requires --allow-remote-clients")
	}
	return nil
}

func defaultTerminalID(appID string) string {
	hostname, err := os.Hostname()
	if err != nil || strings.TrimSpace(hostname) == "" {
		hostname = "unknown-host"
	}
	return hostname + ":" + appID
}

func defaultADRBinaryPath() string {
	return strings.TrimSpace(os.Getenv("AGENTICGUARD_ADR_BINARY"))
}

func defaultADRConfigPath() string {
	return strings.TrimSpace(os.Getenv("AGENTICGUARD_ADR_CONFIG"))
}

func listenBridgeSocket(path string) (net.Listener, error) {
	if path == "" {
		return nil, errors.New("trusted bridge socket path is required")
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if len([]byte(absolute)) >= 104 {
		return nil, fmt.Errorf("trusted bridge socket path is too long (%d bytes; macOS limit is 103)", len([]byte(absolute)))
	}
	if err := os.MkdirAll(filepath.Dir(absolute), 0o700); err != nil {
		return nil, fmt.Errorf("create trusted bridge socket directory: %w", err)
	}
	if info, statErr := os.Lstat(absolute); statErr == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("trusted bridge socket path exists and is not a socket: %s", absolute)
		}
		if err := os.Remove(absolute); err != nil {
			return nil, fmt.Errorf("remove stale trusted bridge socket: %w", err)
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return nil, fmt.Errorf("inspect trusted bridge socket: %w", statErr)
	}
	listener, err := net.Listen("unix", absolute)
	if err != nil {
		return nil, fmt.Errorf("listen on trusted bridge socket: %w", err)
	}
	if err := os.Chmod(absolute, 0o600); err != nil {
		_ = listener.Close()
		_ = os.Remove(absolute)
		return nil, fmt.Errorf("restrict trusted bridge socket: %w", err)
	}
	return listener, nil
}

func usage() {
	fmt.Fprintf(os.Stderr, "usage: guard <%s> [flags]\n", strings.Join([]string{
		"run", "status", "gateway-check", "ui", "install", "uninstall", "steer", "credentials", "upgrade",
	}, "|"))
	fmt.Fprintln(os.Stderr, "       guard --uninstall [--yes]")
	fmt.Fprintln(os.Stderr, "       guard ca <install|verify> [flags]")
	fmt.Fprintln(os.Stderr, "       guard credentials unpack --package FILE --output-dir DIR [--password-file FILE]")
	fmt.Fprintln(os.Stderr, "       guard ui [--url http://127.0.0.1:18081/]")
}

func runUpgrade(arguments []string) error {
	if len(arguments) == 0 || arguments[0] != "apply" {
		return errors.New("usage: guard upgrade apply [flags]")
	}
	return upgrade.RunApply(arguments[1:])
}

func defaultUpgradeInstallDir() string {
	if value := strings.TrimSpace(os.Getenv("AGENTICGUARD_INSTALL_DIR")); value != "" {
		return value
	}
	executable, err := os.Executable()
	if err != nil {
		return "/usr/local/agenticguard"
	}
	directory := filepath.Dir(executable)
	if filepath.Base(directory) == "bin" {
		return filepath.Dir(directory)
	}
	return directory
}

func defaultUpgradeControlPath() string {
	if value := strings.TrimSpace(os.Getenv("AGENTICGUARD_CONTROL_PATH")); value != "" {
		return value
	}
	if runtime.GOOS == "windows" {
		if executable, err := os.Executable(); err == nil {
			return filepath.Join(filepath.Dir(executable), "agenticguard-control.ps1")
		}
		return `C:\ProgramData\AgenticGuard\agenticguard-control.ps1`
	}
	const installedControl = "/usr/local/agenticguard/bin/agenticguard-control"
	if _, err := os.Stat(installedControl); err == nil {
		return installedControl
	}
	if runtime.GOOS == "linux" {
		if _, err := os.Stat("/usr/bin/systemctl"); err == nil {
			return "/usr/bin/systemctl"
		}
	}
	return installedControl
}
