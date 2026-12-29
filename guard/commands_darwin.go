//go:build darwin

// macOS command surface: launchd installation, the keychain trust helpers and
// the `open`-based dashboard launcher. Traffic ingestion uses the terminal PF
// bridge; Windows has a separate implementation in commands_windows.go.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"agentic-agent/guard/platform/macos/agent"
	"agentic-agent/internal/assets"
	"agentic-agent/internal/explicit"
	"agentic-agent/internal/macos"
	"agentic-agent/internal/pki"
	"agentic-agent/internal/telemetry"
)

func runStatus(arguments []string) error {
	flags := flag.NewFlagSet("guard status", flag.ContinueOnError)
	stateFile := flags.String("state-file", "./guard-state.json", "circuit-breaker lease file")
	maximumAge := flags.Duration("max-age", 15*time.Second, "maximum accepted lease age")
	system := flags.Bool("system", false, "read the system-wide guard lease")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	if *system && *stateFile == "./guard-state.json" {
		*stateFile = filepath.Join(systemSupportDirectory, "guard-state.json")
	}
	lease, err := agent.LeaseHealth(*stateFile, *maximumAge)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(lease, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(data))
	return nil
}

func runInstall(arguments []string) (returnErr error) {
	flags := flag.NewFlagSet("guard install", flag.ContinueOnError)
	executable := flags.String("executable", "", "absolute path to guard binary")
	listenAddress := flags.String("listen", defaultListen, "local proxy listen address")
	uiListenAddress := flags.String("ui-listen", defaultUIListen, "local dashboard listen address; empty disables the dashboard")
	gatewayAddress := flags.String("gateway", defaultGateway, "gateway host:port")
	gatewayServerName := flags.String("gateway-server-name", "", "gateway TLS server name")
	gatewayConnectRetries := flags.Int("gateway-connect-retries", 2, "retries for transient gateway CONNECT failures")
	originRelayEnabled := flags.Bool("origin-relay", false, "register terminal origin egress relay with the gateway")
	originRelayEgressProxy := flags.String("origin-relay-egress-proxy", "", "HTTP CONNECT proxy used for relayed origin connections")
	originRelayAllPorts := flags.Bool("origin-relay-all-ports", false, "allow arbitrary TCP ports and IP-literal targets through the origin relay")
	passThroughTCPPorts := flags.String("pass-through-tcp-ports", "22,3389", "comma-separated known non-LLM TCP ports that bypass gateway proxying")
	var originRelayDomains []string
	var originRelayPorts []string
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
	flags.Func("origin-relay-port", "destination port authorized for origin relay; repeatable or comma-separated", func(value string) error {
		for _, item := range strings.Split(value, ",") {
			port, parseErr := strconv.Atoi(strings.TrimSpace(item))
			if parseErr != nil || port <= 0 || port > 65535 {
				return fmt.Errorf("invalid origin relay port %q", item)
			}
			originRelayPorts = append(originRelayPorts, strconv.Itoa(port))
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
	gatewayCA := flags.String("gateway-ca", "./gateway-pki/transport-ca.crt", "gateway transport CA")
	clientCert := flags.String("client-cert", "./gateway-pki/guard-client.crt", "guard client certificate")
	clientKey := flags.String("client-key", "./gateway-pki/guard-client.key", "guard client key")
	mitmCA := flags.String("mitm-ca", "./gateway-pki/mitm-ca.crt", "optional MITM CA to register for uninstall")
	installCA := flags.Bool("install-ca", true, "install the MITM CA into the macOS trust store")
	caScope := flags.String("ca-scope", "auto", "MITM CA trust scope: auto, system, or user")
	caKeychain := flags.String("ca-keychain", "", "custom keychain for MITM CA trust installation")
	appID := flags.String(
		"app-id",
		"",
		"AgenticGuard management identity for audit attribution; never used as a process identity fallback",
	)
	teamID := flags.String("team-id", "", "target application team identifier")
	processPath := flags.String("process-path", "", "target executable path")
	terminalID := flags.String("terminal-id", "", "stable terminal identity used by gateway management")
	stateFile := flags.String("state-file", "", "circuit-breaker lease file")
	stateDB := flags.String("state-db", "", "SQLite database for sessions and process policy")
	dbMaxBytes := flags.Int64("db-max-bytes", telemetry.DefaultDatabaseMaxBytes, "maximum combined bytes retained by terminal SQLite databases (hard limit 768 MiB)")
	dbRetention := flags.Duration("db-retention", telemetry.DefaultRetention, "maximum age of terminal SQLite telemetry and analytics (default 168 hours)")
	dbRetainSessions := flags.Int("db-retain-sessions", telemetry.DefaultDatabaseRetainSessions, "optional hard cap on closed sessions; 0 uses time and size limits only")
	bridgeSocket := flags.String("bridge-socket", "", "trusted local bridge Unix socket (defaults next to state file)")
	assetDiscovery := flags.Bool("asset-discovery", true, "discover and synchronize local AI agent assets")
	assetFullScan := flags.Bool("asset-full-scan", true, "scan filesystem metadata during AI asset discovery")
	assetInterval := flags.Duration("asset-interval", 30*time.Second, "AI asset process-state refresh interval")
	assetFullInterval := flags.Duration("asset-full-interval", 15*time.Minute, "full AI asset metadata discovery interval")
	assetTimeout := flags.Duration("asset-timeout", assets.DefaultAssetScanTimeout, "maximum duration of one AI asset discovery scan")
	assetCPUBudget := flags.Float64("asset-cpu-budget", assets.DefaultCPUBudgetPercent, "maximum average CPU budget percentage for continuous AI asset discovery")
	var assetExports assetExportFlags
	flags.Var(&assetExports, "asset-export", "authorized platform export as surface=directory; repeatable")
	var assetAPISources stringListFlag
	flags.Var(&assetAPISources, "asset-api-source", "authorized platform inventory API source JSON; repeatable")
	heartbeatInterval := flags.Duration("heartbeat-interval", explicit.DefaultHeartbeatInterval, "gateway heartbeat interval")
	heartbeatTimeout := flags.Duration("heartbeat-timeout", explicit.DefaultHeartbeatTimeout, "gateway heartbeat probe timeout")
	heartbeatFailures := flags.Int("heartbeat-failures", explicit.DefaultHeartbeatFailureThreshold, "failed reconnect probes between repeated circuit status updates; routing breaks on the first failure")
	launchAgentDir := flags.String("launch-agent-dir", "", "LaunchAgents directory")
	system := flags.Bool("system", false, "install a system LaunchDaemon for all users")
	yes := flags.Bool("yes", false, "skip the confirmation dialog")
	force := flags.Bool("force", false, "replace an existing launch agent")
	load := flags.Bool("load", true, "load the launch agent with launchctl")
	startAtLoad := flags.Bool("start-at-load", true, "start the launch agent automatically when launchd loads it")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	if *appID == "" {
		return errors.New("--app-id is required")
	}
	if *caScope != "auto" && *caScope != "system" && *caScope != "user" {
		return errors.New("--ca-scope must be auto, system, or user")
	}
	if *terminalID == "" {
		*terminalID = defaultTerminalID(*appID)
	}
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
	if *dbMaxBytes <= 0 {
		return errors.New("--db-max-bytes must be positive")
	}
	if *dbRetention <= 0 {
		return errors.New("--db-retention must be positive")
	}
	if *dbRetainSessions < 0 {
		return errors.New("--db-retain-sessions must not be negative")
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
	if *uiListenAddress != "" {
		if err := requireLoopback(*uiListenAddress); err != nil {
			return fmt.Errorf("invalid UI listen address: %w", err)
		}
	}
	if *system && os.Geteuid() != 0 {
		return errors.New("--system installation requires root")
	}
	if *executable == "" {
		absolute, err := os.Executable()
		if err != nil {
			return err
		}
		*executable = absolute
	}
	if !filepath.IsAbs(*executable) {
		return errors.New("--executable must be an absolute path")
	}
	if *system {
		if *launchAgentDir == "" {
			*launchAgentDir = systemLaunchAgentDir
		}
		if *stateFile == "" {
			*stateFile = filepath.Join(systemSupportDirectory, "guard-state.json")
		}
	} else {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		if *launchAgentDir == "" {
			*launchAgentDir = filepath.Join(home, "Library", "LaunchAgents")
		}
		if *stateFile == "" {
			*stateFile = filepath.Join(home, "Library", "Application Support", "AgenticGuard", "guard-state.json")
		}
	}
	if *stateDB == "" {
		*stateDB = filepath.Join(filepath.Dir(*stateFile), "guard.db")
	}
	for _, path := range []*string{gatewayCA, clientCert, clientKey, mitmCA, stateFile, stateDB, launchAgentDir} {
		absolute, err := filepath.Abs(*path)
		if err != nil {
			return err
		}
		*path = absolute
	}
	if *caKeychain != "" {
		absolute, err := filepath.Abs(*caKeychain)
		if err != nil {
			return err
		}
		*caKeychain = absolute
	}
	if err := os.MkdirAll(filepath.Dir(*stateFile), 0o700); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}
	if !*yes {
		allowed, err := macos.Confirm("允许 AgenticGuard 安装后台网络代理 guard？")
		if err != nil {
			return err
		}
		if !allowed {
			return errors.New("installation was not authorized")
		}
	}

	logDirectory := filepath.Dir(*stateFile)
	if *system {
		logDirectory = systemLogDirectory
	}
	if err := os.MkdirAll(logDirectory, 0o755); err != nil {
		return fmt.Errorf("create log directory: %w", err)
	}
	standardOutPath := filepath.Join(logDirectory, "guard.stdout.log")
	standardErrPath := filepath.Join(logDirectory, "guard.stderr.log")
	daemonArguments := []string{
		"run",
		"--listen", *listenAddress,
		"--ui-listen", *uiListenAddress,
		"--gateway", *gatewayAddress,
		"--gateway-ca", *gatewayCA,
		"--client-cert", *clientCert,
		"--client-key", *clientKey,
		"--app-id", *appID,
		"--terminal-id", *terminalID,
		"--state-file", *stateFile,
		"--state-db", *stateDB,
		"--db-max-bytes", strconv.FormatInt(*dbMaxBytes, 10),
		"--db-retention", dbRetention.String(),
		"--db-retain-sessions", strconv.Itoa(*dbRetainSessions),
		fmt.Sprintf("--asset-discovery=%t", *assetDiscovery),
		fmt.Sprintf("--asset-full-scan=%t", *assetFullScan),
		"--asset-interval", assetInterval.String(),
		"--asset-full-interval", assetFullInterval.String(),
		"--asset-timeout", assetTimeout.String(),
		"--asset-cpu-budget", strconv.FormatFloat(*assetCPUBudget, 'f', -1, 64),
		"--heartbeat-interval", heartbeatInterval.String(),
		"--heartbeat-timeout", heartbeatTimeout.String(),
		"--heartbeat-failures", strconv.Itoa(*heartbeatFailures),
		"--gateway-connect-retries", strconv.Itoa(*gatewayConnectRetries),
	}
	daemonArguments = append(daemonArguments, assetExports.pairs()...)
	daemonArguments = append(daemonArguments, assetAPISources.pairs("--asset-api-source")...)
	if *gatewayServerName != "" {
		daemonArguments = append(daemonArguments, "--gateway-server-name", *gatewayServerName)
	}
	if *teamID != "" {
		daemonArguments = append(daemonArguments, "--team-id", *teamID)
	}
	if *processPath != "" {
		daemonArguments = append(daemonArguments, "--process-path", *processPath)
	}
	if *originRelayEgressProxy != "" {
		daemonArguments = append(daemonArguments, "--origin-relay-egress-proxy", *originRelayEgressProxy)
	}
	if *originRelayEnabled {
		daemonArguments = append(daemonArguments, "--origin-relay")
		if *originRelayAllPorts {
			daemonArguments = append(daemonArguments, "--origin-relay-all-ports")
		}
		for _, domain := range originRelayDomains {
			daemonArguments = append(daemonArguments, "--origin-relay-domain", domain)
		}
		for _, port := range originRelayPorts {
			daemonArguments = append(daemonArguments, "--origin-relay-port", port)
		}
		for _, cidr := range originRelayCIDRs {
			daemonArguments = append(daemonArguments, "--origin-relay-cidr", cidr)
		}
	}
	if strings.TrimSpace(*passThroughTCPPorts) != "" {
		daemonArguments = append(daemonArguments, "--pass-through-tcp-ports", *passThroughTCPPorts)
	}
	if *bridgeSocket == "" {
		*bridgeSocket = filepath.Join(filepath.Dir(*stateFile), "guard.sock")
	}
	daemonArguments = append(daemonArguments, "--bridge-socket", *bridgeSocket)
	plist, err := agent.RenderLaunchAgent(agent.LaunchAgentConfig{
		Label:            defaultStateLabel,
		Executable:       *executable,
		Arguments:        daemonArguments,
		StandardOutPath:  standardOutPath,
		StandardErrPath:  standardErrPath,
		WorkingDirectory: filepath.Dir(*stateFile),
		RunAtLoad:        startAtLoad,
	})
	if err != nil {
		return err
	}
	path, err := agent.InstallLaunchAgent(*launchAgentDir, defaultStateLabel+".plist", plist, *force)
	if err != nil {
		return err
	}
	manifest := agent.InstallManifest{
		Label:           defaultStateLabel,
		Scope:           agent.ScopeUser,
		InstalledAt:     time.Now().UTC(),
		Executable:      *executable,
		LaunchAgentPath: path,
		StateFile:       *stateFile,
		StateDB:         *stateDB,
		StandardOutPath: standardOutPath,
		StandardErrPath: standardErrPath,
	}
	if *system {
		manifest.Scope = agent.ScopeSystem
	}
	certificateCopyPath := ""
	if certificate, certErr := pki.ReadCertificate(*mitmCA); certErr == nil {
		certificateCopy := filepath.Join(filepath.Dir(*stateFile), "agenticguard-mitm-ca.crt")
		certificateCopyPath = certificateCopy
		certificatePEM, readErr := os.ReadFile(*mitmCA)
		if readErr != nil {
			_ = os.Remove(path)
			return fmt.Errorf("copy MITM CA: %w", readErr)
		}
		if writeErr := os.WriteFile(certificateCopy, certificatePEM, 0o644); writeErr != nil {
			_ = os.Remove(path)
			return fmt.Errorf("store MITM CA copy: %w", writeErr)
		}
		manifest.MITMCAPath = certificateCopy
		manifest.MITMCAFingerprint = pki.CertificateSHA256(certificate)
	} else if !errors.Is(certErr, os.ErrNotExist) {
		return fmt.Errorf("read MITM CA for install manifest: %w", certErr)
	}
	useSystemTrust := *system
	if *caScope == "system" {
		useSystemTrust = true
	} else if *caScope == "user" {
		useSystemTrust = false
	}
	if useSystemTrust && *caKeychain != "" {
		return errors.New("--ca-keychain cannot be combined with System.keychain trust")
	}
	installedTrustOptions := macos.RemoveTrustOptions{
		CertificatePath: *mitmCA,
		Keychain:        *caKeychain,
		System:          useSystemTrust,
	}
	installedCA := false
	if *installCA {
		if certificateCopyPath == "" {
			_ = os.Remove(path)
			return fmt.Errorf("MITM CA is required when --install-ca=true: %s", *mitmCA)
		}
		trustOptions := macos.TrustOptions{
			CertificatePath: *mitmCA,
			Keychain:        *caKeychain,
			System:          installedTrustOptions.System,
		}
		trusted, trustErr := macos.RootCATrusted(context.Background(), trustOptions)
		if trustErr != nil || !trusted {
			if err := macos.InstallRootCA(context.Background(), trustOptions); err != nil {
				_ = os.Remove(path)
				_ = os.Remove(certificateCopyPath)
				return fmt.Errorf("install MITM CA into trust store: %w", err)
			}
			installedCA = true
		}
		defer func() {
			if returnErr == nil || !installedCA {
				return
			}
			if _, err := macos.RemoveRootCA(context.Background(), installedTrustOptions); err != nil {
				log.Printf("rollback MITM CA trust: %v", err)
			}
		}()
	}
	if err := agent.WriteInstallManifest(*stateFile, manifest); err != nil {
		_ = os.Remove(path)
		if certificateCopyPath != "" {
			_ = os.Remove(certificateCopyPath)
		}
		return fmt.Errorf("write install manifest: %w", err)
	}
	fmt.Printf("installed launch agent: %s\n", path)
	if *load {
		domain := fmt.Sprintf("gui/%d", os.Getuid())
		service := fmt.Sprintf("%s/%s", domain, defaultStateLabel)
		if *system {
			domain = "system"
			service = "system/" + defaultStateLabel
		}
		if *force {
			_ = exec.Command("launchctl", "bootout", service).Run()
		}
		var lastOutput []byte
		var lastErr error
		for attempt := 0; attempt < 3; attempt++ {
			command := exec.Command("launchctl", "bootstrap", domain, path)
			lastOutput, lastErr = command.CombinedOutput()
			if lastErr == nil {
				break
			}
			time.Sleep(time.Duration(attempt+1) * 500 * time.Millisecond)
		}
		if lastErr != nil {
			return fmt.Errorf("launchctl bootstrap: %w: %s", lastErr, strings.TrimSpace(string(lastOutput)))
		}
	}
	return nil
}

func runUninstall(arguments []string) error {
	flags := flag.NewFlagSet("guard uninstall", flag.ContinueOnError)
	launchAgentDir := flags.String("launch-agent-dir", "", "LaunchAgents directory")
	stateFile := flags.String("state-file", "", "circuit-breaker lease and manifest location")
	system := flags.Bool("system", false, "uninstall the system LaunchDaemon shared by all users")
	yes := flags.Bool("yes", false, "skip the confirmation dialog")
	load := flags.Bool("load", true, "unload the launch agent with launchctl")
	removeCA := flags.Bool("remove-ca", true, "remove the registered AgenticGuard MITM root CA")
	preserveStateDB := flags.Bool("preserve-state-db", false, "keep the guard SQLite database during an upgrade")
	mitmCA := flags.String("mitm-ca", "", "override the registered MITM CA certificate")
	caScope := flags.String("ca-scope", "auto", "CA trust scope: auto, system, or user")
	caKeychain := flags.String("ca-keychain", "", "custom keychain containing the registered CA")
	caPrompt := flags.Bool("ca-prompt", true, "request macOS administrator authorization for System.keychain")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	if *caScope != "auto" && *caScope != "system" && *caScope != "user" {
		return errors.New("--ca-scope must be auto, system, or user")
	}
	if *system && os.Geteuid() != 0 {
		return errors.New("--system uninstall requires root")
	}
	if !*yes {
		allowed, err := macos.Confirm("停用 AgenticGuard guard 并清理其安装文件与已注册 CA？")
		if err != nil {
			return err
		}
		if !allowed {
			return errors.New("uninstall was not authorized")
		}
	}
	if *system {
		if *launchAgentDir == "" {
			*launchAgentDir = systemLaunchAgentDir
		}
		if *stateFile == "" {
			*stateFile = filepath.Join(systemSupportDirectory, "guard-state.json")
		}
	} else {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		if *launchAgentDir == "" {
			*launchAgentDir = filepath.Join(home, "Library", "LaunchAgents")
		}
		if *stateFile == "" {
			*stateFile = filepath.Join(home, "Library", "Application Support", "AgenticGuard", "guard-state.json")
		}
	}
	absoluteStateFile, err := filepath.Abs(*stateFile)
	if err != nil {
		return err
	}
	*stateFile = absoluteStateFile

	manifest := agent.InstallManifest{
		Label:           defaultStateLabel,
		Scope:           agent.ScopeUser,
		LaunchAgentPath: filepath.Join(*launchAgentDir, defaultStateLabel+".plist"),
		StateFile:       *stateFile,
		StateDB:         filepath.Join(filepath.Dir(*stateFile), "guard.db"),
		StandardOutPath: filepath.Join(filepath.Dir(*stateFile), "guard.stdout.log"),
		StandardErrPath: filepath.Join(filepath.Dir(*stateFile), "guard.stderr.log"),
	}
	if *system {
		manifest.Scope = agent.ScopeSystem
	}
	recorded, loadErr := agent.LoadInstallManifest(*stateFile)
	if loadErr == nil {
		manifest = recorded
		if manifest.Scope == "" {
			manifest.Scope = agent.ScopeUser
		}
		if manifest.StateFile == "" {
			manifest.StateFile = *stateFile
		}
	} else if !errors.Is(loadErr, os.ErrNotExist) {
		return fmt.Errorf("load install manifest: %w", loadErr)
	}

	var cleanupErrors []error
	if *load {
		domain := fmt.Sprintf("gui/%d", os.Getuid())
		if manifest.Scope == agent.ScopeSystem {
			domain = "system"
		}
		// Always attempt to retire the legacy transparent LaunchDaemon. It is
		// cleanup-only compatibility and is never installed by current releases.
		labels := []string{defaultStateLabel, legacyTransparentLabel}
		for _, label := range labels {
			service := domain + "/" + label
			if output, bootoutErr := exec.Command("launchctl", "bootout", service).CombinedOutput(); bootoutErr != nil {
				log.Printf("launchctl bootout %s: %v: %s", service, bootoutErr, strings.TrimSpace(string(output)))
			}
		}
		anchorPath := filepath.Join(filepath.Dir(*stateFile), "runtime", "pf-anchor")
		scopedPFAnchorOwned := false
		if anchorBytes, readErr := os.ReadFile(anchorPath); readErr == nil {
			anchor := strings.TrimSpace(string(anchorBytes))
			if validScopedPFAnchor(anchor) {
				scopedPFAnchorOwned = true
				if output, flushErr := exec.Command(
					"/sbin/pfctl",
					"-a",
					anchor,
					"-F",
					"all",
				).CombinedOutput(); flushErr != nil {
					log.Printf("flush terminal-scoped PF anchor %s during uninstall: %v: %s", anchor, flushErr, strings.TrimSpace(string(output)))
				}
			}
		}
		if scopedPFAnchorOwned {
			for _, stateArgs := range [][]string{
				{"-k", "0.0.0.0/0", "-k", "127.0.0.2"},
				{"-k", "127.0.0.2"},
				{"-k", "::/0", "-k", "::1"},
			} {
				if output, clearErr := exec.Command("/sbin/pfctl", stateArgs...).CombinedOutput(); clearErr != nil {
					log.Printf("clear redirected PF states during uninstall: %v: %s", clearErr, strings.TrimSpace(string(output)))
				}
			}
			if output, aliasErr := exec.Command(
				"/sbin/ifconfig",
				"lo0",
				"-alias",
				"127.0.0.2",
			).CombinedOutput(); aliasErr != nil {
				log.Printf("remove AgenticGuard loopback alias during uninstall: %v: %s", aliasErr, strings.TrimSpace(string(output)))
			}
		}
	}

	caPath := manifest.MITMCAPath
	caRemovalFailed := false
	if *mitmCA != "" {
		caPath, err = filepath.Abs(*mitmCA)
		if err != nil {
			return err
		}
		if filepath.Clean(caPath) == filepath.Join(filepath.Dir(manifest.StateFile), "agenticguard-mitm-ca.crt") {
			manifest.MITMCAPath = caPath
		}
	}
	if *removeCA && caPath != "" {
		if _, statErr := os.Stat(caPath); statErr == nil {
			removed, removeErr := removeRegisteredCA(caPath, *caScope, *caKeychain, *caPrompt)
			if removeErr != nil {
				cleanupErrors = append(cleanupErrors, fmt.Errorf("remove MITM CA: %w", removeErr))
				caRemovalFailed = true
			} else if removed {
				fmt.Printf("removed MITM CA from trust store: %s\n", caPath)
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			cleanupErrors = append(cleanupErrors, fmt.Errorf("stat MITM CA: %w", statErr))
		}
	}

	cleanupManifest := manifest
	if *preserveStateDB {
		cleanupManifest.StateDB = ""
	}
	if caRemovalFailed {
		// Preserve the public certificate so a later uninstall can retry
		// trust removal without retaining any other runtime state.
		cleanupManifest.MITMCAPath = ""
	}
	removedFiles, removeErr := agent.RemoveInstallArtifacts(cleanupManifest)
	if removeErr != nil {
		cleanupErrors = append(cleanupErrors, removeErr)
	}
	for _, path := range removedFiles {
		fmt.Printf("removed: %s\n", path)
	}
	if caRemovalFailed && caPath != "" {
		fmt.Printf("retained CA certificate for retry: %s\n", caPath)
		scopeFlag := ""
		if manifest.Scope == agent.ScopeSystem {
			scopeFlag = "--system "
		}
		fmt.Printf("retry with: guard --uninstall %s--mitm-ca %q --state-file %q\n", scopeFlag, caPath, *stateFile)
	}
	if len(cleanupErrors) > 0 {
		return errors.Join(cleanupErrors...)
	}
	return nil
}

func removeRegisteredCA(certificatePath, scope, keychain string, prompt bool) (bool, error) {
	ctx := context.Background()
	if keychain != "" {
		return macos.RemoveRootCA(ctx, macos.RemoveTrustOptions{
			CertificatePath: certificatePath,
			Keychain:        keychain,
		})
	}
	removed := false
	if scope == "auto" || scope == "system" {
		wasRemoved, err := macos.RemoveRootCA(ctx, macos.RemoveTrustOptions{
			CertificatePath: certificatePath,
			System:          true,
			Prompt:          prompt,
		})
		if err != nil {
			return removed, err
		}
		removed = removed || wasRemoved
	}
	if scope == "auto" || scope == "user" {
		userKeychain, err := userLoginKeychain()
		if err != nil {
			return removed, err
		}
		if userKeychain != "" {
			wasRemoved, err := macos.RemoveRootCA(ctx, macos.RemoveTrustOptions{
				CertificatePath: certificatePath,
				Keychain:        userKeychain,
			})
			if err != nil {
				return removed, err
			}
			removed = removed || wasRemoved
		}
	}
	return removed, nil
}

func userLoginKeychain() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	for _, name := range []string{"login.keychain-db", "login.keychain"} {
		path := filepath.Join(home, "Library", "Keychains", name)
		if _, err := os.Stat(path); err == nil {
			return path, nil
		}
	}
	return "", nil
}

// grantBridgeAccess is a no-op on macOS: the bridge socket is created with mode 0600.
func grantBridgeAccess(string) {}

func runSteer([]string) error {
	return errors.New("guard steer (DLL injection) is only supported on Windows")
}

func runUI(arguments []string) error {
	flags := flag.NewFlagSet("guard ui", flag.ContinueOnError)
	dashboardURL := flags.String("url", "http://"+defaultUIListen+"/", "guard dashboard URL")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	parsed, err := url.Parse(*dashboardURL)
	if err != nil || parsed.Scheme != "http" || parsed.Host == "" {
		return errors.New("--url must be a local HTTP URL")
	}
	if err := requireLoopback(parsed.Host); err != nil {
		return fmt.Errorf("UI URL must use loopback: %w", err)
	}
	if parsed.Host == defaultUIListen {
		if desktopApp := findDesktopApp(); desktopApp != "" {
			fmt.Println(desktopApp)
			return exec.Command("/usr/bin/open", desktopApp).Run()
		}
	}
	fmt.Println(*dashboardURL)
	return exec.Command("/usr/bin/open", *dashboardURL).Run()
}

func findDesktopApp() string {
	var candidates []string
	if configured := strings.TrimSpace(os.Getenv("AGENTICGUARD_DESKTOP_APP")); configured != "" {
		candidates = append(candidates, configured)
	}
	candidates = append(candidates, "/Applications/AgenticGuard.app")
	if home, err := os.UserHomeDir(); err == nil {
		candidates = append(candidates, filepath.Join(home, "Applications", "AgenticGuard.app"))
	}
	for _, candidate := range candidates {
		if info, err := os.Stat(candidate); err == nil && info.IsDir() {
			return candidate
		}
	}
	return ""
}

func runCA(arguments []string) error {
	if len(arguments) == 0 {
		return errors.New("ca command must be install or verify")
	}
	switch arguments[0] {
	case "install":
		flags := flag.NewFlagSet("guard ca install", flag.ContinueOnError)
		certificate := flags.String("cert", "./gateway-pki/mitm-ca.crt", "MITM CA certificate")
		system := flags.Bool("system", false, "install into System.keychain")
		prompt := flags.Bool("prompt", false, "request administrator authorization")
		keychain := flags.String("keychain", "", "custom keychain for isolated testing")
		if err := flags.Parse(arguments[1:]); err != nil {
			return err
		}
		absolute, err := filepath.Abs(*certificate)
		if err != nil {
			return err
		}
		if err := macos.InstallRootCA(context.Background(), macos.TrustOptions{
			CertificatePath: absolute,
			Keychain:        *keychain,
			System:          *system,
			Prompt:          *prompt,
		}); err != nil {
			return err
		}
		fmt.Printf("installed MITM CA: %s\n", absolute)
		return nil
	case "verify":
		flags := flag.NewFlagSet("guard ca verify", flag.ContinueOnError)
		certificate := flags.String("cert", "./gateway-pki/mitm-ca.crt", "MITM CA certificate")
		leaf := flags.String("leaf", "", "optional leaf certificate")
		host := flags.String("host", "", "TLS host name")
		keychain := flags.String("keychain", "", "optional keychain")
		if err := flags.Parse(arguments[1:]); err != nil {
			return err
		}
		absolute, err := filepath.Abs(*certificate)
		if err != nil {
			return err
		}
		return macos.VerifyRootCA(context.Background(), absolute, *leaf, *host, *keychain)
	default:
		return fmt.Errorf("unknown ca command %q", arguments[0])
	}
}
