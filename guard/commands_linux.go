//go:build linux

package main

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"agentic-agent/internal/lease"
	"agentic-agent/internal/telemetry"
)

const (
	linuxGuardUnitName    = "agenticguard-guard.service"
	linuxGuardUnitPath    = "/etc/systemd/system/" + linuxGuardUnitName
	linuxGuardSliceName   = "agenticguard-guard.slice"
	linuxGuardSlicePath   = "/etc/systemd/system/" + linuxGuardSliceName
	linuxProductSliceName = "agenticguard-product.slice"
	linuxProductSlicePath = "/etc/systemd/system/" + linuxProductSliceName
	linuxDefaultInstall   = "/usr/local/lib/agenticguard"
	linuxDefaultConfig    = "/etc/agenticguard"
	linuxDefaultState     = "/var/lib/agenticguard"
	linuxSystemCACertPath = "/usr/local/share/ca-certificates/agenticguard-mitm.crt"
	linuxCgroupRoot       = "/sys/fs/cgroup"
	linuxDefaultCgroup    = linuxCgroupRoot
)

type linuxInstallOptions struct {
	Executable             string
	InstallDir             string
	ConfigDir              string
	StateDir               string
	ListenAddress          string
	UIListenAddress        string
	GatewayAddress         string
	GatewayServerName      string
	GatewayCA              string
	ClientCert             string
	ClientKey              string
	AppID                  string
	TeamID                 string
	TerminalID             string
	AssetHomes             directoryListFlag
	RuntimeCaptureEnabled  bool
	RuntimeCaptureCgroup   string
	NetworkInterceptMode   string
	NetworkInterceptCgroup string
	PassThroughTCPPorts    string
	OriginRelayEnabled     bool
	OriginRelayDomains     string
	OriginRelayPorts       string
	OriginRelayCIDRs       string
	OriginRelayEgress      string
	OriginRelayAllPorts    bool
	SkipCAInstall          bool
	NoStart                bool
	UnitPath               string
	SystemCACertPath       string
}

func defaultLinuxInstallOptions() linuxInstallOptions {
	executable, _ := os.Executable()
	return linuxInstallOptions{
		Executable:             executable,
		InstallDir:             linuxDefaultInstall,
		ConfigDir:              linuxDefaultConfig,
		StateDir:               linuxDefaultState,
		ListenAddress:          defaultListen,
		UIListenAddress:        defaultUIListen,
		GatewayAddress:         "gateway.example:8443",
		GatewayServerName:      "gateway",
		GatewayCA:              "./gateway-pki/transport-ca.crt",
		ClientCert:             "./gateway-pki/guard-client.crt",
		ClientKey:              "./gateway-pki/guard-client.key",
		AppID:                  "com.agenticguard.linux",
		RuntimeCaptureEnabled:  false,
		RuntimeCaptureCgroup:   defaultRuntimeCaptureCgroupPath(),
		NetworkInterceptMode:   "auto",
		NetworkInterceptCgroup: linuxDefaultCgroup,
		PassThroughTCPPorts:    "22,3389",
		OriginRelayEnabled:     false,
		OriginRelayDomains:     "*",
		OriginRelayAllPorts:    false,
		UnitPath:               linuxGuardUnitPath,
		SystemCACertPath:       linuxSystemCACertPath,
	}
}

func runStatus(arguments []string) error {
	flags := flag.NewFlagSet("guard status", flag.ContinueOnError)
	stateFile := flags.String("state-file", "./guard-state.json", "circuit-breaker lease file")
	maximumAge := flags.Duration("max-age", 15*time.Second, "maximum accepted lease age")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	value, err := lease.Health(*stateFile, *maximumAge)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(data))
	return nil
}

func runInstall(arguments []string) error {
	if os.Geteuid() != 0 {
		return errors.New("guard install on Linux requires root")
	}
	options := defaultLinuxInstallOptions()
	flags := flag.NewFlagSet("guard install", flag.ContinueOnError)
	flags.StringVar(&options.Executable, "executable", options.Executable, "guard executable to install")
	flags.StringVar(&options.InstallDir, "install-dir", options.InstallDir, "installed guard binary directory")
	flags.StringVar(&options.ConfigDir, "config-dir", options.ConfigDir, "Guard configuration and certificate directory")
	flags.StringVar(&options.StateDir, "state-dir", options.StateDir, "Guard state, SQLite, and socket directory")
	flags.StringVar(&options.ListenAddress, "listen", options.ListenAddress, "local HTTP proxy listen address")
	flags.StringVar(&options.UIListenAddress, "ui-listen", options.UIListenAddress, "local dashboard listen address")
	flags.StringVar(&options.GatewayAddress, "gateway", options.GatewayAddress, "gateway host:port")
	flags.StringVar(&options.GatewayServerName, "gateway-server-name", options.GatewayServerName, "gateway TLS server name")
	flags.StringVar(&options.GatewayCA, "gateway-ca", options.GatewayCA, "gateway transport CA certificate")
	flags.StringVar(&options.ClientCert, "client-cert", options.ClientCert, "guard mTLS certificate")
	flags.StringVar(&options.ClientKey, "client-key", options.ClientKey, "guard mTLS private key")
	flags.StringVar(
		&options.AppID,
		"app-id",
		options.AppID,
		"AgenticGuard management identity for audit attribution; never used as a process identity fallback",
	)
	flags.StringVar(&options.TeamID, "team-id", options.TeamID, "default application team identity")
	flags.StringVar(&options.TerminalID, "terminal-id", options.TerminalID, "stable terminal identity")
	flags.Var(&options.AssetHomes, "asset-home", "user home directory to inventory; repeatable")
	flags.BoolVar(&options.RuntimeCaptureEnabled, "runtime-capture", options.RuntimeCaptureEnabled, "enable AI Agent runtime event collection (ADR)")
	flags.StringVar(&options.RuntimeCaptureCgroup, "runtime-capture-cgroup", options.RuntimeCaptureCgroup, "absolute cgroup v2 directory used as the ADR capture scope")
	flags.StringVar(&options.NetworkInterceptMode, "network-intercept-mode", options.NetworkInterceptMode, "native TCP interception backend: auto, ebpf, or nftables")
	flags.StringVar(&options.NetworkInterceptCgroup, "network-intercept-cgroup", options.NetworkInterceptCgroup, "cgroup v2 scope for native eBPF interception; production uses the system root")
	flags.StringVar(&options.PassThroughTCPPorts, "pass-through-tcp-ports", options.PassThroughTCPPorts, "hard direct TCP ports; 22 and 3389 are always retained")
	flags.BoolVar(&options.OriginRelayEnabled, "origin-relay", options.OriginRelayEnabled, "register terminal origin egress relay with the gateway")
	flags.StringVar(&options.OriginRelayDomains, "origin-relay-domains", options.OriginRelayDomains, "comma-separated domains authorized for terminal relay")
	flags.StringVar(&options.OriginRelayPorts, "origin-relay-ports", options.OriginRelayPorts, "comma-separated relay destination ports when all-ports is disabled")
	flags.StringVar(&options.OriginRelayCIDRs, "origin-relay-cidrs", options.OriginRelayCIDRs, "comma-separated resolved destination CIDRs authorized for terminal relay")
	flags.StringVar(&options.OriginRelayEgress, "origin-relay-egress-proxy", options.OriginRelayEgress, "HTTP CONNECT proxy used by the terminal relay")
	flags.BoolVar(&options.OriginRelayAllPorts, "origin-relay-all-ports", options.OriginRelayAllPorts, "allow arbitrary TCP ports through the terminal relay")
	flags.BoolVar(&options.SkipCAInstall, "skip-ca-install", false, "do not add the MITM CA to the system trust store")
	flags.BoolVar(&options.NoStart, "no-start", false, "install files without enabling or starting the service")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	if err := validateLinuxInstallOptions(&options); err != nil {
		return err
	}
	if options.TerminalID == "" {
		options.TerminalID = defaultTerminalID(options.AppID)
	}

	binaryPath := filepath.Join(options.InstallDir, "guard")
	configCertDir := filepath.Join(options.ConfigDir, "certs")
	if err := os.MkdirAll(configCertDir, 0o700); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	if err := os.Chmod(filepath.Dir(configCertDir), 0o700); err != nil {
		return fmt.Errorf("secure config directory: %w", err)
	}
	if err := os.Chmod(configCertDir, 0o700); err != nil {
		return fmt.Errorf("secure certificate directory: %w", err)
	}
	if err := os.MkdirAll(options.StateDir, 0o700); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}
	if err := os.Chmod(options.StateDir, 0o700); err != nil {
		return fmt.Errorf("secure state directory: %w", err)
	}
	if err := copyInstallFile(options.Executable, binaryPath, 0o755); err != nil {
		return fmt.Errorf("install guard binary: %w", err)
	}
	installedGatewayCA := filepath.Join(configCertDir, "transport-ca.crt")
	installedClientCert := filepath.Join(configCertDir, "guard-client.crt")
	installedClientKey := filepath.Join(configCertDir, "guard-client.key")
	if err := copyInstallFile(options.GatewayCA, installedGatewayCA, 0o644); err != nil {
		return fmt.Errorf("install gateway CA: %w", err)
	}
	if err := copyInstallFile(options.ClientCert, installedClientCert, 0o644); err != nil {
		return fmt.Errorf("install guard certificate: %w", err)
	}
	if err := copyInstallFile(options.ClientKey, installedClientKey, 0o600); err != nil {
		return fmt.Errorf("install guard private key: %w", err)
	}
	caSource := options.GatewayCA
	if !options.SkipCAInstall {
		mitmCert := filepath.Join(filepath.Dir(options.GatewayCA), "mitm-ca.crt")
		if err := installLinuxCA(mitmCert, options.SystemCACertPath); err != nil {
			return err
		}
		caSource = mitmCert
	}

	runArgs := append([]string{binaryPath}, linuxGuardRunArguments(options, configCertDir)...)
	unit := renderLinuxSystemdUnit(options.StateDir, runArgs)
	if err := atomicWriteFile(
		linuxGuardSlicePath,
		[]byte(renderLinuxGuardSliceUnit()),
		0o644,
	); err != nil {
		return fmt.Errorf("write Guard systemd slice: %w", err)
	}
	if err := atomicWriteFile(
		linuxProductSlicePath,
		[]byte(renderLinuxSliceUnit()),
		0o644,
	); err != nil {
		return fmt.Errorf("write systemd slice: %w", err)
	}
	if err := atomicWriteFile(options.UnitPath, []byte(unit), 0o644); err != nil {
		return fmt.Errorf("write systemd unit: %w", err)
	}
	if output, err := exec.Command("systemctl", "daemon-reload").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl daemon-reload: %w: %s", err, strings.TrimSpace(string(output)))
	}
	if !options.NoStart {
		if output, err := exec.Command("systemctl", "enable", linuxGuardUnitName).CombinedOutput(); err != nil {
			return fmt.Errorf("enable %s: %w: %s", linuxGuardUnitName, err, strings.TrimSpace(string(output)))
		}
		if output, err := exec.Command("systemctl", "restart", linuxGuardUnitName).CombinedOutput(); err != nil {
			return fmt.Errorf("restart %s: %w: %s", linuxGuardUnitName, err, strings.TrimSpace(string(output)))
		}
	}
	fmt.Printf("installed %s\n", binaryPath)
	fmt.Printf("systemd unit: %s\n", options.UnitPath)
	fmt.Printf("gateway: %s\n", options.GatewayAddress)
	if caSource != "" {
		fmt.Printf("MITM CA source: %s\n", caSource)
	}
	if !options.NoStart {
		fmt.Printf("service: systemctl status %s\n", linuxGuardUnitName)
	}
	return nil
}

func runUninstall(arguments []string) error {
	if os.Geteuid() != 0 {
		return errors.New("guard uninstall on Linux requires root")
	}
	installDir := linuxDefaultInstall
	configDir := linuxDefaultConfig
	stateDir := linuxDefaultState
	unitPath := linuxGuardUnitPath
	systemCACertPath := linuxSystemCACertPath
	confirmed := false
	purge := false
	flags := flag.NewFlagSet("guard uninstall", flag.ContinueOnError)
	flags.StringVar(&installDir, "install-dir", installDir, "installed guard binary directory")
	flags.StringVar(&configDir, "config-dir", configDir, "Guard configuration directory")
	flags.StringVar(&stateDir, "state-dir", stateDir, "Guard state directory")
	flags.StringVar(&unitPath, "unit-path", unitPath, "systemd unit path")
	flags.StringVar(&systemCACertPath, "system-ca-cert", systemCACertPath, "installed MITM CA path")
	flags.BoolVar(&confirmed, "yes", false, "confirm removal")
	flags.BoolVar(&purge, "purge", false, "also remove Guard state and SQLite history")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	if !confirmed {
		return errors.New("uninstall not confirmed; rerun with --yes")
	}
	_, _ = exec.Command("systemctl", "disable", "--now", linuxGuardUnitName).CombinedOutput()
	if err := removeExactFile(unitPath); err != nil {
		return err
	}
	_, _ = exec.Command("systemctl", "daemon-reload").CombinedOutput()
	if err := removeExactFile(filepath.Join(installDir, "guard")); err != nil {
		return err
	}
	if err := removeLinuxCA(systemCACertPath); err != nil {
		return err
	}
	if err := removeExactDirectory(configDir); err != nil {
		return err
	}
	if purge {
		if err := removeExactDirectory(stateDir); err != nil {
			return err
		}
	}
	fmt.Println("AgenticGuard Linux Guard removed")
	if !purge {
		fmt.Printf("state preserved at %s (use --purge to remove)\n", stateDir)
	}
	return nil
}

func runTransparent([]string) error {
	return errors.New("transparent steering is not available in the Linux desktop build")
}

func runSteer([]string) error {
	return errors.New("process injection is not available in the Linux desktop build")
}

func runUI(arguments []string) error {
	flags := flag.NewFlagSet("guard ui", flag.ContinueOnError)
	url := flags.String("url", "http://"+defaultUIListen+"/", "guard dashboard URL")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	if xdgOpen, err := exec.LookPath("xdg-open"); err == nil {
		return exec.Command(xdgOpen, *url).Start()
	}
	fmt.Println(*url)
	return nil
}

func runCA(arguments []string) error {
	if len(arguments) == 0 {
		return errors.New("usage: guard ca <install|verify>")
	}
	command := arguments[0]
	flags := flag.NewFlagSet("guard ca "+command, flag.ContinueOnError)
	certPath := flags.String("cert", "", "CA certificate PEM")
	systemPath := flags.String("system-cert", linuxSystemCACertPath, "system CA destination")
	if err := flags.Parse(arguments[1:]); err != nil {
		return err
	}
	if strings.TrimSpace(*certPath) == "" {
		return errors.New("--cert is required")
	}
	switch command {
	case "install":
		if os.Geteuid() != 0 {
			return errors.New("guard ca install on Linux requires root")
		}
		return installLinuxCA(*certPath, *systemPath)
	case "verify":
		return verifyLinuxCA(*certPath, *systemPath)
	default:
		return fmt.Errorf("unsupported ca command %q", command)
	}
}

var sharedLinuxProcessResolver struct {
	once     sync.Once
	resolver telemetry.ProcessResolver
}

func newProcessResolver() telemetry.ProcessResolver {
	sharedLinuxProcessResolver.once.Do(func() {
		sharedLinuxProcessResolver.resolver = telemetry.NewCachedNetlinkResolver(10 * time.Second)
	})
	return sharedLinuxProcessResolver.resolver
}

func grantBridgeAccess(string) {}

func validateLinuxInstallOptions(options *linuxInstallOptions) error {
	for name, value := range map[string]string{
		"executable":  options.Executable,
		"install-dir": options.InstallDir,
		"config-dir":  options.ConfigDir,
		"state-dir":   options.StateDir,
		"gateway-ca":  options.GatewayCA,
		"client-cert": options.ClientCert,
		"client-key":  options.ClientKey,
		"unit-path":   options.UnitPath,
	} {
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("--%s is required", name)
		}
	}
	for name, path := range map[string]string{
		"executable":  options.Executable,
		"gateway-ca":  options.GatewayCA,
		"client-cert": options.ClientCert,
		"client-key":  options.ClientKey,
	} {
		info, err := os.Stat(path)
		if err != nil {
			return fmt.Errorf("--%s: %w", name, err)
		}
		if info.IsDir() {
			return fmt.Errorf("--%s must be a file", name)
		}
	}
	switch strings.ToLower(strings.TrimSpace(options.NetworkInterceptMode)) {
	case "auto", "ebpf", "nftables":
	default:
		return fmt.Errorf("unsupported --network-intercept-mode %q", options.NetworkInterceptMode)
	}
	nativeCgroup := filepath.Clean(strings.TrimSpace(options.NetworkInterceptCgroup))
	if nativeCgroup == "." || !filepath.IsAbs(nativeCgroup) ||
		(nativeCgroup != linuxCgroupRoot &&
			!strings.HasPrefix(nativeCgroup, linuxCgroupRoot+"/")) {
		return errors.New("--network-intercept-cgroup must be /sys/fs/cgroup for full-TCP capture or a test-only cgroup below it")
	}
	if options.RuntimeCaptureCgroup != "" {
		cgroup := filepath.Clean(strings.TrimSpace(options.RuntimeCaptureCgroup))
		if cgroup == "." || cgroup == "/" || !filepath.IsAbs(cgroup) {
			return errors.New("runtime capture cgroup must be an absolute cgroup path")
		}
		if cgroup != nativeCgroup && !strings.HasPrefix(cgroup, nativeCgroup+"/") {
			return errors.New("runtime capture cgroup must be inside the native interception cgroup subtree")
		}
	}
	for name, path := range map[string]string{
		"install-dir": options.InstallDir,
		"config-dir":  options.ConfigDir,
		"state-dir":   options.StateDir,
		"unit-path":   options.UnitPath,
	} {
		if !filepath.IsAbs(path) {
			return fmt.Errorf("--%s must be an absolute path", name)
		}
		if filepath.Clean(path) == "/" {
			return fmt.Errorf("--%s must not be /", name)
		}
	}
	if strings.ContainsAny(options.StateDir, " \t\r\n") {
		return errors.New("--state-dir must not contain whitespace")
	}
	if ports, err := parsePassThroughTCPPorts(options.PassThroughTCPPorts); err != nil {
		return fmt.Errorf("--pass-through-tcp-ports: %w", err)
	} else if !containsPort(ports, 22) || !containsPort(ports, 3389) {
		return errors.New("--pass-through-tcp-ports must retain 22 and 3389")
	}
	if value := strings.TrimSpace(options.OriginRelayEgress); value != "" {
		parsed, err := url.Parse(value)
		if err != nil || parsed.Scheme == "" || parsed.Host == "" {
			return fmt.Errorf("invalid --origin-relay-egress-proxy %q", value)
		}
	}
	if options.OriginRelayEnabled {
		if strings.TrimSpace(options.OriginRelayDomains) == "" {
			return errors.New("--origin-relay-domains must not be empty when origin relay is enabled")
		}
		if !options.OriginRelayAllPorts && strings.TrimSpace(options.OriginRelayPorts) == "" {
			options.OriginRelayPorts = "443"
		}
		for _, value := range splitCommaValues(options.OriginRelayPorts) {
			port, err := strconv.Atoi(value)
			if err != nil || port <= 0 || port > 65535 {
				return fmt.Errorf("invalid --origin-relay-ports value %q", value)
			}
		}
		for _, value := range splitCommaValues(options.OriginRelayCIDRs) {
			if _, _, err := net.ParseCIDR(value); err != nil {
				return fmt.Errorf("invalid --origin-relay-cidrs value %q", value)
			}
		}
	}
	return nil
}

func linuxGuardRunArguments(options linuxInstallOptions, configCertDir string) []string {
	args := []string{
		"run",
		"--listen", options.ListenAddress,
		"--ui-listen", options.UIListenAddress,
		"--gateway", options.GatewayAddress,
		"--gateway-server-name", options.GatewayServerName,
		"--gateway-ca", filepath.Join(configCertDir, "transport-ca.crt"),
		"--client-cert", filepath.Join(configCertDir, "guard-client.crt"),
		"--client-key", filepath.Join(configCertDir, "guard-client.key"),
		"--app-id", options.AppID,
		"--terminal-id", options.TerminalID,
		"--state-file", filepath.Join(options.StateDir, "guard-state.json"),
		"--bridge-socket", filepath.Join(options.StateDir, "guard.sock"),
		"--network-intercept-mode", options.NetworkInterceptMode,
		"--network-intercept-cgroup", options.NetworkInterceptCgroup,
		"--pass-through-tcp-ports", options.PassThroughTCPPorts,
	}
	if options.TeamID != "" {
		args = append(args, "--team-id", options.TeamID)
	}
	args = append(args, fmt.Sprintf("--runtime-capture=%t", options.RuntimeCaptureEnabled))
	if options.RuntimeCaptureCgroup != "" {
		args = append(args, "--runtime-capture-cgroup", options.RuntimeCaptureCgroup)
	}
	if value := strings.TrimSpace(options.OriginRelayEgress); value != "" {
		args = append(args, "--origin-relay-egress-proxy", value)
	}
	if options.OriginRelayEnabled {
		args = append(args, "--origin-relay")
		if options.OriginRelayAllPorts {
			args = append(args, "--origin-relay-all-ports")
		}
		for _, domain := range splitCommaValues(options.OriginRelayDomains) {
			args = append(args, "--origin-relay-domain", domain)
		}
		for _, port := range splitCommaValues(options.OriginRelayPorts) {
			args = append(args, "--origin-relay-port", port)
		}
		for _, cidr := range splitCommaValues(options.OriginRelayCIDRs) {
			args = append(args, "--origin-relay-cidr", cidr)
		}
	}
	for _, home := range options.AssetHomes.values() {
		args = append(args, "--asset-home", home)
	}
	return args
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

func containsPort(ports []int, wanted int) bool {
	for _, port := range ports {
		if port == wanted {
			return true
		}
	}
	return false
}

func renderLinuxSystemdUnit(stateDir string, args []string) string {
	escaped := make([]string, len(args))
	for index, arg := range args {
		escaped[index] = systemdArgument(arg)
	}
	return fmt.Sprintf(`[Unit]
Description=AgenticGuard endpoint Guard
Documentation=https://localhost:18081/
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
User=root
Environment=GOMAXPROCS=4
CPUWeight=9000
Slice=%s
WorkingDirectory=%s
Environment=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ExecStart=%s
Restart=on-failure
RestartSec=3s
KillMode=process
TimeoutStopSec=20s
ExecStopPost=-/bin/sh -c 'command -v nft >/dev/null 2>&1 && nft list table inet agenticguard_guard >/dev/null 2>&1 && nft delete table inet agenticguard_guard'
ExecStopPost=-/usr/local/agenticguard/bin/agenticguard-cgroup-release
LimitNOFILE=65536
UMask=0077

[Install]
WantedBy=multi-user.target
`, linuxGuardSliceName, stateDir, strings.Join(escaped, " "))
}

func renderLinuxGuardSliceUnit() string {
	return `[Unit]
Description=AgenticGuard Guard runtime CPU budget

[Slice]
CPUQuota=100%
CPUQuotaPeriodSec=1s
`
}

func renderLinuxSliceUnit() string {
	return `[Unit]
Description=AgenticGuard Desktop application CPU budget

[Slice]
CPUQuota=10%
CPUQuotaPeriodSec=1s
`
}

func systemdArgument(value string) string {
	value = strings.ReplaceAll(value, "%", "%%")
	value = strings.ReplaceAll(value, "$", "$$")
	if strings.ContainsAny(value, "\r\n\x00") {
		value = strings.NewReplacer("\r", "", "\n", "", "\x00", "").Replace(value)
	}
	return strconv.Quote(value)
}

func copyInstallFile(source, destination string, mode os.FileMode) error {
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer input.Close()
	if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
		return err
	}
	output, err := os.CreateTemp(filepath.Dir(destination), ".agenticguard-install-*")
	if err != nil {
		return err
	}
	tempPath := output.Name()
	defer os.Remove(tempPath)
	if _, err := io.Copy(output, input); err != nil {
		_ = output.Close()
		return err
	}
	if err := output.Chmod(mode); err != nil {
		_ = output.Close()
		return err
	}
	if err := output.Sync(); err != nil {
		_ = output.Close()
		return err
	}
	if err := output.Close(); err != nil {
		return err
	}
	return os.Rename(tempPath, destination)
}

func atomicWriteFile(path string, data []byte, mode os.FileMode) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o755); err != nil {
		return err
	}
	output, err := os.CreateTemp(directory, ".agenticguard-*")
	if err != nil {
		return err
	}
	tempPath := output.Name()
	defer os.Remove(tempPath)
	if _, err := output.Write(data); err != nil {
		_ = output.Close()
		return err
	}
	if err := output.Chmod(mode); err != nil {
		_ = output.Close()
		return err
	}
	if err := output.Sync(); err != nil {
		_ = output.Close()
		return err
	}
	if err := output.Close(); err != nil {
		return err
	}
	return os.Rename(tempPath, path)
}

func installLinuxCA(source, destination string) error {
	block, err := readPEMCertificate(source)
	if err != nil {
		return fmt.Errorf("read MITM CA: %w", err)
	}
	if !block.IsCA {
		return errors.New("MITM certificate is not a CA")
	}
	if err := copyInstallFile(source, destination, 0o644); err != nil {
		return fmt.Errorf("install MITM CA trust file: %w", err)
	}
	if output, err := exec.Command("update-ca-certificates").CombinedOutput(); err != nil {
		return fmt.Errorf("update CA certificates: %w: %s", err, strings.TrimSpace(string(output)))
	}
	fmt.Printf("installed MITM CA: %s (%s)\n", destination, certificateFingerprint(block))
	return nil
}

func verifyLinuxCA(certPath, systemPath string) error {
	block, err := readPEMCertificate(certPath)
	if err != nil {
		return err
	}
	if !block.IsCA {
		return errors.New("certificate is not a CA")
	}
	installed, err := os.ReadFile(systemPath)
	if err != nil {
		return fmt.Errorf("system CA is not installed: %w", err)
	}
	if sha256.Sum256(installed) != sha256.Sum256(certPathBytes(certPath)) {
		return errors.New("system CA does not match the requested certificate")
	}
	fmt.Printf("CA verified: %s %s\n", block.Subject.CommonName, certificateFingerprint(block))
	return nil
}

func certPathBytes(path string) []byte {
	data, _ := os.ReadFile(path)
	return data
}

func readPEMCertificate(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("certificate PEM is invalid")
	}
	return x509.ParseCertificate(block.Bytes)
}

func certificateFingerprint(certificate *x509.Certificate) string {
	sum := sha256.Sum256(certificate.Raw)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

func removeLinuxCA(path string) error {
	if err := removeExactFile(path); err != nil {
		return err
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		if output, updateErr := exec.Command("update-ca-certificates").CombinedOutput(); updateErr != nil {
			return fmt.Errorf("update CA certificates: %w: %s", updateErr, strings.TrimSpace(string(output)))
		}
	}
	return nil
}

func removeExactFile(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) == "/" {
		return fmt.Errorf("refusing to remove unsafe path %q", path)
	}
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func removeExactDirectory(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) == "/" || filepath.Clean(path) == "/etc" ||
		filepath.Clean(path) == "/var" || filepath.Clean(path) == "/usr" {
		return fmt.Errorf("refusing to remove unsafe directory %q", path)
	}
	err := os.RemoveAll(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
