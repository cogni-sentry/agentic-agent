//go:build windows

// Windows command surface. The supervisor is Task Scheduler (the closest
// analogue of a launchd LaunchAgent). Production traffic steering on Windows is
// handled by the in-process WinDivert network adapter. The legacy steer command
// remains available for isolated debugging, but the installer does not register
// it.

package main

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"agentic-agent/guard/platform/windows/inject"
	"agentic-agent/internal/assets"
	"agentic-agent/internal/lease"
	"agentic-agent/internal/pki"
	"agentic-agent/internal/runtimecapture"
	"agentic-agent/internal/telemetry"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	windowsTaskName       = "AgenticGuard Guard"
	windowsSupportDirName = "AgenticGuard"
	windowsManifestName   = "install-manifest.json"
)

// windowsInstallManifest records what the installer created so uninstall does
// not have to guess. It is intentionally separate from the macOS manifest: the
// two platforms supervise guard differently and must be able to evolve apart.
type windowsInstallManifest struct {
	SchemaVersion int       `json:"schema_version"`
	Scope         string    `json:"scope"`
	TaskName      string    `json:"task_name"`
	Executable    string    `json:"executable"`
	Arguments     []string  `json:"arguments"`
	LauncherPath  string    `json:"launcher_path,omitempty"`
	StateFile     string    `json:"state_file"`
	StateDB       string    `json:"state_db,omitempty"`
	StandardOut   string    `json:"standard_out_path"`
	StandardErr   string    `json:"standard_err_path"`
	InstalledAt   time.Time `json:"installed_at"`
}

func windowsManifestPath(stateFile string) string {
	return filepath.Join(filepath.Dir(stateFile), windowsManifestName)
}

func defaultWindowsStateFile(system bool) string {
	if system {
		base := os.Getenv("ProgramData")
		if base == "" {
			base = `C:\ProgramData`
		}
		return filepath.Join(base, windowsSupportDirName, "guard-state.json")
	}
	if config, err := os.UserConfigDir(); err == nil {
		return filepath.Join(config, windowsSupportDirName, "guard-state.json")
	}
	return filepath.Join(".", "guard-state.json")
}

func isElevated() bool {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		return false
	}
	defer token.Close()
	return token.IsElevated()
}

func runProcess(ctx context.Context, name string, arguments ...string) ([]byte, error) {
	output, err := exec.CommandContext(ctx, name, arguments...).CombinedOutput()
	if err != nil {
		return output, fmt.Errorf("%s %s: %w: %s", name, strings.Join(arguments, " "), err, strings.TrimSpace(string(output)))
	}
	return output, nil
}

func writeWindowsInstallStage(baseDirectory, stage string) {
	if strings.TrimSpace(baseDirectory) == "" {
		return
	}
	_ = os.MkdirAll(baseDirectory, 0o700)
	path := filepath.Join(baseDirectory, "install-stage.log")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer file.Close()
	_, _ = fmt.Fprintf(file, "%s %s\n", time.Now().UTC().Format(time.RFC3339), stage)
}

// ---------------------------------------------------------------------------
// status
// ---------------------------------------------------------------------------

func runStatus(arguments []string) error {
	flags := flag.NewFlagSet("guard status", flag.ContinueOnError)
	stateFile := flags.String("state-file", "", "circuit-breaker lease file")
	maximumAge := flags.Duration("max-age", 15*time.Second, "maximum accepted lease age")
	system := flags.Bool("system", false, "read the machine-wide guard lease")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	if *stateFile == "" {
		*stateFile = defaultWindowsStateFile(*system)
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

// ---------------------------------------------------------------------------
// install / uninstall
// ---------------------------------------------------------------------------

func runInstall(arguments []string) (returnErr error) {
	flags := flag.NewFlagSet("guard install", flag.ContinueOnError)
	executable := flags.String("executable", "", "absolute path to guard.exe")
	listenAddress := flags.String("listen", defaultListen, "local HTTP proxy listen address")
	uiListenAddress := flags.String("ui-listen", defaultUIListen, "local dashboard listen address; empty disables the dashboard")
	gatewayAddress := flags.String("gateway", defaultGateway, "gateway host:port")
	gatewayServerName := flags.String("gateway-server-name", "", "gateway TLS server name")
	gatewayConnectRetries := flags.Int("gateway-connect-retries", 2, "retries for transient gateway CONNECT failures")
	gatewayCA := flags.String("gateway-ca", `./gateway-pki/transport-ca.crt`, "gateway transport CA certificate")
	clientCert := flags.String("client-cert", `./gateway-pki/guard-client.crt`, "guard mTLS certificate")
	clientKey := flags.String("client-key", `./gateway-pki/guard-client.key`, "guard mTLS private key")
	localMITMDirectory := flags.String("local-mitm-dir", "", "per-terminal local MITM CA directory")
	appID := flags.String(
		"app-id",
		"",
		"AgenticGuard management identity for audit attribution; never used as a process identity fallback",
	)
	teamID := flags.String("team-id", "", "target team identifier")
	processPath := flags.String("process-path", "", "target executable path")
	var processPrefixes []string
	flags.Func("pf-process-prefix", "proxy applications whose executable starts with this prefix; repeatable", func(value string) error {
		if strings.TrimSpace(value) == "" {
			return errors.New("process prefix must not be empty")
		}
		processPrefixes = append(processPrefixes, value)
		return nil
	})
	var processNames []string
	flags.Func("pf-process-name", "proxy applications whose image name starts with this prefix; repeatable", func(value string) error {
		if strings.TrimSpace(value) == "" {
			return errors.New("process name must not be empty")
		}
		processNames = append(processNames, value)
		return nil
	})
	bypassUnmatched := flags.Bool("pf-bypass-unmatched", true, "leave unmatched applications on their native route")
	terminalID := flags.String("terminal-id", "", "stable terminal identity used by gateway management")
	stateFile := flags.String("state-file", "", "circuit-breaker lease file")
	stateDB := flags.String("state-db", "", "SQLite database for sessions and process policy")
	dbMaxBytes := flags.Int64("db-max-bytes", telemetry.DefaultDatabaseMaxBytes, "maximum combined bytes retained by terminal SQLite databases")
	dbRetention := flags.Duration("db-retention", telemetry.DefaultRetention, "maximum age of terminal SQLite telemetry and analytics")
	dbRetainSessions := flags.Int("db-retain-sessions", telemetry.DefaultDatabaseRetainSessions, "optional cap on closed sessions; 0 uses time and size limits")
	bridgeSocket := flags.String("bridge-socket", "", "trusted local bridge socket")
	assetDiscovery := flags.Bool("asset-discovery", true, "discover and synchronize local AI agent assets")
	assetFullScan := flags.Bool("asset-full-scan", true, "scan filesystem metadata during AI asset discovery")
	assetInterval := flags.Duration("asset-interval", 15*time.Second, "AI asset process-state refresh interval")
	assetFullInterval := flags.Duration("asset-full-interval", 15*time.Minute, "full AI asset metadata discovery interval")
	assetTimeout := flags.Duration("asset-timeout", assets.DefaultAssetScanTimeout, "maximum duration of one AI asset discovery scan")
	assetCPUBudget := flags.Float64("asset-cpu-budget", assets.DefaultCPUBudgetPercent, "maximum average CPU budget percentage for continuous AI asset discovery")
	runtimeCaptureEnabled := flags.Bool(
		"runtime-capture",
		defaultRuntimeCaptureEnabled(),
		"enable AI Agent runtime behavior collection (Sysmon on Windows)",
	)
	adrEnabled := flags.Bool("adr", false, "deprecated alias for --runtime-capture")
	runtimeCaptureBatchDuration := flags.Duration("runtime-capture-batch-duration", runtimecapture.DefaultBatchDuration, "runtime capture window before zstd upload")
	legacyRuntimeCaptureBatchDuration := flags.Duration("adr-batch-duration", runtimecapture.DefaultBatchDuration, "deprecated alias for --runtime-capture-batch-duration")
	var assetExports assetExportFlags
	flags.Var(&assetExports, "asset-export", "authorized platform export as surface=directory; repeatable")
	var assetAPISources stringListFlag
	flags.Var(&assetAPISources, "asset-api-source", "authorized platform inventory API source JSON; repeatable")
	heartbeatInterval := flags.Duration("heartbeat-interval", 2*time.Second, "gateway heartbeat interval")
	heartbeatTimeout := flags.Duration("heartbeat-timeout", 10*time.Second, "gateway heartbeat probe timeout")
	heartbeatFailures := flags.Int("heartbeat-failures", 3, "failed reconnect probes between repeated circuit status updates; routing breaks on the first failure")
	originRelayEnabled := flags.Bool("origin-relay", false, "register the optional legacy terminal origin egress relay")
	originRelayEgressProxy := flags.String("origin-relay-egress-proxy", "", "HTTP CONNECT proxy used for relayed origin connections")
	originRelayDomain := flags.String("origin-relay-domain", "*", "domain authorized for gateway-to-terminal origin relay")
	originRelayAllPorts := flags.Bool("origin-relay-all-ports", false, "allow arbitrary TCP destinations through the legacy origin relay")
	passThroughTCPPorts := flags.String("pass-through-tcp-ports", "22,3389", "TCP destination ports that bypass gateway inspection")
	networkIntercept := flags.Bool("network-intercept", true, "intercept eligible terminal TCP with WinDivert")
	networkInterceptMode := flags.String("network-intercept-mode", "windivert", "network-wide TCP interception backend")
	networkInterceptListen := flags.String("network-intercept-listen", "127.0.0.1:18082", "local transparent bridge listen address")
	networkInterceptIPv6 := flags.Bool("network-intercept-ipv6", true, "intercept IPv6 TCP")
	networkInterceptPorts := flags.String("network-intercept-ports", "1:65535", "WinDivert destination TCP port range or list")
	networkInterceptHosts := flags.String("network-intercept-hosts", "any", "WinDivert destination host or CIDR selector")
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
	system := flags.Bool("system", false, "install a machine-wide task that runs as SYSTEM")
	yes := flags.Bool("yes", false, "skip the confirmation prompt")
	force := flags.Bool("force", false, "replace an existing task")
	load := flags.Bool("load", true, "start the task after installing it")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	stageDirectory := filepath.Join(os.Getenv("ProgramData"), windowsSupportDirName)
	writeWindowsInstallStage(stageDirectory, "configuration parsed")
	log.Printf("windows install: validating configuration")
	if *appID == "" {
		return errors.New("--app-id is required")
	}
	if *terminalID == "" {
		*terminalID = defaultTerminalID(*appID)
	}
	if *assetInterval <= 0 || *assetFullInterval <= 0 || *assetTimeout <= 0 {
		return errors.New("asset discovery intervals and timeout must be positive")
	}
	if *assetCPUBudget <= 0 || *assetCPUBudget > assets.MaximumCPUBudgetPercent {
		return errors.New("asset CPU budget must be greater than zero and no more than 10 percent")
	}
	if *runtimeCaptureBatchDuration <= 0 || *legacyRuntimeCaptureBatchDuration <= 0 {
		return errors.New("runtime capture batch duration must be positive")
	}
	if *dbMaxBytes <= 0 {
		return errors.New("database capacity must be positive")
	}
	if *dbRetention <= 0 {
		return errors.New("database retention must be positive")
	}
	if *dbRetainSessions < 0 {
		return errors.New("retained closed-session count must not be negative")
	}
	if _, err := parsePassThroughTCPPorts(*passThroughTCPPorts); err != nil {
		return err
	}
	if *networkInterceptMode != "windivert" {
		return errors.New("--network-intercept-mode must be windivert on Windows")
	}
	if *networkIntercept {
		if err := requireLoopback(*networkInterceptListen); err != nil {
			return fmt.Errorf("invalid network intercept listen address: %w", err)
		}
	}
	writeWindowsInstallStage(stageDirectory, "configuration validated")
	if err := assetExports.validate(); err != nil {
		return err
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
	if _, err := os.Stat(*executable); err != nil {
		return fmt.Errorf("guard executable: %w", err)
	}
	if *system && !isElevated() {
		return errors.New("--system installation requires an elevated shell")
	}
	if *uiListenAddress != "" {
		if err := requireLoopback(*uiListenAddress); err != nil {
			return fmt.Errorf("invalid UI listen address: %w", err)
		}
	}
	if *stateFile == "" {
		*stateFile = defaultWindowsStateFile(*system)
	}
	*stateFile, returnErr = filepath.Abs(*stateFile)
	if returnErr != nil {
		return returnErr
	}
	if *stateDB == "" {
		*stateDB = filepath.Join(filepath.Dir(*stateFile), "guard.db")
	}
	if *bridgeSocket == "" {
		*bridgeSocket = filepath.Join(filepath.Dir(*stateFile), "guard.sock")
	}
	if strings.TrimSpace(*localMITMDirectory) == "" {
		*localMITMDirectory = filepath.Join(filepath.Dir(*stateDB), "certs", "local-mitm")
	}
	writeWindowsInstallStage(stageDirectory, "paths prepared")
	absoluteLocalMITM, err := filepath.Abs(*localMITMDirectory)
	if err != nil {
		return err
	}
	*localMITMDirectory = absoluteLocalMITM
	localAuthority, err := pki.EnsureLocalAuthority(*localMITMDirectory, *terminalID)
	if err != nil {
		return fmt.Errorf("initialize per-terminal local MITM authority: %w", err)
	}
	trustArgs := []string{"-addstore", "-f"}
	if !*system {
		trustArgs = append(trustArgs, "-user")
	}
	trustArgs = append(trustArgs, "Root", localAuthority.CertPath)
	trustContext, cancelTrust := context.WithTimeout(context.Background(), 60*time.Second)
	if _, err := runProcess(trustContext, "certutil.exe", trustArgs...); err != nil {
		cancelTrust()
		return fmt.Errorf("trust per-terminal local MITM CA: %w", err)
	}
	cancelTrust()
	log.Printf("windows install: preparing paths and egress proxy")
	for _, path := range []*string{gatewayCA, clientCert, clientKey, stateDB} {
		absolute, err := filepath.Abs(*path)
		if err != nil {
			return err
		}
		*path = absolute
	}
	if err := os.MkdirAll(filepath.Dir(*stateFile), 0o700); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}
	if *system {
		*yes = true
	}
	if !*yes {
		allowed, err := confirm("允许 AgenticGuard 注册后台网络代理 guard 计划任务？")
		if err != nil {
			return err
		}
		if !allowed {
			return errors.New("installation was not authorized")
		}
	}

	runArguments := []string{
		"run",
		"--listen", *listenAddress,
		"--ui-listen", *uiListenAddress,
		"--gateway", *gatewayAddress,
		"--gateway-ca", *gatewayCA,
		"--client-cert", *clientCert,
		"--client-key", *clientKey,
		"--local-mitm-dir", *localMITMDirectory,
		"--app-id", *appID,
		"--terminal-id", *terminalID,
		"--state-file", *stateFile,
		"--state-db", *stateDB,
		"--db-max-bytes", strconv.FormatInt(*dbMaxBytes, 10),
		"--db-retention", dbRetention.String(),
		"--db-retain-sessions", strconv.Itoa(*dbRetainSessions),
		"--bridge-socket", *bridgeSocket,
		"--heartbeat-interval", heartbeatInterval.String(),
		"--heartbeat-timeout", heartbeatTimeout.String(),
		"--heartbeat-failures", strconv.Itoa(*heartbeatFailures),
		"--gateway-connect-retries", strconv.Itoa(*gatewayConnectRetries),
		fmt.Sprintf("--network-intercept=%t", *networkIntercept),
		"--network-intercept-mode", *networkInterceptMode,
		"--network-intercept-listen", *networkInterceptListen,
		fmt.Sprintf("--network-intercept-ipv6=%t", *networkInterceptIPv6),
		"--network-intercept-ports", *networkInterceptPorts,
		"--network-intercept-hosts", *networkInterceptHosts,
		"--pass-through-tcp-ports", *passThroughTCPPorts,
		fmt.Sprintf("--asset-discovery=%t", *assetDiscovery),
		fmt.Sprintf("--asset-full-scan=%t", *assetFullScan),
		"--asset-interval", assetInterval.String(),
		"--asset-full-interval", assetFullInterval.String(),
		"--asset-timeout", assetTimeout.String(),
		"--asset-cpu-budget", strconv.FormatFloat(*assetCPUBudget, 'f', -1, 64),
		fmt.Sprintf("--runtime-capture=%t", *runtimeCaptureEnabled || *adrEnabled),
		"--runtime-capture-batch-duration", runtimeCaptureBatchDuration.String(),
		fmt.Sprintf("--pf-bypass-unmatched=%t", *bypassUnmatched),
	}
	for _, process := range networkInterceptBypassProcesses {
		runArguments = append(runArguments, "--network-intercept-bypass-process", process)
	}
	if strings.TrimSpace(*originRelayEgressProxy) != "" {
		runArguments = append(runArguments, "--origin-relay-egress-proxy", *originRelayEgressProxy)
	}
	if *originRelayEnabled {
		runArguments = append(runArguments, "--origin-relay", "--origin-relay-domain", *originRelayDomain)
		if *originRelayAllPorts {
			runArguments = append(runArguments, "--origin-relay-all-ports")
		}
	}
	runArguments = append(runArguments, assetExports.pairs()...)
	runArguments = append(runArguments, assetAPISources.pairs("--asset-api-source")...)
	for _, value := range []struct{ name, value string }{
		{"--gateway-server-name", *gatewayServerName},
		{"--team-id", *teamID},
		{"--process-path", *processPath},
	} {
		if strings.TrimSpace(value.value) != "" {
			runArguments = append(runArguments, value.name, value.value)
		}
	}
	for _, prefix := range processPrefixes {
		runArguments = append(runArguments, "--pf-process-prefix", prefix)
	}
	for _, name := range processNames {
		runArguments = append(runArguments, "--pf-process-name", name)
	}
	manifest := windowsInstallManifest{
		SchemaVersion: 1,
		Scope:         "user",
		TaskName:      windowsTaskName,
		Executable:    *executable,
		Arguments:     runArguments,
		StateFile:     *stateFile,
		StateDB:       *stateDB,
		StandardOut:   filepath.Join(filepath.Dir(*stateFile), "guard.stdout.log"),
		StandardErr:   filepath.Join(filepath.Dir(*stateFile), "guard.stderr.log"),
		InstalledAt:   time.Now().UTC(),
	}
	if *system {
		manifest.Scope = "system"
	}
	writeWindowsInstallStage(stageDirectory, "manifest prepared")
	log.Printf("windows install: writing manifest and task launcher")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := writeWindowsManifest(*stateFile, manifest); err != nil {
		return err
	}
	writeWindowsInstallStage(stageDirectory, "manifest written")
	defer func() {
		if returnErr != nil {
			_ = os.Remove(windowsManifestPath(*stateFile))
		}
	}()
	// schtasks rejects /TR values longer than 261 characters, so the full flag
	// set lives in a small launcher script and the task only references it.
	launcherPath := filepath.Join(filepath.Dir(*stateFile), "guard-run.cmd")
	if err := writeTaskLauncher(launcherPath, *executable, runArguments); err != nil {
		return err
	}
	manifest.LauncherPath = launcherPath
	writeWindowsInstallStage(stageDirectory, "task launcher written")
	log.Printf("windows install: registering scheduled task %q", manifest.TaskName)
	if err := installTask(ctx, manifest.TaskName, taskLauncherCommand(launcherPath), *system, *force); err != nil {
		return err
	}
	writeWindowsInstallStage(stageDirectory, "scheduled task registered")
	if *load {
		if err := runTask(ctx, manifest.TaskName); err != nil {
			return err
		}
	}
	writeWindowsInstallStage(stageDirectory, "installation completed")
	fmt.Printf("installed scheduled task: %s\n", manifest.TaskName)
	return nil
}

func runUninstall(arguments []string) error {
	flags := flag.NewFlagSet("guard uninstall", flag.ContinueOnError)
	stateFile := flags.String("state-file", "", "circuit-breaker lease and manifest location")
	system := flags.Bool("system", false, "uninstall the machine-wide task")
	yes := flags.Bool("yes", false, "skip the confirmation prompt")
	load := flags.Bool("load", true, "stop and delete the scheduled tasks")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	if *stateFile == "" {
		*stateFile = defaultWindowsStateFile(*system)
	}
	*stateFile, _ = filepath.Abs(*stateFile)
	manifest, err := loadWindowsManifest(*stateFile)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		manifest = windowsInstallManifest{
			SchemaVersion: 1,
			TaskName:      windowsTaskName,
			StateFile:     *stateFile,
		}
	}
	if *system && !isElevated() && *load {
		return errors.New("--system uninstall requires an elevated shell")
	}
	if !*yes {
		allowed, confirmErr := confirm("停用 AgenticGuard guard 计划任务并清理其安装文件与防火墙规则？")
		if confirmErr != nil {
			return confirmErr
		}
		if !allowed {
			return errors.New("uninstall was not authorized")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var cleanupErrors []error
	if *load {
		for _, name := range []string{manifest.TaskName} {
			if strings.TrimSpace(name) == "" {
				continue
			}
			if err := deleteTask(ctx, name); err != nil {
				cleanupErrors = append(cleanupErrors, err)
			}
		}
	}

	for _, path := range []string{
		manifest.LauncherPath,
		windowsManifestPath(manifest.StateFile),
		manifest.StandardOut,
		manifest.StandardErr,
		manifest.StateFile,
	} {
		if path == "" {
			continue
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			cleanupErrors = append(cleanupErrors, fmt.Errorf("remove %s: %w", path, err))
		}
	}
	if len(cleanupErrors) > 0 {
		return errors.Join(cleanupErrors...)
	}
	return nil
}

func writeWindowsManifest(stateFile string, manifest windowsInstallManifest) error {
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fmt.Errorf("encode install manifest: %w", err)
	}
	data = append(data, '\n')
	if err := os.MkdirAll(filepath.Dir(stateFile), 0o700); err != nil {
		return fmt.Errorf("create manifest directory: %w", err)
	}
	return os.WriteFile(windowsManifestPath(stateFile), data, 0o600)
}

func loadWindowsManifest(stateFile string) (windowsInstallManifest, error) {
	data, err := os.ReadFile(windowsManifestPath(stateFile))
	if err != nil {
		return windowsInstallManifest{}, err
	}
	var manifest windowsInstallManifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return windowsInstallManifest{}, fmt.Errorf("decode install manifest: %w", err)
	}
	if manifest.SchemaVersion != 1 {
		return windowsInstallManifest{}, fmt.Errorf("unsupported install manifest schema %d", manifest.SchemaVersion)
	}
	return manifest, nil
}

// scheduledCommand renders the single command string Task Scheduler stores. The
// executable is always quoted so paths with spaces survive schtasks. Quoting
// follows the CommandLineToArgvW rules: arguments with whitespace or quotes are
// quoted, and backslashes are doubled only where they precede a quote, so
// Windows paths stay readable.
// writeTaskLauncher renders the full guard command line into a .cmd wrapper.
// Task Scheduler is fine with a long command at run time; only the /TR argument
// used to register the task is limited to 261 characters.
func writeTaskLauncher(path, executable string, arguments []string) error {
	var builder strings.Builder
	builder.WriteString("@echo off\r\n")
	builder.WriteString(quoteWindowsArgument(executable, true))
	for _, argument := range arguments {
		builder.WriteString(" ")
		builder.WriteString(quoteWindowsArgument(argument, false))
	}
	// Task Scheduler discards the child's stdio, so a crash or a failed start
	// would leave no trace at all. Keep the two streams next to the launcher; the
	// installer reports the same paths in its manifest.
	directory := filepath.Dir(path)
	stdout := filepath.Join(directory, "guard.stdout.log")
	stderr := filepath.Join(directory, "guard.stderr.log")
	builder.WriteString(` 1>>"` + stdout + `" 2>>"` + stderr + `"`)
	builder.WriteString("\r\n")
	if err := os.WriteFile(path, []byte(builder.String()), 0o700); err != nil {
		return fmt.Errorf("write task launcher %s: %w", path, err)
	}
	return nil
}

func taskLauncherCommand(path string) string {
	return `cmd.exe /c "` + path + `"`
}

func scheduledCommand(executable string, arguments []string) string {
	quoted := make([]string, 0, len(arguments)+1)
	quoted = append(quoted, quoteWindowsArgument(executable, true))
	for _, argument := range arguments {
		quoted = append(quoted, quoteWindowsArgument(argument, false))
	}
	return strings.Join(quoted, " ")
}

func quoteWindowsArgument(value string, always bool) string {
	if !always && value != "" && !strings.ContainsAny(value, " \t\"") {
		return value
	}
	var builder strings.Builder
	builder.WriteByte('"')
	slashes := 0
	for _, character := range value {
		switch character {
		case '\\':
			slashes++
			builder.WriteRune(character)
		case '"':
			builder.WriteString(strings.Repeat(`\`, slashes+1))
			builder.WriteRune(character)
			slashes = 0
		default:
			slashes = 0
			builder.WriteRune(character)
		}
	}
	builder.WriteString(strings.Repeat(`\`, slashes))
	builder.WriteByte('"')
	return builder.String()
}

func installTask(ctx context.Context, name, command string, system, force bool) error {
	if strings.TrimSpace(name) == "" {
		return errors.New("task name is required")
	}
	if force {
		_ = deleteTask(ctx, name)
	}
	arguments := []string{"/Create", "/TN", name, "/TR", command, "/F"}
	if system {
		arguments = append(arguments, "/SC", "ONSTART", "/RU", "SYSTEM", "/RL", "HIGHEST")
	} else {
		arguments = append(arguments, "/SC", "ONLOGON", "/RL", "HIGHEST")
	}
	output, err := runProcess(ctx, "schtasks.exe", arguments...)
	if err != nil {
		return fmt.Errorf("create scheduled task %q: %w", name, err)
	}
	_ = output
	return nil
}

func deleteTask(ctx context.Context, name string) error {
	if strings.TrimSpace(name) == "" {
		return nil
	}
	if _, err := runProcess(ctx, "schtasks.exe", "/Delete", "/TN", name, "/F"); err != nil {
		// A missing task is not an uninstall failure.
		return nil
	}
	return nil
}

func runTask(ctx context.Context, name string) error {
	if _, err := runProcess(ctx, "schtasks.exe", "/Run", "/TN", name); err != nil {
		return fmt.Errorf("start scheduled task %q: %w", name, err)
	}
	return nil
}

func confirm(prompt string) (bool, error) {
	fmt.Fprintf(os.Stderr, "%s [y/N]: ", prompt)
	var answer string
	if _, err := fmt.Fscanln(os.Stdin, &answer); err != nil {
		return false, nil
	}
	answer = strings.ToLower(strings.TrimSpace(answer))
	return answer == "y" || answer == "yes", nil
}

// transparent (Windows)
//
// Windows 只保留 DLL 注入式定向（guard steer）。这里保留同名命令是为了与
// macOS 的 CLI 对齐，并给出明确指引，避免误以为还存在防火墙/系统代理投递。
func runTransparent([]string) error {
	return errors.New("Windows WinDivert interception is managed by `guard run`; inspect network_intercept in `guard status` or the local dashboard")
}

// grantBridgeAccess widens the AF_UNIX socket ACL so the logged-on user can
// query the proxy policy without elevation. guard runs as SYSTEM, so the socket
// it creates is otherwise only reachable from an elevated token.
func grantBridgeAccess(path string) {
	if strings.TrimSpace(path) == "" {
		return
	}
	_ = exec.Command("icacls", path, "/grant", "*S-1-5-32-545:(R,W)").Run()
}

// ---------------------------------------------------------------------------
// steer (DLL injection)
// ---------------------------------------------------------------------------

// runSteer injects the hook DLL into the selected applications and keeps new
// processes covered. It is the Windows analogue of PF's "select the traffic"
// step: the hook redirects TCP to guard, and guard's policy still decides
// whether a flow goes to the gateway or directly to the origin.
func runSteer(arguments []string) error {
	flags := flag.NewFlagSet("guard steer", flag.ContinueOnError)
	guardAddress := flags.String("guard-address", defaultListen, "guard HTTP proxy the hook redirects to")
	ports := flags.String("ports", "80,443", "comma-separated intercepted TCP ports")
	dllDir := flags.String("dll-dir", "", "directory holding agenticguard_hook32/64.dll (default: the guard executable directory)")
	bridgeSocket := flags.String("bridge-socket", "", "guard trusted socket used to read the proxy policy")
	hookLog := flags.String("hook-log", "", "hook DLL log file (empty: OutputDebugString only)")
	hookTokenFile := flags.String("hook-token-file", "", "file holding the token the hook adds to its identity headers (default: hook.token next to --hook-log)")
	var localProxies []string
	flags.Func("local-proxy", "local HTTP proxy address to forward through guard; repeatable (default: detect Windows system proxy)", func(value string) error {
		localProxies = append(localProxies, strings.TrimSpace(value))
		return nil
	})
	steerLog := flags.String("log", "", "steer log file (default: steer.log next to --hook-log)")
	includeChildren := flags.Bool("include-children", false, "inject descendants of injected processes (off by default: it spreads into conhost/cmd helpers)")
	pollInterval := flags.Duration("poll-interval", time.Second, "lightweight process-root reconciliation interval")
	once := flags.Bool("once", false, "inject one round and exit")
	printPlan := flags.Bool("print-plan", false, "print the hook configuration and exit")
	var apps []string
	flags.Func("app", "absolute application path to inject; repeatable", func(value string) error {
		if !filepath.IsAbs(value) {
			return errors.New("application path must be absolute")
		}
		apps = append(apps, filepath.Clean(value))
		return nil
	})
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	portList, err := parseInterceptPorts(*ports)
	if err != nil {
		return err
	}
	if *dllDir == "" {
		executable, executableErr := os.Executable()
		if executableErr != nil {
			return executableErr
		}
		*dllDir = filepath.Dir(executable)
	}
	config := inject.DefaultHookConfig(*guardAddress, portList, *hookLog)
	localProxyPorts, proxyErr := resolveLocalProxyPorts(localProxies)
	if proxyErr != nil {
		log.Printf("steer: detect local proxy: %v", proxyErr)
	}
	config.LocalProxyPorts = localProxyPorts
	if *hookTokenFile == "" && *hookLog != "" {
		*hookTokenFile = filepath.Join(filepath.Dir(*hookLog), "hook.token")
	}
	if *hookTokenFile != "" {
		if data, readErr := os.ReadFile(*hookTokenFile); readErr == nil {
			config.ClientToken = strings.TrimSpace(string(data))
		} else {
			log.Printf("steer: hook token unavailable (%v); guard will fall back to the TCP table for client identity", readErr)
		}
	}
	if *printPlan {
		fmt.Printf("guard address: %s\nports: %v\nlocal proxy ports: %v\ndll directory: %s\napplications: %v\ninclude children: %t\nbridge socket: %s\n",
			config.GuardAddress, config.Ports, config.LocalProxyPorts, *dllDir, apps, *includeChildren, *bridgeSocket)
		return nil
	}
	if err := inject.WriteHookConfig(config); err != nil {
		return err
	}
	if err := inject.WriteLocalProxyFile(filepath.Dir(*dllDir), config.LocalProxyPorts); err != nil {
		return err
	}
	if *steerLog == "" {
		directory := filepath.Dir(*hookLog)
		if *hookLog == "" {
			directory = os.TempDir()
		}
		*steerLog = filepath.Join(directory, "steer.log")
	}
	if file, openErr := os.OpenFile(*steerLog, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); openErr == nil {
		// Hidden scheduled tasks discard stderr, so every decision is also written
		// to a file; this is what makes `steer --once` diagnosable.
		log.SetOutput(io.MultiWriter(os.Stderr, file))
		defer file.Close()
	} else {
		return fmt.Errorf("open steer log %s: %w", *steerLog, openErr)
	}
	supervisor, err := inject.NewSupervisor(inject.SteerOptions{
		Applications:          apps,
		GuardAddress:          *guardAddress,
		Ports:                 portList,
		DLLDirectory:          *dllDir,
		BridgeSocket:          *bridgeSocket,
		IncludeChildren:       *includeChildren,
		RecycleNetworkService: config.InjectChildren,
		PollInterval:          *pollInterval,
	})
	if err != nil {
		_ = inject.ClearHookConfig()
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if *once {
		// The injected process keeps reading the configuration, so a one-shot
		// run must leave it in place; the supervisor clears it when it stops.
		supervisor.Scan(ctx)
		return nil
	}
	// Keep the configuration present while the supervisor runs. Every injected
	// process reads it on each connection, so a wiped key silently disables all
	// redirection - exactly what happened when an older steer build exited and
	// cleared the values out from under the running task.
	keepaliveCtx, stopKeepalive := context.WithCancel(ctx)
	defer stopKeepalive()
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-keepaliveCtx.Done():
				return
			case <-ticker.C:
				if ports, resolveErr := resolveLocalProxyPorts(localProxies); resolveErr == nil {
					config.LocalProxyPorts = ports
					if writeErr := inject.WriteLocalProxyFile(filepath.Dir(*dllDir), ports); writeErr != nil {
						log.Printf("steer: refresh local proxy file: %v", writeErr)
					}
				} else {
					log.Printf("steer: refresh local proxy detection: %v", resolveErr)
				}
				if err := inject.WriteHookConfig(config); err != nil {
					log.Printf("steer: refresh hook configuration: %v", err)
				}
			}
		}
	}()
	log.Printf("guard steer: guard=%s ports=%v local_proxy=%v dll=%s children=%t", *guardAddress, portList, config.LocalProxyPorts, *dllDir, *includeChildren)
	return supervisor.Run(ctx)
}

func resolveLocalProxyPorts(configured []string) ([]int, error) {
	addresses := append([]string(nil), configured...)
	if len(addresses) == 0 {
		detected, err := detectWindowsSystemProxyAddresses()
		if err != nil {
			return nil, err
		}
		addresses = detected
	}
	seen := make(map[int]bool)
	var ports []int
	for _, raw := range addresses {
		host, port, err := parseProxyEndpoint(raw)
		if err != nil {
			return nil, err
		}
		if loopsBack(host) && !seen[port] {
			seen[port] = true
			ports = append(ports, port)
		}
	}
	return ports, nil
}

type windowsSystemProxySettings struct {
	UserSID       string
	ProxyEnable   int64
	ProxyServer   string
	ProxyOverride string
}

func detectWindowsSystemProxyAddresses() ([]string, error) {
	settings, found, err := detectWindowsSystemProxySettings()
	if err != nil || !found {
		return nil, err
	}
	return windowsProxyServerAddresses(settings.ProxyServer), nil
}

func detectWindowsSystemProxySettings() (windowsSystemProxySettings, bool, error) {
	const settingsPath = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	isSystem := false
	currentUserSID := ""
	if user, tokenErr := windows.GetCurrentProcessToken().GetTokenUser(); tokenErr == nil &&
		user != nil && user.User.Sid != nil {
		isSystem = user.User.Sid.IsWellKnown(windows.WinLocalSystemSid)
		currentUserSID = user.User.Sid.String()
	}
	if !isSystem {
		settings, found, err := readWindowsProxySettings(registry.CURRENT_USER, settingsPath)
		if err != nil {
			return windowsSystemProxySettings{}, false, err
		}
		if found {
			settings.UserSID = currentUserSID
			return settings, true, nil
		}
	}
	// Guard runs as SYSTEM. In that process HKCU belongs to SYSTEM and does
	// not contain the signed-in user's proxy settings. Read the loaded user
	// hives under HKU instead. An existing ProxyEnable value is authoritative,
	// so a user's explicit proxy-off choice is never replaced by another hive.
	users, err := registry.OpenKey(
		registry.USERS,
		"",
		registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE,
	)
	if err != nil {
		return windowsSystemProxySettings{}, false, nil
	}
	defer users.Close()
	sids, err := users.ReadSubKeyNames(-1)
	if err != nil {
		return windowsSystemProxySettings{}, false, nil
	}
	sort.Strings(sids)
	var disabled windowsSystemProxySettings
	hasDisabled := false
	for _, sid := range sids {
		if !strings.HasPrefix(strings.ToUpper(sid), "S-1-5-21-") {
			continue
		}
		settings, found, readErr := readWindowsProxySettings(
			registry.USERS,
			sid+`\`+settingsPath,
		)
		if readErr != nil || !found {
			continue
		}
		settings.UserSID = sid
		if settings.ProxyEnable != 0 {
			return settings, true, nil
		}
		disabled = settings
		hasDisabled = true
	}
	return disabled, hasDisabled, nil
}

func readWindowsProxySettings(
	root registry.Key,
	path string,
) (windowsSystemProxySettings, bool, error) {
	key, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
	if err != nil {
		return windowsSystemProxySettings{}, false, err
	}
	defer key.Close()
	enabled, _, err := key.GetIntegerValue("ProxyEnable")
	if err != nil {
		// The Internet Settings key exists for every loaded user even when no
		// manual proxy has ever been configured. Missing ProxyEnable therefore
		// means "not configured" only for discovery; under SYSTEM it allows
		// falling through to the real signed-in user's hive.
		return windowsSystemProxySettings{}, false, nil
	}
	settings := windowsSystemProxySettings{ProxyEnable: int64(enabled)}
	value, _, err := key.GetStringValue("ProxyServer")
	if err == nil {
		settings.ProxyServer = value
	} else if enabled != 0 {
		return settings, true, err
	}
	if override, _, overrideErr := key.GetStringValue("ProxyOverride"); overrideErr == nil {
		settings.ProxyOverride = override
	}
	return settings, true, nil
}

func windowsProxyServerAddresses(value string) []string {
	var addresses []string
	for _, item := range strings.FieldsFunc(value, func(character rune) bool {
		return character == ';' || character == ' ' || character == '\t'
	}) {
		if index := strings.Index(item, "="); index >= 0 {
			item = item[index+1:]
		}
		if strings.TrimSpace(item) != "" {
			addresses = append(addresses, strings.TrimSpace(item))
		}
	}
	return addresses
}

func parseProxyEndpoint(raw string) (string, int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", 0, errors.New("empty proxy address")
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Hostname() == "" {
		return "", 0, fmt.Errorf("invalid proxy address %q", raw)
	}
	portText := parsed.Port()
	if portText == "" {
		portText = "80"
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, fmt.Errorf("invalid proxy port in %q", raw)
	}
	return parsed.Hostname(), port, nil
}

func loopsBack(host string) bool {
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// ---------------------------------------------------------------------------
// ui / ca
// ---------------------------------------------------------------------------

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
			command := exec.Command(desktopApp)
			if err := command.Start(); err != nil {
				return err
			}
			return command.Process.Release()
		}
	}
	fmt.Println(*dashboardURL)
	return exec.Command("rundll32", "url.dll,FileProtocolHandler", *dashboardURL).Run()
}

func findDesktopApp() string {
	var candidates []string
	if configured := strings.TrimSpace(os.Getenv("AGENTICGUARD_DESKTOP_APP")); configured != "" {
		candidates = append(candidates, configured)
	}
	if local := os.Getenv("LOCALAPPDATA"); local != "" {
		candidates = append(candidates, filepath.Join(local, "Programs", "AgenticGuard", "AgenticGuard.exe"))
	}
	if programFiles := os.Getenv("ProgramFiles"); programFiles != "" {
		candidates = append(candidates, filepath.Join(programFiles, "AgenticGuard", "AgenticGuard.exe"))
	}
	for _, candidate := range candidates {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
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
		certificate := flags.String("cert", `./gateway-pki/mitm-ca.crt`, "MITM CA certificate")
		system := flags.Bool("system", false, "install into the machine root store instead of the current user store")
		if err := flags.Parse(arguments[1:]); err != nil {
			return err
		}
		absolute, err := filepath.Abs(*certificate)
		if err != nil {
			return err
		}
		if *system && !isElevated() {
			return errors.New("--system requires an elevated shell")
		}
		store := "-user"
		if *system {
			store = ""
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		args := []string{"-addstore", "-f"}
		if store != "" {
			args = append(args, store)
		}
		args = append(args, "Root", absolute)
		if _, err := runProcess(ctx, "certutil.exe", args...); err != nil {
			return fmt.Errorf("install MITM CA: %w", err)
		}
		fmt.Printf("installed MITM CA: %s\n", absolute)
		return nil
	case "verify":
		flags := flag.NewFlagSet("guard ca verify", flag.ContinueOnError)
		certificate := flags.String("cert", `./gateway-pki/mitm-ca.crt`, "MITM CA certificate")
		system := flags.Bool("system", false, "check the machine root store")
		if err := flags.Parse(arguments[1:]); err != nil {
			return err
		}
		absolute, err := filepath.Abs(*certificate)
		if err != nil {
			return err
		}
		cert, err := pki.ReadCertificate(absolute)
		if err != nil {
			return fmt.Errorf("read certificate: %w", err)
		}
		digest := sha1.Sum(cert.Raw)
		thumbprint := strings.ToUpper(hex.EncodeToString(digest[:]))
		store := "-user"
		if *system {
			store = ""
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		args := []string{"-store"}
		if store != "" {
			args = append(args, store)
		}
		args = append(args, "Root", thumbprint)
		if _, err := runProcess(ctx, "certutil.exe", args...); err != nil {
			return fmt.Errorf("MITM CA is not trusted (%s): %w", thumbprint, err)
		}
		fmt.Printf("MITM CA is trusted: %s\n", thumbprint)
		return nil
	default:
		return fmt.Errorf("unknown ca command %q", arguments[0])
	}
}
