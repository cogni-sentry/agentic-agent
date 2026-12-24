//go:build windows

package inject

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"agentic-agent/guard/platform/windows/netstat"
	"agentic-agent/internal/protocol"
	"golang.org/x/sys/windows"
)

// SteerOptions configures the injection supervisor.
type SteerOptions struct {
	// Applications are absolute paths that must always be injected.
	Applications []string
	// GuardAddress is the loopback HTTP proxy the hook redirects to.
	GuardAddress string
	// Ports are the intercepted TCP ports.
	Ports []int
	// DLLDirectory holds agenticguard_hook32/64.dll.
	DLLDirectory string
	// BridgeSocket is guard's trusted socket; when set, the programs whose
	// policy routes them through the gateway are injected automatically.
	BridgeSocket string
	// IncludeChildren injects descendants of injected processes.
	IncludeChildren bool
	// RecycleNetworkService restarts an existing Chromium network service after
	// the browser was injected, so Chrome recreates it through the hooked parent
	// and the creation-time injection can reach it. Only meaningful when child
	// injection is enabled in the hook configuration.
	RecycleNetworkService bool
	// PollInterval is the lightweight process inventory reconciliation period.
	// Child processes are injected at creation time by the hook; this scan only
	// discovers application roots and recovers from missed creation hooks.
	PollInterval time.Duration
	// Log is the supervisor logger; nil uses the standard logger.
	Log *log.Logger
}

// ProcessIdentity is a process lifetime, not merely a PID. Windows reuses PIDs,
// so every injection, retry and termination decision must compare both fields.
type ProcessIdentity struct {
	PID        int
	CreateTime int64
}

func identityOf(process netstat.ProcessInfo) ProcessIdentity {
	return ProcessIdentity{PID: process.PID, CreateTime: process.CreateTime}
}

// Supervisor injects the hook DLL and keeps new processes covered.
type Supervisor struct {
	options  SteerOptions
	injected map[ProcessIdentity]struct{}
	// browsers contains only injected Chromium root processes. Helpers inherit
	// child injection and must not be treated as independent browser roots.
	browsers map[ProcessIdentity]struct{}
	// blockedAt remembers recent failures so a protected process is not retried
	// on every tick (ProxyLane's retry/backoff behaviour).
	blockedAt map[ProcessIdentity]time.Time
	// recycledAt throttles network-service recycling per browser so a helper that
	// keeps failing to load the hook cannot cause a kill loop.
	recycledAt map[ProcessIdentity]time.Time
	// recycleCounts stops recycling after a few failed attempts: a browser whose
	// helpers cannot load the hook must not have its network service killed in a
	// loop, that would break browsing instead of fixing coverage.
	recycleCounts map[ProcessIdentity]int
	// injectedAt records when a browser was injected: recycling its network
	// service before the browser's own hooks are installed would kill the helper
	// Chrome just created and break browsing during startup.
	injectedAt map[ProcessIdentity]time.Time
	// commandLines caches Chromium's role switches by process lifetime. Helpers
	// live much longer than the reconciliation interval; opening every helper's
	// command line on every tick would recreate the CPU problem being fixed.
	commandLines map[ProcessIdentity]string
	// browserPaths lets a browser lifetime that exits shortly after injection
	// open a per-executable circuit. The next browser remains direct instead of
	// repeating a crash loop while the operator updates or excludes the Hook.
	browserPaths map[ProcessIdentity]string
	// browserCircuits maps a normalized browser path to the end of its cooldown.
	browserCircuits map[string]time.Time
	// scanCount throttles the periodic "scan processes=..." line so the log stays
	// readable during long sessions.
	scanCount     int
	lastSummaryAt time.Time
	lastPolicyAt  time.Time
	policy        []string
	enumerator    *netstat.AppEnumerator
	ownPID        int
}

// NewSupervisor validates the options and builds a supervisor.
func NewSupervisor(options SteerOptions) (*Supervisor, error) {
	if strings.TrimSpace(options.GuardAddress) == "" {
		return nil, errors.New("guard address is required")
	}
	if _, _, err := splitHostPort(options.GuardAddress); err != nil {
		return nil, err
	}
	if strings.TrimSpace(options.DLLDirectory) == "" {
		return nil, errors.New("hook DLL directory is required")
	}
	absolute, err := filepath.Abs(options.DLLDirectory)
	if err != nil {
		return nil, err
	}
	options.DLLDirectory = absolute
	if len(options.Ports) == 0 {
		options.Ports = []int{80, 443}
	}
	for _, app := range options.Applications {
		if !filepath.IsAbs(app) {
			return nil, fmt.Errorf("application path must be absolute: %s", app)
		}
	}
	if options.IncludeChildren == false && len(options.Applications) == 0 && options.BridgeSocket == "" {
		return nil, errors.New("no application, no bridge socket and child injection disabled: nothing would be injected")
	}
	if options.PollInterval <= 0 {
		options.PollInterval = time.Second
	}
	if options.Log == nil {
		options.Log = log.Default()
	}
	return &Supervisor{
		options:         options,
		injected:        make(map[ProcessIdentity]struct{}),
		browsers:        make(map[ProcessIdentity]struct{}),
		blockedAt:       make(map[ProcessIdentity]time.Time),
		recycledAt:      make(map[ProcessIdentity]time.Time),
		recycleCounts:   make(map[ProcessIdentity]int),
		injectedAt:      make(map[ProcessIdentity]time.Time),
		commandLines:    make(map[ProcessIdentity]string),
		browserPaths:    make(map[ProcessIdentity]string),
		browserCircuits: make(map[string]time.Time),
		enumerator:      netstat.NewAppEnumerator(),
		ownPID:          ownProcessID(),
	}, nil
}

// Run reconciles a cached process inventory. The enumerator resolves image paths
// only for new PIDs, so an idle tick is a Toolhelp snapshot rather than an
// expensive kernel process query every 100ms. Child hooking remains event-driven
// inside Chromium; polling is only the missed-start backstop.
func (supervisor *Supervisor) Run(ctx context.Context) error {
	supervisor.Scan(ctx)
	ticker := time.NewTicker(supervisor.options.PollInterval)
	defer ticker.Stop()
	supervisor.logf("steer: process reconciliation interval=%s", supervisor.options.PollInterval)
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			supervisor.Scan(ctx)
		}
	}
}

func isChromiumProcess(path string) bool {
	image := strings.ToLower(filepath.Base(strings.TrimSpace(path)))
	return chromiumImages[image]
}

// Scan injects one round of processes. It is exported so `--once` and tests can
// drive it deterministically.
func (supervisor *Supervisor) Scan(ctx context.Context) {
	// Every scan is bounded: process enumeration touches hundreds of handles and
	// a single protected process can otherwise stall the supervisor forever.
	started := time.Now()
	apps, err := supervisor.enumerateApps(15 * time.Second)
	if err != nil {
		supervisor.logf("steer: enumerate processes: %v (took %s)", err, time.Since(started).Round(time.Millisecond))
		return
	}
	enumerated := time.Since(started)
	policy := supervisor.policyPrograms(ctx)
	policyRead := time.Since(started)
	targets := SelectTargets(apps, supervisor.options.Applications, policy, supervisor.options.IncludeChildren, supervisor.injected, supervisor.ownPID)
	supervisor.scanCount++
	now := time.Now()
	targets = supervisor.filterBrowserCircuits(targets, now)
	// A scan line every tick drowns the log: keep one summary per minute plus
	// every round that actually has work to do. Time-based throttling keeps this
	// true when deployments use a short browser-launch polling interval.
	if len(targets) > 0 || supervisor.lastSummaryAt.IsZero() ||
		now.Sub(supervisor.lastSummaryAt) >= time.Minute {
		supervisor.logf("steer: scan processes=%d policy=%d pending=%d enumerate=%s policy=%s total=%s",
			len(apps), len(policy), len(targets),
			enumerated.Round(time.Millisecond), (policyRead - enumerated).Round(time.Millisecond), time.Since(started).Round(time.Millisecond))
		supervisor.lastSummaryAt = now
	}
	for _, target := range targets {
		current, err := netstat.LookupProcess(target.PID)
		if err != nil || current.Path == "" || !strings.EqualFold(current.Path, target.Path) {
			continue
		}
		current.ParentPID = target.ParentPID
		identity := identityOf(current)
		// Creation-time injection is performed by the parent's Hook and does not
		// update this supervisor's in-memory map. Detect that result before
		// injecting again: duplicate LoadLibrary attempts on short-lived helper
		// processes waste CPU and can race antivirus/process-exit handling.
		if IsHookReady(uint32(current.PID)) || IsHookLoaded(uint32(current.PID)) {
			supervisor.injected[identity] = struct{}{}
			supervisor.injectedAt[identity] = now
			if isChromiumProcess(current.Path) {
				supervisor.browsers[identity] = struct{}{}
				supervisor.browserPaths[identity] = current.Path
			}
			updateProcessIdentity(apps, current)
			continue
		}
		if blocked, ok := supervisor.blockedAt[identity]; ok {
			if now.Sub(blocked) < 30*time.Second {
				continue
			}
			delete(supervisor.blockedAt, identity)
		}
		if err := supervisor.injectProcess(current); err != nil {
			supervisor.blockedAt[identity] = now
			var failure *Error
			if errors.As(err, &failure) && failure.IsSkippable() {
				supervisor.logf("steer: skip pid %d (%s): %v", current.PID, current.Name, err)
			} else {
				supervisor.logf("steer: inject pid %d (%s): %v", current.PID, current.Name, err)
			}
			continue
		}
		supervisor.injected[identity] = struct{}{}
		supervisor.injectedAt[identity] = now
		if isChromiumProcess(current.Path) {
			supervisor.browsers[identity] = struct{}{}
			supervisor.browserPaths[identity] = current.Path
		}
		updateProcessIdentity(apps, current)
		supervisor.logf("steer: injected pid %d (%s) %s", current.PID, current.Name, current.Path)
	}
	supervisor.ensureBrowserCoverage(apps)
}

// ensureBrowserCoverage makes sure every injected Chromium browser talks to the
// guard through an injected network service. A browser can create its network
// service before the browser itself is injected, or replace it later (profile
// switch, network change); such a helper would run unproxied forever.
//
// The first remedy is an in-place injection: Chrome's network service runs
// unsandboxed (medium integrity, no signature policy), so loading the hook into
// it keeps every live connection alive. Recycling the process is the fallback,
// because it aborts whatever the page was loading and the user sees a failed
// navigation (that was the "browser networking broke" report).
func (supervisor *Supervisor) ensureBrowserCoverage(apps []netstat.ProcessInfo) {
	if !supervisor.options.RecycleNetworkService {
		return
	}
	now := time.Now()
	alive := make(map[ProcessIdentity]struct{}, len(apps))
	for _, app := range apps {
		alive[identityOf(app)] = struct{}{}
	}
	for identity := range supervisor.injected {
		if _, ok := alive[identity]; !ok {
			if _, browser := supervisor.browsers[identity]; browser {
				supervisor.recordBrowserExit(identity, now)
			}
			delete(supervisor.injected, identity)
			delete(supervisor.injectedAt, identity)
		}
	}
	for identity := range supervisor.browsers {
		if _, ok := supervisor.injected[identity]; !ok {
			delete(supervisor.browsers, identity)
			delete(supervisor.browserPaths, identity)
			delete(supervisor.recycledAt, identity)
			delete(supervisor.recycleCounts, identity)
		}
	}
	for identity := range supervisor.blockedAt {
		if _, ok := alive[identity]; !ok {
			delete(supervisor.blockedAt, identity)
		}
	}
	for identity := range supervisor.commandLines {
		if _, ok := alive[identity]; !ok {
			delete(supervisor.commandLines, identity)
		}
	}
	for identity := range supervisor.browsers {
		browserPID := identity.PID
		if supervisor.ownPID == browserPID {
			continue
		}
		if _, ok := supervisor.injectedAt[identity]; !ok {
			continue
		}
		if !IsHookReady(uint32(browserPID)) {
			// The browser's own hooks are not installed yet; touching its helper
			// now would race the process the hooked parent is still creating.
			continue
		}
		services := supervisor.networkServices(browserPID, apps)
		if len(services) == 0 {
			continue
		}
		unprotected := unprotectedNetworkServices(services, IsHookLoaded)
		if len(unprotected) == 0 {
			delete(supervisor.recycleCounts, identity)
			delete(supervisor.recycledAt, identity)
			continue
		}
		// In-place injection first: it does not interrupt a page load.
		if covered := supervisor.injectServices(browserPID, unprotected); covered {
			delete(supervisor.recycleCounts, identity)
			delete(supervisor.recycledAt, identity)
			continue
		}
		if last, ok := supervisor.recycledAt[identity]; ok && now.Sub(last) < 10*time.Second {
			continue
		}
		if supervisor.recycleCounts[identity] >= maxRecyclePasses {
			// Give up instead of killing the helper in a loop: a helper the
			// creation-time hook cannot reach must not cost the user a browser.
			if supervisor.recycleCounts[identity] == maxRecyclePasses {
				supervisor.logf("steer: browser pid %d keeps an unprotected network service (pids %v); leaving it direct instead of recycling again", browserPID, processPIDs(unprotected))
				supervisor.recycleCounts[identity]++
			}
			continue
		}
		// Recycle every unprotected helper in one pass. Chrome can have more than
		// one network service (profile switch, relaunch); killing them one scan at
		// a time used to break browsing twice, seconds apart.
		recycled := make([]int, 0, len(unprotected))
		for _, service := range unprotected {
			if err := Terminate(uint32(service.PID), service.CreateTime); err != nil {
				supervisor.logf("steer: recycle network service pid %d: %v", service.PID, err)
				continue
			}
			recycled = append(recycled, service.PID)
		}
		if len(recycled) == 0 {
			continue
		}
		supervisor.recycledAt[identity] = now
		supervisor.recycleCounts[identity]++
		supervisor.logf("steer: recycled unprotected network service %v (attempt %d); Chrome recreates it through the injected parent",
			recycled, supervisor.recycleCounts[identity])
	}
}

const (
	browserCrashWindow   = 30 * time.Second
	browserCrashCooldown = 2 * time.Minute
)

func normalizedBrowserPath(path string) string {
	return strings.ToLower(filepath.Clean(strings.TrimSpace(path)))
}

// recordBrowserExit opens a short fail-open circuit when a browser disappears
// immediately after Hook injection. Process exit status is not available after
// the process is gone without a lifetime watcher, so this deliberately errs on
// the side of preserving browser availability. Normal long sessions are not
// affected, and manual short-lived launches recover after the cooldown.
func (supervisor *Supervisor) recordBrowserExit(identity ProcessIdentity, now time.Time) {
	injectedAt, ok := supervisor.injectedAt[identity]
	if !ok || now.Sub(injectedAt) > browserCrashWindow {
		return
	}
	path := normalizedBrowserPath(supervisor.browserPaths[identity])
	if path == "" || path == "." {
		return
	}
	until := now.Add(browserCrashCooldown)
	if previous, exists := supervisor.browserCircuits[path]; exists && previous.After(until) {
		until = previous
	}
	supervisor.browserCircuits[path] = until
	supervisor.logf("steer: browser %s exited %s after Hook injection; leaving this browser direct until %s",
		path, now.Sub(injectedAt).Round(time.Millisecond), until.Format(time.RFC3339))
}

func (supervisor *Supervisor) browserCircuitOpen(path string, now time.Time) bool {
	key := normalizedBrowserPath(path)
	until, ok := supervisor.browserCircuits[key]
	if !ok {
		return false
	}
	if !now.Before(until) {
		delete(supervisor.browserCircuits, key)
		return false
	}
	return true
}

func (supervisor *Supervisor) filterBrowserCircuits(targets []netstat.ProcessInfo, now time.Time) []netstat.ProcessInfo {
	filtered := targets[:0]
	for _, target := range targets {
		if isChromiumProcess(target.Path) && supervisor.browserCircuitOpen(target.Path, now) {
			continue
		}
		filtered = append(filtered, target)
	}
	return filtered
}

// injectServices loads the hook into a browser's existing network service. It
// reports whether every helper ended up with the hook mapped and still alive.
func (supervisor *Supervisor) injectServices(browserPID int, services []netstat.ProcessInfo) bool {
	for _, service := range services {
		pid := service.PID
		mitigation, err := MitigationOf(uint32(pid))
		if err == nil && mitigation.Sandboxed() {
			// A signature/dynamic-code policy would reject the unsigned DLL and
			// can take the helper down; leave it to the recycle fallback.
			return false
		}
		dll, err := ResolveDLL(uint32(pid), supervisor.options.DLLDirectory)
		if err != nil {
			supervisor.logf("steer: resolve hook DLL for network service pid %d: %v", pid, err)
			return false
		}
		if err := Inject(uint32(pid), dll); err != nil {
			supervisor.logf("steer: inject network service pid %d: %v", pid, err)
			return false
		}
		loaded := false
		for attempt := 0; attempt < 10; attempt++ {
			if IsHookLoaded(uint32(pid)) {
				loaded = true
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if !loaded {
			supervisor.logf("steer: network service pid %d did not load the hook", pid)
			return false
		}
		if !processRunning(service) {
			supervisor.logf("steer: network service pid %d died after the in-place injection", pid)
			return false
		}
		supervisor.logf("steer: injected existing network service pid %d of browser %d in place (no restart)", pid, browserPID)
	}
	return true
}

// processRunning verifies both the PID and its creation time.
func processRunning(process netstat.ProcessInfo) bool {
	current, err := netstat.LookupProcess(process.PID)
	if err != nil {
		return false
	}
	return strings.EqualFold(current.Path, process.Path) &&
		(process.CreateTime == 0 || current.CreateTime == process.CreateTime)
}

func updateProcessIdentity(apps []netstat.ProcessInfo, process netstat.ProcessInfo) {
	for index := range apps {
		if apps[index].PID != process.PID {
			continue
		}
		apps[index].Path = process.Path
		apps[index].Name = process.Name
		apps[index].CreateTime = process.CreateTime
		return
	}
}

// maxRecyclePasses bounds how often a browser's helper may be recreated. Three
// passes cover a browser with several pre-existing network services; more would
// mean the creation-time injection is not working and killing cannot fix it.
const maxRecyclePasses = 3

// networkServices returns every Chromium network-service descendant of the
// browser with a fresh PID+lifetime identity.
func (supervisor *Supervisor) networkServices(browserPID int, apps []netstat.ProcessInfo) []netstat.ProcessInfo {
	candidates := networkServiceCandidates(browserPID, apps)
	result := make([]netstat.ProcessInfo, 0, len(candidates))
	for _, app := range candidates {
		identity := identityOf(app)
		command, known := supervisor.commandLines[identity]
		if !known {
			var err error
			command, err = netstat.CommandLine(app.PID)
			if err != nil {
				continue
			}
			supervisor.commandLines[identity] = command
		}
		if !isNetworkServiceCommand(command) {
			continue
		}
		current, err := netstat.LookupProcess(app.PID)
		if err != nil {
			continue
		}
		current.ParentPID = app.ParentPID
		if app.CreateTime != 0 && current.CreateTime != app.CreateTime {
			continue
		}
		result = append(result, current)
	}
	return result
}

func isNetworkServiceCommand(command string) bool {
	pointer, err := windows.UTF16PtrFromString(command)
	if err != nil {
		return false
	}
	var count int32
	arguments, err := windows.CommandLineToArgv(pointer, &count)
	if err != nil || arguments == nil || count <= 0 {
		return false
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(arguments)))
	utility := false
	network := false
	for index := 1; index < int(count); index++ {
		argument := strings.ToLower(windows.UTF16ToString(arguments[index][:]))
		if argument == "--" {
			break
		}
		switch argument {
		case "--type=utility":
			utility = true
		case "--utility-sub-type=network.mojom.networkservice":
			network = true
		}
	}
	return utility && network
}

// networkServiceCandidates is the pure half of networkServicePIDs: Chromium
// descendants of the browser. ProxyLane walks the same-image ancestry because a
// network service is not always a direct child (profile/sidebar intermediaries).
func networkServiceCandidates(browserPID int, apps []netstat.ProcessInfo) []netstat.ProcessInfo {
	byPID := make(map[int]netstat.ProcessInfo, len(apps))
	for _, app := range apps {
		byPID[app.PID] = app
	}
	result := make([]netstat.ProcessInfo, 0, 2)
	for _, app := range apps {
		if app.PID <= 4 || app.PID == browserPID {
			continue
		}
		if !chromiumImages[strings.ToLower(filepath.Base(app.Path))] {
			continue
		}
		descendant := false
		current := app
		visited := make(map[int]struct{}, 8)
		for depth := 0; depth < 32; depth++ {
			if current.ParentPID == browserPID {
				descendant = true
				break
			}
			if _, seen := visited[current.ParentPID]; seen {
				break
			}
			visited[current.ParentPID] = struct{}{}
			parent, ok := byPID[current.ParentPID]
			if !ok || !chromiumImages[strings.ToLower(filepath.Base(parent.Path))] {
				break
			}
			current = parent
		}
		if !descendant {
			continue
		}
		result = append(result, app)
	}
	return result
}

// unprotectedNetworkServices keeps the helpers that do not have the hook module
// mapped. It re-checks briefly so a helper that just started (and is still
// loading the DLL) is not killed by mistake.
func unprotectedNetworkServices(services []netstat.ProcessInfo, loaded func(uint32) bool) []netstat.ProcessInfo {
	unprotected := make([]netstat.ProcessInfo, 0, len(services))
	for attempt := 0; attempt < 3; attempt++ {
		unprotected = unprotected[:0]
		for _, service := range services {
			if !loaded(uint32(service.PID)) {
				unprotected = append(unprotected, service)
			}
		}
		if len(unprotected) == 0 {
			return nil
		}
		if attempt < 2 {
			time.Sleep(100 * time.Millisecond)
		}
	}
	return unprotected
}

func processPIDs(processes []netstat.ProcessInfo) []int {
	pids := make([]int, 0, len(processes))
	for _, process := range processes {
		pids = append(pids, process.PID)
	}
	return pids
}

// enumerateApps runs the toolhelp walk on its own goroutine so a stuck handle in
// one process cannot wedge the supervisor; the watchdog reports and skips.
func (supervisor *Supervisor) enumerateApps(timeout time.Duration) ([]netstat.ProcessInfo, error) {
	type result struct {
		apps []netstat.ProcessInfo
		err  error
	}
	done := make(chan result, 1)
	go func() {
		apps, err := supervisor.enumerator.RunningApps()
		done <- result{apps: apps, err: err}
	}()
	select {
	case value := <-done:
		return value.apps, value.err
	case <-time.After(timeout):
		return nil, fmt.Errorf("process enumeration exceeded %s", timeout)
	}
}

func (supervisor *Supervisor) injectProcess(target netstat.ProcessInfo) error {
	if IsHookLoaded(uint32(target.PID)) {
		// The hook is already in the process, which is how children injected at
		// creation time appear on a later scan. Loading it again would be a no-op.
		return nil
	}
	mitigation, err := MitigationOf(uint32(target.PID))
	if err == nil && mitigation.Sandboxed() {
		// Chromium applies signature/dynamic-code mitigation to a child before its
		// first instruction. A LoadLibrary from outside then fails, and the failed
		// attempt can take the helper down with it (Chrome reports "network
		// service crashed"), so leave it to the creation-time hook in the parent.
		return &Error{PID: uint32(target.PID), Stage: "target", Detail: "sandboxed process; the parent injects it at creation time"}
	}
	if IsLowIntegrity(uint32(target.PID)) {
		// Chromium's network service runs at low integrity. Injecting it from the
		// outside makes Chrome tear it down, so a periodic scan must not try.
		return &Error{PID: uint32(target.PID), Stage: "target", Detail: "low-integrity sandboxed process; only creation-time injection is safe"}
	}
	dll, err := ResolveDLL(uint32(target.PID), supervisor.options.DLLDirectory)
	if err != nil {
		return err
	}
	return Inject(uint32(target.PID), dll)
}

// policyPrograms asks guard which programs its policy routes through the
// gateway. A failure is not fatal: static --app entries still work.
func (supervisor *Supervisor) policyPrograms(ctx context.Context) []string {
	if supervisor.options.BridgeSocket == "" {
		return nil
	}
	now := time.Now()
	if !supervisor.lastPolicyAt.IsZero() && now.Sub(supervisor.lastPolicyAt) < 5*time.Second {
		return append([]string(nil), supervisor.policy...)
	}
	supervisor.lastPolicyAt = now
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", supervisor.options.BridgeSocket)
		},
		MaxIdleConns:    1,
		IdleConnTimeout: 15 * time.Second,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://guard/internal/pf/fence/programs", nil)
	if err != nil {
		return append([]string(nil), supervisor.policy...)
	}
	request.Header.Set(protocol.HeaderTrustedBridge, "1")
	response, err := client.Do(request)
	if err != nil {
		supervisor.logf("steer: read guard policy: %v", err)
		return append([]string(nil), supervisor.policy...)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return append([]string(nil), supervisor.policy...)
	}
	var payload struct {
		Programs []string `json:"programs"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&payload); err != nil {
		return append([]string(nil), supervisor.policy...)
	}
	supervisor.policy = append(supervisor.policy[:0], payload.Programs...)
	return payload.Programs
}

func (supervisor *Supervisor) logf(format string, arguments ...any) {
	logger := supervisor.options.Log
	if logger == nil {
		logger = log.Default()
	}
	logger.Printf(format, arguments...)
}

// SelectTargets is a pure decision function: it returns the processes that must
// be injected in this round. A process qualifies when its path is listed in
// --app, when guard's policy enables it, or when child injection is on and one
// of its ancestors was already injected.
func SelectTargets(
	apps []netstat.ProcessInfo,
	configured []string,
	policy []string,
	includeChildren bool,
	injected map[ProcessIdentity]struct{},
	ownPID int,
) []netstat.ProcessInfo {
	selected := make(map[string]struct{}, len(configured)+len(policy))
	for _, path := range configured {
		if trimmed := strings.ToLower(strings.TrimSpace(path)); trimmed != "" {
			selected[trimmed] = struct{}{}
		}
	}
	for _, path := range policy {
		if trimmed := strings.ToLower(strings.TrimSpace(path)); trimmed != "" {
			selected[trimmed] = struct{}{}
		}
	}
	parents := make(map[int]int, len(apps))
	for _, app := range apps {
		parents[app.PID] = app.ParentPID
	}
	byPID := make(map[int]netstat.ProcessInfo, len(apps))
	for _, app := range apps {
		byPID[app.PID] = app
	}
	inherited := func(pid int) bool {
		if !includeChildren {
			return false
		}
		visited := 0
		for current := parents[pid]; current > 0 && visited < 32; current = parents[current] {
			parent, known := byPID[current]
			if !known {
				return false
			}
			if _, ok := selected[strings.ToLower(parent.Path)]; ok {
				return true
			}
			if _, ok := injected[identityOf(parent)]; ok {
				return true
			}
			visited++
		}
		return false
	}
	targets := make([]netstat.ProcessInfo, 0, len(apps))
	for _, app := range apps {
		if app.PID <= 4 || app.PID == ownPID || strings.TrimSpace(app.Path) == "" {
			continue
		}
		if isAgenticGuardHostPath(app.Path) {
			// A selected application may launch the Guard desktop console or a
			// Guard helper through its process tree. Never inject our own UI,
			// daemon, or supervisor with the proxy hook.
			continue
		}
		if _, already := injected[identityOf(app)]; already {
			continue
		}
		if isBrowserHelper(app, byPID) {
			// Chromium's sandboxed helpers (network service, renderers, GPU) reject
			// an externally loaded unsigned DLL and Chrome tears the process down
			// when that is attempted ("network service crashed"). They are only
			// reachable through creation-time injection from the browser process.
			continue
		}
		_, listed := selected[strings.ToLower(app.Path)]
		if listed || (inherited(app.PID) && !isInfrastructureHelper(app.Path)) {
			targets = append(targets, app)
		}
	}
	return targets
}

func isAgenticGuardHostPath(path string) bool {
	switch strings.ToLower(filepath.Base(strings.TrimSpace(path))) {
	case "guard.exe", "agenticguard.exe", "agenticguard-desktop.exe":
		return true
	default:
		return false
	}
}

func isInfrastructureHelper(path string) bool {
	switch strings.ToLower(filepath.Base(strings.TrimSpace(path))) {
	case "conhost.exe", "werfault.exe", "crashpad_handler.exe", "reporter.exe":
		return true
	default:
		return false
	}
}

// Chromium child processes reuse the browser image name, so they can only be
// recognised by their parent. They must never be injected from a process scan.
func isBrowserHelper(app netstat.ProcessInfo, byPID map[int]netstat.ProcessInfo) bool {
	if !chromiumImages[strings.ToLower(filepath.Base(app.Path))] {
		return false
	}
	parent, ok := byPID[app.ParentPID]
	if !ok {
		return false
	}
	return chromiumImages[strings.ToLower(filepath.Base(parent.Path))]
}

var chromiumImages = map[string]bool{
	"chrome.exe":   true,
	"msedge.exe":   true,
	"brave.exe":    true,
	"chromium.exe": true,
	"opera.exe":    true,
	"vivaldi.exe":  true,
	"thorium.exe":  true,
}

func ownProcessID() int {
	return os.Getpid()
}
