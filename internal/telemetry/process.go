package telemetry

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

type ProcessResolver interface {
	Lookup(ctx context.Context, endpoint string) (ProcessInfo, error)
}

// ConnectionProcessResolver resolves the owner of one concrete TCP connection.
// Local ports are reused, so callers that still know the original destination
// should include it instead of relying on a local-port-only cache entry.
type ConnectionProcessResolver interface {
	LookupConnection(
		ctx context.Context,
		sourceEndpoint string,
		destinationEndpoint string,
	) (ProcessInfo, error)
}

// TransparentConnectionProcessResolver resolves an intercepted connection
// using the original local endpoint preserved by the native redirect backend.
// The original destination may be a hostname, so it is not a reliable kernel
// tuple key after PF/redirect processing.
type TransparentConnectionProcessResolver interface {
	LookupTransparentConnection(
		ctx context.Context,
		sourceEndpoint string,
		interceptEndpoint string,
		originalTarget string,
	) (ProcessInfo, error)
}

// ErrProcessLookupPending reports a bounded snapshot miss. Callers may retry on
// a later connection; only the shared resolver's single-flight exact fallback
// may perform a rate-limited targeted lookup.
var ErrProcessLookupPending = errors.New("process snapshot does not contain endpoint yet")

const (
	defaultLsofRefreshInterval = 5 * time.Second
	defaultLsofFailureBackoff  = 30 * time.Second
	defaultExactLookupInterval = 250 * time.Millisecond
)

type LsofResolver struct {
	Executable string
}

// CachedLsofResolver refreshes all established TCP process mappings in one
// lsof invocation and reuses them for a short interval. The PF bridge handles
// many concurrent connections, so running lsof once per connection creates a
// process storm and can itself cause network stalls. Snapshot refreshes are
// deliberately time-bounded and back off after failures. Only a transparent
// connection that misses the snapshot may request one coalesced, rate-limited
// exact-port lookup; ordinary misses never trigger a second full snapshot.
type CachedLsofResolver struct {
	Executable      string
	TTL             time.Duration
	RefreshInterval time.Duration
	FailureBackoff  time.Duration
	// ExactLookupInterval bounds on-demand lsof calls for transparent
	// connections that miss the shared snapshot. This is a miss-only fallback,
	// not continuous polling; the shared snapshot keeps its five-second cadence.
	ExactLookupInterval time.Duration

	mu           sync.Mutex
	lastAttempt  time.Time
	retryAfter   time.Time
	byEndpoint   map[string]cachedEndpointProcess
	byConnection map[string]cachedEndpointProcess

	exactMu    sync.Mutex
	exactCalls map[string]*exactEndpointLookup
	exactSlots chan struct{}
	exactLast  time.Time
}

type exactEndpointLookup struct {
	done    chan struct{}
	process ProcessInfo
	err     error
}

type cachedEndpointProcess struct {
	Process  ProcessInfo
	Expires  time.Time
	Enriched bool
}

type cachedBundleIdentity struct {
	appID   string
	teamID  string
	expires time.Time
}

type cachedResponsibleProcess struct {
	process ProcessInfo
	found   bool
	expires time.Time
}

var bundleIdentityCache sync.Map
var responsibleProcessCache sync.Map

func NewCachedLsofResolver(ttl time.Duration) *CachedLsofResolver {
	if ttl <= 0 {
		ttl = 10 * time.Second
	}
	return &CachedLsofResolver{
		Executable:          defaultLsofExecutable(),
		TTL:                 ttl,
		RefreshInterval:     defaultLsofRefreshInterval,
		FailureBackoff:      defaultLsofFailureBackoff,
		ExactLookupInterval: defaultExactLookupInterval,
		byEndpoint:          make(map[string]cachedEndpointProcess),
		byConnection:        make(map[string]cachedEndpointProcess),
		exactCalls:          make(map[string]*exactEndpointLookup),
		exactSlots:          make(chan struct{}, 1),
	}
}

func (resolver *CachedLsofResolver) Lookup(ctx context.Context, endpoint string) (ProcessInfo, error) {
	return resolver.lookup(ctx, strings.TrimSpace(endpoint), false)
}

func (resolver *CachedLsofResolver) LookupConnection(
	ctx context.Context,
	sourceEndpoint string,
	destinationEndpoint string,
) (ProcessInfo, error) {
	source := strings.TrimSpace(sourceEndpoint)
	destination := strings.TrimSpace(destinationEndpoint)
	if source == "" || destination == "" {
		return ProcessInfo{}, errors.New("connection endpoints are unavailable")
	}
	return resolver.lookup(ctx, source+"->"+destination, true)
}

// LookupTransparentConnection resolves the accepted PF socket by its original
// local endpoint and target. A transparent redirect changes the peer target to
// the intercept listener, and PF preserves the original local port. The target
// prevents a reused local port from inheriting the previous socket's process.
// Keep the shared snapshot at its normal low-frequency cadence, then perform
// one bounded exact-tuple lookup only for a miss while the socket is alive.
// Exact lookups are coalesced, single-flight and rate-limited so bursts cannot
// turn into continuous lsof polling or a fork storm.
func (resolver *CachedLsofResolver) LookupTransparentConnection(
	ctx context.Context,
	sourceEndpoint string,
	_ string,
	originalTarget string,
) (ProcessInfo, error) {
	source := strings.TrimSpace(sourceEndpoint)
	if source == "" || source == "@" {
		return ProcessInfo{}, ErrProcessLookupPending
	}
	target := strings.TrimSpace(originalTarget)
	if target != "" {
		// Local ports are reusable. A cache entry by local port alone can
		// survive a short-lived client exit and attribute the next socket to
		// the previous process. The PF bridge knows the original target, so
		// require the complete live connection tuple before accepting a
		// process identity from the shared snapshot or exact fallback.
		key := source + "->" + target
		if process, err := resolver.lookup(ctx, key, true); err == nil && process.PID > 0 {
			return process, nil
		}
		if ctx != nil && ctx.Err() != nil {
			return ProcessInfo{}, ctx.Err()
		}
		return resolver.lookupExactConnection(ctx, source, target)
	}
	if process, err := resolver.lookup(ctx, source, false); err == nil && process.PID > 0 {
		return process, nil
	}
	if ctx != nil && ctx.Err() != nil {
		return ProcessInfo{}, ctx.Err()
	}
	return resolver.lookupExactEndpoint(ctx, source)
}

func (resolver *CachedLsofResolver) lookup(
	ctx context.Context,
	key string,
	exactConnection bool,
) (ProcessInfo, error) {
	if key == "" || key == "@" {
		return ProcessInfo{}, errors.New("source endpoint is unavailable")
	}
	resolver.mu.Lock()
	defer resolver.mu.Unlock()
	cachedLookup := func() (cachedEndpointProcess, bool) {
		if exactConnection {
			cached, ok := resolver.byConnection[key]
			return cached, ok
		}
		cached, ok := resolver.byEndpoint[key]
		return cached, ok
	}
	removeCached := func() {
		if exactConnection {
			delete(resolver.byConnection, key)
		} else {
			delete(resolver.byEndpoint, key)
		}
	}
	now := time.Now()
	if cached, ok := cachedLookup(); ok {
		if now.Before(cached.Expires) && cached.Process.PID > 0 {
			if !cached.Enriched {
				cached.Process = resolver.enrichMatchedProcess(ctx, cached.Process)
				cached.Enriched = true
				if exactConnection {
					resolver.byConnection[key] = cached
				} else {
					resolver.byEndpoint[key] = cached
				}
			}
			return cached.Process, nil
		}
		removeCached()
	}
	// A miss may make the endpoint visible in the next shared snapshot, but it
	// must never create a refresh loop. Failed snapshots use an independent
	// backoff so an unavailable or overloaded host cannot launch lsof for every
	// new connection.
	refreshInterval := resolver.RefreshInterval
	if refreshInterval <= 0 {
		refreshInterval = defaultLsofRefreshInterval
	}
	if now.Before(resolver.retryAfter) {
		return ProcessInfo{}, ErrProcessLookupPending
	}
	if !resolver.lastAttempt.IsZero() && now.Sub(resolver.lastAttempt) < refreshInterval {
		return ProcessInfo{}, ErrProcessLookupPending
	}
	resolver.lastAttempt = now
	if err := resolver.refreshSnapshotLocked(ctx); err != nil {
		backoff := resolver.FailureBackoff
		if backoff <= 0 {
			backoff = defaultLsofFailureBackoff
		}
		resolver.retryAfter = now.Add(backoff)
		if len(resolver.byConnection) == 0 {
			return ProcessInfo{}, err
		}
	} else if cached, ok := cachedLookup(); ok &&
		time.Now().Before(cached.Expires) && cached.Process.PID > 0 {
		process := resolver.enrichMatchedProcess(ctx, cached.Process)
		cached.Process = process
		cached.Enriched = true
		if exactConnection {
			resolver.byConnection[key] = cached
		} else {
			resolver.byEndpoint[key] = cached
		}
		return process, nil
	}
	// Short-lived PF connections often disappear before the bounded snapshot
	// runs. Spawning lsof per missed endpoint turns connection bursts into a
	// process CPU/memory storm. Process attribution is optional; defer this
	// miss until the next global snapshot instead.
	return ProcessInfo{}, ErrProcessLookupPending
}

func (resolver *CachedLsofResolver) lookupExactEndpoint(
	ctx context.Context,
	endpoint string,
) (ProcessInfo, error) {
	return resolver.lookupExact(ctx, endpoint, false, endpoint, "")
}

func (resolver *CachedLsofResolver) lookupExactConnection(
	ctx context.Context,
	sourceEndpoint string,
	destinationEndpoint string,
) (ProcessInfo, error) {
	return resolver.lookupExact(
		ctx,
		sourceEndpoint+"->"+destinationEndpoint,
		true,
		sourceEndpoint,
		destinationEndpoint,
	)
}

func (resolver *CachedLsofResolver) lookupExact(
	ctx context.Context,
	key string,
	connectionLookup bool,
	sourceEndpoint string,
	destinationEndpoint string,
) (ProcessInfo, error) {
	resolver.exactMu.Lock()
	if resolver.exactCalls == nil {
		resolver.exactCalls = make(map[string]*exactEndpointLookup)
	}
	if resolver.exactSlots == nil {
		resolver.exactSlots = make(chan struct{}, 1)
	}
	if existing, ok := resolver.exactCalls[key]; ok {
		resolver.exactMu.Unlock()
		select {
		case <-existing.done:
			return existing.process, existing.err
		case <-ctx.Done():
			return ProcessInfo{}, ctx.Err()
		}
	}
	call := &exactEndpointLookup{done: make(chan struct{})}
	resolver.exactCalls[key] = call
	resolver.exactMu.Unlock()

	defer func() {
		resolver.exactMu.Lock()
		delete(resolver.exactCalls, key)
		close(call.done)
		resolver.exactMu.Unlock()
	}()

	select {
	case resolver.exactSlots <- struct{}{}:
		defer func() { <-resolver.exactSlots }()
	case <-ctx.Done():
		call.err = ctx.Err()
		return ProcessInfo{}, call.err
	}
	for {
		resolver.exactMu.Lock()
		interval := resolver.ExactLookupInterval
		if interval <= 0 {
			interval = defaultExactLookupInterval
		}
		now := time.Now()
		wait := interval - now.Sub(resolver.exactLast)
		if resolver.exactLast.IsZero() || wait <= 0 {
			resolver.exactLast = now
			resolver.exactMu.Unlock()
			break
		}
		resolver.exactMu.Unlock()
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			call.err = ctx.Err()
			return ProcessInfo{}, call.err
		}
	}

	lookup := LsofResolver{Executable: resolver.Executable}
	var process ProcessInfo
	var err error
	if connectionLookup {
		process, err = lookup.LookupConnection(ctx, sourceEndpoint, destinationEndpoint)
	} else {
		process, err = lookup.Lookup(ctx, sourceEndpoint)
	}
	if err != nil || process.PID <= 0 {
		call.err = ErrProcessLookupPending
		return ProcessInfo{}, call.err
	}
	call.process = process
	resolver.mu.Lock()
	if resolver.TTL > 0 {
		cached := cachedEndpointProcess{
			Process:  process,
			Expires:  time.Now().Add(resolver.TTL),
			Enriched: true,
		}
		if connectionLookup {
			resolver.byConnection[key] = cached
		} else {
			resolver.byEndpoint[sourceEndpoint] = cached
		}
	}
	resolver.mu.Unlock()
	return process, nil
}

func (resolver *CachedLsofResolver) refreshSnapshotLocked(ctx context.Context) error {
	executable := resolver.Executable
	if executable == "" {
		executable = defaultLsofExecutable()
	}
	command := exec.CommandContext(
		ctx,
		executable,
		"-nP",
		"-a",
		"-iTCP",
		"-sTCP:ESTABLISHED",
		"-Fpcun",
	)
	output, err := command.Output()
	if err != nil {
		var exitError *exec.ExitError
		// lsof exits 1 when its current view contains no matching socket. Treat
		// that as a valid empty snapshot so misses cannot force rapid reruns.
		if !errors.As(err, &exitError) || exitError.ExitCode() != 1 || len(output) != 0 {
			return fmt.Errorf("lsof process snapshot: %w", err)
		}
	}
	records := parseLsofConnections(output)
	pids := make([]string, 0)
	seenPID := make(map[int]bool)
	for _, record := range records {
		process := record.Process
		if process.PID > 0 && !seenPID[process.PID] {
			seenPID[process.PID] = true
			pids = append(pids, strconv.Itoa(process.PID))
		}
	}
	paths := make(map[int]string, len(pids))
	if len(pids) > 0 {
		if runtime.GOOS == "linux" {
			for _, pid := range pids {
				pidNumber, _ := strconv.Atoi(pid)
				if executable, pathErr := os.Readlink(filepath.Join("/proc", pid, "exe")); pathErr == nil &&
					filepath.IsAbs(executable) {
					paths[pidNumber] = executable
				}
			}
		} else {
			pathCommand := exec.CommandContext(
				ctx,
				"/bin/ps",
				"-p",
				strings.Join(pids, ","),
				"-o",
				"pid=",
				"-o",
				"comm=",
			)
			if pathOutput, pathErr := pathCommand.Output(); pathErr == nil {
				paths = parseProcessPaths(pathOutput)
			}
		}
	}
	for index := range records {
		record := &records[index]
		pid := record.Process.PID
		if pid <= 0 {
			continue
		}
		if executable := paths[pid]; executable != "" {
			record.Process.Executable = executable
		}
	}
	byConnection := make(map[string]cachedEndpointProcess, len(records))
	expires := time.Now().Add(resolver.TTL)
	for _, record := range records {
		byConnection[record.Local+"->"+record.Remote] = cachedEndpointProcess{
			Process:  record.Process,
			Expires:  expires,
			Enriched: false,
		}
	}
	// Keep the endpoint-only lookup for callers without peer information, but
	// never pick one of several possible sockets sharing a local port.
	byEndpoint := make(map[string]cachedEndpointProcess, len(byConnection))
	ambiguousEndpoints := make(map[string]bool)
	for connection, cached := range byConnection {
		local, _, ok := strings.Cut(connection, "->")
		if !ok || local == "" || ambiguousEndpoints[local] {
			continue
		}
		if previous, exists := byEndpoint[local]; exists && previous.Process.PID != cached.Process.PID {
			delete(byEndpoint, local)
			ambiguousEndpoints[local] = true
			continue
		}
		byEndpoint[local] = cached
	}
	resolver.byConnection = byConnection
	resolver.byEndpoint = byEndpoint
	return nil
}

func (resolver *CachedLsofResolver) enrichMatchedProcess(ctx context.Context, process ProcessInfo) ProcessInfo {
	if process.PID <= 0 {
		return process
	}
	// Only a connection that is actually being routed needs its responsible
	// application and bundle identity. Eagerly launching launchctl, codesign
	// and plutil for every process in each lsof snapshot creates a recurring
	// subprocess/CPU spike even when most sockets are unrelated to AI traffic.
	enrichProcessIdentity(ctx, &process)
	enrichResponsibleProcess(ctx, &process)
	return process
}

type lsofConnectionProcess struct {
	Local   string
	Remote  string
	Process ProcessInfo
}

func parseLsofConnections(output []byte) []lsofConnectionProcess {
	result := make([]lsofConnectionProcess, 0)
	var current ProcessInfo
	scanner := bufio.NewScanner(strings.NewReader(string(output)))
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			continue
		}
		value := line[1:]
		switch line[0] {
		case 'p':
			current = ProcessInfo{}
			current.PID, _ = strconv.Atoi(value)
		case 'c':
			current.Name = value
		case 'u':
			current.UID, _ = strconv.Atoi(value)
		case 'n':
			local, remote, ok := strings.Cut(value, "->")
			if ok && local != "" && remote != "" && current.PID > 0 {
				result = append(result, lsofConnectionProcess{
					Local: local, Remote: remote, Process: current,
				})
			}
		}
	}
	return result
}

func parseLsofSnapshot(output []byte) map[string]ProcessInfo {
	result := make(map[string]ProcessInfo)
	for _, connection := range parseLsofConnections(output) {
		result[connection.Local] = connection.Process
	}
	return result
}

func parseProcessPaths(output []byte) map[int]string {
	result := make(map[int]string)
	scanner := bufio.NewScanner(strings.NewReader(string(output)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		pid, err := strconv.Atoi(fields[0])
		if err != nil {
			continue
		}
		separator := strings.Index(line, fields[1])
		if separator >= 0 {
			result[pid] = strings.TrimSpace(line[separator:])
		}
	}
	return result
}

func (resolver LsofResolver) Lookup(ctx context.Context, endpoint string) (ProcessInfo, error) {
	if endpoint == "" || endpoint == "@" {
		return ProcessInfo{}, errors.New("source endpoint is unavailable")
	}
	executable := resolver.Executable
	if executable == "" {
		executable = defaultLsofExecutable()
	}
	command := exec.CommandContext(
		ctx,
		executable,
		"-nP",
		"-a",
		"-iTCP@"+endpoint,
		"-sTCP:ESTABLISHED",
		"-Fpcun",
	)
	output, err := command.Output()
	if err != nil {
		return ProcessInfo{}, fmt.Errorf("lsof process lookup: %w", err)
	}
	process, err := parseLsofProcess(output, endpoint)
	if err != nil {
		return ProcessInfo{}, err
	}
	process.Executable = processExecutable(ctx, process.PID)
	enrichProcessIdentity(ctx, &process)
	enrichResponsibleProcess(ctx, &process)
	return process, nil
}

func (resolver LsofResolver) LookupConnection(
	ctx context.Context,
	sourceEndpoint string,
	destinationEndpoint string,
) (ProcessInfo, error) {
	sourceEndpoint = strings.TrimSpace(sourceEndpoint)
	destinationEndpoint = strings.TrimSpace(destinationEndpoint)
	if sourceEndpoint == "" || destinationEndpoint == "" {
		return ProcessInfo{}, ErrProcessLookupPending
	}
	executable := resolver.Executable
	if executable == "" {
		executable = defaultLsofExecutable()
	}
	command := exec.CommandContext(
		ctx,
		executable,
		"-nP",
		"-a",
		"-iTCP@"+sourceEndpoint,
		"-sTCP:ESTABLISHED",
		"-Fpcun",
	)
	output, err := command.Output()
	if err != nil {
		return ProcessInfo{}, fmt.Errorf("lsof process lookup: %w", err)
	}
	owners := make(map[int]ProcessInfo)
	var exact ProcessInfo
	for _, connection := range parseLsofConnections(output) {
		if connection.Local != sourceEndpoint || connection.Process.PID <= 0 {
			continue
		}
		owners[connection.Process.PID] = connection.Process
		if connection.Remote == destinationEndpoint {
			exact = connection.Process
		}
	}
	if exact.PID > 0 {
		exact.Executable = processExecutable(ctx, exact.PID)
		enrichProcessIdentity(ctx, &exact)
		enrichResponsibleProcess(ctx, &exact)
		return exact, nil
	}
	// Redirected sockets can report the PF listener as their peer on some
	// macOS builds. Accept that representation only when the live local port
	// has one unambiguous owner; a shared/reused port must not inherit another
	// application's identity.
	if len(owners) == 1 {
		for _, process := range owners {
			process.Executable = processExecutable(ctx, process.PID)
			enrichProcessIdentity(ctx, &process)
			enrichResponsibleProcess(ctx, &process)
			return process, nil
		}
	}
	return ProcessInfo{}, ErrProcessLookupPending
}

func defaultLsofExecutable() string {
	if executable, err := exec.LookPath("lsof"); err == nil {
		return executable
	}
	for _, candidate := range []string{"/usr/bin/lsof", "/usr/sbin/lsof"} {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
	}
	return "lsof"
}

// enrichProcessIdentity fills the signed application identity for a running
// macOS process. The executable path determines the enclosing application
// bundle; the bundle's Info.plist and code signature are cached because a
// browser can open hundreds of connections while bundle identity is stable.
func enrichProcessIdentity(ctx context.Context, process *ProcessInfo) {
	if process == nil || runtime.GOOS != "darwin" ||
		(process.AppID != "" && process.TeamID != "") {
		return
	}
	bundlePath := macOSApplicationBundle(process.Executable)
	if bundlePath == "" {
		return
	}
	identity := loadBundleIdentity(ctx, bundlePath)
	if process.AppID == "" {
		process.AppID = identity.appID
	}
	if process.TeamID == "" {
		process.TeamID = identity.teamID
	}
}

func macOSApplicationBundle(executable string) string {
	executable = strings.TrimSpace(executable)
	// Applications can contain other signed .app bundles, for example
	// ChatGPT.app/.../CodexCLI.app. The executable belongs to the innermost
	// bundle, not the outer host application.
	if index := strings.LastIndex(strings.ToLower(executable), ".app/"); index >= 0 {
		return executable[:index+len(".app")]
	}
	return ""
}

func loadBundleIdentity(ctx context.Context, bundlePath string) cachedBundleIdentity {
	if cached, ok := bundleIdentityCache.Load(bundlePath); ok {
		identity := cached.(cachedBundleIdentity)
		if time.Now().Before(identity.expires) {
			return identity
		}
		bundleIdentityCache.Delete(bundlePath)
	}

	identity := cachedBundleIdentity{}
	lookupContext, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if output, err := exec.CommandContext(
		lookupContext,
		"/usr/bin/plutil",
		"-extract", "CFBundleIdentifier", "raw", bundlePath+"/Contents/Info.plist",
	).Output(); err == nil {
		identity.appID = strings.TrimSpace(string(output))
	}
	if output, err := exec.CommandContext(
		lookupContext,
		"/usr/bin/codesign",
		"-dv", "--verbose=4", bundlePath,
	).CombinedOutput(); err == nil {
		identity.teamID = parseCodeSignTeamIdentifier(string(output))
	}
	ttl := 5 * time.Minute
	if identity.appID != "" {
		ttl = 24 * time.Hour
	}
	identity.expires = time.Now().Add(ttl)
	bundleIdentityCache.Store(bundlePath, identity)
	return identity
}

func parseCodeSignTeamIdentifier(output string) string {
	for _, line := range strings.Split(output, "\n") {
		if value, ok := strings.CutPrefix(strings.TrimSpace(line), "TeamIdentifier="); ok {
			value = strings.TrimSpace(value)
			if value == "not set" {
				return ""
			}
			return value
		}
	}
	return ""
}

// enrichResponsibleProcess resolves the application responsible for a sandboxed
// XPC network helper. Safari's socket owner is com.apple.WebKit.Networking and
// its BSD parent is launchd, but launchctl exposes Safari as the responsible
// process for the XPC service.
func enrichResponsibleProcess(ctx context.Context, process *ProcessInfo) {
	if process == nil || runtime.GOOS != "darwin" || process.PID <= 0 {
		return
	}
	cacheKey := strconv.Itoa(process.PID) + "\x00" + process.Executable
	if cached, ok := responsibleProcessCache.Load(cacheKey); ok {
		entry := cached.(cachedResponsibleProcess)
		if time.Now().Before(entry.expires) {
			if entry.found {
				process.Ancestors = append(process.Ancestors, entry.process)
			}
			return
		}
		responsibleProcessCache.Delete(cacheKey)
	}

	lookupContext, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	output, err := exec.CommandContext(
		lookupContext,
		"/bin/launchctl",
		"procinfo",
		strconv.Itoa(process.PID),
	).Output()
	responsible := ProcessInfo{}
	if err == nil {
		responsiblePID, responsiblePath := parseResponsibleProcess(string(output))
		if responsiblePID > 0 && responsiblePID != process.PID && responsiblePath != "" {
			responsible = ProcessInfo{
				PID:        responsiblePID,
				Name:       strings.TrimSuffix(filepath.Base(responsiblePath), ".app"),
				Executable: normalizeApplicationExecutablePath(responsiblePath),
			}
			enrichProcessIdentity(ctx, &responsible)
		}
	}
	if responsible.PID <= 0 {
		responsible = enrichResponsibleProcessFromLSAppInfo(lookupContext, process)
	}
	responsibleProcessCache.Store(cacheKey, cachedResponsibleProcess{
		process: responsible,
		found:   responsible.PID > 0,
		expires: time.Now().Add(30 * time.Second),
	})
	if responsible.PID > 0 {
		process.Ancestors = append(process.Ancestors, responsible)
	}
}

// enrichResponsibleProcessFromLSAppInfo is a fallback for WebKit XPC services
// where launchctl may omit the responsible application. LaunchServices labels
// the networking service with the owning application's display name, such as
// "Safari Networking", and retains the application PID and signed executable.
func enrichResponsibleProcessFromLSAppInfo(ctx context.Context, process *ProcessInfo) ProcessInfo {
	if process == nil || process.PID <= 0 {
		return ProcessInfo{}
	}
	serviceASN, err := runLSAppInfo(ctx, process.UID, "find", "pid="+strconv.Itoa(process.PID))
	if err != nil || !strings.Contains(serviceASN, "ASN:") {
		return ProcessInfo{}
	}
	displayOutput, err := runLSAppInfo(
		ctx,
		process.UID,
		"info", "-only", "LSDisplayName", strings.TrimSpace(serviceASN),
	)
	if err != nil {
		return ProcessInfo{}
	}
	displayName := parseLSAppInfoString(string(displayOutput), "LSDisplayName")
	displayName = strings.TrimSuffix(displayName, " Networking")
	if displayName == "" {
		return ProcessInfo{}
	}
	appASN, err := runLSAppInfo(ctx, process.UID, "find", "name="+displayName)
	if err != nil || !strings.Contains(appASN, "ASN:") {
		return ProcessInfo{}
	}
	infoOutput, err := runLSAppInfo(
		ctx,
		process.UID,
		"info", "-only", "pid", "-only", "CFBundleExecutablePath", strings.TrimSpace(appASN),
	)
	if err != nil {
		return ProcessInfo{}
	}
	responsiblePID, _ := strconv.Atoi(parseLSAppInfoString(infoOutput, "pid"))
	responsiblePath := normalizeApplicationExecutablePath(
		parseLSAppInfoString(infoOutput, "CFBundleExecutablePath"),
	)
	if responsiblePID <= 0 || responsiblePID == process.PID || responsiblePath == "" {
		return ProcessInfo{}
	}
	responsible := ProcessInfo{
		PID:        responsiblePID,
		Name:       displayName,
		Executable: responsiblePath,
	}
	enrichProcessIdentity(ctx, &responsible)
	return responsible
}

func runLSAppInfo(ctx context.Context, uid int, arguments ...string) (string, error) {
	command := exec.CommandContext(ctx, "/usr/bin/lsappinfo", arguments...)
	output, err := command.Output()
	if err == nil && strings.TrimSpace(string(output)) != "" {
		return string(output), nil
	}
	if uid <= 0 {
		return string(output), err
	}
	commandArguments := append(
		[]string{"asuser", strconv.Itoa(uid), "/usr/bin/lsappinfo"},
		arguments...,
	)
	output, userErr := exec.CommandContext(ctx, "/bin/launchctl", commandArguments...).Output()
	if userErr != nil {
		return string(output), userErr
	}
	return string(output), nil
}

func parseLSAppInfoString(output, key string) string {
	prefix := `"` + key + `"=`
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		return strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, prefix)), `"`)
	}
	return ""
}

// EnrichProcessAncestors adds the macOS responsible application for a sandboxed
// helper process. The trusted PF bridge reports the socket-owning helper to the
// guard over HTTP, so the guard must reconstruct this relationship after the
// process information crosses that process boundary.
func EnrichProcessAncestors(ctx context.Context, process *ProcessInfo) {
	enrichResponsibleProcess(ctx, process)
}

// EnrichProcessIdentity resolves the signed macOS application identity for an
// executable without requiring a live socket owner.
func EnrichProcessIdentity(ctx context.Context, process *ProcessInfo) {
	enrichProcessIdentity(ctx, process)
}

// ApplicationIdentity returns the application responsible for traffic owned by
// a sandboxed network helper. The WebKit network process carries its own Apple
// bundle ID, so checking only for a missing AppID would incorrectly label
// Safari traffic as com.apple.WebKit.Networking.
func ApplicationIdentity(process ProcessInfo) ProcessInfo {
	if isAppleWebKitNetworkHelper(process.Name, process.Executable, process.AppID) {
		for _, ancestor := range process.Ancestors {
			if ancestor.PID > 0 && (ancestor.AppID != "" || ancestor.Executable != "") {
				return ancestor
			}
		}
	}
	if process.AppID != "" {
		return process
	}
	for _, ancestor := range process.Ancestors {
		if ancestor.AppID != "" {
			return ancestor
		}
	}
	return process
}

func isAppleWebKitNetworkHelper(name, executable, appID string) bool {
	identity := strings.ToLower(strings.Join([]string{name, executable, appID}, " "))
	return strings.Contains(identity, "com.apple.webkit.networking") ||
		strings.Contains(identity, "/webkit.framework/")
}

func parseResponsibleProcess(output string) (int, string) {
	pid := 0
	path := ""
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if value, ok := strings.CutPrefix(line, "responsible pid = "); ok {
			pid, _ = strconv.Atoi(strings.TrimSpace(value))
			continue
		}
		if value, ok := strings.CutPrefix(line, "responsible path = "); ok {
			path = strings.TrimSpace(value)
		}
	}
	return pid, path
}

func normalizeApplicationExecutablePath(executable string) string {
	const volumeApplications = "/System/Volumes/Preboot/Cryptexes/App/System/Applications/"
	const systemApplications = "/System/Cryptexes/App/System/Applications/"
	if suffix, ok := strings.CutPrefix(executable, volumeApplications); ok {
		return "/Applications/" + suffix
	}
	if suffix, ok := strings.CutPrefix(executable, systemApplications); ok {
		return "/Applications/" + suffix
	}
	return executable
}

func processExecutable(ctx context.Context, pid int) string {
	if pid <= 0 {
		return ""
	}
	if runtime.GOOS == "linux" {
		if executable, err := os.Readlink(filepath.Join("/proc", strconv.Itoa(pid), "exe")); err == nil &&
			filepath.IsAbs(executable) {
			return executable
		}
	}
	command := exec.CommandContext(ctx, "/bin/ps", "-p", strconv.Itoa(pid), "-o", "comm=")
	output, err := command.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(output))
}

func parseLsofProcess(output []byte, endpoint string) (ProcessInfo, error) {
	var process ProcessInfo
	scanner := bufio.NewScanner(strings.NewReader(string(output)))
	matchesEndpoint := false
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			continue
		}
		value := line[1:]
		switch line[0] {
		case 'p':
			if matchesEndpoint && process.PID != 0 {
				return process, nil
			}
			pid, _ := strconv.Atoi(value)
			process = ProcessInfo{PID: pid}
			matchesEndpoint = false
		case 'c':
			process.Name = value
		case 'u':
			process.UID, _ = strconv.Atoi(value)
		case 'n':
			if strings.HasPrefix(value, endpoint+"->") || strings.HasPrefix(value, endpoint+" ") {
				matchesEndpoint = true
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return ProcessInfo{}, fmt.Errorf("parse lsof process: %w", err)
	}
	if matchesEndpoint && process.PID != 0 {
		return process, nil
	}
	return ProcessInfo{}, errors.New("no local process owns the endpoint")
}
