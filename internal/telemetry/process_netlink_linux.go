//go:build linux

package telemetry

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	defaultLinuxProcessTTL             = 10 * time.Second
	defaultLinuxProcessRefreshInterval = 5 * time.Second
	defaultLinuxProcessFailureBackoff  = 30 * time.Second
	defaultLinuxProcScanInterval       = 5 * time.Second
	defaultLinuxInodeCacheTTL          = time.Minute
	defaultLinuxSocketPIDTTL           = 10 * time.Minute
	// A REDIRECTed connection may be accepted before the periodic process
	// snapshot included its socket. Transparent lookup refreshes on that miss,
	// but coalesces bursts so nftables cannot turn a cold cache into a /proc
	// scan storm or a proxy loop.
	defaultLinuxTransparentRefreshInterval = 250 * time.Millisecond
	// Explicit/system proxy connections can create a new client socket after
	// an ordinary process snapshot was just refreshed. An exact connection
	// miss may force one bounded refresh so newly created sockets retain their
	// application identity; progress is rate-limited and failure backoff still
	// prevents /proc scan storms.
	defaultLinuxConnectionMissRefreshInterval = 250 * time.Millisecond

	netlinkInetDiag = unix.SOCK_DIAG_BY_FAMILY
	// inet_diag's state mask uses bit position TCP_ESTABLISHED (not
	// TCP_ESTABLISHED-1), matching iproute2's diagnostics protocol.
	tcpEstablishedMask    = 1 << 1  // TCP_ESTABLISHED
	tcpListenMask         = 1 << 10 // TCP_LISTEN
	inetDiagRequestV2Size = 56
	inetDiagMessageSize   = 72
	netlinkHeaderSize     = 16
)

type linuxSocketRecord struct {
	local  string
	remote string
	uid    int
	inode  uint32
}

type LinuxSocketConnection struct {
	Local  string
	Remote string
	PID    int
	UID    int
	Name   string
}

type cachedSocketOwner struct {
	pid     int
	expires time.Time
}

// CachedNetlinkResolver uses the kernel's low-level socket diagnostics API
// instead of spawning lsof(8) or ss(8). Linux inet_diag identifies a socket by
// inode rather than PID, so the resolver keeps a short inode-to-PID cache and
// performs at most one bounded /proc/<pid>/fd scan per ProcScanInterval. New
// endpoints can never trigger an immediate scan storm. An optional native
// network backend may supply PID metadata through the resolver chain, but this
// resolver remains usable without privileged network backends or any
// process-execution dependency.
type CachedNetlinkResolver struct {
	TTL              time.Duration
	RefreshInterval  time.Duration
	FailureBackoff   time.Duration
	ProcScanInterval time.Duration
	InodeCacheTTL    time.Duration
	ProcRoot         string
	socketSnapshot   func(context.Context) ([]linuxSocketRecord, error)

	mu           sync.Mutex
	lastAttempt  time.Time
	retryAfter   time.Time
	lastProcScan time.Time
	byEndpoint   map[string]cachedEndpointProcess
	byConnection map[string]cachedEndpointProcess
	inodeOwners  map[uint32]cachedSocketOwner
	socketPIDs   map[int]time.Time
}

func NewCachedNetlinkResolver(ttl time.Duration) *CachedNetlinkResolver {
	if ttl <= 0 {
		ttl = defaultLinuxProcessTTL
	}
	return &CachedNetlinkResolver{
		TTL:              ttl,
		RefreshInterval:  defaultLinuxProcessRefreshInterval,
		FailureBackoff:   defaultLinuxProcessFailureBackoff,
		ProcScanInterval: defaultLinuxProcScanInterval,
		InodeCacheTTL:    defaultLinuxInodeCacheTTL,
		ProcRoot:         "/proc",
		byEndpoint:       make(map[string]cachedEndpointProcess),
		byConnection:     make(map[string]cachedEndpointProcess),
		inodeOwners:      make(map[uint32]cachedSocketOwner),
		socketPIDs:       make(map[int]time.Time),
	}
}

func (resolver *CachedNetlinkResolver) Lookup(
	ctx context.Context,
	endpoint string,
) (ProcessInfo, error) {
	if resolver == nil {
		return ProcessInfo{}, errors.New("Linux process resolver is unavailable")
	}
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return ProcessInfo{}, errors.New("source endpoint is unavailable")
	}
	resolver.mu.Lock()
	defer resolver.mu.Unlock()
	return resolver.lookupSnapshotLocked(ctx, endpoint)
}

// LookupConnection resolves the process that owns the exact local-to-remote
// TCP connection. The explicit and system proxy paths know both endpoints, so
// the full tuple prevents a reused local port from inheriting another
// application's identity.
func (resolver *CachedNetlinkResolver) LookupConnection(
	ctx context.Context,
	sourceEndpoint string,
	destinationEndpoint string,
) (ProcessInfo, error) {
	if resolver == nil {
		return ProcessInfo{}, errors.New("Linux process resolver is unavailable")
	}
	source := normalizeLinuxSocketEndpoint(sourceEndpoint)
	destination := normalizeLinuxSocketEndpoint(destinationEndpoint)
	if source == "" || destination == "" {
		return ProcessInfo{}, errors.New("source and destination endpoints are unavailable")
	}
	resolver.mu.Lock()
	defer resolver.mu.Unlock()
	return resolver.lookupSnapshotLockedFor(
		ctx,
		socketConnectionKey(source, destination),
		true,
		defaultLinuxConnectionMissRefreshInterval,
	)
}

func (resolver *CachedNetlinkResolver) lookupSnapshotLocked(
	ctx context.Context,
	endpoint string,
) (ProcessInfo, error) {
	return resolver.lookupSnapshotLockedFor(ctx, endpoint, false, 0)
}

func (resolver *CachedNetlinkResolver) lookupSnapshotLockedWithInterval(
	ctx context.Context,
	endpoint string,
	refreshOverride time.Duration,
) (ProcessInfo, error) {
	return resolver.lookupSnapshotLockedFor(
		ctx,
		endpoint,
		false,
		refreshOverride,
	)
}

func (resolver *CachedNetlinkResolver) lookupSnapshotLockedFor(
	ctx context.Context,
	key string,
	exactConnection bool,
	refreshOverride time.Duration,
) (ProcessInfo, error) {
	cachedLookup := func() (cachedEndpointProcess, bool) {
		if exactConnection {
			cached, ok := resolver.byConnection[key]
			return cached, ok
		}
		cached, ok := resolver.byEndpoint[key]
		return cached, ok
	}
	now := time.Now()
	if cached, ok := cachedLookup(); ok && now.Before(cached.Expires) {
		return cached.Process, nil
	}
	if now.Before(resolver.retryAfter) {
		return ProcessInfo{}, ErrProcessLookupPending
	}
	refreshInterval := resolver.RefreshInterval
	if refreshInterval <= 0 {
		refreshInterval = defaultLinuxProcessRefreshInterval
	}
	if refreshOverride > 0 && refreshOverride < refreshInterval {
		refreshInterval = refreshOverride
	}
	if !resolver.lastAttempt.IsZero() && now.Sub(resolver.lastAttempt) < refreshInterval {
		if refreshOverride <= 0 {
			return ProcessInfo{}, ErrProcessLookupPending
		}
		if !waitForResolverRefresh(ctx, refreshInterval-now.Sub(resolver.lastAttempt)) {
			return ProcessInfo{}, ctx.Err()
		}
		now = time.Now()
	}
	resolver.lastAttempt = now
	if err := resolver.refreshLockedWithInterval(ctx, refreshOverride); err != nil {
		backoff := resolver.FailureBackoff
		if backoff <= 0 {
			backoff = defaultLinuxProcessFailureBackoff
		}
		resolver.retryAfter = now.Add(backoff)
		if len(resolver.byEndpoint) == 0 && len(resolver.byConnection) == 0 {
			return ProcessInfo{}, err
		}
	}
	if cached, ok := cachedLookup(); ok && time.Now().Before(cached.Expires) {
		return cached.Process, nil
	}
	return ProcessInfo{}, ErrProcessLookupPending
}

func (resolver *CachedNetlinkResolver) LookupTransparentConnection(
	ctx context.Context,
	sourceEndpoint string,
	interceptEndpoint string,
	originalTarget string,
) (ProcessInfo, error) {
	if resolver == nil {
		return ProcessInfo{}, errors.New("Linux process resolver is unavailable")
	}
	sourceEndpoint = strings.TrimSpace(sourceEndpoint)
	interceptEndpoint = strings.TrimSpace(interceptEndpoint)
	if sourceEndpoint == "" || interceptEndpoint == "" {
		return ProcessInfo{}, ErrProcessLookupPending
	}
	resolver.mu.Lock()
	defer resolver.mu.Unlock()
	now := time.Now()
	if resolver.socketSnapshot != nil {
		return resolver.lookupSnapshotLocked(ctx, sourceEndpoint)
	}
	record, err := lookupInetDiagnosticsExact(ctx, sourceEndpoint, interceptEndpoint)
	if err != nil && strings.TrimSpace(originalTarget) != "" &&
		strings.TrimSpace(originalTarget) != interceptEndpoint {
		// nftables REDIRECT can leave the client socket's inet_diag tuple at
		// the pre-NAT destination, while the cgroup/connect backend rewrites it
		// to the local listener. Try both kernel representations.
		record, err = lookupInetDiagnosticsExact(
			ctx,
			sourceEndpoint,
			strings.TrimSpace(originalTarget),
		)
	}
	if err != nil {
		return resolver.lookupSnapshotLockedWithInterval(
			ctx,
			sourceEndpoint,
			defaultLinuxTransparentRefreshInterval,
		)
	}
	pid, found := resolver.inodeOwnerLockedWithInterval(
		ctx,
		record.inode,
		now,
		defaultLinuxTransparentRefreshInterval,
	)
	if !found {
		return ProcessInfo{}, ErrProcessLookupPending
	}
	process := linuxProcessByPID(procRoot(resolver.ProcRoot), pid, record.uid)
	enrichProcessIdentity(ctx, &process)
	enrichResponsibleProcess(ctx, &process)
	resolver.pruneCachesLocked(now)
	return process, nil
}

func (resolver *CachedNetlinkResolver) pruneCachesLocked(now time.Time) {
	const cacheLimit = 8192
	if len(resolver.inodeOwners) >= cacheLimit {
		for inode, owner := range resolver.inodeOwners {
			if !now.Before(owner.expires) {
				delete(resolver.inodeOwners, inode)
			}
		}
		if len(resolver.inodeOwners) >= cacheLimit*2 {
			resolver.inodeOwners = make(map[uint32]cachedSocketOwner)
		}
	}
	if len(resolver.socketPIDs) >= cacheLimit {
		for pid, seenAt := range resolver.socketPIDs {
			if now.Sub(seenAt) > defaultLinuxSocketPIDTTL {
				delete(resolver.socketPIDs, pid)
			}
		}
		if len(resolver.socketPIDs) >= cacheLimit*2 {
			resolver.socketPIDs = make(map[int]time.Time)
		}
	}
}

func (resolver *CachedNetlinkResolver) inodeOwnerLocked(
	ctx context.Context,
	inode uint32,
	now time.Time,
) (int, bool) {
	return resolver.inodeOwnerLockedWithInterval(ctx, inode, now, 0)
}

func (resolver *CachedNetlinkResolver) inodeOwnerLockedWithInterval(
	ctx context.Context,
	inode uint32,
	now time.Time,
	scanOverride time.Duration,
) (int, bool) {
	if inode == 0 {
		return 0, false
	}
	if owner, ok := resolver.inodeOwners[inode]; ok && now.Before(owner.expires) {
		return owner.pid, owner.pid > 0
	}
	wanted := map[uint32]struct{}{inode: {}}
	preferred := make([]int, 0, len(resolver.socketPIDs))
	for pid, seenAt := range resolver.socketPIDs {
		if now.Sub(seenAt) > defaultLinuxSocketPIDTTL {
			delete(resolver.socketPIDs, pid)
			continue
		}
		preferred = append(preferred, pid)
	}
	sort.Slice(preferred, func(left, right int) bool {
		return resolver.socketPIDs[preferred[left]].After(
			resolver.socketPIDs[preferred[right]],
		)
	})
	found := scanProcSocketOwnersForPIDs(
		ctx,
		procRoot(resolver.ProcRoot),
		preferred,
		wanted,
	)
	if found[inode] <= 0 {
		scanInterval := resolver.ProcScanInterval
		if scanInterval <= 0 {
			scanInterval = defaultLinuxProcScanInterval
		}
		if scanOverride > 0 && scanOverride < scanInterval {
			scanInterval = scanOverride
		}
		if !resolver.lastProcScan.IsZero() && now.Sub(resolver.lastProcScan) < scanInterval {
			if scanOverride <= 0 {
				return 0, false
			}
			if !waitForResolverRefresh(ctx, scanInterval-now.Sub(resolver.lastProcScan)) {
				return 0, false
			}
			now = time.Now()
		}
		resolver.lastProcScan = now
		found = scanProcSocketOwners(ctx, procRoot(resolver.ProcRoot), wanted)
	}
	pid := found[inode]
	if pid <= 0 {
		return 0, false
	}
	resolver.socketPIDs[pid] = now
	inodeTTL := resolver.InodeCacheTTL
	if inodeTTL <= 0 {
		inodeTTL = defaultLinuxInodeCacheTTL
	}
	resolver.inodeOwners[inode] = cachedSocketOwner{
		pid:     pid,
		expires: now.Add(inodeTTL),
	}
	return pid, true
}

func waitForResolverRefresh(ctx context.Context, duration time.Duration) bool {
	if duration <= 0 {
		return true
	}
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func (resolver *CachedNetlinkResolver) refreshLocked(ctx context.Context) error {
	return resolver.refreshLockedWithInterval(ctx, 0)
}

func (resolver *CachedNetlinkResolver) refreshLockedWithInterval(
	ctx context.Context,
	scanOverride time.Duration,
) error {
	snapshot := resolver.socketSnapshot
	if snapshot == nil {
		snapshot = resolver.readSocketSnapshot
	}
	sockets, err := snapshot(ctx)
	if err != nil {
		return err
	}
	now := time.Now()
	for inode, owner := range resolver.inodeOwners {
		if owner.pid <= 0 || !now.Before(owner.expires) {
			delete(resolver.inodeOwners, inode)
		}
	}
	missing := make(map[uint32]struct{})
	for _, socket := range sockets {
		if socket.inode == 0 {
			continue
		}
		if _, ok := resolver.inodeOwners[socket.inode]; !ok {
			missing[socket.inode] = struct{}{}
		}
	}
	scanInterval := resolver.ProcScanInterval
	if scanInterval <= 0 {
		scanInterval = defaultLinuxProcScanInterval
	}
	if scanOverride > 0 && scanOverride < scanInterval {
		scanInterval = scanOverride
	}
	if len(missing) > 0 && scanOverride > 0 &&
		!resolver.lastProcScan.IsZero() &&
		now.Sub(resolver.lastProcScan) < scanInterval {
		if !waitForResolverRefresh(ctx, scanInterval-now.Sub(resolver.lastProcScan)) {
			return ctx.Err()
		}
		now = time.Now()
	}
	if len(missing) > 0 &&
		(resolver.lastProcScan.IsZero() || now.Sub(resolver.lastProcScan) >= scanInterval) {
		resolver.lastProcScan = now
		inodeTTL := resolver.InodeCacheTTL
		if inodeTTL <= 0 {
			inodeTTL = defaultLinuxInodeCacheTTL
		}
		found := scanProcSocketOwners(ctx, procRoot(resolver.ProcRoot), missing)
		expires := now.Add(inodeTTL)
		for inode, pid := range found {
			resolver.inodeOwners[inode] = cachedSocketOwner{
				pid:     pid,
				expires: expires,
			}
			resolver.socketPIDs[pid] = now
		}
	}

	processes := make(map[int]ProcessInfo)
	byEndpoint := make(map[string]cachedEndpointProcess, len(sockets)*2)
	byConnection := make(map[string]cachedEndpointProcess, len(sockets))
	ambiguous := make(map[string]struct{})
	ambiguousConnections := make(map[string]struct{})
	expires := now.Add(resolver.TTL)
	addEndpoint := func(endpoint string, process ProcessInfo) {
		if endpoint == "" || endpoint == "@" || process.PID <= 0 {
			return
		}
		if _, conflict := ambiguous[endpoint]; conflict {
			return
		}
		if previous, exists := byEndpoint[endpoint]; exists && previous.Process.PID != process.PID {
			delete(byEndpoint, endpoint)
			ambiguous[endpoint] = struct{}{}
			return
		}
		byEndpoint[endpoint] = cachedEndpointProcess{
			Process: process,
			Expires: expires,
		}
	}
	addConnection := func(local, remote string, process ProcessInfo) {
		if local == "" || remote == "" || process.PID <= 0 {
			return
		}
		key := socketConnectionKey(local, remote)
		if _, conflict := ambiguousConnections[key]; conflict {
			return
		}
		if previous, exists := byConnection[key]; exists &&
			previous.Process.PID != process.PID {
			delete(byConnection, key)
			ambiguousConnections[key] = struct{}{}
			return
		}
		byConnection[key] = cachedEndpointProcess{
			Process: process,
			Expires: expires,
		}
	}
	for _, socket := range sockets {
		owner, ok := resolver.inodeOwners[socket.inode]
		if !ok || owner.pid <= 0 {
			continue
		}
		process, ok := processes[owner.pid]
		if !ok {
			process = linuxProcessByPID(procRoot(resolver.ProcRoot), owner.pid, socket.uid)
			enrichProcessIdentity(ctx, &process)
			enrichResponsibleProcess(ctx, &process)
			processes[owner.pid] = process
		}
		addConnection(socket.local, socket.remote, process)
		// A socket's local endpoint belongs to its owner. The remote endpoint
		// is the peer and must not be attributed to this process: doing so on a
		// loopback proxy connection makes the client and Guard sockets claim
		// each other's endpoints and erases both identities as ambiguous.
		addEndpoint(socket.local, process)
	}
	resolver.byEndpoint = byEndpoint
	resolver.byConnection = byConnection
	resolver.pruneCachesLocked(now)
	return nil
}

func socketConnectionKey(local, remote string) string {
	return local + "->" + remote
}

func (resolver *CachedNetlinkResolver) readSocketSnapshot(
	ctx context.Context,
) ([]linuxSocketRecord, error) {
	return readLinuxSocketSnapshot(ctx, procRoot(resolver.ProcRoot), tcpEstablishedMask, "01")
}

func readLinuxSocketSnapshot(
	ctx context.Context,
	root string,
	stateMask uint32,
	procState string,
) ([]linuxSocketRecord, error) {
	ipv4, sockDiagIPv4Err := dumpInetDiagnostics(ctx, unix.AF_INET, stateMask)
	ipv6, sockDiagIPv6Err := dumpInetDiagnostics(ctx, unix.AF_INET6, stateMask)
	// /proc/net/tcp* is present on every Linux generation and provides the
	// same endpoint, UID and inode fields. Use it when sock_diag is disabled by
	// an older kernel, seccomp policy, or a restricted container.
	var procIPv4Err, procIPv6Err error
	if sockDiagIPv4Err != nil {
		ipv4, procIPv4Err = readProcNetTCP(filepath.Join(root, "net", "tcp"), procState)
		if procIPv4Err == nil {
			sockDiagIPv4Err = nil
		}
	}
	if sockDiagIPv6Err != nil {
		ipv6, procIPv6Err = readProcNetTCP(filepath.Join(root, "net", "tcp6"), procState)
		if procIPv6Err == nil {
			sockDiagIPv6Err = nil
		}
	}
	if sockDiagIPv4Err == nil || sockDiagIPv6Err == nil {
		return append(ipv4, ipv6...), nil
	}
	return nil, fmt.Errorf(
		"read Linux TCP sockets: sock_diag IPv4: %v; sock_diag IPv6: %v; /proc/net/tcp: %v; /proc/net/tcp6: %v",
		sockDiagIPv4Err,
		sockDiagIPv6Err,
		procIPv4Err,
		procIPv6Err,
	)
}

// LinuxListeningSocketProcessIDs resolves configured local-proxy listeners
// without launching ss(8) or lsof(8). It is used by the transparent bridge to
// avoid re-intercepting a proxy's own upstream connection.
func LinuxListeningSocketProcessIDs(
	ctx context.Context,
	endpoints []string,
) (map[int]struct{}, error) {
	result := make(map[int]struct{})
	wantedEndpoints := make(map[string]struct{}, len(endpoints))
	for _, endpoint := range endpoints {
		if normalized := normalizeLinuxSocketEndpoint(endpoint); normalized != "" {
			wantedEndpoints[normalized] = struct{}{}
		}
	}
	if len(wantedEndpoints) == 0 {
		return result, nil
	}
	records, err := readLinuxSocketSnapshot(ctx, "/proc", tcpListenMask, "0A")
	if err != nil {
		return result, err
	}
	wantedInodes := make(map[uint32]struct{})
	for _, record := range records {
		if _, wanted := wantedEndpoints[record.local]; wanted && record.inode != 0 {
			wantedInodes[record.inode] = struct{}{}
		}
	}
	owners := scanProcSocketOwners(ctx, "/proc", wantedInodes)
	for _, record := range records {
		if _, wanted := wantedEndpoints[record.local]; !wanted {
			continue
		}
		if pid := owners[record.inode]; pid > 0 {
			result[pid] = struct{}{}
		}
	}
	return result, nil
}

// LinuxEstablishedSocketConnections returns the established TCP owner map
// through sock_diag and procfs. It is intended for explicit maintenance
// operations such as re-applying a process policy, not as a polling source.
func LinuxEstablishedSocketConnections(ctx context.Context) ([]LinuxSocketConnection, error) {
	records, err := readLinuxSocketSnapshot(ctx, "/proc", tcpEstablishedMask, "01")
	if err != nil {
		return nil, err
	}
	wantedInodes := make(map[uint32]struct{}, len(records))
	for _, record := range records {
		if record.inode != 0 {
			wantedInodes[record.inode] = struct{}{}
		}
	}
	owners := scanProcSocketOwners(ctx, "/proc", wantedInodes)
	result := make([]LinuxSocketConnection, 0, len(records))
	for _, record := range records {
		pid := owners[record.inode]
		if pid <= 0 {
			continue
		}
		process := linuxProcessByPID("/proc", pid, record.uid)
		result = append(result, LinuxSocketConnection{
			Local:  record.local,
			Remote: record.remote,
			PID:    pid,
			UID:    process.UID,
			Name:   process.Name,
		})
	}
	return result, nil
}

func normalizeLinuxSocketEndpoint(value string) string {
	host, port, err := net.SplitHostPort(strings.TrimSpace(value))
	if err != nil {
		return ""
	}
	address := net.ParseIP(strings.Trim(host, "[]"))
	if address == nil {
		return ""
	}
	return net.JoinHostPort(address.String(), port)
}

func procRoot(root string) string {
	root = strings.TrimSpace(root)
	if root == "" {
		return "/proc"
	}
	return filepath.Clean(root)
}

func dumpInetDiagnostics(
	ctx context.Context,
	family uint8,
	stateMask uint32,
) ([]linuxSocketRecord, error) {
	fd, err := unix.Socket(
		unix.AF_NETLINK,
		unix.SOCK_RAW|unix.SOCK_CLOEXEC,
		unix.NETLINK_INET_DIAG,
	)
	if err != nil {
		return nil, fmt.Errorf("open netlink socket diagnostics: %w", err)
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("bind netlink socket diagnostics: %w", err)
	}

	request := make([]byte, netlinkHeaderSize+inetDiagRequestV2Size)
	binary.NativeEndian.PutUint32(request[0:4], uint32(len(request)))
	binary.NativeEndian.PutUint16(request[4:6], netlinkInetDiag)
	binary.NativeEndian.PutUint16(
		request[6:8],
		uint16(unix.NLM_F_REQUEST|unix.NLM_F_DUMP),
	)
	sequence := uint32(time.Now().UnixNano())
	binary.NativeEndian.PutUint32(request[8:12], sequence)
	request[netlinkHeaderSize] = family
	request[netlinkHeaderSize+1] = unix.IPPROTO_TCP
	binary.NativeEndian.PutUint32(
		request[netlinkHeaderSize+4:netlinkHeaderSize+8],
		stateMask,
	)
	if err := unix.Sendto(
		fd,
		request,
		0,
		&unix.SockaddrNetlink{Family: unix.AF_NETLINK},
	); err != nil {
		return nil, fmt.Errorf("send netlink socket diagnostics: %w", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	records := make([]linuxSocketRecord, 0, 256)
	buffer := make([]byte, 1<<20)
	for {
		timeout := time.Until(deadline)
		if deadlinePassed := !time.Now().Before(deadline); deadlinePassed {
			return nil, errors.New("netlink socket diagnostics timed out")
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		milliseconds := int(timeout / time.Millisecond)
		if milliseconds <= 0 {
			milliseconds = 1
		}
		poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		ready, pollErr := unix.Poll(poll, milliseconds)
		if pollErr != nil {
			if errors.Is(pollErr, unix.EINTR) {
				continue
			}
			return nil, fmt.Errorf("poll netlink socket diagnostics: %w", pollErr)
		}
		if ready == 0 {
			if !time.Now().Before(deadline) {
				return nil, errors.New("netlink socket diagnostics timed out")
			}
			continue
		}
		size, _, receiveErr := unix.Recvfrom(fd, buffer, 0)
		if receiveErr != nil {
			if errors.Is(receiveErr, unix.EINTR) {
				continue
			}
			return nil, fmt.Errorf("receive netlink socket diagnostics: %w", receiveErr)
		}
		batch, done, parseErr := parseInetDiagnostics(buffer[:size], sequence)
		if parseErr != nil {
			return nil, parseErr
		}
		records = append(records, batch...)
		if done {
			return records, nil
		}
	}
}

func lookupInetDiagnosticsExact(
	ctx context.Context,
	local string,
	remote string,
) (linuxSocketRecord, error) {
	localAddress, err := net.ResolveTCPAddr("tcp", local)
	if err != nil {
		return linuxSocketRecord{}, fmt.Errorf("parse local TCP endpoint: %w", err)
	}
	remoteAddress, err := net.ResolveTCPAddr("tcp", remote)
	if err != nil {
		return linuxSocketRecord{}, fmt.Errorf("parse remote TCP endpoint: %w", err)
	}
	localIPv4 := localAddress.IP.To4()
	remoteIPv4 := remoteAddress.IP.To4()
	family := uint8(unix.AF_INET6)
	localIP := localAddress.IP.To16()
	remoteIP := remoteAddress.IP.To16()
	if localIPv4 != nil && remoteIPv4 != nil {
		family = unix.AF_INET
		localIP = localIPv4
		remoteIP = remoteIPv4
	}
	if localIP == nil || remoteIP == nil {
		return linuxSocketRecord{}, errors.New("socket lookup requires valid local and remote addresses")
	}

	fd, err := unix.Socket(
		unix.AF_NETLINK,
		unix.SOCK_RAW|unix.SOCK_CLOEXEC,
		unix.NETLINK_INET_DIAG,
	)
	if err != nil {
		return linuxSocketRecord{}, fmt.Errorf("open exact netlink socket diagnostics: %w", err)
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return linuxSocketRecord{}, fmt.Errorf("bind exact netlink socket diagnostics: %w", err)
	}

	request := make([]byte, netlinkHeaderSize+inetDiagRequestV2Size)
	binary.NativeEndian.PutUint32(request[0:4], uint32(len(request)))
	binary.NativeEndian.PutUint16(request[4:6], netlinkInetDiag)
	binary.NativeEndian.PutUint16(request[6:8], unix.NLM_F_REQUEST)
	sequence := uint32(time.Now().UnixNano())
	binary.NativeEndian.PutUint32(request[8:12], sequence)
	payload := request[netlinkHeaderSize:]
	payload[0] = family
	payload[1] = unix.IPPROTO_TCP
	binary.BigEndian.PutUint16(payload[8:10], uint16(localAddress.Port))
	binary.BigEndian.PutUint16(payload[10:12], uint16(remoteAddress.Port))
	copy(payload[12:28], localIP)
	copy(payload[28:44], remoteIP)
	binary.NativeEndian.PutUint32(payload[48:52], ^uint32(0))
	binary.NativeEndian.PutUint32(payload[52:56], ^uint32(0))
	if err := unix.Sendto(
		fd,
		request,
		0,
		&unix.SockaddrNetlink{Family: unix.AF_NETLINK},
	); err != nil {
		return linuxSocketRecord{}, fmt.Errorf("send exact netlink socket diagnostics: %w", err)
	}

	deadline := time.Now().Add(time.Second)
	buffer := make([]byte, 64*1024)
	for {
		if ctx.Err() != nil {
			return linuxSocketRecord{}, ctx.Err()
		}
		if !time.Now().Before(deadline) {
			return linuxSocketRecord{}, errors.New("exact netlink socket diagnostics timed out")
		}
		timeout := int(time.Until(deadline) / time.Millisecond)
		if timeout <= 0 {
			timeout = 1
		}
		poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		ready, pollErr := unix.Poll(poll, timeout)
		if pollErr != nil {
			if errors.Is(pollErr, unix.EINTR) {
				continue
			}
			return linuxSocketRecord{}, fmt.Errorf("poll exact netlink socket diagnostics: %w", pollErr)
		}
		if ready == 0 {
			continue
		}
		size, _, receiveErr := unix.Recvfrom(fd, buffer, 0)
		if receiveErr != nil {
			if errors.Is(receiveErr, unix.EINTR) {
				continue
			}
			return linuxSocketRecord{}, fmt.Errorf("receive exact netlink socket diagnostics: %w", receiveErr)
		}
		records, _, parseErr := parseInetDiagnostics(buffer[:size], sequence)
		if parseErr != nil {
			return linuxSocketRecord{}, parseErr
		}
		if len(records) > 0 {
			return records[0], nil
		}
	}
}

// LinuxDestroyTCPConnection resets one exact established TCP socket through
// SOCK_DESTROY. It replaces ss -K for policy re-application and returns an
// error on kernels that do not provide the inet_diag destroy operation.
func LinuxDestroyTCPConnection(ctx context.Context, local, remote string) error {
	localAddress, err := net.ResolveTCPAddr("tcp", local)
	if err != nil {
		return fmt.Errorf("parse local TCP endpoint: %w", err)
	}
	remoteAddress, err := net.ResolveTCPAddr("tcp", remote)
	if err != nil {
		return fmt.Errorf("parse remote TCP endpoint: %w", err)
	}
	localIPv4 := localAddress.IP.To4()
	remoteIPv4 := remoteAddress.IP.To4()
	family := uint8(unix.AF_INET6)
	localIP := localAddress.IP.To16()
	remoteIP := remoteAddress.IP.To16()
	if localIPv4 != nil && remoteIPv4 != nil {
		family = unix.AF_INET
		localIP = localIPv4
		remoteIP = remoteIPv4
	}
	if localIP == nil || remoteIP == nil {
		return errors.New("TCP reset requires a valid local and remote address")
	}

	fd, err := unix.Socket(
		unix.AF_NETLINK,
		unix.SOCK_RAW|unix.SOCK_CLOEXEC,
		unix.NETLINK_INET_DIAG,
	)
	if err != nil {
		return fmt.Errorf("open netlink socket destroy: %w", err)
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return fmt.Errorf("bind netlink socket destroy: %w", err)
	}

	request := make([]byte, netlinkHeaderSize+inetDiagRequestV2Size)
	binary.NativeEndian.PutUint32(request[0:4], uint32(len(request)))
	binary.NativeEndian.PutUint16(request[4:6], unix.SOCK_DESTROY)
	binary.NativeEndian.PutUint16(
		request[6:8],
		uint16(unix.NLM_F_REQUEST|unix.NLM_F_ACK),
	)
	sequence := uint32(time.Now().UnixNano())
	binary.NativeEndian.PutUint32(request[8:12], sequence)
	payload := request[netlinkHeaderSize:]
	payload[0] = family
	payload[1] = unix.IPPROTO_TCP
	binary.BigEndian.PutUint16(payload[8:10], uint16(localAddress.Port))
	binary.BigEndian.PutUint16(payload[10:12], uint16(remoteAddress.Port))
	copy(payload[12:28], localIP)
	copy(payload[28:44], remoteIP)
	binary.NativeEndian.PutUint32(payload[48:52], ^uint32(0))
	binary.NativeEndian.PutUint32(payload[52:56], ^uint32(0))
	if err := unix.Sendto(
		fd,
		request,
		0,
		&unix.SockaddrNetlink{Family: unix.AF_NETLINK},
	); err != nil {
		return fmt.Errorf("send netlink socket destroy: %w", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	buffer := make([]byte, 64*1024)
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !time.Now().Before(deadline) {
			return errors.New("netlink socket destroy timed out")
		}
		timeout := int(time.Until(deadline) / time.Millisecond)
		if timeout <= 0 {
			timeout = 1
		}
		poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		ready, pollErr := unix.Poll(poll, timeout)
		if pollErr != nil {
			if errors.Is(pollErr, unix.EINTR) {
				continue
			}
			return fmt.Errorf("poll netlink socket destroy: %w", pollErr)
		}
		if ready == 0 {
			continue
		}
		size, _, receiveErr := unix.Recvfrom(fd, buffer, 0)
		if receiveErr != nil {
			if errors.Is(receiveErr, unix.EINTR) {
				continue
			}
			return fmt.Errorf("receive netlink socket destroy: %w", receiveErr)
		}
		message := buffer[:size]
		for len(message) >= netlinkHeaderSize {
			length := int(binary.NativeEndian.Uint32(message[0:4]))
			if length < netlinkHeaderSize || length > len(message) {
				return errors.New("invalid netlink socket destroy response")
			}
			messageType := binary.NativeEndian.Uint16(message[4:6])
			messageSequence := binary.NativeEndian.Uint32(message[8:12])
			if messageSequence == sequence && messageType == unix.NLMSG_ERROR {
				response := message[netlinkHeaderSize:length]
				if len(response) < 4 {
					return errors.New("short netlink socket destroy response")
				}
				code := int32(binary.NativeEndian.Uint32(response[0:4]))
				if code == 0 {
					return nil
				}
				return syscall.Errno(-code)
			}
			aligned := (length + 3) &^ 3
			if aligned > len(message) {
				break
			}
			message = message[aligned:]
		}
	}
}

func parseInetDiagnostics(
	message []byte,
	sequence uint32,
) ([]linuxSocketRecord, bool, error) {
	records := make([]linuxSocketRecord, 0, 16)
	for len(message) >= netlinkHeaderSize {
		length := int(binary.NativeEndian.Uint32(message[0:4]))
		if length < netlinkHeaderSize || length > len(message) {
			return nil, false, errors.New("invalid netlink socket diagnostics header")
		}
		messageType := binary.NativeEndian.Uint16(message[4:6])
		messageSequence := binary.NativeEndian.Uint32(message[8:12])
		payload := message[netlinkHeaderSize:length]
		switch messageType {
		case unix.NLMSG_DONE:
			return records, true, nil
		case unix.NLMSG_ERROR:
			if len(payload) < 4 {
				return nil, false, errors.New("short netlink error message")
			}
			code := int32(binary.NativeEndian.Uint32(payload[0:4]))
			if code == 0 {
				return nil, true, nil
			}
			return nil, false, syscall.Errno(-code)
		case unix.NLMSG_NOOP:
		case netlinkInetDiag:
			if messageSequence != 0 && messageSequence != sequence {
				break
			}
			record, ok := parseInetDiagMessage(payload)
			if ok {
				records = append(records, record)
			}
		}
		aligned := (length + 3) &^ 3
		if aligned > len(message) {
			break
		}
		message = message[aligned:]
	}
	return records, false, nil
}

func parseInetDiagMessage(payload []byte) (linuxSocketRecord, bool) {
	if len(payload) < inetDiagMessageSize {
		return linuxSocketRecord{}, false
	}
	family := payload[0]
	var localIP, remoteIP net.IP
	switch family {
	case unix.AF_INET:
		localIP = net.IPv4(payload[8], payload[9], payload[10], payload[11])
		remoteIP = net.IPv4(payload[24], payload[25], payload[26], payload[27])
	case unix.AF_INET6:
		localIP = append(net.IP(nil), payload[8:24]...)
		remoteIP = append(net.IP(nil), payload[24:40]...)
	default:
		return linuxSocketRecord{}, false
	}
	localPort := binary.BigEndian.Uint16(payload[4:6])
	remotePort := binary.BigEndian.Uint16(payload[6:8])
	return linuxSocketRecord{
		local:  net.JoinHostPort(localIP.String(), strconv.Itoa(int(localPort))),
		remote: net.JoinHostPort(remoteIP.String(), strconv.Itoa(int(remotePort))),
		uid:    int(binary.NativeEndian.Uint32(payload[64:68])),
		inode:  binary.NativeEndian.Uint32(payload[68:72]),
	}, true
}

func readProcNetTCP(path, expectedState string) ([]linuxSocketRecord, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	records := make([]linuxSocketRecord, 0, 128)
	first := true
	for scanner.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(scanner.Text())
		if len(fields) < 10 || fields[3] != expectedState {
			continue
		}
		family := uint8(unix.AF_INET)
		if strings.HasSuffix(path, "6") {
			family = unix.AF_INET6
		}
		local, localOK := parseProcNetTCPEndpoint(fields[1], family)
		remote, remoteOK := parseProcNetTCPEndpoint(fields[2], family)
		if !localOK || !remoteOK {
			continue
		}
		uid, uidErr := strconv.Atoi(fields[7])
		inodeValue, inodeErr := strconv.ParseUint(fields[9], 10, 32)
		if uidErr != nil || inodeErr != nil || inodeValue == 0 {
			continue
		}
		records = append(records, linuxSocketRecord{
			local:  local.String(),
			remote: remote.String(),
			uid:    uid,
			inode:  uint32(inodeValue),
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return records, nil
}

func parseProcNetTCPEndpoint(value string, family uint8) (*net.TCPAddr, bool) {
	addressText, portText, ok := strings.Cut(strings.TrimSpace(value), ":")
	if !ok {
		return nil, false
	}
	portValue, err := strconv.ParseUint(portText, 16, 16)
	if err != nil {
		return nil, false
	}
	raw, err := decodeProcNetAddress(addressText, family)
	if err != nil {
		return nil, false
	}
	return &net.TCPAddr{IP: raw, Port: int(portValue)}, true
}

func decodeProcNetAddress(value string, family uint8) (net.IP, error) {
	expectedHex := 8
	if family == unix.AF_INET6 {
		expectedHex = 32
	}
	if len(value) != expectedHex {
		return nil, errors.New("invalid /proc/net TCP address length")
	}
	decoded := make([]byte, expectedHex/2)
	for index := 0; index < len(decoded); index++ {
		pair := value[index*2 : index*2+2]
		parsed, err := strconv.ParseUint(pair, 16, 8)
		if err != nil {
			return nil, err
		}
		decoded[index] = byte(parsed)
	}
	// /proc/net stores each 32-bit address word in host byte order. Reversing
	// each word yields the network-order address on every supported endianness.
	for offset := 0; offset < len(decoded); offset += 4 {
		decoded[offset], decoded[offset+3] = decoded[offset+3], decoded[offset]
		decoded[offset+1], decoded[offset+2] = decoded[offset+2], decoded[offset+1]
	}
	return net.IP(decoded), nil
}

func scanProcSocketOwners(
	ctx context.Context,
	root string,
	wanted map[uint32]struct{},
) map[uint32]int {
	result := make(map[uint32]int, len(wanted))
	if len(wanted) == 0 {
		return result
	}
	processes, err := os.ReadDir(procRoot(root))
	if err != nil {
		return result
	}
	pids := make([]int, 0, len(processes))
	for _, process := range processes {
		pid, parseErr := strconv.Atoi(process.Name())
		if parseErr == nil && pid > 0 {
			pids = append(pids, pid)
		}
	}
	sort.Ints(pids)
	return scanProcSocketOwnersForPIDs(ctx, root, pids, wanted)
}

func scanProcSocketOwnersForPIDs(
	ctx context.Context,
	root string,
	pids []int,
	wanted map[uint32]struct{},
) map[uint32]int {
	result := make(map[uint32]int, len(wanted))
	if len(wanted) == 0 {
		return result
	}
	for _, pid := range pids {
		if ctx.Err() != nil {
			return result
		}
		fdDirectory := filepath.Join(procRoot(root), strconv.Itoa(pid), "fd")
		descriptors, readErr := os.ReadDir(fdDirectory)
		if readErr != nil {
			continue
		}
		for index, descriptor := range descriptors {
			if index%64 == 0 && ctx.Err() != nil {
				return result
			}
			link, readLinkErr := os.Readlink(filepath.Join(fdDirectory, descriptor.Name()))
			if readLinkErr != nil {
				continue
			}
			inode, ok := socketInodeFromProcLink(link)
			if !ok {
				continue
			}
			if _, wantedInode := wanted[inode]; !wantedInode {
				continue
			}
			if _, alreadyFound := result[inode]; !alreadyFound {
				result[inode] = pid
			}
		}
		if len(result) == len(wanted) {
			break
		}
	}
	return result
}

func socketInodeFromProcLink(link string) (uint32, bool) {
	const prefix = "socket:["
	if !strings.HasPrefix(link, prefix) || !strings.HasSuffix(link, "]") {
		return 0, false
	}
	value := strings.TrimSuffix(strings.TrimPrefix(link, prefix), "]")
	inode, err := strconv.ParseUint(value, 10, 32)
	return uint32(inode), err == nil && inode > 0
}

func linuxProcessByPID(root string, pid, fallbackUID int) ProcessInfo {
	root = procRoot(root)
	base := filepath.Join(root, strconv.Itoa(pid))
	executable, _ := os.Readlink(filepath.Join(base, "exe"))
	nameBytes, _ := os.ReadFile(filepath.Join(base, "comm"))
	uid := processUIDFromRoot(root, pid)
	if uid < 0 {
		uid = fallbackUID
	}
	process := ProcessInfo{
		PID:        pid,
		Name:       strings.TrimSpace(string(nameBytes)),
		UID:        uid,
		Executable: executable,
	}
	if executable != "" {
		process.AppID = "linux:" + executable
	}
	return process
}

func processUIDFromRoot(root string, pid int) int {
	status, err := os.ReadFile(filepath.Join(procRoot(root), strconv.Itoa(pid), "status"))
	if err != nil {
		return -1
	}
	for _, line := range strings.Split(string(status), "\n") {
		if !strings.HasPrefix(line, "Uid:") {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, "Uid:"))
		if len(fields) > 0 {
			uid, parseErr := strconv.Atoi(fields[0])
			if parseErr == nil {
				return uid
			}
		}
		break
	}
	return -1
}
