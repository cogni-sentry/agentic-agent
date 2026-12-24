//go:build windows

package netstat

import (
	"context"
	"errors"
	"sync"
	"time"

	"agentic-agent/internal/telemetry"
)

const (
	// defaultSnapshotInterval bounds how often the whole TCP table is re-read
	// for an endpoint that is already present in the snapshot.
	defaultSnapshotInterval = time.Second
	// defaultEntryTTL bounds how long one endpoint keeps its resolved process.
	defaultEntryTTL = 10 * time.Second
	// defaultMissAttempts and defaultMissBackoff control the refresh-retry loop
	// for endpoints that are not in the snapshot yet. The TCP table can lag
	// accept() by a few milliseconds and a CONNECT arrives immediately after the
	// client socket was created, so a stale snapshot must never be reported as an
	// unidentified client: that would route the flow with the wrong policy.
	defaultMissAttempts = 4
	defaultMissBackoff  = 3 * time.Millisecond
)

type cachedEntry struct {
	pid     int
	expires time.Time
}

type cachedProcess struct {
	info    ProcessInfo
	expires time.Time
}

// Resolver implements telemetry.ProcessResolver on Windows. It mirrors the
// caching contract of the macOS lsof resolver: a cheap shared snapshot plus a
// short-lived per-endpoint cache, so a burst of connections does not turn into a
// burst of process lookups.
type Resolver struct {
	table   tableSource
	process func(int) (ProcessInfo, error)
	now     func() time.Time

	mu         sync.Mutex
	snapshotAt time.Time
	parentsAt  time.Time
	byEndpoint map[string]int
	entries    map[string]cachedEntry
	processes  map[int]cachedProcess
	parents    map[int]int
}

// NewResolver returns a resolver backed by the live Windows TCP table.
func NewResolver() *Resolver {
	return &Resolver{
		table:      systemTable,
		process:    processByPID,
		now:        time.Now,
		byEndpoint: make(map[string]int),
		entries:    make(map[string]cachedEntry),
		processes:  make(map[int]cachedProcess),
		parents:    make(map[int]int),
	}
}

// Lookup resolves the process that owns a local TCP endpoint.
func (resolver *Resolver) Lookup(ctx context.Context, endpoint string) (telemetry.ProcessInfo, error) {
	normalized, ok := normalizeEndpoint(endpoint)
	if !ok {
		return telemetry.ProcessInfo{}, errors.New("source endpoint is unavailable")
	}
	resolver.mu.Lock()
	defer resolver.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return telemetry.ProcessInfo{}, err
	}
	now := resolver.now()
	if resolver.snapshotAt.IsZero() || now.Sub(resolver.snapshotAt) >= defaultSnapshotInterval {
		// A failing table read keeps the previous snapshot, matching the macOS
		// resolver's tolerance for a transient lsof failure.
		_ = resolver.refreshSnapshotLocked()
	}
	if resolver.parentsAt.IsZero() || now.Sub(resolver.parentsAt) >= defaultSnapshotInterval {
		_ = resolver.refreshParentsLocked(now)
	}
	if cached, ok := resolver.entries[normalized]; ok {
		if now.Before(cached.expires) && cached.pid > 0 {
			return resolver.infoLocked(cached.pid, now)
		}
		delete(resolver.entries, normalized)
	}
	pid, known := resolver.byEndpoint[normalized]
	if !known {
		// A cache miss is normal on the first packet of a connection: the client
		// socket was created microseconds before the CONNECT reached us, while the
		// snapshot may be a second old. Re-read the table immediately and retry
		// briefly instead of failing the identity lookup and mis-routing the flow.
		for attempt := 0; attempt < defaultMissAttempts; attempt++ {
			if err := resolver.refreshSnapshotLocked(); err != nil {
				return telemetry.ProcessInfo{}, err
			}
			if pid, known = resolver.byEndpoint[normalized]; known {
				break
			}
			time.Sleep(defaultMissBackoff)
		}
		if !known {
			return telemetry.ProcessInfo{}, errors.New("no local process owns the endpoint")
		}
	}
	if pid <= 0 {
		return telemetry.ProcessInfo{}, errors.New("no local process owns the endpoint")
	}
	resolver.entries[normalized] = cachedEntry{pid: pid, expires: now.Add(defaultEntryTTL)}
	return resolver.infoLocked(pid, now)
}

// LookupProcess returns image information for a PID without consulting the TCP
// table. The policy UI uses it for processes observed before any flow exists.
func (resolver *Resolver) LookupProcess(pid int) (ProcessInfo, error) {
	resolver.mu.Lock()
	defer resolver.mu.Unlock()
	info, err := resolver.processLocked(pid, resolver.now())
	return info, err
}

// RunningApps enumerates running applications with their resolvable image path.
func (resolver *Resolver) RunningApps() ([]ProcessInfo, error) {
	apps, err := RunningApps()
	if err != nil {
		return nil, err
	}
	return apps, nil
}

func (resolver *Resolver) refreshSnapshotLocked() error {
	connections, err := resolver.table()
	if err != nil {
		return err
	}
	byEndpoint := make(map[string]int, len(connections))
	for _, connection := range connections {
		if connection.PID <= 0 {
			continue
		}
		local, ok := normalizeEndpoint(connection.Local)
		if !ok {
			continue
		}
		byEndpoint[local] = connection.PID
	}
	resolver.byEndpoint = byEndpoint
	resolver.snapshotAt = resolver.now()
	return nil
}

func (resolver *Resolver) refreshParentsLocked(now time.Time) error {
	parents, err := RunningParents()
	if err != nil {
		return err
	}
	resolver.parents = parents
	resolver.parentsAt = now
	return nil
}

func (resolver *Resolver) infoLocked(pid int, now time.Time) (telemetry.ProcessInfo, error) {
	info, err := resolver.processLocked(pid, now)
	if err != nil {
		return telemetry.ProcessInfo{PID: pid}, err
	}
	process := telemetry.ProcessInfo{
		PID:        info.PID,
		Name:       info.Name,
		Executable: info.Path,
	}
	seen := map[int]struct{}{pid: {}}
	parentPID, knownParent := resolver.parents[pid]
	if !knownParent {
		parentPID = info.ParentPID
	}
	for depth := 0; parentPID > 4 && depth < 32; depth++ {
		if _, duplicate := seen[parentPID]; duplicate {
			break
		}
		seen[parentPID] = struct{}{}
		parent, err := resolver.processLocked(parentPID, now)
		if err != nil || parent.Path == "" {
			break
		}
		process.Ancestors = append(process.Ancestors, telemetry.ProcessInfo{
			PID:        parent.PID,
			Name:       parent.Name,
			Executable: parent.Path,
		})
		nextParent, known := resolver.parents[parentPID]
		if !known {
			nextParent = parent.ParentPID
		}
		parentPID = nextParent
	}
	return process, nil
}

func (resolver *Resolver) processLocked(pid int, now time.Time) (ProcessInfo, error) {
	if cached, ok := resolver.processes[pid]; ok && now.Before(cached.expires) {
		return cached.info, nil
	}
	info, err := resolver.process(pid)
	if err != nil {
		return ProcessInfo{}, err
	}
	resolver.processes[pid] = cachedProcess{info: info, expires: now.Add(defaultEntryTTL)}
	return info, nil
}
