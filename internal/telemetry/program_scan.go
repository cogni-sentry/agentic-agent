package telemetry

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// programScan holds local display data. Keeping it separate from routing observations
// prevents system processes discovered by the scanner from becoming proxy candidates.
type programScan struct {
	bundleMains map[string]bundleExecutable
	at          time.Time
	mainPIDs    map[string][]int
	instances   map[string][]int
	names       map[string][]string
	lastSeen    map[string]time.Time
}

// RecordProgramScan replaces live instances after a successful OS enumeration.
// A nil table means unavailable; a successful empty table confirms all exits.
func (store *Store) RecordProgramScan(paths map[int]string, parents map[int]int, at time.Time) {
	if paths == nil || at.IsZero() {
		return
	}
	store.programScanMu.Lock()
	defer store.programScanMu.Unlock()
	next := programScan{
		bundleMains: make(map[string]bundleExecutable),
		at:          at.UTC(),
		instances:   make(map[string][]int),
		names:       make(map[string][]string),
		lastSeen:    make(map[string]time.Time),
	}
	next.groupLiveProcesses(paths, parents, func(bundle string) string {
		return next.bundleMain(bundle, store.programScan.bundleMains)
	})
	store.mu.Lock()
	if !at.After(store.programScan.at) {
		store.mu.Unlock()
		return
	}
	// Retain timestamps only for programs known to the dashboard. A process
	// observed between scans may also have been present in the preceding table.
	record := func(path string) {
		group := processProgramPath(path)
		if group == "" {
			return
		}
		switch {
		case len(next.instances[group]) > 0:
			next.lastSeen[group] = next.at
		case len(store.programScan.instances[group]) > 0:
			next.lastSeen[group] = store.programScan.at
		default:
			if t, ok := store.programScan.lastSeen[group]; ok {
				next.lastSeen[group] = t
			}
		}
	}
	for _, observation := range store.observations {
		record(observation.Process.Executable)
	}
	for _, session := range store.sessions {
		record(session.Process.Executable)
	}
	for _, asset := range store.assets {
		record(asset.Executable)
	}
	store.programScan = next
	db := store.persistence
	store.mu.Unlock()
	if db != nil {
		store.recordStorageError(db.saveProgramLastSeen(next.lastSeen, next.at))
	}
}

// bundleExecutable caches the declared executable while the bundle metadata is unchanged.
type bundleExecutable struct {
	info os.FileInfo
	path string
}

// bundleMain uses macOS's plist reader for both XML and binary application manifests.
func (scan *programScan) bundleMain(bundle string, previous map[string]bundleExecutable) string {
	if entry, ok := scan.bundleMains[bundle]; ok {
		return entry.path
	}
	// Retry unreadable bundles on the next scan, at most once per bundle per pass.
	scan.bundleMains[bundle] = bundleExecutable{}
	manifest := filepath.Join(bundle, "Contents", "Info.plist")
	info, err := os.Stat(manifest)
	if err != nil || !info.Mode().IsRegular() {
		return ""
	}
	entry, ok := previous[bundle]
	if !ok || entry.info == nil || !os.SameFile(info, entry.info) || info.Size() != entry.info.Size() || !info.ModTime().Equal(entry.info.ModTime()) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		output, err := exec.CommandContext(ctx, "/usr/bin/plutil", "-extract", "CFBundleExecutable", "raw", "-o", "-", manifest).Output()
		if err != nil {
			return ""
		}
		name := strings.TrimSpace(string(output))
		if name == "" || filepath.Base(name) != name || name == "." || name == ".." {
			return ""
		}
		entry = bundleExecutable{info: info, path: filepath.Join(bundle, "Contents", "MacOS", name)}
	}
	scan.bundleMains[bundle] = entry
	return entry.path
}

// groupLiveProcesses follows this scan's parent links from each declared app main.
// A standalone executable retains its own row even when it also runs as an app child.
func (scan *programScan) groupLiveProcesses(paths map[int]string, parents map[int]int, bundleMain func(string) string) {
	children := make(map[int][]int)
	for pid, parent := range parents {
		if pid > 1 && parent > 1 && pid != parent {
			children[parent] = append(children[parent], pid)
		}
	}
	roots := make(map[string][]int)
	for pid, path := range paths {
		if pid <= 0 || path == "" {
			continue
		}
		group := processProgramPath(path)
		if group == path {
			scan.instances[group] = append(scan.instances[group], pid)
		} else if filepath.Dir(path) == filepath.Join(group, "Contents", "MacOS") && path == bundleMain(group) {
			roots[group] = append(roots[group], pid)
		}
	}
	scan.mainPIDs = make(map[string][]int, len(roots))
	for group, pending := range roots {
		// A descendant can run the same executable as its parent app instance.
		mains := make(map[int]bool, len(pending))
		for _, pid := range pending {
			mains[pid] = true
		}
		seen := make(map[int]bool)
		for len(pending) > 0 {
			pid := pending[len(pending)-1]
			pending = pending[:len(pending)-1]
			if seen[pid] {
				continue
			}
			seen[pid] = true
			scan.instances[group] = append(scan.instances[group], pid)
			for _, child := range children[pid] {
				delete(mains, child)
				pending = append(pending, child)
			}
		}
		for pid := range mains {
			scan.mainPIDs[group] = append(scan.mainPIDs[group], pid)
		}
		slices.Sort(scan.mainPIDs[group])
	}
	for group, pids := range scan.instances {
		slices.Sort(pids)
		for _, pid := range pids {
			if path := paths[pid]; path != "" {
				scan.names[group] = append(scan.names[group], filepath.Base(path))
			}
		}
		slices.Sort(scan.names[group])
		scan.names[group] = slices.Compact(scan.names[group])
	}
}

// apply decorates a program row without modifying the historical session or its owner.
func (scan *programScan) apply(row *ProcessSummary) {
	if row.ProgramPath != "" {
		row.Name = processProgramName(ProcessInfo{Executable: row.ProgramPath})
	}
	if seen, ok := scan.lastSeen[row.ProgramPath]; ok {
		row.LastSeen = &seen
	}
	if scan.at.IsZero() {
		return
	}
	row.MainPIDs = slices.Clone(scan.mainPIDs[row.ProgramPath])
	row.PIDs = slices.Clone(scan.instances[row.ProgramPath])
	row.Names = slices.Clone(scan.names[row.ProgramPath])
	running := len(row.PIDs) > 0
	row.Running = &running
	if running {
		row.PID = row.PIDs[0]
		if len(row.MainPIDs) > 0 {
			row.PID = row.MainPIDs[0]
		}
		seen := scan.at
		row.LastSeen = &seen
	}
}
