//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"agentic-agent/internal/appwatch"
	"agentic-agent/internal/telemetry"
)

const linuxProcessRefreshInterval = 30 * time.Second

// startPlatformObservers keeps the local application list populated even
// before an application opens a connection, so Linux needs a machine-wide
// process inventory just like the Windows watcher.
func startPlatformObservers(ctx context.Context, store *telemetry.Store, interval time.Duration) {
	if store == nil {
		return
	}
	if interval <= 0 || interval > linuxProcessRefreshInterval {
		interval = linuxProcessRefreshInterval
	}
	watcher := &appwatch.Watcher{
		Interval: interval,
		Refresh:  30 * time.Second,
		Store:    store,
		Source:   scanLinuxProcesses,
	}
	watcher.Start(ctx)
}

type linuxProcessRecord struct {
	process telemetry.ProcessInfo
	parent  int
}

func scanLinuxProcesses() ([]telemetry.ProcessInfo, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, fmt.Errorf("read /proc: %w", err)
	}
	records := make(map[int]linuxProcessRecord)
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 {
			continue
		}
		record, err := readLinuxProcess(pid)
		if err != nil {
			continue
		}
		records[pid] = record
	}
	processes := make([]telemetry.ProcessInfo, 0, len(records))
	for _, record := range records {
		process := record.process
		process.Ancestors = linuxProcessAncestors(record.parent, records, 8)
		processes = append(processes, process)
	}
	return processes, nil
}

func readLinuxProcess(pid int) (linuxProcessRecord, error) {
	base := filepath.Join("/proc", strconv.Itoa(pid))
	executable, err := os.Readlink(filepath.Join(base, "exe"))
	if err != nil || !filepath.IsAbs(executable) {
		return linuxProcessRecord{}, errors.New("executable is unavailable")
	}
	nameBytes, err := os.ReadFile(filepath.Join(base, "comm"))
	if err != nil {
		return linuxProcessRecord{}, err
	}
	statusBytes, err := os.ReadFile(filepath.Join(base, "status"))
	if err != nil {
		return linuxProcessRecord{}, err
	}
	parent, uid, state := parseLinuxProcessStatus(string(statusBytes))
	if state == "Z" || state == "X" {
		return linuxProcessRecord{}, errors.New("process is not live")
	}
	name := strings.TrimSpace(string(nameBytes))
	if name == "" {
		name = filepath.Base(executable)
	}
	return linuxProcessRecord{
		process: telemetry.ProcessInfo{
			PID:        pid,
			Name:       name,
			UID:        uid,
			Executable: executable,
		},
		parent: parent,
	}, nil
}

func parseLinuxProcessStatus(status string) (parent, uid int, state string) {
	for _, line := range strings.Split(status, "\n") {
		switch {
		case strings.HasPrefix(line, "PPid:"):
			parent, _ = strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "PPid:")))
		case strings.HasPrefix(line, "Uid:"):
			fields := strings.Fields(strings.TrimPrefix(line, "Uid:"))
			if len(fields) > 0 {
				uid, _ = strconv.Atoi(fields[0])
			}
		case strings.HasPrefix(line, "State:"):
			fields := strings.Fields(strings.TrimPrefix(line, "State:"))
			if len(fields) > 0 {
				state = fields[0]
			}
		}
	}
	return parent, uid, state
}

func linuxProcessAncestors(parent int, records map[int]linuxProcessRecord, limit int) []telemetry.ProcessInfo {
	ancestors := make([]telemetry.ProcessInfo, 0, limit)
	seen := make(map[int]bool, limit)
	for parent > 0 && len(ancestors) < limit {
		record, ok := records[parent]
		if !ok || seen[parent] {
			break
		}
		seen[parent] = true
		ancestors = append(ancestors, record.process)
		parent = record.parent
	}
	return ancestors
}
