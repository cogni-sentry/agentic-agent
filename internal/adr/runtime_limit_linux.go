//go:build linux

package adr

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	collectorRuntimeSlice   = "/sys/fs/cgroup/agenticguard-runtime.slice"
	collectorRuntimeCgroup  = "adr"
	collectorCPUQuotaPeriod = 100_000
	collectorCPUQuota       = 10_000
)

// LimitCollectorCPU places one ADR collector process in a dedicated cgroup
// with a hard 0.1-CPU quota. This keeps runtime collection separate from
// Guard's network-protection CPU budget.
func LimitCollectorCPU(pid int) error {
	if pid <= 0 {
		return fmt.Errorf("invalid ADR collector pid %d", pid)
	}
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		return errors.New("cgroup v2 unified hierarchy is unavailable")
	}
	if err := os.MkdirAll(collectorRuntimeSlice, 0o755); err != nil {
		return fmt.Errorf("create collector runtime slice: %w", err)
	}
	if err := enableCollectorCPUController(collectorRuntimeSlice); err != nil {
		return err
	}
	path := filepath.Join(collectorRuntimeSlice, collectorRuntimeCgroup)
	if err := os.MkdirAll(path, 0o755); err != nil {
		return fmt.Errorf("create collector runtime cgroup: %w", err)
	}
	if err := terminateStaleCollectors(path, pid); err != nil {
		return err
	}
	quota := strconv.Itoa(collectorCPUQuota) + " " +
		strconv.Itoa(collectorCPUQuotaPeriod)
	if err := os.WriteFile(
		filepath.Join(path, "cpu.max"),
		[]byte(quota+"\n"),
		0o644,
	); err != nil {
		return fmt.Errorf("set collector cpu.max: %w", err)
	}
	if err := os.WriteFile(
		filepath.Join(path, "cgroup.procs"),
		[]byte(strconv.Itoa(pid)+"\n"),
		0o644,
	); err != nil {
		return fmt.Errorf(
			"move collector pid %d into runtime cgroup: %w",
			pid, err,
		)
	}
	return nil
}

func terminateStaleCollectors(path string, keepPID int) error {
	data, err := os.ReadFile(filepath.Join(path, "cgroup.procs"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read collector runtime cgroup processes: %w", err)
	}
	stale := make([]int, 0, 2)
	for _, field := range strings.Fields(string(data)) {
		pid, parseErr := strconv.Atoi(field)
		if parseErr == nil && pid > 0 && pid != keepPID {
			stale = append(stale, pid)
		}
	}
	for _, pid := range stale {
		_ = syscall.Kill(pid, syscall.SIGTERM)
	}
	deadline := time.Now().Add(2 * time.Second)
	for len(stale) > 0 && time.Now().Before(deadline) {
		remaining := stale[:0]
		for _, pid := range stale {
			if syscall.Kill(pid, 0) == nil {
				remaining = append(remaining, pid)
			}
		}
		stale = remaining
		if len(stale) > 0 {
			time.Sleep(50 * time.Millisecond)
		}
	}
	for _, pid := range stale {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
	return nil
}

func enableCollectorCPUController(path string) error {
	controlPath := filepath.Join(path, "cgroup.subtree_control")
	controllers, err := os.ReadFile(controlPath)
	if err != nil {
		return fmt.Errorf("read collector runtime subtree_control: %w", err)
	}
	for _, controller := range strings.Fields(string(controllers)) {
		if controller == "cpu" {
			return nil
		}
	}
	if err := os.WriteFile(controlPath, []byte("+cpu\n"), 0o644); err != nil {
		return fmt.Errorf(
			"enable CPU controller for collector runtime: %w",
			err,
		)
	}
	return nil
}
