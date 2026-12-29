//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"agentic-agent/internal/telemetry"
)

const (
	linuxProductAppsCgroup       = "product-apps"
	linuxProductAppsCPUWeight    = 1000
	linuxAssetScanCgroup         = "asset-scan"
	linuxAssetScanCPUQuota       = "2500 100000"
	linuxGuardCPUReconcilePeriod = productCPUReconcileInterval
)

func startProductCPUGovernor(
	ctx context.Context,
	processSource func() []telemetry.ProcessInfo,
) (func(), error) {
	appsCgroup, err := prepareLinuxProductCPU()
	if err != nil {
		return nil, err
	}

	governorCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		lastError := ""
		reconcile := func() {
			processes, sourceErr := linuxProductCPUProcesses(processSource)
			if sourceErr != nil {
				if message := sourceErr.Error(); message != lastError {
					log.Printf("resource governance: scan product application processes: %v", message)
					lastError = message
				}
				return
			}
			moved, err := reconcileLinuxProductCPU(appsCgroup, processes)
			if err != nil {
				if message := err.Error(); message != lastError {
					log.Printf("resource governance: product application CPU migration unavailable: %v", err)
					lastError = message
				}
				return
			}
			lastError = ""
			if moved > 0 {
				log.Printf("resource governance: moved %d AgenticGuard Desktop process(es) into %s", moved, appsCgroup)
			}
		}

		reconcile()
		ticker := time.NewTicker(linuxGuardCPUReconcilePeriod)
		defer ticker.Stop()
		for {
			select {
			case <-governorCtx.Done():
				return
			case <-ticker.C:
				reconcile()
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}, nil
}

func runProductCPUSync() error {
	appsCgroup, err := prepareLinuxProductCPU()
	if err != nil {
		return err
	}
	processes, err := scanLinuxProcesses()
	if err != nil {
		return fmt.Errorf("scan processes: %w", err)
	}
	moved, err := reconcileLinuxProductCPU(appsCgroup, processes)
	if err != nil {
		return err
	}
	if moved > 0 {
		fmt.Printf("moved %d AgenticGuard Desktop process(es) into %s\n", moved, appsCgroup)
	}
	return nil
}

func prepareLinuxProductCPU() (string, error) {
	sliceCgroup, err := productSliceCgroupPath()
	if err != nil {
		return "", err
	}
	if err := validateProductCPUSlice(sliceCgroup); err != nil {
		return "", err
	}
	if err := enableLinuxCgroupController(sliceCgroup, "cpu"); err != nil {
		return "", fmt.Errorf("enable product application CPU controller: %w", err)
	}
	appsCgroup := filepath.Join(sliceCgroup, linuxProductAppsCgroup)
	if err := os.MkdirAll(appsCgroup, 0o755); err != nil {
		return "", fmt.Errorf("create product application cgroup: %w", err)
	}
	if _, err := os.Stat(filepath.Join(appsCgroup, "cgroup.procs")); err != nil {
		return "", fmt.Errorf("product application cgroup is unavailable: %w", err)
	}
	weightPath := filepath.Join(appsCgroup, "cpu.weight")
	weight := strconv.Itoa(linuxProductAppsCPUWeight) + "\n"
	if current, err := os.ReadFile(weightPath); err != nil || strings.TrimSpace(string(current)) != strings.TrimSpace(weight) {
		if err := os.WriteFile(weightPath, []byte(weight), 0o644); err != nil {
			return "", fmt.Errorf("set product application CPU weight: %w", err)
		}
	}
	return appsCgroup, nil
}

func enableLinuxCgroupController(cgroupPath, controller string) error {
	controllersPath := filepath.Join(cgroupPath, "cgroup.controllers")
	controllers, err := os.ReadFile(controllersPath)
	if err != nil {
		return fmt.Errorf("read available controllers: %w", err)
	}
	if !cgroupControllerEnabled(string(controllers), controller) {
		return fmt.Errorf("controller %q is unavailable in %q", controller, string(controllers))
	}
	subtreePath := filepath.Join(cgroupPath, "cgroup.subtree_control")
	current, err := os.ReadFile(subtreePath)
	if err != nil {
		return fmt.Errorf("read subtree controllers: %w", err)
	}
	if cgroupControllerEnabled(string(current), controller) {
		return nil
	}
	if err := os.WriteFile(subtreePath, []byte("+"+controller+"\n"), 0o644); err != nil {
		return fmt.Errorf("enable %q in cgroup.subtree_control: %w", controller, err)
	}
	return nil
}

func cgroupControllerEnabled(value, controller string) bool {
	for _, item := range strings.Fields(value) {
		if item == controller {
			return true
		}
	}
	return false
}

func prepareLinuxAssetScanCgroup() (string, error) {
	sliceCgroup, err := guardSliceCgroupPath()
	if err != nil {
		return "", err
	}
	if err := validateGuardCPUSlice(sliceCgroup); err != nil {
		return "", err
	}
	scanCgroup := filepath.Join(sliceCgroup, linuxAssetScanCgroup)
	if err := os.MkdirAll(scanCgroup, 0o755); err != nil {
		return "", fmt.Errorf("create asset-scan cgroup: %w", err)
	}
	if _, err := os.Stat(filepath.Join(scanCgroup, "cgroup.procs")); err != nil {
		return "", fmt.Errorf("asset-scan cgroup is unavailable: %w", err)
	}
	quotaPath := filepath.Join(scanCgroup, "cpu.max")
	quota := linuxAssetScanCPUQuota + "\n"
	if current, err := os.ReadFile(quotaPath); err != nil || strings.TrimSpace(string(current)) != strings.TrimSpace(quota) {
		if err := os.WriteFile(quotaPath, []byte(quota), 0o644); err != nil {
			return "", fmt.Errorf("set asset-scan CPU quota: %w", err)
		}
	}
	return scanCgroup, nil
}

func productSliceCgroupPath() (string, error) {
	if current, err := currentCgroupV2Path(); err == nil {
		if resolved, resolveErr := resolveProductSliceCgroup("/sys/fs/cgroup", current); resolveErr == nil {
			return resolved, nil
		}
	}
	return existingSliceCgroupPath([]string{
		"/sys/fs/cgroup/agenticguard.slice/" + linuxProductSliceName,
		"/sys/fs/cgroup/" + linuxProductSliceName,
	}, linuxProductSliceName)
}

func guardSliceCgroupPath() (string, error) {
	if current, err := currentCgroupV2Path(); err == nil {
		if resolved, resolveErr := resolveSliceCgroup(
			"/sys/fs/cgroup",
			current,
			linuxGuardSliceName,
		); resolveErr == nil {
			return resolved, nil
		}
	}
	return existingSliceCgroupPath([]string{
		"/sys/fs/cgroup/agenticguard.slice/" + linuxGuardSliceName,
		"/sys/fs/cgroup/" + linuxGuardSliceName,
	}, linuxGuardSliceName)
}

func currentCgroupV2Path() (string, error) {
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return "", fmt.Errorf("read current cgroup: %w", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		value, ok := strings.CutPrefix(line, "0::")
		if !ok {
			continue
		}
		return value, nil
	}
	return "", errors.New("cgroup v2 unified hierarchy is unavailable")
}

func existingSliceCgroupPath(candidates []string, sliceName string) (string, error) {
	for _, candidate := range candidates {
		if _, err := os.Stat(filepath.Join(candidate, "cgroup.procs")); err == nil {
			return filepath.Clean(candidate), nil
		}
	}
	return "", fmt.Errorf("cgroup v2 slice %s is unavailable", sliceName)
}

func resolveProductSliceCgroup(mountRoot, processCgroup string) (string, error) {
	return resolveSliceCgroup(mountRoot, processCgroup, linuxProductSliceName)
}

func resolveSliceCgroup(mountRoot, processCgroup, sliceName string) (string, error) {
	root := filepath.Clean(mountRoot)
	current := filepath.Join(root, strings.TrimPrefix(filepath.Clean(processCgroup), string(filepath.Separator)))
	for current != root {
		if filepath.Base(current) == sliceName {
			return current, nil
		}
		parent := filepath.Dir(current)
		if parent == current {
			break
		}
		current = parent
	}
	return "", fmt.Errorf(
		"process cgroup %q is not under %s",
		processCgroup,
		sliceName,
	)
}

func validateProductCPUSlice(slicePath string) error {
	data, err := os.ReadFile(filepath.Join(slicePath, "cpu.max"))
	if err != nil {
		return fmt.Errorf("read product slice CPU quota: %w", err)
	}
	if err := validateProductCPUQuota(data); err != nil {
		return fmt.Errorf("product slice CPU quota: %w", err)
	}
	return nil
}

func validateGuardCPUSlice(slicePath string) error {
	data, err := os.ReadFile(filepath.Join(slicePath, "cpu.max"))
	if err != nil {
		return fmt.Errorf("read Guard slice CPU quota: %w", err)
	}
	fields := strings.Fields(string(data))
	if len(fields) != 2 || fields[0] == "max" {
		return fmt.Errorf("expected a hard quota, got %q", strings.TrimSpace(string(data)))
	}
	quota, quotaErr := strconv.ParseInt(fields[0], 10, 64)
	period, periodErr := strconv.ParseInt(fields[1], 10, 64)
	if quotaErr != nil || periodErr != nil || quota <= 0 || period <= 0 {
		return fmt.Errorf("invalid cpu.max %q", strings.TrimSpace(string(data)))
	}
	if quota > period {
		return fmt.Errorf("quota %d/%d exceeds 1 CPU core", quota, period)
	}
	return nil
}

func validateProductCPUQuota(data []byte) error {
	fields := strings.Fields(string(data))
	if len(fields) != 2 || fields[0] == "max" {
		return fmt.Errorf("expected a hard quota, got %q", strings.TrimSpace(string(data)))
	}
	quota, quotaErr := strconv.ParseInt(fields[0], 10, 64)
	period, periodErr := strconv.ParseInt(fields[1], 10, 64)
	if quotaErr != nil || periodErr != nil || quota <= 0 || period <= 0 {
		return fmt.Errorf("invalid cpu.max %q", strings.TrimSpace(string(data)))
	}
	// Guard and Desktop must share at most one tenth of a CPU core.
	if quota*10 > period {
		return fmt.Errorf("quota %d/%d exceeds 0.1 CPU core", quota, period)
	}
	return nil
}

func linuxProductCPUProcesses(
	processSource func() []telemetry.ProcessInfo,
) ([]telemetry.ProcessInfo, error) {
	if processSource != nil {
		if processes := processSource(); len(processes) > 0 {
			return processes, nil
		}
	}
	return scanLinuxProcesses()
}

func reconcileLinuxProductCPU(
	appsCgroup string,
	processes []telemetry.ProcessInfo,
) (int, error) {
	desired := selectProductAppProcesses(processes)
	if len(desired) == 0 {
		return 0, nil
	}
	scope := strings.TrimPrefix(filepath.Clean(appsCgroup), "/sys/fs/cgroup")
	moved := 0
	failures := make([]string, 0)
	for _, process := range desired {
		if nativeProcessInCgroup(process.PID, scope) {
			continue
		}
		if err := writeProductProcessToCgroup(appsCgroup, process.PID); err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) || errors.Is(err, syscall.EBUSY) {
				continue
			}
			failures = append(failures, fmt.Sprintf("pid %d: %v", process.PID, err))
			continue
		}
		moved++
	}
	if len(failures) > 0 {
		return moved, errors.New(strings.Join(failures, "; "))
	}
	return moved, nil
}

func nativeProcessInCgroup(pid int, scope string) bool {
	data, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "cgroup"))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		value, ok := strings.CutPrefix(line, "0::")
		if !ok {
			continue
		}
		return value == scope || strings.HasPrefix(value, strings.TrimSuffix(scope, "/")+"/")
	}
	return false
}

func writeProductProcessToCgroup(cgroupPath string, pid int) error {
	file, err := os.OpenFile(filepath.Join(cgroupPath, "cgroup.procs"), os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return err
	}
	_, writeErr := file.WriteString(strconv.Itoa(pid) + "\n")
	closeErr := file.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}
