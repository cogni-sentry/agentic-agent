//go:build windows

package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"agentic-agent/guard/platform/windows/netstat"
	"agentic-agent/internal/runtimecapture"
	"agentic-agent/internal/telemetry"
)

func startProductCPUGovernor(
	ctx context.Context,
	_ func() []telemetry.ProcessInfo,
) (func(), error) {
	guardGroup, err := runtimecapture.NewCPUGroup(runtimecapture.GuardRuntimeCPURate)
	if err != nil {
		return nil, err
	}
	if _, err := guardGroup.Assign(os.Getpid()); err != nil {
		_ = guardGroup.Close()
		return nil, fmt.Errorf("assign Guard to its CPU job: %w", err)
	}
	desktopGroup, err := runtimecapture.NewCPUGroup(runtimecapture.RuntimeCPURatePercent)
	if err != nil {
		_ = guardGroup.Close()
		return nil, err
	}

	governorCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	enumerator := netstat.NewAppEnumerator()
	go func() {
		defer close(done)
		lastError := ""
		reconcile := func() {
			processes, err := windowsProductProcesses(enumerator)
			if err != nil {
				if message := err.Error(); message != lastError {
					log.Printf("resource governance: enumerate AgenticGuard Desktop processes: %v", err)
					lastError = message
				}
				return
			}
			selected := selectProductAppProcesses(processes)
			failures := make([]string, 0)
			assigned := 0
			for _, process := range selected {
				newlyAssigned, err := desktopGroup.Assign(process.PID)
				if err != nil {
					failures = append(failures, fmt.Sprintf("pid %d: %v", process.PID, err))
					continue
				}
				if newlyAssigned {
					assigned++
				}
			}
			if len(failures) > 0 {
				message := strings.Join(failures, "; ")
				if message != lastError {
					log.Printf("resource governance: some Desktop processes are outside the Desktop CPU job: %s", message)
					lastError = message
				}
				return
			}
			lastError = ""
			if assigned > 0 {
				log.Printf("resource governance: reconciled %d AgenticGuard Desktop process(es) in the 0.1-CPU job", assigned)
			}
		}

		reconcile()
		ticker := time.NewTicker(productCPUReconcileInterval)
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
		_ = desktopGroup.Close()
		_ = guardGroup.Close()
	}, nil
}

func runProductCPUSync() error {
	return fmt.Errorf("product CPU cgroup synchronization is supported only on Linux")
}

func windowsProductProcesses(enumerator *netstat.AppEnumerator) ([]telemetry.ProcessInfo, error) {
	apps, err := enumerator.RunningApps()
	if err != nil {
		return nil, err
	}
	byPID := make(map[int]telemetry.ProcessInfo, len(apps))
	parents := make(map[int]int, len(apps))
	for _, app := range apps {
		if app.PID <= 0 {
			continue
		}
		byPID[app.PID] = telemetry.ProcessInfo{
			PID:        app.PID,
			Name:       app.Name,
			Executable: app.Path,
		}
		parents[app.PID] = app.ParentPID
	}
	processes := make([]telemetry.ProcessInfo, 0, len(byPID))
	for _, process := range byPID {
		parentPID := parents[process.PID]
		seen := make(map[int]struct{}, 8)
		for parentPID > 1 && len(process.Ancestors) < 32 {
			if _, duplicate := seen[parentPID]; duplicate {
				break
			}
			seen[parentPID] = struct{}{}
			parent, exists := byPID[parentPID]
			if !exists {
				break
			}
			process.Ancestors = append(process.Ancestors, parent)
			parentPID = parents[parentPID]
		}
		processes = append(processes, process)
	}
	return processes, nil
}
