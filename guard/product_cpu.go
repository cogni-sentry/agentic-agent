package main

import (
	"sort"
	"time"

	"agentic-agent/internal/telemetry"
)

const productCPUReconcileInterval = 10 * time.Second

// selectProductAppProcesses selects the AgenticGuard Desktop application and
// its descendants for the product CPU budget. Other AgenticGuard processes
// (Guard, ADR/Sysmon, lifecycle helpers and upgrade helpers) are excluded: they
// either have their own quota or must remain under service management.
func selectProductAppProcesses(processes []telemetry.ProcessInfo) []telemetry.ProcessInfo {
	selected := make([]telemetry.ProcessInfo, 0)
	seen := make(map[int]struct{})
	for _, process := range processes {
		if process.PID <= 1 {
			continue
		}
		desktop := telemetry.IsAgenticGuardDesktopProcess(process)
		descendant := telemetry.ProcessTreeContainsAgenticGuardDesktop(process)
		if !desktop && (!descendant || telemetry.IsAgenticGuardHostProcess(process)) {
			continue
		}
		if _, exists := seen[process.PID]; exists {
			continue
		}
		seen[process.PID] = struct{}{}
		selected = append(selected, process)
	}
	sort.Slice(selected, func(i, j int) bool {
		return selected[i].PID < selected[j].PID
	})
	return selected
}
