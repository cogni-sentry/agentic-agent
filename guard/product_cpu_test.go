package main

import (
	"testing"

	"agentic-agent/internal/telemetry"
)

func TestSelectProductAppProcessesIncludesOnlyDesktopTree(t *testing.T) {
	desktop := telemetry.ProcessInfo{
		PID:        100,
		Name:       "AgenticGuard",
		Executable: "/opt/agenticguard/desktop/AgenticGuard",
	}
	processes := []telemetry.ProcessInfo{
		desktop,
		{
			PID:        101,
			Name:       "WebKitWebProcess",
			Executable: "/usr/libexec/webkit2gtk/WebKitWebProcess",
			Ancestors:  []telemetry.ProcessInfo{desktop},
		},
		{
			PID:        102,
			Name:       "guard",
			Executable: "/usr/local/lib/agenticguard/guard",
			Ancestors:  []telemetry.ProcessInfo{desktop},
		},
		{
			PID:        103,
			Name:       "python",
			Executable: "/usr/bin/python3",
		},
		{
			PID:        104,
			Name:       "adr",
			Executable: "/usr/local/agenticguard/bin/adr",
			Ancestors:  []telemetry.ProcessInfo{desktop},
		},
	}

	selected := selectProductAppProcesses(processes)
	if len(selected) != 2 || selected[0].PID != 100 || selected[1].PID != 101 {
		t.Fatalf("selected product application PIDs = %#v, want [100 101]", selected)
	}
}

func TestSelectProductAppProcessesIgnoresUnrelatedNameMatch(t *testing.T) {
	processes := []telemetry.ProcessInfo{
		{PID: 200, Name: "AgenticGuard", Executable: "/opt/vendor/AgenticGuard"},
		{PID: 201, Name: "desktop", Executable: "/usr/bin/desktop"},
	}
	if selected := selectProductAppProcesses(processes); len(selected) != 0 {
		t.Fatalf("unrelated processes selected for product CPU limit: %#v", selected)
	}
}
