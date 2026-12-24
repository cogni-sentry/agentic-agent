//go:build windows

package runtimecapture_test

import (
	"testing"

	"agentic-agent/internal/runtimecapture"
	"agentic-agent/internal/telemetry"
)

func TestProductCPURateConstantsMatchTerminalBudgets(t *testing.T) {
	if got := uint32(runtimecapture.GuardRuntimeCPURate); got != uint32(telemetry.MaxTerminalCPUPercent) {
		t.Fatalf("Guard CPU rate = %d%%, want terminal budget %.1f%%", got, telemetry.MaxTerminalCPUPercent)
	}
	if got := runtimecapture.RuntimeCPURatePercent; got != 10 {
		t.Fatalf("Desktop/Sysmon CPU rate = %d%%, want independent 0.1-core budget (10%%)", got)
	}
}
