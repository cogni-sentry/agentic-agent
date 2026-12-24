package telemetry

import (
	"context"
	"testing"
	"time"
)

func TestRuntimeMemoryScheduleLeavesProcessHeadroom(t *testing.T) {
	if MaxTerminalMemoryBytes != uint64(500<<20) {
		t.Fatalf("terminal memory hard limit = %d, want 500 MiB", MaxTerminalMemoryBytes)
	}
	if goMemoryLimitBytes >= int64(MaxTerminalMemoryBytes)-(64<<20) {
		t.Fatalf(
			"Go memory limit %d leaves less than 64 MiB below RSS hard limit %d",
			goMemoryLimitBytes,
			MaxTerminalMemoryBytes,
		)
	}
	if memoryReclaimThreshold >= uint64(goMemoryLimitBytes) {
		t.Fatalf(
			"memory reclaim threshold %d must stay below Go memory limit %d",
			memoryReclaimThreshold,
			goMemoryLimitBytes,
		)
	}
	if memoryReclaimRSSBytes >= MaxTerminalMemoryBytes {
		t.Fatalf(
			"resident-memory reclaim threshold %d does not leave headroom below %d",
			memoryReclaimRSSBytes,
			MaxTerminalMemoryBytes,
		)
	}
	if memoryReclaimCooldown < memoryReclaimCheckPeriod {
		t.Fatalf(
			"memory reclaim cooldown %s is shorter than the check period %s",
			memoryReclaimCooldown,
			memoryReclaimCheckPeriod,
		)
	}
	if memoryReclaimCheckPeriod <= 0 || memoryReclaimCheckPeriod > 15*time.Second {
		t.Fatalf("memory reclaim check period = %s, want a bounded active schedule", memoryReclaimCheckPeriod)
	}
}

func TestRuntimeMemoryReclaimUsesHeapAndResidentUsage(t *testing.T) {
	if !shouldReclaimMemory(memoryReclaimThreshold, 0) {
		t.Fatal("heap at the Go reclaim threshold did not request collection")
	}
	if shouldReclaimMemory(memoryReclaimThreshold-1, memoryReclaimRSSBytes-1) {
		t.Fatal("memory below both reclaim thresholds unexpectedly requested collection")
	}
	if !shouldReclaimMemory(0, memoryReclaimRSSBytes) {
		t.Fatal("resident memory at the process reclaim threshold did not request collection")
	}
}

func TestRuntimeMemoryMaintenanceStopsWithContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		MaintainRuntimeMemory(ctx)
		close(done)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("runtime memory maintenance did not stop with its context")
	}
}
