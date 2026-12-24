package telemetry

import (
	"context"
	"os"
	"runtime"
	"runtime/debug"
	"time"
)

const (
	// Hard per-terminal resource budgets. CPUPercent is measured relative to
	// one fully occupied core, so 20% is 0.2 core.
	MaxTerminalCPUPercent  = 20.0
	MaxTerminalMemoryBytes = uint64(500 << 20)
	MaxTerminalDiskBytes   = int64(1 << 30)

	// The Go soft limit controls how much live heap the collector targets. The
	// executable, stacks, mappings and native bookkeeping add substantially
	// more resident memory than HeapAlloc, so keep 148 MiB for that overhead.
	goMemoryLimitBytes = int64(352 << 20)

	// HeapAlloc alone misses resident pages retained between collections.
	// Reclaim by either signal so an active database-backed installation does
	// not cross the product limit while its Go heap is still below the soft
	// limit. The RSS threshold leaves 40 MiB for allocations made between
	// checks and while a collection is running.
	// Forced GC is CPU-expensive. Reclaim only near the real limits and at a
	// low cadence; the kernel/systemd MemoryHigh/MemoryMax limits remain the
	// hard backstop.
	memoryReclaimThreshold   = uint64(320 << 20)
	memoryReclaimRSSBytes    = uint64(460 << 20)
	memoryReclaimCheckPeriod = 15 * time.Second
	memoryReclaimCooldown    = 30 * time.Second
)

// ApplyRuntimeMemoryLimit constrains the Go runtime to the terminal budget.
// An explicit GOMEMLIMIT remains authoritative for diagnostics and tests.
func ApplyRuntimeMemoryLimit() {
	if _, configured := os.LookupEnv("GOMEMLIMIT"); configured {
		return
	}
	debug.SetMemoryLimit(goMemoryLimitBytes)
}

// MaintainRuntimeMemory periodically returns released heap pages to Windows
// (and other operating systems). The Go soft limit prevents runaway allocation;
// explicit scavenging keeps the reported process working set below the hard
// terminal budget after bursty scans and SQLite operations.
func MaintainRuntimeMemory(ctx context.Context) {
	ticker := time.NewTicker(memoryReclaimCheckPeriod)
	defer ticker.Stop()
	var lastReclaim time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			var stats runtime.MemStats
			runtime.ReadMemStats(&stats)
			residentBytes, _ := readResidentMemoryBytes()
			if shouldReclaimMemory(stats.HeapAlloc, residentBytes) &&
				(lastReclaim.IsZero() || time.Since(lastReclaim) >= memoryReclaimCooldown) {
				lastReclaim = time.Now()
				debug.FreeOSMemory()
			}
		}
	}
}

func shouldReclaimMemory(heapBytes, residentBytes uint64) bool {
	return heapBytes >= memoryReclaimThreshold || residentBytes >= memoryReclaimRSSBytes
}
