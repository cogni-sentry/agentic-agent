//go:build darwin

package main

import (
	"os"
	"runtime"
)

// The macOS network-wide MITM proxy is dominated by local socket and TLS
// work. Letting Go schedule that work across every performance core creates
// expensive thread wakeups and cross-core contention without improving
// throughput. One scheduler thread keeps Guard within one CPU core while
// preserving responsive behavior on ordinary desktop workloads.
func limitGuardRuntimeCPU() error {
	if os.Getenv("GOMAXPROCS") == "" && runtime.GOMAXPROCS(0) > 1 {
		runtime.GOMAXPROCS(1)
	}
	return nil
}

// User-session asset scans are deliberately paced to a low average CPU budget
// between phases, but their initial filesystem/process burst previously used
// every Go scheduler thread and briefly exceeded two cores. That burst could
// starve the root Guard's one-second health check and make the watchdog restart
// an otherwise healthy proxy. Keep the helper single-threaded; discovery is
// metadata-heavy and the cumulative CPU pacer, not core count, determines its
// useful throughput.
func limitAssetScanRuntimeCPU() error {
	if os.Getenv("GOMAXPROCS") == "" && runtime.GOMAXPROCS(0) > 1 {
		runtime.GOMAXPROCS(1)
	}
	return nil
}
