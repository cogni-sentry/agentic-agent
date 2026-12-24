//go:build darwin || linux

package assets

import (
	"syscall"
	"testing"
)

func TestRusageCPUSecondsIncludesUserAndSystemTime(t *testing.T) {
	usage := syscall.Rusage{
		Utime: syscall.Timeval{Sec: 2, Usec: 500_000},
		Stime: syscall.Timeval{Sec: 1, Usec: 250_000},
	}
	if got := rusageCPUSeconds(usage); got != 3.75 {
		t.Fatalf("rusageCPUSeconds() = %v, want 3.75", got)
	}
}
