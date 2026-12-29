//go:build darwin

package main

import (
	"runtime"
	"testing"
)

func TestLimitGuardRuntimeCPUDefaultsToTwoSchedulers(t *testing.T) {
	previous := runtime.GOMAXPROCS(0)
	defer runtime.GOMAXPROCS(previous)
	t.Setenv("GOMAXPROCS", "")
	runtime.GOMAXPROCS(4)
	if err := limitGuardRuntimeCPU(); err != nil {
		t.Fatal(err)
	}
	if got := runtime.GOMAXPROCS(0); got != 2 {
		t.Fatalf("GOMAXPROCS = %d, want 2", got)
	}
}

func TestLimitGuardRuntimeCPUHonorsExplicitOverride(t *testing.T) {
	previous := runtime.GOMAXPROCS(0)
	defer runtime.GOMAXPROCS(previous)
	t.Setenv("GOMAXPROCS", "3")
	runtime.GOMAXPROCS(3)
	if err := limitGuardRuntimeCPU(); err != nil {
		t.Fatal(err)
	}
	if got := runtime.GOMAXPROCS(0); got != 3 {
		t.Fatalf("explicit GOMAXPROCS override changed to %d", got)
	}
}

func TestLimitAssetScanRuntimeCPUDefaultsToOneScheduler(t *testing.T) {
	previous := runtime.GOMAXPROCS(0)
	defer runtime.GOMAXPROCS(previous)
	t.Setenv("GOMAXPROCS", "")
	runtime.GOMAXPROCS(4)
	if err := limitAssetScanRuntimeCPU(); err != nil {
		t.Fatal(err)
	}
	if got := runtime.GOMAXPROCS(0); got != 1 {
		t.Fatalf("asset scan GOMAXPROCS = %d, want 1", got)
	}
}

func TestLimitAssetScanRuntimeCPUHonorsExplicitOverride(t *testing.T) {
	previous := runtime.GOMAXPROCS(0)
	defer runtime.GOMAXPROCS(previous)
	t.Setenv("GOMAXPROCS", "2")
	runtime.GOMAXPROCS(2)
	if err := limitAssetScanRuntimeCPU(); err != nil {
		t.Fatal(err)
	}
	if got := runtime.GOMAXPROCS(0); got != 2 {
		t.Fatalf("explicit asset scan GOMAXPROCS override changed to %d", got)
	}
}
