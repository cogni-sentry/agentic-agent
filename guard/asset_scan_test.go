package main

import (
	"context"
	"testing"
	"time"
)

func TestValidateAssetScanCPUBudgetMatchesGuardCeiling(t *testing.T) {
	for _, percent := range []float64{0, 3, 10} {
		if err := validateAssetScanCPUBudget(percent); err != nil {
			t.Fatalf("CPU budget %.1f rejected: %v", percent, err)
		}
	}
	for _, percent := range []float64{-0.1, 10.1} {
		if err := validateAssetScanCPUBudget(percent); err == nil {
			t.Fatalf("CPU budget %.1f was accepted", percent)
		}
	}
}

func TestWatchAssetScanParentCancelsWhenDesktopExits(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		watchAssetScanParent(ctx, cancel, 42, 5*time.Millisecond, func() int { return 1 })
		close(done)
	}()
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("asset scan did not cancel after its Desktop parent exited")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("asset scan parent watcher did not exit")
	}
}

func TestWatchAssetScanParentStopsWithScanContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		watchAssetScanParent(ctx, cancel, 42, 5*time.Millisecond, func() int { return 42 })
		close(done)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("asset scan parent watcher leaked after scan cancellation")
	}
}
