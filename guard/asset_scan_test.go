package main

import (
	"context"
	"testing"
	"time"
)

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
