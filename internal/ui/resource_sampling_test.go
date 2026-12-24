package ui

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"agentic-agent/internal/telemetry"
)

func TestResourceSamplingPersistsWithoutOpeningDashboard(t *testing.T) {
	database, err := telemetry.OpenSQLite(
		filepath.Join(t.TempDir(), "guard.db"),
		telemetry.SQLiteOptions{Retention: 7 * 24 * time.Hour},
	)
	if err != nil {
		t.Fatal(err)
	}
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	if err := store.AttachSQLite(database); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		NewServer(store, 1, nil).RunResourceSampling(ctx, time.Hour)
		close(done)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		snapshot := store.Snapshot(telemetry.ResourceSnapshot{})
		if len(snapshot.Analytics.Resources.Series) > 0 {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatal("resource sample was not persisted while the dashboard was closed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("resource sampler did not stop with its context")
	}
}

func TestTerminalResourceHardLimitsAndProductDiskUsage(t *testing.T) {
	stateDir := t.TempDir()
	storagePath := filepath.Join(stateDir, "guard.db")
	if err := os.WriteFile(storagePath, make([]byte, 2<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	sample := (&resourceSampler{}).sample(os.Getpid(), storagePath)
	if sample.CPUPercent < 0 || sample.CPUPercent > telemetry.MaxTerminalCPUPercent {
		t.Fatalf("terminal CPU %.3f%% exceeds hard limit %.3f%% (0.2 core)", sample.CPUPercent, telemetry.MaxTerminalCPUPercent)
	}
	if sample.ResidentBytes == 0 || sample.ResidentBytes > telemetry.MaxTerminalMemoryBytes {
		t.Fatalf("terminal memory %d exceeds hard limit %d", sample.ResidentBytes, telemetry.MaxTerminalMemoryBytes)
	}
	if sample.DiskTotalBytes != uint64(telemetry.MaxTerminalDiskBytes) {
		t.Fatalf("terminal disk quota = %d, want %d", sample.DiskTotalBytes, telemetry.MaxTerminalDiskBytes)
	}
	if sample.DiskUsedBytes < 2<<20 || sample.DiskUsedBytes > uint64(telemetry.MaxTerminalDiskBytes) {
		t.Fatalf("terminal product disk usage = %d, want bounded product state >= 2 MiB", sample.DiskUsedBytes)
	}
	if sample.DiskUsedBytes > 256<<20 {
		t.Fatalf("sampler reported host volume usage (%d bytes) instead of product state", sample.DiskUsedBytes)
	}
}
