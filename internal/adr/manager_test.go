package adr

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"

	"agentic-agent/internal/protocol"
	"agentic-agent/internal/telemetry"
)

type testCollector struct{}

func (testCollector) Collect(
	_ context.Context,
	output string,
	_ time.Duration,
) (CollectorReport, error) {
	if err := os.WriteFile(output, []byte(`{"event":"test"}`+"\n"), 0o600); err != nil {
		return CollectorReport{}, err
	}
	return CollectorReport{SelectedPIDs: []int{123}}, nil
}

type testRemote struct {
	uploaded chan protocol.ADRBatchMetadata
}

func (r *testRemote) UploadADRBatch(
	_ context.Context,
	metadata protocol.ADRBatchMetadata,
	archivePath string,
) (protocol.ADRBatchReceipt, error) {
	archive, err := os.ReadFile(archivePath)
	if err != nil {
		return protocol.ADRBatchReceipt{}, err
	}
	reader, err := zstd.NewReader(bytes.NewReader(archive))
	if err != nil {
		return protocol.ADRBatchReceipt{}, err
	}
	decoded, err := io.ReadAll(reader)
	reader.Close()
	if err != nil {
		return protocol.ADRBatchReceipt{}, err
	}
	if string(decoded) != `{"event":"test"}`+"\n" {
		return protocol.ADRBatchReceipt{}, errors.New("unexpected decoded ADR batch")
	}
	select {
	case r.uploaded <- metadata:
	default:
	}
	return protocol.ADRBatchReceipt{
		BatchID: metadata.BatchID,
		Status:  protocol.ADRBatchStatusPending,
		Events:  metadata.EventCount,
	}, nil
}

func TestManagerActivatesDistributedPluginAndUploadsBatch(t *testing.T) {
	root := t.TempDir()
	binaryPath := filepath.Join(root, "plugins", "runtime", "adr", "adr")
	configPath := filepath.Join(root, "plugins", "runtime", "adr", "agenticguard-adr.yaml")
	if err := os.MkdirAll(filepath.Dir(binaryPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binaryPath, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte("version: 2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	remote := &testRemote{
		uploaded: make(chan protocol.ADRBatchMetadata, 1),
	}
	manager, err := NewManager(Config{
		BinaryPath:      binaryPath,
		CollectorConfig: configPath,
		WorkDirectory:   filepath.Join(root, "work"),
		TerminalID:      "terminal-test",
		BatchDuration:   10 * time.Millisecond,
		RetryInterval:   10 * time.Millisecond,
		Remote:          remote,
		Targets: func() []telemetry.ProcessInfo {
			return []telemetry.ProcessInfo{{PID: 123}}
		},
		CollectorFactory: func() (Collector, error) {
			return testCollector{}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	manager.Start(ctx)
	if err := manager.SetEnabled(true); err != nil {
		t.Fatal(err)
	}
	select {
	case metadata := <-remote.uploaded:
		if metadata.TerminalID != "terminal-test" ||
			metadata.EventCount != 1 || metadata.CompressedBytes <= 0 {
			t.Fatalf("uploaded metadata = %+v", metadata)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("distributed ADR collector did not upload a batch")
	}
	snapshot := manager.Snapshot()
	if !snapshot.Enabled || snapshot.Collector != "adr" ||
		snapshot.Batches == 0 || snapshot.UploadedBatches == 0 ||
		snapshot.CollectorBinaryAvailable != true ||
		snapshot.CollectorConfigAvailable != true {
		t.Fatalf("snapshot = %+v", snapshot)
	}
	if len(snapshot.SelectedPIDs) != 1 || snapshot.SelectedPIDs[0] != 123 {
		t.Fatalf("selected PIDs = %+v", snapshot.SelectedPIDs)
	}
	manager.Stop()
}

func TestManagerActivationRequiresInstalledPluginAssets(t *testing.T) {
	manager, err := NewManager(Config{
		BinaryPath: filepath.Join(t.TempDir(), "missing", "adr"),
		CollectorConfig: filepath.Join(
			t.TempDir(), "missing", "agenticguard-adr.yaml",
		),
		WorkDirectory: t.TempDir(),
		Remote:        &testRemote{uploaded: make(chan protocol.ADRBatchMetadata, 1)},
		CollectorFactory: func() (Collector, error) {
			return testCollector{}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	err = manager.SetEnabled(true)
	if err == nil || !strings.Contains(err.Error(), "not executable") {
		t.Fatalf("activation error = %v", err)
	}
	snapshot := manager.Snapshot()
	if snapshot.Enabled || snapshot.CollectorBinaryAvailable {
		t.Fatalf("missing plugin was activated: %+v", snapshot)
	}
}
