package explicit

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"agentic-agent/internal/protocol"
)

func TestUploadADRBatchMetadata(t *testing.T) {
	payload := []byte("zstd-payload")
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != protocol.PathADRBatchUpload || request.Method != http.MethodPost {
			t.Errorf("request = %s %s", request.Method, request.URL.Path)
		}
		if request.Header.Get(protocol.HeaderTerminalID) != "terminal-1" ||
			request.Header.Get(protocol.HeaderAppID) != "app-1" ||
			request.Header.Get(protocol.HeaderADRBatchID) != "batch-1" ||
			request.Header.Get(protocol.HeaderADREventCount) != "2" ||
			request.Header.Get(protocol.HeaderADRHost) != "host-1" {
			t.Errorf("headers = %#v", request.Header)
		}
		writer.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(writer).Encode(protocol.ADRBatchReceipt{
			BatchID: "batch-1", Status: protocol.ADRBatchStatusPending, Events: 2,
		})
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "events.jsonl.zst")
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	proxy := &Proxy{
		config:       Config{AppID: "app-1", TeamID: "team-1", TerminalID: "terminal-1"},
		tls:          &tls.Config{ServerName: "gateway.test"},
		healthClient: server.Client(),
		healthURL:    server.URL + "/healthz",
	}
	receipt, err := uploadADRBatchWithTransientRetry(func() (protocol.ADRBatchReceipt, error) {
		return proxy.UploadADRBatch(context.Background(), protocol.ADRBatchMetadata{
			BatchID: "batch-1", TerminalID: "terminal-1", Host: "host-1",
			EventCount: 2, UncompressedBytes: 100, CompressedBytes: int64(len(payload)),
			SHA256:    "0000000000000000000000000000000000000000000000000000000000000000",
			StartedAt: now.Add(-3 * time.Second), EndedAt: now,
		}, path)
	})
	if err != nil {
		t.Fatal(err)
	}
	if receipt.BatchID != "batch-1" || receipt.Events != 2 {
		t.Fatalf("receipt = %#v", receipt)
	}
}

func TestUploadSysmonBatchUsesRuntimeEndpoint(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != protocol.PathRuntimeBatchUpload {
			t.Errorf("path = %s", request.URL.Path)
		}
		if request.Header.Get(protocol.HeaderRuntimeCollector) != "sysmon" ||
			request.Header.Get(protocol.HeaderRuntimePlatform) != "windows" ||
			request.Header.Get(protocol.HeaderRuntimeVersion) != "15.22.0.0" {
			t.Errorf("runtime headers = %#v", request.Header)
		}
		_ = json.NewEncoder(writer).Encode(protocol.ADRBatchReceipt{
			BatchID: "batch-sysmon", Status: protocol.ADRBatchStatusPending,
			Events: 1,
		})
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "events.jsonl.zst")
	if err := os.WriteFile(path, []byte("zstd-payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	proxy := &Proxy{
		config:       Config{GatewayAddress: server.URL, TerminalID: "terminal-1"},
		tls:          &tls.Config{ServerName: "gateway.test"},
		healthClient: server.Client(),
		healthURL:    server.URL + "/healthz",
	}
	receipt, err := uploadADRBatchWithTransientRetry(func() (protocol.ADRBatchReceipt, error) {
		return proxy.UploadADRBatch(context.Background(), protocol.ADRBatchMetadata{
			BatchID: "batch-sysmon", TerminalID: "terminal-1",
			Collector: "sysmon", Platform: "windows", CollectorVersion: "15.22.0.0",
			CompressedBytes: int64(len("zstd-payload")),
		}, path)
	})
	if err != nil {
		t.Fatal(err)
	}
	if receipt.BatchID != "batch-sysmon" || receipt.Events != 1 {
		t.Fatalf("receipt = %#v", receipt)
	}
}

func uploadADRBatchWithTransientRetry(
	upload func() (protocol.ADRBatchReceipt, error),
) (protocol.ADRBatchReceipt, error) {
	var receipt protocol.ADRBatchReceipt
	var err error
	// Only retry transient Windows loopback dial failures. Upload status,
	// authentication, and protocol errors must never be retried or hidden.
	for attempt := 0; attempt < 5; attempt++ {
		receipt, err = upload()
		if err == nil {
			return receipt, nil
		}
		var operationError *net.OpError
		if !errors.As(err, &operationError) || operationError.Op != "dial" {
			return receipt, err
		}
		if attempt < 4 {
			time.Sleep(time.Duration(attempt+1) * 150 * time.Millisecond)
		}
	}
	return receipt, err
}
