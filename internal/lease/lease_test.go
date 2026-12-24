package lease

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestWriteLoadRemove(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "guard-state.json")
	value := Lease{
		PID:        os.Getpid(),
		StartedAt:  time.Now().UTC(),
		Gateway:    "127.0.0.1:8443",
		TerminalID: "terminal-1",
		Platform:   runtime.GOOS,
	}
	if err := Write(path, value); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.PID != value.PID || loaded.Gateway != value.Gateway || loaded.Platform != runtime.GOOS {
		t.Fatalf("loaded lease = %#v", loaded)
	}
	if loaded.UpdatedAt.IsZero() {
		t.Fatal("lease timestamp was not stamped")
	}
	if err := Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); !os.IsNotExist(err) {
		t.Fatalf("lease still present: %v", err)
	}
	// Removing an absent lease is not an error.
	if err := Remove(path); err != nil {
		t.Fatal(err)
	}
}

func TestHealthRequiresHealthyGateway(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard-state.json")
	if err := Write(path, Lease{PID: os.Getpid(), Gateway: "127.0.0.1:8443", GatewayOK: false}); err != nil {
		t.Fatal(err)
	}
	if _, err := Health(path, time.Minute); err == nil {
		t.Fatal("expected an unhealthy gateway to fail the health check")
	}
	if err := Write(path, Lease{PID: os.Getpid(), Gateway: "127.0.0.1:8443", GatewayOK: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := Health(path, time.Minute); err != nil {
		t.Fatalf("healthy lease: %v", err)
	}
}

func TestHealthRejectsStaleLease(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard-state.json")
	// Write sets UpdatedAt to now, so age the file by rewriting it directly.
	stale := Lease{
		PID:       os.Getpid(),
		Gateway:   "127.0.0.1:8443",
		GatewayOK: true,
		UpdatedAt: time.Now().Add(-time.Hour).UTC(),
	}
	data, err := json.Marshal(stale)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Health(path, time.Minute); err == nil {
		t.Fatal("expected a stale lease to fail the health check")
	}
}

func TestHealthDetectsDeadProcess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard-state.json")
	// A PID above the maximum used by either platform cannot be alive.
	if err := Write(path, Lease{PID: 1 << 30, Gateway: "127.0.0.1:8443", GatewayOK: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := Health(path, time.Minute); err == nil {
		t.Fatal("expected a dead owner PID to fail the health check")
	}
}
