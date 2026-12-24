//go:build darwin

package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLeaseHealthAndStaleness(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "guard.json")
	lease := Lease{
		PID:       os.Getpid(),
		StartedAt: time.Now().Add(-time.Minute),
		Gateway:   "127.0.0.1:8443",
		GatewayOK: true,
	}
	if err := WriteLease(path, lease); err != nil {
		t.Fatalf("WriteLease() error = %v", err)
	}
	if _, err := LeaseHealth(path, time.Minute); err != nil {
		t.Fatalf("LeaseHealth() error = %v", err)
	}

	lease.GatewayOK = false
	if err := WriteLease(path, lease); err != nil {
		t.Fatalf("WriteLease(unhealthy) error = %v", err)
	}
	if _, err := LeaseHealth(path, time.Minute); err == nil {
		t.Fatal("expected unhealthy lease to fail closed")
	}

	lease.GatewayOK = true
	lease.UpdatedAt = time.Now().Add(-2 * time.Minute)
	data := mustMarshalLease(t, lease)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	if _, err := LeaseHealth(path, time.Minute); err == nil {
		t.Fatal("expected stale lease to fail closed")
	}
}

func mustMarshalLease(t *testing.T, lease Lease) []byte {
	t.Helper()
	encoded, err := json.Marshal(lease)
	if err != nil {
		t.Fatalf("marshal lease: %v", err)
	}
	return encoded
}
