// Package lease implements the cross-platform circuit-breaker lease file that
// guard writes next to its state file. The lease is the only runtime artifact
// that `guard status`, the PF/WFP supervisors and the installers read, so it is
// intentionally platform neutral; only the process liveness probe differs per
// operating system.
package lease

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Lease is the runtime health contract between guard and its supervisors.
type Lease struct {
	PID        int       `json:"pid"`
	StartedAt  time.Time `json:"started_at"`
	UpdatedAt  time.Time `json:"updated_at"`
	TerminalID string    `json:"terminal_id,omitempty"`
	Gateway    string    `json:"gateway"`
	GatewayOK  bool      `json:"gateway_ok"`
	GatewayErr string    `json:"gateway_error,omitempty"`
	// Platform records the operating system that owns the lease so a
	// supervisor can refuse to attach to a lease written by another platform
	// (for example a shared network state directory).
	Platform string `json:"platform,omitempty"`
}

// Alive reports whether the process that owns the lease is still running.
func Alive(pid int) bool {
	return pid > 0 && processAlive(pid) == nil
}

// Write atomically replaces the lease file.
func Write(path string, value Lease) error {
	if path == "" {
		return errors.New("lease path is required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create lease directory: %w", err)
	}
	value.UpdatedAt = time.Now().UTC()
	data, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("encode lease: %w", err)
	}
	data = append(data, '\n')
	temporary, err := os.CreateTemp(filepath.Dir(path), ".agenticguard-lease-*")
	if err != nil {
		return fmt.Errorf("create temporary lease: %w", err)
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return fmt.Errorf("replace lease: %w", err)
	}
	return nil
}

// Load reads the lease without validating freshness.
func Load(path string) (Lease, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Lease{}, err
	}
	var value Lease
	if err := json.Unmarshal(data, &value); err != nil {
		return Lease{}, fmt.Errorf("decode lease: %w", err)
	}
	return value, nil
}

// Health validates freshness, gateway reachability and process liveness.
func Health(path string, maximumAge time.Duration) (Lease, error) {
	value, err := Load(path)
	if err != nil {
		return Lease{}, err
	}
	age := time.Since(value.UpdatedAt)
	if value.UpdatedAt.IsZero() || age < 0 || age > maximumAge {
		return value, fmt.Errorf("lease is stale: last update %s ago", age.Round(time.Millisecond))
	}
	if !value.GatewayOK {
		return value, errors.New("gateway is not healthy")
	}
	if err := processAlive(value.PID); err != nil {
		return value, err
	}
	return value, nil
}

// Remove deletes the lease, tolerating an absent file.
func Remove(path string) error {
	if path == "" {
		return nil
	}
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
