//go:build darwin

package agent

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInstallManifestRoundTrip(t *testing.T) {
	stateFile := filepath.Join(t.TempDir(), "state", "guard-state.json")
	want := InstallManifest{
		Label:             "com.agenticguard.guard",
		Executable:        "/usr/local/agenticguard/bin/guard",
		LaunchAgentPath:   "/Users/test/Library/LaunchAgents/com.agenticguard.guard.plist",
		StateFile:         stateFile,
		StandardOutPath:   filepath.Join(filepath.Dir(stateFile), "guard.stdout.log"),
		StandardErrPath:   filepath.Join(filepath.Dir(stateFile), "guard.stderr.log"),
		MITMCAPath:        "/Users/test/gateway-pki/mitm-ca.crt",
		MITMCAFingerprint: "abc123",
	}
	if err := WriteInstallManifest(stateFile, want); err != nil {
		t.Fatalf("WriteInstallManifest() error = %v", err)
	}
	got, err := LoadInstallManifest(stateFile)
	if err != nil {
		t.Fatalf("LoadInstallManifest() error = %v", err)
	}
	if got.Label != want.Label ||
		got.MITMCAFingerprint != want.MITMCAFingerprint ||
		got.LaunchAgentPath != want.LaunchAgentPath {
		t.Fatalf("manifest = %#v, want %#v", got, want)
	}
	info, err := os.Stat(InstallManifestPath(stateFile))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("manifest mode = %o, want 600", info.Mode().Perm())
	}
	if err := RemoveInstallManifest(stateFile); err != nil {
		t.Fatalf("RemoveInstallManifest() error = %v", err)
	}
	if _, err := os.Stat(InstallManifestPath(stateFile)); !os.IsNotExist(err) {
		t.Fatalf("manifest still exists: %v", err)
	}
}
