//go:build darwin

package agent

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRemoveInstallArtifacts(t *testing.T) {
	root := t.TempDir()
	stateDirectory := filepath.Join(root, "AgenticGuard")
	launchDirectory := filepath.Join(root, "LaunchAgents")
	if err := os.MkdirAll(stateDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(launchDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	stateFile := filepath.Join(stateDirectory, "guard-state.json")
	plistPath := filepath.Join(launchDirectory, "com.agenticguard.guard.plist")
	transparentPlistPath := filepath.Join(launchDirectory, "com.agenticguard.transparent.plist")
	caCopyPath := filepath.Join(stateDirectory, "agenticguard-mitm-ca.crt")
	owned := []string{
		stateFile,
		plistPath,
		transparentPlistPath,
		filepath.Join(stateDirectory, "guard.stdout.log"),
		filepath.Join(stateDirectory, "guard.stderr.log"),
		caCopyPath,
	}
	for _, path := range owned {
		if err := os.WriteFile(path, []byte("test"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	unrelated := filepath.Join(stateDirectory, "gateway-client.key")
	if err := os.WriteFile(unrelated, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := InstallManifest{
		Label:           "com.agenticguard.guard",
		LaunchAgentPath: plistPath,
		StateFile:       stateFile,
		StandardOutPath: owned[3],
		StandardErrPath: owned[4],
		MITMCAPath:      caCopyPath,
	}
	if err := WriteInstallManifest(stateFile, manifest); err != nil {
		t.Fatal(err)
	}
	removed, err := RemoveInstallArtifacts(manifest)
	if err != nil {
		t.Fatalf("RemoveInstallArtifacts() error = %v", err)
	}
	if len(removed) != 7 {
		t.Fatalf("removed count = %d, want 7: %#v", len(removed), removed)
	}
	for _, path := range owned {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("%s still exists: %v", path, err)
		}
	}
	if data, err := os.ReadFile(unrelated); err != nil || string(data) != "keep" {
		t.Fatalf("unrelated credential was modified: data=%q err=%v", data, err)
	}
}
