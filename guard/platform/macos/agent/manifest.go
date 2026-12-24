package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const InstallManifestFile = "install-manifest.json"

const (
	ScopeUser   = "user"
	ScopeSystem = "system"
)

type InstallManifest struct {
	SchemaVersion     int       `json:"schema_version"`
	Scope             string    `json:"scope"`
	Label             string    `json:"label"`
	InstalledAt       time.Time `json:"installed_at"`
	Executable        string    `json:"executable"`
	LaunchAgentPath   string    `json:"launch_agent_path"`
	StateFile         string    `json:"state_file"`
	StateDB           string    `json:"state_db,omitempty"`
	StandardOutPath   string    `json:"standard_out_path"`
	StandardErrPath   string    `json:"standard_err_path"`
	MITMCAPath        string    `json:"mitm_ca_path,omitempty"`
	MITMCAFingerprint string    `json:"mitm_ca_sha256,omitempty"`
}

func InstallManifestPath(stateFile string) string {
	return filepath.Join(filepath.Dir(stateFile), InstallManifestFile)
}

func WriteInstallManifest(stateFile string, manifest InstallManifest) error {
	if stateFile == "" {
		return errors.New("state file is required")
	}
	manifest.SchemaVersion = 1
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fmt.Errorf("encode install manifest: %w", err)
	}
	data = append(data, '\n')
	if err := os.MkdirAll(filepath.Dir(stateFile), 0o700); err != nil {
		return fmt.Errorf("create manifest directory: %w", err)
	}
	path := InstallManifestPath(stateFile)
	temporary, err := os.CreateTemp(filepath.Dir(path), ".agenticguard-manifest-*")
	if err != nil {
		return fmt.Errorf("create temporary manifest: %w", err)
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
		return fmt.Errorf("replace install manifest: %w", err)
	}
	return nil
}

func LoadInstallManifest(stateFile string) (InstallManifest, error) {
	data, err := os.ReadFile(InstallManifestPath(stateFile))
	if err != nil {
		return InstallManifest{}, err
	}
	var manifest InstallManifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return InstallManifest{}, fmt.Errorf("decode install manifest: %w", err)
	}
	if manifest.SchemaVersion != 1 {
		return InstallManifest{}, fmt.Errorf("unsupported install manifest schema %d", manifest.SchemaVersion)
	}
	return manifest, nil
}

func RemoveInstallManifest(stateFile string) error {
	err := os.Remove(InstallManifestPath(stateFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
