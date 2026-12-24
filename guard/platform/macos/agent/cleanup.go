package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// RemoveInstallArtifacts removes only files owned by the guard installation.
// Credentials and the PEM copy of the CA are deliberately retained here.
func RemoveInstallArtifacts(manifest InstallManifest) ([]string, error) {
	if manifest.StateFile == "" {
		return nil, errors.New("manifest state file is required")
	}
	stateDirectory := filepath.Dir(manifest.StateFile)
	paths := []string{
		manifest.LaunchAgentPath,
		manifest.StateFile,
		manifest.StandardOutPath,
		manifest.StandardErrPath,
		InstallManifestPath(manifest.StateFile),
		filepath.Join(stateDirectory, "guard.sock"),
	}
	if manifest.StateDB != "" {
		paths = append(
			paths,
			manifest.StateDB,
			manifest.StateDB+"-wal",
			manifest.StateDB+"-shm",
			manifest.StateDB+".backup",
			manifest.StateDB+".backup.tmp",
		)
	}
	if manifest.LaunchAgentPath != "" {
		// Old releases may have installed this cleanup-only sibling. Current
		// releases have no PF data path and never create the plist.
		paths = append(
			paths,
			filepath.Join(filepath.Dir(manifest.LaunchAgentPath), "com.agenticguard.transparent.plist"),
		)
	}
	caCopyPath := filepath.Join(stateDirectory, "agenticguard-mitm-ca.crt")
	if manifest.MITMCAPath != "" && filepath.Clean(manifest.MITMCAPath) == caCopyPath {
		paths = append(paths, caCopyPath)
	}
	if manifest.StandardOutPath == "" {
		paths[2] = filepath.Join(stateDirectory, "guard.stdout.log")
	}
	if manifest.StandardErrPath == "" {
		paths[3] = filepath.Join(stateDirectory, "guard.stderr.log")
	}

	var removed []string
	var removalErrors []error
	seen := make(map[string]struct{})
	for _, path := range paths {
		if path == "" {
			continue
		}
		cleaned := filepath.Clean(path)
		if _, ok := seen[cleaned]; ok {
			continue
		}
		seen[cleaned] = struct{}{}
		err := os.Remove(cleaned)
		if err == nil {
			removed = append(removed, cleaned)
			continue
		}
		if !errors.Is(err, os.ErrNotExist) {
			removalErrors = append(removalErrors, fmt.Errorf("remove %s: %w", cleaned, err))
		}
	}
	if err := os.Remove(stateDirectory); err != nil &&
		!errors.Is(err, os.ErrNotExist) &&
		!errors.Is(err, syscall.ENOTEMPTY) {
		removalErrors = append(removalErrors, fmt.Errorf("remove state directory: %w", err))
	}
	return removed, errors.Join(removalErrors...)
}
