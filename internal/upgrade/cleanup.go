package upgrade

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// CleanupArtifacts removes completed or abandoned package, helper and rollback
// artifacts without deleting state for an upgrade that may still need manual
// recovery. The state file is the authority for which job must be preserved.
func CleanupArtifacts(statePath string) error {
	statePath = strings.TrimSpace(statePath)
	if statePath == "" {
		return nil
	}
	state, err := LoadState(statePath)
	if err != nil {
		return err
	}
	protectedJob := protectedUpgradeJob(state)
	stateDirectory := filepath.Dir(filepath.Clean(statePath))

	var failures []error
	cleanupDirectory := func(directory string, keep func(string) bool) {
		entries, readErr := os.ReadDir(directory)
		if errors.Is(readErr, os.ErrNotExist) {
			return
		}
		if readErr != nil {
			failures = append(failures, fmt.Errorf("read %s: %w", directory, readErr))
			return
		}
		for _, entry := range entries {
			name := entry.Name()
			if keep != nil && keep(name) {
				continue
			}
			path := filepath.Join(directory, name)
			if removeErr := os.RemoveAll(path); removeErr != nil {
				failures = append(failures, fmt.Errorf("remove %s: %w", path, removeErr))
			}
		}
	}

	cleanupDirectory(filepath.Join(stateDirectory, "upgrade-backups"), func(name string) bool {
		return protectedJob != "" && name == protectedJob
	})
	cleanupDirectory(filepath.Join(stateDirectory, "updates"), func(name string) bool {
		return protectedJob != "" && updateArtifactBelongsToJob(name, protectedJob)
	})
	for _, directory := range []string{
		filepath.Join(stateDirectory, "upgrade-backups"),
		filepath.Join(stateDirectory, "updates"),
	} {
		if removeErr := os.Remove(directory); removeErr != nil &&
			!errors.Is(removeErr, os.ErrNotExist) {
			if entries, readErr := os.ReadDir(directory); readErr == nil && len(entries) == 0 {
				failures = append(failures, fmt.Errorf("remove empty %s: %w", directory, removeErr))
			}
		}
	}
	return errors.Join(failures...)
}

func protectedUpgradeJob(state State) string {
	job := safeFilename(state.JobID)
	if strings.TrimSpace(state.JobID) == "" {
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(state.Status)) {
	case "", "succeeded", "rolled_back", "failed":
		return ""
	default:
		// Preserve active jobs and rollback failures for inspection/recovery.
		return job
	}
}

func updateArtifactBelongsToJob(name, job string) bool {
	return name == job+".zip" ||
		name == "upgrade-helper-"+job ||
		name == "upgrade-helper-"+job+".exe"
}
