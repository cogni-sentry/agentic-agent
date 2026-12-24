package ui

import (
	"io/fs"
	"path/filepath"
	"strings"

	"agentic-agent/internal/telemetry"
)

// readProductDiskUsage measures AgenticGuard-owned state beside guard.db
// (database, WAL/SHM, analytics, skill/asset state) against the hard 1-GiB
// terminal quota. It deliberately never reports the host volume's usage.
func readProductDiskUsage(storagePath string) (uint64, uint64, error) {
	storagePath = strings.TrimSpace(storagePath)
	if storagePath == "" {
		return 0, uint64(telemetry.MaxTerminalDiskBytes), nil
	}
	root := filepath.Dir(filepath.Clean(storagePath))
	var used uint64
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			// A just-removed WAL or rotated file should not hide other usage.
			return nil
		}
		if entry.Type()&fs.ModeSymlink != 0 || entry.IsDir() {
			return nil
		}
		info, infoErr := entry.Info()
		if infoErr != nil {
			return nil
		}
		if info.Mode().IsRegular() {
			used += uint64(max(0, info.Size()))
		}
		return nil
	})
	return used, uint64(telemetry.MaxTerminalDiskBytes), err
}
