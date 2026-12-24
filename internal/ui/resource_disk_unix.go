//go:build linux || darwin

package ui

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

func readDiskUsage(path string) (uint64, uint64, error) {
	if strings.TrimSpace(path) == "" {
		var err error
		path, err = os.Getwd()
		if err != nil {
			return 0, 0, err
		}
	}
	path = filepath.Clean(path)
	var stat unix.Statfs_t
	if err := unix.Statfs(path, &stat); err != nil {
		if err := unix.Statfs(filepath.Dir(path), &stat); err != nil {
			return 0, 0, err
		}
	}
	total := uint64(stat.Blocks) * uint64(stat.Bsize)
	free := uint64(stat.Bfree) * uint64(stat.Bsize)
	if free > total {
		free = total
	}
	return total - free, total, nil
}
