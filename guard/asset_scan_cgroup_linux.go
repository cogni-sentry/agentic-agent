//go:build linux

package main

import (
	"fmt"
	"os"
	"strings"
)

func joinAssetScanCgroupFromEnvironment() error {
	cgroupPath := strings.TrimSpace(os.Getenv("AGENTICGUARD_ASSET_SCAN_CGROUP"))
	if cgroupPath == "" {
		return nil
	}
	if err := writeProductProcessToCgroup(cgroupPath, os.Getpid()); err != nil {
		return fmt.Errorf("join isolated asset-scan cgroup %s: %w", cgroupPath, err)
	}
	return nil
}
