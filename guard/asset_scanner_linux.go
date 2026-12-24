//go:build linux

package main

import (
	"log"
	"os"

	"agentic-agent/internal/assets"
)

func newAssetInventoryScanner(options assetScannerOptions) assets.Scanner {
	cgroupPath, err := prepareLinuxAssetScanCgroup()
	if err != nil {
		log.Printf("resource governance: isolated asset scanner is unavailable; using in-process scanner: %v", err)
		return newInProcessAssetScanner(options)
	}
	executable, err := os.Executable()
	if err != nil {
		log.Printf("resource governance: resolve asset scanner executable: %v; using in-process scanner", err)
		return newInProcessAssetScanner(options)
	}
	return newSubprocessAssetScanner(executable, options, cgroupPath)
}
