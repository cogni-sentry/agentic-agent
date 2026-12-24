//go:build windows

package main

import (
	"log"
	"os"

	"agentic-agent/internal/assets"
)

func newAssetInventoryScanner(options assetScannerOptions) assets.Scanner {
	executable, err := os.Executable()
	if err != nil {
		log.Printf("resource governance: resolve asset scanner executable: %v; using in-process scanner", err)
		return newInProcessAssetScanner(options)
	}
	return newSubprocessAssetScanner(executable, options, "")
}
