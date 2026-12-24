//go:build !linux && !darwin && !windows

package main

import "agentic-agent/internal/assets"

func newAssetInventoryScanner(options assetScannerOptions) assets.Scanner {
	return newInProcessAssetScanner(options)
}
