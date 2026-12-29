//go:build !windows && !darwin

package main

func limitGuardRuntimeCPU() error {
	return nil
}

func limitAssetScanRuntimeCPU() error {
	return nil
}
