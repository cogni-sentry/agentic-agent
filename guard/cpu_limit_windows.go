//go:build windows

package main

func limitGuardRuntimeCPU() error {
	// Guard's independent 0.2-core quota is installed by
	// startProductCPUGovernor, which assigns the process to a Job Object with
	// CPU rate control enabled. SetProcessInformation does not implement the
	// per-process CPU rate control attempted here.
	return nil
}

func limitAssetScanRuntimeCPU() error {
	return nil
}
