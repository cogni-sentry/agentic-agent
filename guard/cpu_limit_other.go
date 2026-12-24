//go:build !windows

package main

func limitGuardRuntimeCPU() error {
	return nil
}
