//go:build !linux

package main

func joinAssetScanCgroupFromEnvironment() error {
	return nil
}
