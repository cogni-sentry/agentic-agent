//go:build !windows && !darwin

package main

func discoverRuntimeLocalProxy(string, string) (string, bool) {
	return "", false
}
