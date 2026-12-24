//go:build !windows

package main

// readHookToken is unused on platforms that do not use the user-mode hook.
func readHookToken(string) string { return "" }
