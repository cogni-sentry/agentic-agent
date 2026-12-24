//go:build windows

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSelectRuntimeLocalProxy(t *testing.T) {
	endpoint, ok := selectRuntimeLocalProxy(
		[]string{"http://localhost:7897", "10.0.0.10:3128"},
		"127.0.0.1:18080",
	)
	if !ok || endpoint != "127.0.0.1:7897" {
		t.Fatalf("selected proxy = %q, %v", endpoint, ok)
	}
	if _, ok := selectRuntimeLocalProxy(
		[]string{"127.0.0.1:18080"},
		"127.0.0.1:18080",
	); ok {
		t.Fatal("Guard selected its own listener as the upstream proxy")
	}
}

func TestDiscoverRuntimeLocalProxyFallsBackToSavedOriginal(t *testing.T) {
	directory := t.TempDir()
	statePath := filepath.Join(directory, "system-proxy-state.json")
	payload := append([]byte{0xef, 0xbb, 0xbf}, []byte(
		`{"managed":true,"original_proxy_enable":1,"original_proxy_server":"127.0.0.1:7897"}`,
	)...)
	if err := os.WriteFile(statePath, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	endpoint, ok := discoverRuntimeLocalProxy(
		"127.0.0.1:18080",
		filepath.Join(directory, "guard-state.json"),
	)
	if !ok || endpoint != "127.0.0.1:7897" {
		t.Fatalf("runtime proxy fallback = %q, %v", endpoint, ok)
	}
}
