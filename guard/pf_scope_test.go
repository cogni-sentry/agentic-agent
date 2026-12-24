package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScopedPFAnchorIsStableAndTerminalSpecific(t *testing.T) {
	first := scopedPFAnchor("terminal-a")
	if first != scopedPFAnchor("terminal-a") {
		t.Fatal("same terminal produced different PF anchors")
	}
	if first == scopedPFAnchor("terminal-b") {
		t.Fatal("different terminals shared one PF anchor")
	}
	if !validScopedPFAnchor(first) || strings.HasPrefix(first, "com.apple/agenticguard/") {
		t.Fatalf("invalid scoped anchor %q", first)
	}
	if validScopedPFAnchor("com.apple/agenticguard") {
		t.Fatal("legacy shared anchor was accepted as terminal scoped")
	}
}

func TestPFAnchorLeaseOnlyRemovesMatchingTerminal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime", "pf-anchor")
	first := scopedPFAnchor("terminal-a")
	second := scopedPFAnchor("terminal-b")
	if err := writePFAnchorFile(path, first); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || strings.TrimSpace(string(data)) != first {
		t.Fatalf("anchor lease = %q, %v", data, err)
	}
	removePFAnchorFile(path, second)
	if _, err := os.Stat(path); err != nil {
		t.Fatal("non-owner removed the terminal anchor lease")
	}
	removePFAnchorFile(path, first)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("owner did not remove anchor lease: %v", err)
	}
}
