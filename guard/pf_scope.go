package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const pfAnchorPrefix = "com.apple/agenticguard-"

func scopedPFAnchor(terminalID string) string {
	terminalID = strings.TrimSpace(terminalID)
	if terminalID == "" {
		terminalID = "unknown-terminal"
	}
	sum := sha256.Sum256([]byte(terminalID))
	return pfAnchorPrefix + hex.EncodeToString(sum[:8])
}

func validScopedPFAnchor(anchor string) bool {
	if !strings.HasPrefix(anchor, pfAnchorPrefix) {
		return false
	}
	suffix := strings.TrimPrefix(anchor, pfAnchorPrefix)
	if len(suffix) != 16 {
		return false
	}
	_, err := hex.DecodeString(suffix)
	return err == nil
}

func writePFAnchorFile(path, anchor string) error {
	if strings.TrimSpace(path) == "" || !validScopedPFAnchor(anchor) {
		return fmt.Errorf("invalid PF anchor lease %q", anchor)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create PF anchor runtime directory: %w", err)
	}
	tempPath := path + ".tmp"
	if err := os.WriteFile(tempPath, []byte(anchor+"\n"), 0o600); err != nil {
		return fmt.Errorf("write PF anchor lease: %w", err)
	}
	if err := os.Rename(tempPath, path); err != nil {
		_ = os.Remove(tempPath)
		return fmt.Errorf("publish PF anchor lease: %w", err)
	}
	return nil
}

func removePFAnchorFile(path, anchor string) {
	if !validScopedPFAnchor(anchor) {
		return
	}
	data, err := os.ReadFile(path)
	if err != nil || strings.TrimSpace(string(data)) != anchor {
		return
	}
	_ = os.Remove(path)
}
