//go:build darwin

package scanner

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestReadMacApplicationMetadata(t *testing.T) {
	root := t.TempDir()
	appPath := filepath.Join(root, "Future Agent.app")
	plistPath := filepath.Join(appPath, "Contents", "Info.plist")
	executablePath := filepath.Join(appPath, "Contents", "MacOS", "FutureAgent")
	if err := os.MkdirAll(filepath.Dir(plistPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(executablePath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(executablePath, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(plistPath, []byte(`<?xml version="1.0"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.example.future</string>
<key>CFBundleDisplayName</key><string>Future Agent</string>
<key>CFBundleShortVersionString</key><string>3.2.1</string>
<key>CFBundleExecutable</key><string>FutureAgent</string>
<key>NSHumanReadableDescription</key><string>AI assistant</string>
</dict></plist>`), 0o600); err != nil {
		t.Fatal(err)
	}
	app, ok, err := readMacApplication(context.Background(), appPath, "machine")
	if err != nil || !ok {
		t.Fatalf("readMacApplication ok=%v err=%v", ok, err)
	}
	if app.ID != "com.example.future" || app.Version != "3.2.1" ||
		app.Executable != executablePath || app.InstallPath != appPath {
		t.Fatalf("mac application = %#v", app)
	}
}
