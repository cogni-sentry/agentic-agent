//go:build darwin

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFindDesktopAppUsesConfiguredBundle(t *testing.T) {
	app := filepath.Join(t.TempDir(), "AgenticGuard.app")
	if err := os.Mkdir(app, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGENTICGUARD_DESKTOP_APP", app)
	if got := findDesktopApp(); got != app {
		t.Fatalf("findDesktopApp() = %q, want %q", got, app)
	}
}
