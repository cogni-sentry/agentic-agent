package scanner

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestPackageScannerHomeOnlySkipsCommandManagers(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell package-manager fixture")
	}
	bin := t.TempDir()
	marker := filepath.Join(t.TempDir(), "package-manager-ran")
	command := filepath.Join(bin, "fake-package-manager")
	script := fmt.Sprintf("#!/bin/sh\ntouch %q\necho 'fixture 1.0.0'\n", marker)
	if err := os.WriteFile(command, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	manager := PackageManager{
		Name: "fixture", Command: "fake-package-manager",
		OutputFormat: "text", Timeout: 1,
	}
	scanner := NewPackageScanner()
	scanner.SetManagers(map[string]PackageManager{"fixture": manager})
	scanner.SetExecutionPolicy(ExecutionPolicy{
		SearchPaths: []string{bin}, HomeOnly: true,
	})
	scanner.SetHomeDir(t.TempDir())
	scanner.SetHomeOnly(true)
	scanner.listPackages(context.Background(), "fixture", manager)
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("home-only scan executed system package manager: %v", err)
	}
}
