//go:build linux

package telemetry

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestProcessExecutableUsesProcfsOnLinux(t *testing.T) {
	executable := processExecutable(context.Background(), os.Getpid())
	if !filepath.IsAbs(executable) {
		t.Fatalf("process executable = %q, want absolute path", executable)
	}
}

func TestNewCachedLsofResolverFindsLinuxExecutable(t *testing.T) {
	executable, err := exec.LookPath("lsof")
	if err != nil {
		t.Skip("lsof is unavailable")
	}
	if !filepath.IsAbs(executable) {
		t.Fatalf("lsof lookup = %q, want absolute path", executable)
	}
	resolver := NewCachedLsofResolver(0)
	if !filepath.IsAbs(resolver.Executable) {
		t.Fatalf("lsof executable = %q, want absolute path", resolver.Executable)
	}
}
