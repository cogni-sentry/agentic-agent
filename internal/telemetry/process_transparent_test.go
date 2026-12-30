package telemetry

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestCachedLsofResolverResolvesTransparentConnectionByCompleteTuple(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fixture is not available on Windows")
	}
	directory := t.TempDir()
	logPath := filepath.Join(directory, "lsof.log")
	executable := filepath.Join(directory, "lsof")
	script := `#!/bin/sh
printf '%s\n' "$*" >> "` + logPath + `"
case " $* " in
  *" -iTCP@"*)
    endpoint="$(printf '%s\n' "$*" | sed -n 's/.*-iTCP@\([^ ]*\).*/\1/p')"
    printf '%s\n' 'p999' 'ccodex' 'u501' "n${endpoint}->203.0.113.1:443"
    exit 0
    ;;
  *)
    exit 1
    ;;
esac
`
	if err := os.WriteFile(executable, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	resolver := NewCachedLsofResolver(time.Minute)
	resolver.Executable = executable
	resolver.RefreshInterval = time.Hour

	process, err := resolver.LookupTransparentConnection(
		context.Background(),
		"192.0.2.10:62041",
		"127.0.0.2:18082",
		"203.0.113.1:443",
	)
	if err != nil || process.PID != 999 || process.Name != "codex" {
		t.Fatalf("transparent lookup = %#v, %v", process, err)
	}
	if _, err := resolver.LookupTransparentConnection(
		context.Background(),
		"192.0.2.10:62041",
		"127.0.0.2:18082",
		"203.0.113.1:443",
	); err != nil {
		t.Fatalf("cached transparent lookup: %v", err)
	}
	output, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	calls := strings.Split(strings.TrimSpace(string(output)), "\n")
	if len(calls) != 2 {
		t.Fatalf("lsof calls = %d, want shared snapshot plus one exact lookup: %q", len(calls), output)
	}
	if !strings.Contains(calls[1], "-iTCP@192.0.2.10:62041") {
		t.Fatalf("exact lookup did not target the original local port: %q", calls[1])
	}
}

func TestCachedLsofResolverBoundsExactTransparentFallback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fixture is not available on Windows")
	}
	directory := t.TempDir()
	logPath := filepath.Join(directory, "lsof.log")
	executable := filepath.Join(directory, "lsof")
	script := `#!/bin/sh
printf '%s\n' "$*" >> "` + logPath + `"
exit 1
`
	if err := os.WriteFile(executable, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	resolver := NewCachedLsofResolver(time.Minute)
	resolver.Executable = executable
	resolver.RefreshInterval = time.Hour
	resolver.ExactLookupInterval = time.Minute

	if _, err := resolver.LookupTransparentConnection(
		context.Background(),
		"192.0.2.10:62041",
		"127.0.0.2:18082",
		"api.deepseek.com:443",
	); err != ErrProcessLookupPending {
		t.Fatalf("initial lookup error = %v, want deferred miss", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := resolver.LookupTransparentConnection(
		ctx,
		"192.0.2.10:62057",
		"127.0.0.2:18082",
		"api.deepseek.com:443",
	)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("rate-limited lookup error = %v, want context deadline", err)
	}
	output, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if calls := strings.Count(string(output), "\n"); calls != 2 {
		t.Fatalf("lsof calls = %d, want one shared snapshot plus one rate-limited exact lookup: %q", calls, output)
	}
}

func TestCachedLsofResolverQueuesTransparentMissesWithinRateLimit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fixture is not available on Windows")
	}
	directory := t.TempDir()
	logPath := filepath.Join(directory, "lsof.log")
	executable := filepath.Join(directory, "lsof")
	script := `#!/bin/sh
printf '%s\n' "$*" >> "` + logPath + `"
case " $* " in
  *" -iTCP@"*)
    endpoint="$(printf '%s\n' "$*" | sed -n 's/.*-iTCP@\([^ ]*\).*/\1/p')"
    printf '%s\n' 'p999' 'ccodex' 'u501' "n${endpoint}->203.0.113.1:443"
    exit 0
    ;;
  *)
    exit 1
    ;;
esac
`
	if err := os.WriteFile(executable, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	resolver := NewCachedLsofResolver(time.Minute)
	resolver.Executable = executable
	resolver.RefreshInterval = time.Hour
	resolver.ExactLookupInterval = 40 * time.Millisecond

	if process, err := resolver.LookupTransparentConnection(
		context.Background(),
		"192.0.2.10:62041",
		"127.0.0.2:18082",
		"203.0.113.1:443",
	); err != nil || process.PID != 999 {
		t.Fatalf("first lookup = %#v, %v", process, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if process, err := resolver.LookupTransparentConnection(
		ctx,
		"192.0.2.10:62057",
		"127.0.0.2:18082",
		"203.0.113.1:443",
	); err != nil || process.PID != 999 {
		t.Fatalf("queued lookup = %#v, %v", process, err)
	}
	output, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if calls := strings.Count(string(output), "\n"); calls != 3 {
		t.Fatalf("lsof calls = %d, want one snapshot and two rate-limited exact lookups: %q", calls, output)
	}
}

func TestCachedLsofResolverKeepsSharedLocalPortsScopedByRemote(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fixture is not available on Windows")
	}
	directory := t.TempDir()
	executable := filepath.Join(directory, "lsof")
	script := `#!/bin/sh
printf '%s\n' \
  'p101' 'ccurl' 'u501' 'n192.0.2.10:62041->203.0.113.1:443' \
  'p202' 'cOther' 'u501' 'n192.0.2.10:62041->198.51.100.8:443'
`
	if err := os.WriteFile(executable, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	resolver := NewCachedLsofResolver(time.Minute)
	resolver.Executable = executable
	resolver.RefreshInterval = time.Hour
	resolver.ExactLookupInterval = time.Millisecond

	first, err := resolver.LookupTransparentConnection(
		context.Background(),
		"192.0.2.10:62041",
		"127.0.0.2:18082",
		"203.0.113.1:443",
	)
	if err != nil || first.PID != 101 {
		t.Fatalf("first target lookup = %#v, %v", first, err)
	}
	second, err := resolver.LookupTransparentConnection(
		context.Background(),
		"192.0.2.10:62041",
		"127.0.0.2:18082",
		"198.51.100.8:443",
	)
	if err != nil || second.PID != 202 {
		t.Fatalf("second target lookup = %#v, %v", second, err)
	}
	if process, err := resolver.LookupTransparentConnection(
		context.Background(),
		"192.0.2.10:62041",
		"127.0.0.2:18082",
		"203.0.113.99:443",
	); !errors.Is(err, ErrProcessLookupPending) {
		t.Fatalf("ambiguous unmatched target lookup = %#v, %v; want deferred miss", process, err)
	}
}

func TestCachedLsofResolverAcceptsUniqueOwnerWhenRedirectHidesRemote(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fixture is not available on Windows")
	}
	directory := t.TempDir()
	executable := filepath.Join(directory, "lsof")
	script := `#!/bin/sh
printf '%s\n' \
  'p303' 'ccurl' 'u501' 'n192.0.2.10:62041->127.0.0.2:18082'
`
	if err := os.WriteFile(executable, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	resolver := NewCachedLsofResolver(time.Minute)
	resolver.Executable = executable
	resolver.RefreshInterval = time.Hour

	process, err := resolver.LookupTransparentConnection(
		context.Background(),
		"192.0.2.10:62041",
		"127.0.0.2:18082",
		"203.0.113.1:443",
	)
	if err != nil || process.PID != 303 || process.Name != "curl" {
		t.Fatalf("unique-owner lookup = %#v, %v", process, err)
	}
}
