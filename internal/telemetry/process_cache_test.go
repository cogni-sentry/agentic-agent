package telemetry

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestCachedLsofResolverBoundsMissLookups(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fixture is not available on Windows")
	}
	directory := t.TempDir()
	logPath := filepath.Join(directory, "lsof.log")
	executable := filepath.Join(directory, "lsof")
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >>\"" + logPath + "\"\nexit 0\n"
	if err := os.WriteFile(executable, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	resolver := NewCachedLsofResolver(time.Second)
	resolver.Executable = executable

	for index := 0; index < 100; index++ {
		_, err := resolver.Lookup(
			context.Background(),
			"127.0.0.1:"+strconv.Itoa(1000+index),
		)
		if !errors.Is(err, ErrProcessLookupPending) {
			t.Fatalf("lookup %d error = %v, want deferred snapshot miss", index, err)
		}
	}
	output, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	calls := strings.Count(string(output), "\n")
	if calls != 1 {
		t.Fatalf("lsof calls = %d, want one bounded snapshot for 100 misses: %q", calls, output)
	}
	if strings.Contains(string(output), "-iTCP@") {
		t.Fatalf("resolver launched per-endpoint lsof: %q", output)
	}
}

func TestCachedLsofResolverUsesExactConnectionWhenLocalPortIsShared(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fixture is not available on Windows")
	}
	directory := t.TempDir()
	executable := filepath.Join(directory, "lsof")
	script := `#!/bin/sh
printf '%s\n' \
  'p101' 'ccurl' 'u501' 'n127.0.0.1:51000->93.184.216.34:443' \
  'p202' 'cOther' 'u501' 'n127.0.0.1:51000->1.1.1.1:443'
`
	if err := os.WriteFile(executable, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	resolver := NewCachedLsofResolver(time.Minute)
	resolver.Executable = executable

	if process, err := resolver.LookupConnection(
		context.Background(),
		"127.0.0.1:51000",
		"93.184.216.34:443",
	); err != nil || process.PID != 101 {
		t.Fatalf("first connection = %#v, %v", process, err)
	}
	if process, err := resolver.LookupConnection(
		context.Background(),
		"127.0.0.1:51000",
		"1.1.1.1:443",
	); err != nil || process.PID != 202 {
		t.Fatalf("second connection = %#v, %v", process, err)
	}
	if process, err := resolver.Lookup(context.Background(), "127.0.0.1:51000"); !errors.Is(err, ErrProcessLookupPending) {
		t.Fatalf("ambiguous endpoint lookup = %#v, %v; want deferred miss", process, err)
	}
}

func TestCachedLsofResolverDoesNotRefreshForFrequentMisses(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fixture is not available on Windows")
	}
	directory := t.TempDir()
	logPath := filepath.Join(directory, "lsof.log")
	executable := filepath.Join(directory, "lsof")
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >>\"" + logPath + "\"\nexit 0\n"
	if err := os.WriteFile(executable, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	resolver := NewCachedLsofResolver(time.Minute)
	resolver.Executable = executable
	resolver.RefreshInterval = time.Minute
	resolver.FailureBackoff = time.Minute

	if _, err := resolver.Lookup(context.Background(), "127.0.0.1:51001"); !errors.Is(err, ErrProcessLookupPending) {
		t.Fatalf("initial lookup error = %v, want deferred miss", err)
	}
	// The previous resolver retried on a 250ms miss timer. Keep that interval
	// in the regression test so bursty traffic cannot bring the storm back.
	time.Sleep(350 * time.Millisecond)
	if _, err := resolver.Lookup(context.Background(), "127.0.0.1:51002"); !errors.Is(err, ErrProcessLookupPending) {
		t.Fatalf("delayed miss error = %v, want deferred miss", err)
	}
	output, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if calls := strings.Count(string(output), "\n"); calls != 1 {
		t.Fatalf("lsof calls = %d, want 1 within the refresh interval: %q", calls, output)
	}
}

func TestCachedLsofResolverBacksOffAfterSnapshotFailure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fixture is not available on Windows")
	}
	directory := t.TempDir()
	logPath := filepath.Join(directory, "lsof-failure.log")
	executable := filepath.Join(directory, "lsof")
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >>\"" + logPath + "\"\nexit 2\n"
	if err := os.WriteFile(executable, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	resolver := NewCachedLsofResolver(time.Minute)
	resolver.Executable = executable
	resolver.RefreshInterval = time.Minute
	resolver.FailureBackoff = time.Hour

	if _, err := resolver.Lookup(context.Background(), "127.0.0.1:52001"); err == nil {
		t.Fatal("failing lsof snapshot unexpectedly succeeded")
	}
	for index := 0; index < 50; index++ {
		if _, err := resolver.Lookup(
			context.Background(),
			"127.0.0.1:"+strconv.Itoa(52002+index),
		); !errors.Is(err, ErrProcessLookupPending) {
			t.Fatalf("backed-off lookup %d error = %v, want deferred miss", index, err)
		}
	}
	output, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if calls := strings.Count(string(output), "\n"); calls != 1 {
		t.Fatalf("failed lsof invocations = %d, want 1: %q", calls, output)
	}
}
