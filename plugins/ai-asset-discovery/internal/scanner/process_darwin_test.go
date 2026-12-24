//go:build darwin

package scanner

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ai-asset-discovery/internal/model"
)

func TestDarwinEnrichmentPacesEveryLsofSubprocess(t *testing.T) {
	ps := NewProcessScanner()
	ps.SetLowImpact(true)
	var paces atomic.Int64
	ps.SetCPUPacer(func(context.Context) { paces.Add(1) })
	processes := []model.ProcessInfo{{PID: os.Getpid(), PPID: os.Getppid()}}
	ps.enrichCandidateProcesses(
		context.Background(),
		processes,
		map[int]struct{}{os.Getpid(): {}},
	)
	// One check before the subprocess and one after it accounts for the
	// reaped lsof CPU time before another candidate can start.
	if got := paces.Load(); got != 2 {
		t.Fatalf("enrichment pace calls = %d, want 2", got)
	}
}

// TestDarwinProcessColumnsPreservePaths exercises the same byte-aligned columns as BSD ps.
func TestDarwinProcessColumnsPreservePaths(t *testing.T) {
	path := "/Applications/测试 Desktop.app/Contents/MacOS/Test App"
	header := strings.Repeat("X", 120)
	rows := fmt.Sprintf("  PID  PPID USER   %s ARGS\n", header) +
		"  501     1 very-long-macos-account " + path + strings.Repeat(" ", len(header)-len(path)) + " " + path + " --flag\n"
	procs, err := parseDarwinProcessTable(rows, header)
	if err != nil || len(procs) != 1 {
		t.Fatalf("procs=%v error=%v", procs, err)
	}
	p := procs[0]
	if p.PID != 501 || p.PPID != 1 || p.User != "very-long-macos-account" || p.Name != "Test App" || p.Executable != path || p.CmdLine != path+" --flag" {
		t.Fatalf("unexpected process: %+v", p)
	}
	if _, err := parseDarwinProcessTable("incomplete output", header); err == nil {
		t.Fatal("invalid table accepted as a successful empty scan")
	}
}

// TestDarwinProcessTableIncludesSelf verifies that the native macOS format is readable
// before the rule scanner intentionally excludes its own PID.
func TestDarwinProcessTableIncludesSelf(t *testing.T) {
	_, table, err := NewProcessScanner().ScanWithTable(nil, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if got := table.Parents[os.Getpid()]; got != os.Getppid() {
		t.Fatalf("own parent = %d, want %d", got, os.Getppid())
	}
	if got := table.Paths[os.Getpid()]; filepath.Base(got) != filepath.Base(exe) {
		t.Fatalf("own executable = %q, want %q", got, exe)
	}
}
