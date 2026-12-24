//go:build linux

package main

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"agentic-agent/internal/assets"
)

func TestSubprocessAssetScannerPassesOptionsAndRestoresProcessReport(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	exportRoot := filepath.Join(root, "identity")
	apiSource := filepath.Join(root, "sources.json")
	argsFile := filepath.Join(root, "args.txt")
	for _, directory := range []string{home, exportRoot} {
		if err := os.MkdirAll(directory, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(apiSource, []byte(`{"sources":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(root, "asset-scan")
	body := `#!/bin/sh
printf '%s\n' "$@" > "$AGENTICGUARD_TEST_SCANNER_ARGS"
printf '%s\n' '{"assets":[{"id":"fixture","name":"Fixture"}],"process_paths":{"42":"/usr/bin/fixture"},"process_parents":{"42":1},"process_scanned_at":"2026-12-15T00:00:00Z","scanned_at":"2026-12-15T00:00:01Z","duration_ms":1,"cpu_percent":0.1,"cpu_measured":true}'
`
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGENTICGUARD_TEST_SCANNER_ARGS", argsFile)

	scanner := &subprocessAssetScanner{
		executable: script,
		cgroupPath: "/sys/fs/cgroup/test/asset-scan",
		options: assetScannerOptions{
			Homes:      directoryListFlag{home},
			Exports:    assetExportFlags{"identity": exportRoot},
			APISources: stringListFlag{apiSource},
		},
	}
	discovered, err := scanner.Scan(context.Background(), assets.ScanProcesses)
	if err != nil {
		t.Fatal(err)
	}
	if len(discovered) != 1 || discovered[0].ID != "fixture" {
		t.Fatalf("isolated scan assets = %#v", discovered)
	}
	report := scanner.LastReport()
	if report.ProcessPaths[42] != "/usr/bin/fixture" || report.ProcessParents[42] != 1 {
		t.Fatalf("isolated scan process report = %#v", report)
	}
	metrics := scanner.LastScanMetrics()
	if !metrics.Measured || metrics.CPUPercent != 0.1 || metrics.Duration.Milliseconds() != 1 {
		t.Fatalf("isolated scan metrics = %#v", metrics)
	}
	args, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	joined := string(args)
	for _, expected := range []string{
		"asset-scan\n",
		"--mode\nprocesses\n",
		"--parent-pid\n" + strconv.Itoa(os.Getpid()) + "\n",
		"--asset-home\n" + home + "\n",
		"--asset-export\nidentity=" + exportRoot + "\n",
		"--asset-api-source\n" + apiSource + "\n",
	} {
		if !strings.Contains(joined, expected) {
			t.Fatalf("isolated scanner arguments do not contain %q:\n%s", expected, joined)
		}
	}
}

func TestJoinAssetScanCgroupMovesCurrentProcess(t *testing.T) {
	directory := t.TempDir()
	cgroup := filepath.Join(directory, "asset-scan")
	if err := os.MkdirAll(cgroup, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cgroup, "cgroup.procs"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGENTICGUARD_ASSET_SCAN_CGROUP", cgroup)
	if err := joinAssetScanCgroupFromEnvironment(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(cgroup, "cgroup.procs"))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.TrimSpace(string(data)), strconv.Itoa(os.Getpid()); got != want {
		t.Fatalf("joined asset scan cgroup pid = %q, want %q", got, want)
	}
}
