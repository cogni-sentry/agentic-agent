//go:build linux || darwin || windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"agentic-agent/internal/assets"
	"agentic-agent/internal/assets/assetdiscovery"
	"agentic-agent/internal/telemetry"
)

type subprocessAssetScanner struct {
	executable    string
	cgroupPath    string
	options       assetScannerOptions
	mu            sync.Mutex
	report        assets.Report
	metrics       assets.ScanMetrics
	conversations []assets.LocalConversationSnapshot
	localRefresh  *assetdiscovery.Plugin
}

func newSubprocessAssetScanner(
	executable string,
	options assetScannerOptions,
	cgroupPath string,
) assets.Scanner {
	// Detached inventory helpers discover platform user profiles when no
	// explicit --asset-home was supplied. The lightweight parent refresher
	// must use the same default; otherwise a normal Windows service install
	// creates no refresher and certificate-pinned app history waits for the
	// next long inventory scan.
	localRefresh := assetdiscovery.New().WithLowImpact(true)
	if homes := options.Homes.values(); len(homes) > 0 {
		localRefresh = localRefresh.WithHomeDirectories(homes)
	}
	return &subprocessAssetScanner{
		executable:   executable,
		cgroupPath:   cgroupPath,
		options:      options,
		localRefresh: localRefresh,
	}
}

func (scanner *subprocessAssetScanner) Scan(ctx context.Context, mode assets.ScanMode) ([]telemetry.AssetSummary, error) {
	scanner.mu.Lock()
	scanner.metrics = assets.ScanMetrics{}
	scanner.mu.Unlock()

	args := []string{
		"asset-scan",
		"--mode", string(mode),
		"--parent-pid", strconv.Itoa(os.Getpid()),
	}
	if scanner.options.CPUBudget > 0 {
		args = append(args, "--cpu-budget", strconv.FormatFloat(scanner.options.CPUBudget, 'f', -1, 64))
	}
	for _, home := range scanner.options.Homes.values() {
		args = append(args, "--asset-home", home)
	}
	args = append(args, scanner.options.Exports.pairs()...)
	args = append(args, scanner.options.APISources.pairs("--asset-api-source")...)

	command := exec.CommandContext(ctx, scanner.executable, args...)
	if scanner.cgroupPath != "" {
		command.Env = append(os.Environ(), "AGENTICGUARD_ASSET_SCAN_CGROUP="+scanner.cgroupPath)
	}
	var stderr bytes.Buffer
	command.Stderr = &stderr
	output, err := command.Output()
	if err != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail != "" {
			return nil, fmt.Errorf("isolated asset scan mode=%s: %w: %s", mode, err, detail)
		}
		return nil, fmt.Errorf("isolated asset scan mode=%s: %w", mode, err)
	}
	var submission assets.InventorySubmission
	if err := json.Unmarshal(output, &submission); err != nil {
		return nil, fmt.Errorf("decode isolated asset scan mode=%s: %w", mode, err)
	}
	report := submission.Report
	report.ProcessPaths = submission.ProcessPaths
	report.ProcessParents = submission.ProcessParents
	report.ProcessScannedAt = submission.ProcessScannedAt
	metrics := assets.ScanMetrics{
		Measured:   submission.CPUMeasured,
		CPUPercent: submission.CPUPercent,
		Duration:   time.Duration(submission.DurationMS) * time.Millisecond,
	}
	scanner.mu.Lock()
	scanner.report = report
	scanner.metrics = metrics
	scanner.conversations = append(
		scanner.conversations[:0], submission.LocalConversations...,
	)
	scanner.mu.Unlock()
	return submission.Assets, nil
}

func (scanner *subprocessAssetScanner) LocalConversationSnapshots() []assets.LocalConversationSnapshot {
	scanner.mu.Lock()
	defer scanner.mu.Unlock()
	return append([]assets.LocalConversationSnapshot(nil), scanner.conversations...)
}

func (scanner *subprocessAssetScanner) RefreshLocalConversations(
	ctx context.Context,
) ([]assets.LocalConversationSnapshot, error) {
	if scanner.localRefresh == nil {
		return nil, nil
	}
	return scanner.localRefresh.RefreshLocalConversations(ctx)
}

func (scanner *subprocessAssetScanner) LastReport() assets.Report {
	scanner.mu.Lock()
	defer scanner.mu.Unlock()
	return scanner.report
}

func (scanner *subprocessAssetScanner) LastScanMetrics() assets.ScanMetrics {
	scanner.mu.Lock()
	defer scanner.mu.Unlock()
	return scanner.metrics
}
