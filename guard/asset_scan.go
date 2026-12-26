package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"agentic-agent/internal/assets"
	"agentic-agent/internal/assets/assetdiscovery"
)

// runUserAssetScan performs one filesystem inventory in the current user
// session. The desktop process invokes it directly so macOS evaluates the
// Full Disk Access grant against the signed-in AgenticGuard application.
func runUserAssetScan(arguments []string) error {
	flags := flag.NewFlagSet("guard asset-scan", flag.ContinueOnError)
	timeout := flags.Duration("timeout", assets.DefaultAssetScanTimeout, "maximum duration of the user-session asset scan")
	modeValue := flags.String("mode", string(assets.ScanFull), "inventory scan mode: full or processes")
	cpuBudget := flags.Float64("cpu-budget", 0, "optional CPU pacing budget percentage (maximum 10)")
	parentPID := flags.Int("parent-pid", 0, "exit when the owning Desktop process is no longer the parent")
	var homes directoryListFlag
	flags.Var(&homes, "asset-home", "user home directory to inventory; repeatable")
	var exports assetExportFlags
	flags.Var(&exports, "asset-export", "authorized platform export as surface=directory; repeatable")
	var apiSources stringListFlag
	flags.Var(&apiSources, "asset-api-source", "authorized platform inventory API source JSON; repeatable")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	if *timeout <= 0 {
		return fmt.Errorf("asset scan timeout must be positive")
	}
	if *parentPID < 0 {
		return fmt.Errorf("parent pid must not be negative")
	}
	if err := validateAssetScanCPUBudget(*cpuBudget); err != nil {
		return err
	}
	mode := assets.ScanMode(*modeValue)
	if mode != assets.ScanFull && mode != assets.ScanProcesses {
		return fmt.Errorf("unsupported asset scan mode %q", *modeValue)
	}
	if err := joinAssetScanCgroupFromEnvironment(); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	if *parentPID > 0 {
		go watchAssetScanParent(ctx, cancel, *parentPID, 500*time.Millisecond, os.Getppid)
	}
	started := time.Now()
	cpuBefore, cpuErr := assets.ProcessCPUSeconds()
	budget := assets.NewCPUBudget(*cpuBudget)
	homeDirectories := homes.values()
	// A user-session inventory is a one-shot request from Desktop and should
	// remain responsive. Reset the pacer after each enforced cooldown so slow
	// filesystem phases make progress without holding the helper for hours.
	// Guard's background process-only helper keeps the cumulative budget.
	dedicatedCPUBudget := len(homeDirectories) == 0
	discovery := assetdiscovery.New().
		WithLowImpact(true).
		WithDedicatedCPUBudget(dedicatedCPUBudget).
		WithCPUBudgetPercent(*cpuBudget).
		WithCPUPacingDisabled(*cpuBudget <= 0).
		WithCPUPacer(budget.Pace)
	if len(homeDirectories) > 0 {
		discovery = discovery.WithHomeDirectories(homeDirectories)
	}
	if roots := exports.roots(); len(roots) > 0 {
		discovery = discovery.WithPlatformExports(roots)
	}
	if paths := apiSources.values(); len(paths) > 0 {
		discovery = discovery.WithAssetAPISources(paths)
	}
	discovered, err := discovery.Scan(ctx, mode)
	if err != nil {
		return err
	}
	budget.Pace(ctx)
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("settle asset scan CPU budget: %w", err)
	}
	cpuAfter, afterErr := assets.ProcessCPUSeconds()
	duration := time.Since(started)
	cpuPercent := 0.0
	cpuMeasured := cpuErr == nil && afterErr == nil && duration > 0 && cpuAfter >= cpuBefore
	if cpuMeasured {
		cpuPercent = (cpuAfter - cpuBefore) / duration.Seconds() * 100
	}
	report := discovery.LastReport()
	cpuBudgetPercent := *cpuBudget
	submission := assets.InventorySubmission{
		Mode:               mode,
		Assets:             discovered,
		LocalConversations: discovery.LocalConversationSnapshots(),
		Report:             report,
		ProcessPaths:       report.ProcessPaths,
		ProcessParents:     report.ProcessParents,
		ProcessScannedAt:   report.ProcessScannedAt,
		ScannedAt:          time.Now().UTC(),
		DurationMS:         duration.Milliseconds(),
		CPUPercent:         cpuPercent,
		CPUMeasured:        cpuMeasured,
		CPUBudgetPercent:   &cpuBudgetPercent,
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetEscapeHTML(false)
	return encoder.Encode(submission)
}

func validateAssetScanCPUBudget(percent float64) error {
	if percent < 0 || percent > assets.MaximumCPUBudgetPercent {
		return fmt.Errorf(
			"asset scan CPU budget must be between 0 and %.0f percent",
			assets.MaximumCPUBudgetPercent,
		)
	}
	return nil
}

func watchAssetScanParent(
	ctx context.Context,
	cancel context.CancelFunc,
	parentPID int,
	interval time.Duration,
	currentParentPID func() int,
) {
	if parentPID <= 0 || interval <= 0 || currentParentPID == nil {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if currentParentPID() != parentPID {
				cancel()
				return
			}
		}
	}
}
