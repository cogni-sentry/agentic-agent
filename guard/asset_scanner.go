package main

import (
	"context"

	"agentic-agent/internal/assets"
	"agentic-agent/internal/assets/assetdiscovery"
	"agentic-agent/internal/telemetry"
)

type assetScannerOptions struct {
	Homes      directoryListFlag
	Exports    assetExportFlags
	APISources stringListFlag
	CPUBudget  float64
}

func newInProcessAssetScanner(options assetScannerOptions) assets.Scanner {
	budget := assets.NewCPUBudget(options.CPUBudget)
	discovery := assetdiscovery.New().WithLowImpact(true)
	if options.CPUBudget > 0 {
		discovery = discovery.WithCPUBudgetPercent(options.CPUBudget)
	}
	discovery = discovery.WithCPUPacer(budget.Pace)
	if values := options.Homes.values(); len(values) > 0 {
		discovery = discovery.WithHomeDirectories(values)
	}
	if roots := options.Exports.roots(); len(roots) > 0 {
		discovery = discovery.WithPlatformExports(roots)
	}
	if paths := options.APISources.values(); len(paths) > 0 {
		discovery = discovery.WithAssetAPISources(paths)
	}
	return &inProcessPacedAssetScanner{
		discovery: discovery,
		budget:    budget,
	}
}

type inProcessPacedAssetScanner struct {
	discovery *assetdiscovery.Plugin
	budget    *assets.CPUBudget
}

func (scanner *inProcessPacedAssetScanner) Scan(
	ctx context.Context,
	mode assets.ScanMode,
) ([]telemetry.AssetSummary, error) {
	scanner.budget.Reset()
	discovered, err := scanner.discovery.Scan(ctx, mode)
	if err != nil {
		return nil, err
	}
	scanner.budget.Pace(ctx)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return discovered, nil
}

func (scanner *inProcessPacedAssetScanner) RefreshLocalConversations(
	ctx context.Context,
) ([]assets.LocalConversationSnapshot, error) {
	return scanner.discovery.RefreshLocalConversations(ctx)
}

func (scanner *inProcessPacedAssetScanner) LocalConversationSnapshots() []assets.LocalConversationSnapshot {
	return scanner.discovery.LocalConversationSnapshots()
}

func (scanner *inProcessPacedAssetScanner) LastReport() assets.Report {
	return scanner.discovery.LastReport()
}
