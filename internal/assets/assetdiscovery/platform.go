package assetdiscovery

import (
	"context"
	"sort"

	assetplugin "github.com/ai-asset-discovery/plugin"

	"agentic-agent/internal/assets"
	"agentic-agent/internal/telemetry"
)

var supportedPlatformSurfaces = map[string]bool{
	"identity": true, "gateway": true, "lowcode": true,
	"saas": true, "cloud": true, "network": true,
}

// scanPlatformExports reads only explicitly configured, local export roots.
// It never fetches credentials, contacts a platform, or follows a path outside
// the configured root.
func (plugin *Plugin) scanPlatformExports(ctx context.Context) ([]telemetry.AssetSummary, assets.Report, error) {
	surfaces := make([]string, 0, len(plugin.platformRoots))
	for surface := range plugin.platformRoots {
		surfaces = append(surfaces, surface)
	}
	sort.Strings(surfaces)
	summaries := make([]telemetry.AssetSummary, 0)
	report := assets.Report{Coverage: telemetry.AssetCoverage{Complete: true}}
	for _, surface := range surfaces {
		if err := ctx.Err(); err != nil {
			return nil, report, err
		}
		if !supportedPlatformSurfaces[surface] {
			report.Coverage.Complete = false
			report.Coverage.Issues = append(report.Coverage.Issues, telemetry.AssetScanIssue{
				Surface: surface, Status: "unsupported", Reason: "unsupported platform export surface",
			})
			continue
		}
		root := plugin.platformRoots[surface]
		report.Coverage.ScannedRoots = append(report.Coverage.ScannedRoots, root)
		result, err := assetplugin.ScanPlatformExports(surface, root)
		if err != nil {
			report.Coverage.Complete = false
			report.Coverage.Issues = append(report.Coverage.Issues, telemetry.AssetScanIssue{
				Surface: surface, Path: root, Status: "partial", Reason: err.Error(),
			})
			continue
		}
		for _, issue := range result.Coverage.Issues {
			report.Coverage.Complete = false
			report.Coverage.Issues = append(report.Coverage.Issues, telemetry.AssetScanIssue{
				Surface: surface, Path: root, Status: issue.Status, Reason: issue.Reason,
			})
		}
		for _, asset := range result.Assets {
			summaries = append(summaries, platformSummary(surface, asset))
		}
	}
	return summaries, report, nil
}

func platformAssetID(surface, native string) string {
	return "platform:" + surface + ":" + native
}

func (plugin *Plugin) appendReport(extra assets.Report) {
	plugin.mu.Lock()
	defer plugin.mu.Unlock()
	if !plugin.report.Coverage.Complete || !extra.Coverage.Complete {
		plugin.report.Coverage.Complete = false
	}
	plugin.report.Coverage.ScannedRoots = append(plugin.report.Coverage.ScannedRoots, extra.Coverage.ScannedRoots...)
	plugin.report.Coverage.Issues = append(plugin.report.Coverage.Issues, extra.Coverage.Issues...)
	plugin.report.ReviewQueue = append(plugin.report.ReviewQueue, extra.ReviewQueue...)
}
