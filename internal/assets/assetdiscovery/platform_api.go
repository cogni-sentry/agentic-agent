package assetdiscovery

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"

	assetplugin "github.com/ai-asset-discovery/plugin"

	"agentic-agent/internal/assets"
	"agentic-agent/internal/protocol"
	"agentic-agent/internal/telemetry"
)

var materializePlatformAPI = assetplugin.MaterializePlatformAPI

// WithAssetAPISources configures authorized, read-only platform inventory
// sources. Each source is materialized below a process-owned temporary
// directory, parsed by the same connector used for local exports, then removed.
// The fetcher is replaced in tests.
func (plugin *Plugin) WithAssetAPISources(paths []string) *Plugin {
	plugin.assetAPIPaths = append([]string(nil), paths...)
	return plugin
}

func (plugin *Plugin) scanPlatformAPISources(ctx context.Context) ([]telemetry.AssetSummary, assets.Report, error) {
	report := assets.Report{Coverage: telemetry.AssetCoverage{Complete: true}}
	summaries := make([]telemetry.AssetSummary, 0)
	for _, sourcePath := range plugin.assetAPIPaths {
		if err := ctx.Err(); err != nil {
			return nil, report, err
		}
		sourcePath = strings.TrimSpace(sourcePath)
		if sourcePath == "" {
			continue
		}
		root, err := os.MkdirTemp("", "agenticguard-export-*")
		if err != nil {
			report.Coverage.Complete = false
			report.Coverage.Issues = append(report.Coverage.Issues, telemetry.AssetScanIssue{
				Surface: "platform_api", Path: sourcePath, Status: "unavailable", Reason: "create materialization directory failed",
			})
			continue
		}
		materialized, fetchErr := materializePlatformAPI(ctx, root, sourcePath)
		if fetchErr != nil {
			_ = os.RemoveAll(root)
			report.Coverage.Complete = false
			report.Coverage.Issues = append(report.Coverage.Issues, telemetry.AssetScanIssue{
				Surface: "platform_api", Path: sourcePath, Status: "unavailable", Reason: sanitizeSourceError(fetchErr.Error()),
			})
			continue
		}
		for _, issue := range materialized.Issues {
			report.Coverage.Complete = false
			report.Coverage.Issues = append(report.Coverage.Issues, telemetry.AssetScanIssue{
				Surface: "platform_api", Path: sourcePath, Status: "partial", Reason: sanitizeSourceError(issue),
			})
		}
		report.Coverage.ScannedRoots = append(report.Coverage.ScannedRoots, sourcePath)
		parsed, parseErr := assetplugin.ScanPlatformExports(materialized.Surface, root)
		if parseErr != nil {
			_ = os.RemoveAll(root)
			report.Coverage.Complete = false
			report.Coverage.Issues = append(report.Coverage.Issues, telemetry.AssetScanIssue{
				Surface: "platform_api", Path: sourcePath, Status: "partial", Reason: sanitizeSourceError(parseErr.Error()),
			})
			continue
		}
		for _, issue := range parsed.Coverage.Issues {
			report.Coverage.Complete = false
			report.Coverage.Issues = append(report.Coverage.Issues, telemetry.AssetScanIssue{
				Surface: "platform_api", Path: sourcePath, Status: issue.Status, Reason: sanitizeSourceError(issue.Reason),
			})
		}
		for _, asset := range parsed.Assets {
			summary := platformSummary(materialized.Surface, asset)
			summary.Details["transport_evidence"] = "authorized_api"
			summary.Details["source_config"] = filepath.Base(sourcePath)
			summaries = append(summaries, summary)
		}
		if removeErr := os.RemoveAll(root); removeErr != nil {
			report.Coverage.Complete = false
			report.Coverage.Issues = append(report.Coverage.Issues, telemetry.AssetScanIssue{
				Surface: "platform_api", Path: sourcePath, Status: "degraded", Reason: "materialized export cleanup failed",
			})
		}
	}
	sort.Slice(summaries, func(i, j int) bool { return summaries[i].ID < summaries[j].ID })
	return summaries, report, nil
}

func sanitizeSourceError(value string) string {
	value = strings.TrimSpace(value)
	if len(value) > 512 {
		value = value[:512]
	}
	// A credential value can never appear in these errors by construction, but
	// avoid echoing arbitrary upstream response text into coverage records.
	if strings.Contains(strings.ToLower(value), "bearer ") {
		return "asset API request failed"
	}
	return value
}

func platformSummary(surface string, asset assetplugin.Asset) telemetry.AssetSummary {
	summary := telemetry.AssetSummary{
		ID:               platformAssetID(surface, asset.ID),
		Name:             asset.Name,
		DisplayName:      asset.DisplayName,
		Description:      asset.Description,
		Version:          asset.Version,
		Confidence:       asset.Confidence,
		ConfidenceReason: asset.ConfidenceReason,
		AssetType:        asset.AssetType,
		Category:         asset.Category,
		AssetClass:       protocol.DeriveAssetClass(asset.Category, asset.AssetType),
		DiscoverySource:  "platform:" + surface,
		Source:           surface,
		Identity:         asset.Identity,
		Liveness:         "declared_only",
		Evidence:         append([]string(nil), asset.Evidence...),
		Details: map[string]string{
			"platform_surface": surface,
			"platform_asset":   asset.ID,
		},
	}
	for _, evidence := range asset.EvidenceDetails {
		summary.EvidenceDetails = append(summary.EvidenceDetails, telemetry.AssetEvidence{
			Channel: evidence.Channel, Source: evidence.Source, Path: evidence.Path,
			Proof: evidence.Proof, Confidence: evidence.Confidence,
		})
	}
	return summary
}
