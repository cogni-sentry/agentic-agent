package assets

import (
	"context"
	"time"

	"agentic-agent/internal/telemetry"
)

// InventorySubmission is produced by the user-session scanner and consumed by
// the root Guard process. Running filesystem discovery as the signed-in user
// lets macOS apply that app's Full Disk Access decision to the accessing
// process instead of attributing the scan to an unrelated root helper.
type InventorySubmission struct {
	// Mode distinguishes a responsive process/liveness refresh from the full
	// user-session filesystem inventory. Process-only results are merged into
	// the previous complete catalog instead of discarding its files and Skills.
	Mode   ScanMode                 `json:"mode,omitempty"`
	Assets []telemetry.AssetSummary `json:"assets"`
	// LocalConversations carries the transient, unredacted snapshots produced
	// by a user-session scanner. It is never part of the published asset
	// inventory and is consumed only by Guard's in-memory security pipeline.
	LocalConversations []LocalConversationSnapshot `json:"local_conversations,omitempty"`
	Report             Report                      `json:"report"`
	ProcessPaths       map[int]string              `json:"process_paths,omitempty"`
	ProcessParents     map[int]int                 `json:"process_parents,omitempty"`
	ProcessScannedAt   time.Time                   `json:"process_scanned_at,omitempty"`
	ScannedAt          time.Time                   `json:"scanned_at"`
	DurationMS         int64                       `json:"duration_ms"`
	CPUPercent         float64                     `json:"cpu_percent"`
	CPUMeasured        bool                        `json:"cpu_measured,omitempty"`
	// CPUBudgetPercent carries the one-shot scanner's actual pacing choice.
	// nil preserves the manager's continuous-scan default for older Desktop
	// helpers; an explicit 0 means the user-session scan was intentionally
	// unlimited.
	CPUBudgetPercent *float64 `json:"cpu_budget_percent,omitempty"`
}

// Ingest replaces the filesystem inventory with a user-session scan while
// retaining Guard's process-backed catalog and publishing the merged result.
func (manager *Manager) Ingest(ctx context.Context, submission InventorySubmission) error {
	if manager == nil || manager.store == nil {
		return nil
	}
	manager.scanMu.Lock()
	defer manager.scanMu.Unlock()

	scannedAt := submission.ScannedAt.UTC()
	if scannedAt.IsZero() {
		scannedAt = time.Now().UTC()
	}
	duration := time.Duration(submission.DurationMS) * time.Millisecond
	assets := stripAssetConversationCopies(normalizeAssetCatalogIDs(submission.Assets))
	report := cloneReport(submission.Report)
	retired := retiredSessionBackedFallbacksForReview(
		submission.Assets, manager.previousAssets,
	)
	report.ReviewQueue = retireSupersededSessionBackedReviewItems(
		report.ReviewQueue, retired,
	)
	processOnly := submission.Mode == ScanProcesses
	if processOnly {
		// Desktop publishes this bounded liveness refresh first so installed AI
		// applications appear without waiting for a potentially long filesystem
		// pass. Keep the previous complete catalog and replace only the process
		// findings; the later full submission remains authoritative.
		assets = normalizeAssetCatalogIDs(
			mergePlatformAssets(assets, manager.previousAssets, manager.hasPreviousAssets),
		)
		if manager.hasLastReport {
			report = mergeProcessScanReport(manager.lastReport, report)
		}
	}
	report.ReviewQueue = ensureAssetReviewQueue(report.ReviewQueue, assets)
	modeLabel := "full-user"
	if processOnly {
		// Process liveness is runtime data and must not rewrite a potentially
		// large persisted full filesystem/Skill catalog.
		manager.store.ReplaceAssetsInMemory(assets, scannedAt)
		modeLabel = "process-user"
	} else {
		manager.store.ReplaceAssets(assets, scannedAt)
	}
	manager.store.SetAssetReport(report.Coverage, report.ReviewQueue)
	manager.mu.Lock()
	cpuBudget := manager.cpuBudgetPercent
	if submission.CPUBudgetPercent != nil {
		cpuBudget = *submission.CPUBudgetPercent
		if cpuBudget < 0 {
			cpuBudget = 0
		}
		if cpuBudget > MaximumCPUBudgetPercent {
			cpuBudget = MaximumCPUBudgetPercent
		}
	}
	nextDelay := manager.fullInterval
	if processOnly {
		nextDelay = 0
	}
	consumer := manager.localConversationConsumer
	manager.mu.Unlock()
	if processOnly && duration > 0 && submission.CPUPercent > cpuBudget {
		nextDelay = manager.budgetDelay(duration, submission.CPUPercent, cpuBudget)
	}
	if consumer != nil && len(submission.LocalConversations) > 0 {
		consumer.ConsumeLocalConversations(
			context.WithoutCancel(ctx), submission.LocalConversations,
		)
	}
	// Desktop runs discovery as the signed-in user so macOS can apply that
	// user's privacy grants, then submits the process table to root Guard.
	// Keep the display-side liveness snapshot in sync with that submission;
	// otherwise an asset can be running while the process view stays unknown.
	manager.store.RecordProgramScan(
		submission.ProcessPaths,
		submission.ProcessParents,
		submission.ProcessScannedAt,
	)
	manager.store.RecordAssetScanResult(
		modeLabel,
		duration,
		scannedAt,
		submission.CPUPercent,
		cpuBudget,
		nextDelay,
	)
	manager.previousAssets = append([]telemetry.AssetSummary(nil), assets...)
	manager.hasPreviousAssets = true

	manager.mu.Lock()
	manager.lastReport = cloneReport(report)
	manager.hasLastReport = true
	manager.lastFingerprint = assetFingerprint(assets)
	manager.hasFingerprint = true
	reportFingerprint := reportAssetFingerprint(report)
	manager.lastReportFingerprint = reportFingerprint
	manager.hasReportFingerprint = true
	manager.lastDomainFingerprint = domainCatalogFingerprint(manager.store)
	manager.hasDomainFingerprint = true
	manager.lastProcessFingerprint = processCatalogFingerprint(manager.store)
	manager.hasProcessFingerprint = true
	manager.mu.Unlock()

	if manager.publisher != nil {
		currentAssets := manager.store.Assets()
		manager.queuePublish(publishRequest{
			assets:             currentAssets,
			scannedAt:          scannedAt,
			fingerprint:        assetFingerprint(currentAssets),
			reportFingerprint:  reportFingerprint,
			domainFingerprint:  domainCatalogFingerprint(manager.store),
			processFingerprint: processCatalogFingerprint(manager.store),
			hasReport:          true,
		})
	}
	_ = ctx
	return nil
}
