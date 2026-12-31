package assets

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"agentic-agent/internal/proxypolicy"
	"agentic-agent/internal/telemetry"
)

type Scanner interface {
	Scan(ctx context.Context, mode ScanMode) ([]telemetry.AssetSummary, error)
}

// ScanMetrics describes resources consumed by the scanner itself. Managers
// use this for out-of-process discovery instead of attributing Guard's proxy,
// telemetry and UI work to the asset scan budget.
type ScanMetrics struct {
	Measured   bool
	CPUPercent float64
	Duration   time.Duration
}

type ScanMetricsProvider interface {
	LastScanMetrics() ScanMetrics
}

// LocalConversationRefresher lets certificate-pinned clients refresh their
// bounded local transcripts without paying for another full asset scan.
type LocalConversationRefresher interface {
	RefreshLocalConversations(context.Context) ([]LocalConversationSnapshot, error)
}

type Report struct {
	// ProcessPaths is the immutable machine-wide PID to executable mapping from this pass.
	ProcessPaths map[int]string `json:"-"`
	// ProcessParents includes parent links even when the executable path is unavailable.
	ProcessParents   map[int]int `json:"-"`
	ProcessScannedAt time.Time   `json:"-"`
	Coverage         telemetry.AssetCoverage
	ReviewQueue      []telemetry.AssetReviewItem
}

// ReportProvider lets a scanner return coverage and open-world review data
// without changing the long-standing Scanner contract used by tests and
// alternate collectors.
type ReportProvider interface {
	LastReport() Report
}

type ScanMode string

const (
	ScanProcesses ScanMode = "processes"
	ScanFull      ScanMode = "full"
)

type Publisher interface {
	PublishAssetInventory(ctx context.Context, assets []telemetry.AssetSummary, scannedAt time.Time) error
}

type managementState interface {
	ManagementConfigured() bool
}

type Manager struct {
	scanner                     Scanner
	publisher                   Publisher
	store                       *telemetry.Store
	interval                    time.Duration
	fullInterval                time.Duration
	timeout                     time.Duration
	cpuBudgetPercent            float64
	processCPU                  func() (float64, error)
	fullScanEnabled             bool
	nextScanDelay               time.Duration
	budgetCooldownUntil         time.Time
	unchangedScans              int
	wake                        chan ScanMode
	previousAssets              []telemetry.AssetSummary
	hasPreviousAssets           bool
	mu                          sync.Mutex
	scanMu                      sync.Mutex
	lastFingerprint             [sha256.Size]byte
	publishedFingerprint        [sha256.Size]byte
	lastReportFingerprint       [sha256.Size]byte
	publishedReportFingerprint  [sha256.Size]byte
	lastDomainFingerprint       [sha256.Size]byte
	publishedDomainFingerprint  [sha256.Size]byte
	lastProcessFingerprint      [sha256.Size]byte
	publishedProcessFingerprint [sha256.Size]byte
	lastPersistentFingerprint   [sha256.Size]byte
	hasFingerprint              bool
	hasPublished                bool
	hasReportFingerprint        bool
	hasPublishedReport          bool
	hasDomainFingerprint        bool
	hasPublishedDomain          bool
	hasProcessFingerprint       bool
	hasPublishedProcess         bool
	hasPersistentFingerprint    bool
	lastReport                  Report
	hasLastReport               bool
	lastPublishedAt             time.Time
	publishMu                   sync.Mutex
	publishRunning              bool
	pendingPublish              *publishRequest
	localConversationConsumer   LocalConversationConsumer
	localConversationRefreshAt  time.Time
}

const localConversationRefreshInterval = 30 * time.Second

type publishRequest struct {
	assets             []telemetry.AssetSummary
	scannedAt          time.Time
	fingerprint        [sha256.Size]byte
	reportFingerprint  [sha256.Size]byte
	domainFingerprint  [sha256.Size]byte
	processFingerprint [sha256.Size]byte
	hasReport          bool
}

const publishedSnapshotMaxAge = 60 * time.Second

func NewManager(scanner Scanner, store *telemetry.Store, publisher Publisher, interval, fullInterval, timeout time.Duration) *Manager {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	if fullInterval <= 0 {
		fullInterval = 15 * time.Minute
	}
	if timeout <= 0 {
		timeout = DefaultAssetScanTimeout
	}
	manager := &Manager{
		scanner:          scanner,
		store:            store,
		publisher:        publisher,
		interval:         interval,
		fullInterval:     fullInterval,
		timeout:          timeout,
		cpuBudgetPercent: DefaultCPUBudgetPercent,
		processCPU:       processCPUSeconds,
		fullScanEnabled:  true,
		wake:             make(chan ScanMode, 1),
	}
	if store != nil {
		coverage, review := store.AssetReport()
		assets := normalizeAssetCatalogIDs(store.Assets())
		if len(assets) > 0 {
			// Reconcile identities and review metadata already persisted by an
			// older release before the next periodic scan completes.
			retired := retiredSessionBackedFallbacksForReview(assets, nil)
			assets = retireSupersededSessionBackedFallbacks(assets)
			review = retireSupersededSessionBackedReviewItems(review, retired)
			store.ReplaceAssets(assets, store.AssetScanTime())
			review = ensureAssetReviewQueue(review, assets)
			store.SetAssetReport(coverage, review)
		}
		if len(coverage.ScannedRoots) > 0 || len(coverage.Issues) > 0 {
			manager.lastReport = Report{Coverage: coverage, ReviewQueue: review}
			manager.hasLastReport = true
		}
		if len(assets) > 0 {
			manager.previousAssets = append([]telemetry.AssetSummary(nil), assets...)
			manager.hasPreviousAssets = true
		}
	}
	return manager
}

const (
	// Asset discovery reserves most of the 10% product CPU target for proxy,
	// telemetry, UI and database work, preferring slower complete scans.
	DefaultCPUBudgetPercent = 3.0
	MaximumCPUBudgetPercent = 10.0
	DefaultAssetScanTimeout = 2 * time.Hour
)

func (manager *Manager) SetCPUBudget(percent float64) {
	if manager == nil || percent <= 0 {
		return
	}
	if percent > MaximumCPUBudgetPercent {
		percent = MaximumCPUBudgetPercent
	}
	manager.mu.Lock()
	manager.cpuBudgetPercent = percent
	manager.mu.Unlock()
}

// SetFullScanEnabled controls filesystem metadata discovery while retaining
// lightweight process refreshes. Guard uses this during macOS TCC onboarding
// so asset discovery remains enabled without touching protected user folders.
func (manager *Manager) SetFullScanEnabled(enabled bool) {
	if manager == nil {
		return
	}
	manager.mu.Lock()
	manager.fullScanEnabled = enabled
	manager.mu.Unlock()
}

// SetLocalConversationConsumer wires normalized local transcripts discovered
// by the asset scanner into Guard's security pipeline. The consumer stores them
// in the same bounded session database as MITM sessions; the public asset
// catalog retains only app and capability metadata.
func (manager *Manager) SetLocalConversationConsumer(consumer LocalConversationConsumer) {
	if manager == nil {
		return
	}
	manager.mu.Lock()
	manager.localConversationConsumer = consumer
	manager.mu.Unlock()
}

func stripAssetConversationCopies(assets []telemetry.AssetSummary) []telemetry.AssetSummary {
	for index := range assets {
		// Conversation content travels through LocalConversationSnapshot and is
		// stored once in the unified terminal sessions table. The public asset
		// inventory carries only identity, capability and discovery evidence.
		assets[index].LocalSessions = nil
	}
	return assets
}

func (manager *Manager) fullScanAllowed() bool {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	return manager.fullScanEnabled
}

func (manager *Manager) Start(ctx context.Context) {
	if manager.wake == nil {
		manager.wake = make(chan ScanMode, 1)
	}
	if manager.scanner != nil {
		go manager.loop(ctx)
	}
	go manager.livePublishLoop(ctx)
}

// Trigger requests a prompt refresh from an asynchronous runtime signal, such
// as observing a new application identity on a network flow. It never blocks
// the caller and coalesces bursts while a scan is already running.
func (manager *Manager) Trigger(mode ScanMode) {
	if manager == nil || manager.wake == nil {
		return
	}
	if mode != ScanProcesses && mode != ScanFull {
		mode = ScanProcesses
	}
	select {
	case manager.wake <- mode:
	default:
	}
}

// livePublishLoop publishes domain and process deltas independently from the
// expensive filesystem scan. A full scan can legitimately run for a minute on a
// large home directory, but newly observed proxy domains must still reach the
// platform promptly.
func (manager *Manager) livePublishLoop(ctx context.Context) {
	interval := time.Second
	if manager.interval > 0 && manager.interval/3 > interval {
		interval = manager.interval / 3
	}
	if interval > 5*time.Second {
		interval = 5 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	manager.publishLiveSnapshot(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			manager.publishLiveSnapshot(ctx)
		}
	}
}

func (manager *Manager) publishLiveSnapshot(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	manager.refreshLocalConversations(ctx, time.Now())
	if manager.publisher == nil || manager.store == nil {
		return
	}
	assets := manager.store.Assets()
	scannedAt := manager.store.AssetScanTime()
	domains, observations := manager.store.DomainCatalog()
	if len(assets) == 0 && scannedAt.IsZero() &&
		len(domains) == 0 && len(observations) == 0 &&
		len(manager.store.CurrentProcesses()) == 0 {
		// Avoid publishing a synthetic empty snapshot before either the
		// daemon scanner or proxy has observed an asset, domain, or process.
		return
	}
	// Remote inventory uploads use stable identities. PID churn, request
	// counters and byte totals remain local and are reconciled by the slower
	// bounded snapshot refresh instead of publishing the full
	// multi-hundred-kilobyte inventory every few seconds.
	assetFingerprint := persistentAssetFingerprint(assets)
	domainFingerprint := domainCatalogPublishFingerprint(manager.store)
	processFingerprint := processCatalogPublishFingerprint(manager.store)
	manager.mu.Lock()
	snapshotFresh := !manager.lastPublishedAt.IsZero() &&
		time.Since(manager.lastPublishedAt) < publishedSnapshotMaxAge
	unchanged := snapshotFresh &&
		manager.hasPublished &&
		assetFingerprint == manager.publishedFingerprint &&
		domainFingerprint == manager.publishedDomainFingerprint &&
		processFingerprint == manager.publishedProcessFingerprint
	manager.mu.Unlock()
	if unchanged {
		return
	}
	manager.queuePublish(publishRequest{
		assets:             assets,
		scannedAt:          scannedAt,
		fingerprint:        assetFingerprint,
		domainFingerprint:  domainFingerprint,
		processFingerprint: processFingerprint,
	})
}

func (manager *Manager) refreshLocalConversations(ctx context.Context, now time.Time) {
	manager.mu.Lock()
	consumer := manager.localConversationConsumer
	lastRefresh := manager.localConversationRefreshAt
	manager.mu.Unlock()
	if consumer == nil || (!lastRefresh.IsZero() &&
		now.Sub(lastRefresh) < localConversationRefreshInterval) {
		return
	}
	refresher, ok := manager.scanner.(LocalConversationRefresher)
	if !ok {
		return
	}
	snapshots, err := refresher.RefreshLocalConversations(ctx)
	if errors.Is(err, ErrLocalConversationRefreshBusy) {
		return
	}
	if err != nil {
		log.Printf("refresh local AI conversations: %v", err)
		return
	}
	manager.mu.Lock()
	manager.localConversationRefreshAt = now
	manager.mu.Unlock()
	if len(snapshots) > 0 {
		consumer.ConsumeLocalConversations(
			context.WithoutCancel(ctx), snapshots,
		)
	}
}

func (manager *Manager) loop(ctx context.Context) {
	// Publish process-backed assets immediately. A first full scan walks a large
	// user profile and must not delay the platform's first useful inventory.
	manager.Refresh(ctx, ScanProcesses)
	nextFull := time.Now().Add(manager.interval)
	runScan := func(mode ScanMode) {
		startedAt := time.Now()
		manager.Refresh(ctx, mode)
		if mode != ScanFull {
			return
		}
		// Preserve the configured start-to-start cadence when a full scan
		// finishes in time, but never start another full scan immediately when
		// it overruns that cadence. Runtime triggers may otherwise promote the
		// still-due pass and keep the scanner busy indefinitely.
		nextFull = startedAt.Add(manager.fullInterval)
		if finishedAt := time.Now(); !nextFull.After(finishedAt) {
			nextFull = finishedAt.Add(manager.interval)
		}
	}
scanLoop:
	for {
		// Schedule from scan completion, not from a long-running ticker. A scan
		// that takes almost as long as the interval used to leave a tick pending,
		// so the next scan started immediately and discovery consumed CPU without
		// an idle gap. This keeps refreshes periodic while bounding duty cycle.
		timer := time.NewTimer(manager.delayBeforeNextScan())
		for {
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case mode := <-manager.wake:
				// Runtime events may skip the unchanged-scan backoff, but they
				// must not turn an over-budget scan into a tight rescan loop.
				// Keep the existing timer alive so repeated events are
				// coalesced until the hard budget cooldown has elapsed.
				if !manager.triggerScanAllowed(time.Now()) {
					continue
				}
				// A steady stream of process events must not postpone the
				// periodic full inventory forever. Once a full scan is due,
				// promote any process trigger to that bounded full pass.
				if mode == ScanProcesses && manager.fullScanAllowed() &&
					!time.Now().Before(nextFull) {
					mode = ScanFull
				}
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				runScan(mode)
				continue scanLoop
			case <-timer.C:
				mode := ScanProcesses
				if manager.fullScanAllowed() && !time.Now().Before(nextFull) {
					mode = ScanFull
				}
				runScan(mode)
				continue scanLoop
			}
		}
	}
}

func (manager *Manager) Refresh(parent context.Context, mode ScanMode) {
	if manager == nil || manager.scanner == nil || manager.store == nil {
		return
	}
	manager.scanMu.Lock()
	defer manager.scanMu.Unlock()
	ctx, cancel := context.WithTimeout(parent, manager.timeout)
	defer cancel()
	started := time.Now()
	cpuBefore, _ := manager.processCPU()
	discovered, err := manager.scanner.Scan(ctx, mode)
	cpuAfter, cpuErr := manager.processCPU()
	duration := time.Since(started)
	cpuPercent := 0.0
	if cpuErr == nil && duration > 0 && cpuAfter >= cpuBefore {
		cpuPercent = (cpuAfter - cpuBefore) / duration.Seconds() * 100
	}
	if err == nil {
		provider, ok := manager.scanner.(ScanMetricsProvider)
		if ok {
			measured := provider.LastScanMetrics()
			if measured.Measured {
				cpuPercent = measured.CPUPercent
				if measured.Duration > 0 {
					duration = measured.Duration
				}
			}
		}
	}
	manager.mu.Lock()
	cpuBudget := manager.cpuBudgetPercent
	manager.mu.Unlock()
	delay := manager.budgetDelay(duration, cpuPercent, cpuBudget)
	manager.mu.Lock()
	manager.nextScanDelay = delay
	if duration > 0 && cpuPercent > cpuBudget {
		manager.budgetCooldownUntil = time.Now().Add(delay)
	} else {
		manager.budgetCooldownUntil = time.Time{}
	}
	manager.mu.Unlock()
	manager.store.RecordAssetScanBudget(cpuPercent, cpuBudget, delay)
	if err != nil {
		manager.store.RecordAssetScanError(err)
		log.Printf("asset discovery mode=%s failed after %s: %v", mode, time.Since(started).Round(time.Millisecond), err)
		return
	}
	if provider, ok := manager.scanner.(LocalConversationProvider); ok {
		manager.mu.Lock()
		consumer := manager.localConversationConsumer
		manager.mu.Unlock()
		if consumer != nil {
			consumer.ConsumeLocalConversations(
				context.WithoutCancel(parent),
				provider.LocalConversationSnapshots(),
			)
		}
		manager.mu.Lock()
		manager.localConversationRefreshAt = time.Now()
		manager.mu.Unlock()
	}
	var reportFingerprint [sha256.Size]byte
	var processPaths map[int]string
	var processParents map[int]int
	var processScannedAt time.Time
	hasReport := false
	partialScan := mode == ScanProcesses
	if reporter, ok := manager.scanner.(ReportProvider); ok {
		report := reporter.LastReport()
		processPaths, processScannedAt = report.ProcessPaths, report.ProcessScannedAt
		processParents = report.ProcessParents
		report.ProcessParents = nil
		report.ProcessPaths = nil
		report.ProcessScannedAt = time.Time{}
		manager.mu.Lock()
		if mode == ScanProcesses && manager.hasLastReport {
			// A process-only refresh cannot invalidate filesystem, package or
			// Skill coverage produced by the most recent full user-session
			// scan. Preserve that authoritative report and replace only its
			// process coverage with diagnostics from this refresh.
			report = mergeProcessScanReport(manager.lastReport, report)
		}
		manager.mu.Unlock()
		retired := retiredSessionBackedFallbacksForReview(
			discovered, manager.previousAssets,
		)
		report.ReviewQueue = retireSupersededSessionBackedReviewItems(
			report.ReviewQueue, retired,
		)
		manager.mu.Lock()
		if mode == ScanFull {
			manager.lastReport = cloneReport(report)
			manager.hasLastReport = true
		} else if mode == ScanProcesses && manager.hasLastReport {
			manager.lastReport = cloneReport(report)
		}
		manager.mu.Unlock()
		manager.store.SetAssetReport(report.Coverage, report.ReviewQueue)
		reportFingerprint = reportAssetFingerprint(report)
		hasReport = true
		partialScan = partialScan || len(report.Coverage.Issues) > 0
	}
	scannedAt := time.Now().UTC()
	merged := mergePlatformAssets(discovered, nil, false)
	if partialScan {
		merged = mergePlatformAssets(discovered, manager.previousAssets, manager.hasPreviousAssets)
	}
	merged = stripAssetConversationCopies(normalizeAssetCatalogIDs(merged))
	observeAssetProcesses(manager.store, merged)
	fingerprint := assetFingerprint(merged)
	persistentFingerprint := persistentAssetFingerprint(merged)
	domainFingerprint := domainCatalogFingerprint(manager.store)
	processFingerprint := processCatalogFingerprint(manager.store)
	assetChanged := !manager.hasFingerprint || fingerprint != manager.lastFingerprint
	persistentChanged := !manager.hasPersistentFingerprint ||
		persistentFingerprint != manager.lastPersistentFingerprint
	domainChanged := !manager.hasDomainFingerprint || domainFingerprint != manager.lastDomainFingerprint
	processChanged := !manager.hasProcessFingerprint || processFingerprint != manager.lastProcessFingerprint
	reportChanged := hasReport &&
		(!manager.hasReportFingerprint || reportFingerprint != manager.lastReportFingerprint)
	changed := assetChanged || persistentChanged || reportChanged || domainChanged || processChanged
	manager.mu.Lock()
	if changed {
		manager.unchangedScans = 0
	} else {
		manager.unchangedScans++
		idleDelay := manager.unchangedScanDelayLocked()
		if idleDelay > manager.nextScanDelay {
			manager.nextScanDelay = idleDelay
		}
	}
	delay = manager.nextScanDelay
	manager.mu.Unlock()
	manager.store.RecordAssetScanBudget(cpuPercent, cpuBudget, delay)
	if changed {
		if assetChanged || persistentChanged {
			if mode == ScanProcesses && manager.hasPersistentFingerprint && !persistentChanged {
				manager.store.ReplaceAssetsInMemory(merged, scannedAt)
			} else {
				manager.store.ReplaceAssets(merged, scannedAt)
			}
			manager.previousAssets = append([]telemetry.AssetSummary(nil), merged...)
			manager.hasPreviousAssets = true
		} else {
			manager.store.TouchAssetScan(scannedAt)
		}
		manager.lastFingerprint = fingerprint
		manager.hasFingerprint = true
		manager.lastDomainFingerprint = domainFingerprint
		manager.hasDomainFingerprint = true
		manager.lastProcessFingerprint = processFingerprint
		manager.hasProcessFingerprint = true
		manager.lastPersistentFingerprint = persistentFingerprint
		manager.hasPersistentFingerprint = true
		manager.lastReportFingerprint = reportFingerprint
		manager.hasReportFingerprint = hasReport
	} else {
		manager.store.TouchAssetScan(scannedAt)
	}
	if ctx.Err() == nil {
		manager.store.RecordProgramScan(processPaths, processParents, processScannedAt)
	}
	manager.store.RecordAssetScanStats(string(mode), duration, scannedAt)
	log.Printf(
		"asset discovery mode=%s completed in %s: %d assets changed=%t cpu=%.1f%% budget=%.1f%% next=%s",
		mode,
		duration.Round(time.Millisecond),
		len(discovered),
		changed,
		cpuPercent,
		cpuBudget,
		delay.Round(time.Millisecond),
	)
	if manager.publisher != nil {
		publishAssetFingerprint := persistentFingerprint
		publishDomainFingerprint := domainCatalogPublishFingerprint(manager.store)
		publishProcessFingerprint := processCatalogPublishFingerprint(manager.store)
		manager.mu.Lock()
		reportUnchanged := !hasReport ||
			(manager.hasPublishedReport && reportFingerprint == manager.publishedReportFingerprint)
		domainUnchanged := manager.hasPublishedDomain && publishDomainFingerprint == manager.publishedDomainFingerprint
		processUnchanged := manager.hasPublishedProcess && publishProcessFingerprint == manager.publishedProcessFingerprint
		snapshotFresh := !manager.lastPublishedAt.IsZero() &&
			time.Since(manager.lastPublishedAt) < publishedSnapshotMaxAge
		alreadyPublished := manager.hasPublished && publishAssetFingerprint == manager.publishedFingerprint &&
			reportUnchanged && domainUnchanged && processUnchanged && snapshotFresh
		manager.mu.Unlock()
		if alreadyPublished {
			return
		}
		manager.queuePublish(publishRequest{
			assets:             manager.store.Assets(),
			scannedAt:          scannedAt,
			fingerprint:        publishAssetFingerprint,
			reportFingerprint:  reportFingerprint,
			domainFingerprint:  publishDomainFingerprint,
			processFingerprint: publishProcessFingerprint,
			hasReport:          hasReport,
		})
	}
}

func cloneReport(report Report) Report {
	report.Coverage.ScannedRoots = append([]string(nil), report.Coverage.ScannedRoots...)
	report.Coverage.OutOfScope = append([]string(nil), report.Coverage.OutOfScope...)
	report.Coverage.Issues = append([]telemetry.AssetScanIssue(nil), report.Coverage.Issues...)
	report.ReviewQueue = append([]telemetry.AssetReviewItem(nil), report.ReviewQueue...)
	return report
}

func mergeProcessScanReport(full, process Report) Report {
	merged := cloneReport(full)
	issues := make([]telemetry.AssetScanIssue, 0, len(full.Coverage.Issues)+len(process.Coverage.Issues))
	for _, issue := range full.Coverage.Issues {
		if processRefreshUpdatesSurface(issue.Surface) {
			continue
		}
		issues = append(issues, issue)
	}
	for _, issue := range process.Coverage.Issues {
		if processRefreshUpdatesSurface(issue.Surface) {
			issues = append(issues, issue)
		}
	}
	merged.Coverage.Issues = issues
	merged.Coverage.Complete = len(issues) == 0
	return merged
}

func processRefreshUpdatesSurface(surface string) bool {
	switch surface {
	case "processes", "mcp_config", "skill_hash":
		return true
	default:
		return false
	}
}

func (manager *Manager) queuePublish(request publishRequest) {
	manager.publishMu.Lock()
	if manager.publishRunning {
		manager.pendingPublish = &request
		manager.publishMu.Unlock()
		return
	}
	manager.publishRunning = true
	manager.publishMu.Unlock()
	go manager.publishWorker(request)
}

func (manager *Manager) publishWorker(request publishRequest) {
	for {
		if state, ok := manager.publisher.(managementState); ok && !state.ManagementConfigured() {
			// Standalone mode keeps local inventory and analytics current. Remote
			// fingerprints are advanced together so a missing optional platform
			// does not cause a sync-error banner or an endless publish retry.
			manager.store.RecordAssetSyncError(nil)
			manager.mu.Lock()
			manager.publishedFingerprint = request.fingerprint
			manager.publishedReportFingerprint = request.reportFingerprint
			manager.publishedDomainFingerprint = request.domainFingerprint
			manager.publishedProcessFingerprint = request.processFingerprint
			manager.hasPublishedReport = request.hasReport
			manager.hasPublishedDomain = true
			manager.hasPublishedProcess = true
			manager.hasPublished = true
			manager.lastPublishedAt = time.Now()
			manager.mu.Unlock()
			manager.publishMu.Lock()
			if manager.pendingPublish == nil {
				manager.publishRunning = false
				manager.publishMu.Unlock()
				return
			}
			request = *manager.pendingPublish
			manager.pendingPublish = nil
			manager.publishMu.Unlock()
			continue
		}
		syncContext, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		err := manager.publisher.PublishAssetInventory(syncContext, request.assets, request.scannedAt)
		cancel()
		if err != nil {
			manager.store.RecordAssetSyncError(err)
			log.Printf("asset inventory sync failed: %v", err)
		} else {
			manager.store.RecordAssetSyncError(nil)
			manager.mu.Lock()
			manager.publishedFingerprint = request.fingerprint
			manager.publishedReportFingerprint = request.reportFingerprint
			manager.publishedDomainFingerprint = request.domainFingerprint
			manager.publishedProcessFingerprint = request.processFingerprint
			manager.hasPublishedReport = request.hasReport
			manager.hasPublishedDomain = true
			manager.hasPublishedProcess = true
			manager.hasPublished = true
			manager.lastPublishedAt = time.Now()
			manager.mu.Unlock()
		}
		manager.publishMu.Lock()
		if manager.pendingPublish == nil {
			manager.publishRunning = false
			manager.publishMu.Unlock()
			return
		}
		request = *manager.pendingPublish
		manager.pendingPublish = nil
		manager.publishMu.Unlock()
	}
}

func (manager *Manager) delayBeforeNextScan() time.Duration {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.nextScanDelay > manager.interval {
		return manager.nextScanDelay
	}
	return manager.interval
}

func (manager *Manager) triggerScanAllowed(now time.Time) bool {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	return manager.budgetCooldownUntil.IsZero() || !now.Before(manager.budgetCooldownUntil)
}

// unchangedScanDelayLocked backs off periodic discovery only after repeated
// scans produce no asset, process, domain, coverage or review changes. Process
// creation/exit is still detected on the next bounded poll, but a stable
// workstation no longer spends most of its wall-clock time rescanning the same
// inventory. Any real change resets the cadence to the configured interval.
func (manager *Manager) unchangedScanDelayLocked() time.Duration {
	if manager.interval <= 0 {
		return 0
	}
	multiplier := 1
	switch {
	case manager.unchangedScans >= 10:
		// The configured process-scan interval is commonly 30s. Keep the idle
		// target clamped at five minutes rather than stopping four minutes short
		// merely because 8*30s happens to be below the cap.
		return 5 * time.Minute
	case manager.unchangedScans >= 8:
		multiplier = 8
	case manager.unchangedScans >= 4:
		multiplier = 4
	case manager.unchangedScans >= 2:
		multiplier = 2
	}
	delay := time.Duration(multiplier) * manager.interval
	const maximumIdleDiscoveryDelay = 5 * time.Minute
	if delay > maximumIdleDiscoveryDelay {
		return maximumIdleDiscoveryDelay
	}
	return delay
}

func (manager *Manager) budgetDelay(duration time.Duration, cpuPercent, budget float64) time.Duration {
	if budget <= 0 {
		budget = DefaultCPUBudgetPercent
	}
	if budget > MaximumCPUBudgetPercent {
		budget = MaximumCPUBudgetPercent
	}
	if duration <= 0 || cpuPercent <= budget {
		return manager.interval
	}
	required := time.Duration(float64(duration) * cpuPercent / budget)
	if required > 24*time.Hour {
		required = 24 * time.Hour
	}
	if required < manager.interval {
		return manager.interval
	}
	return required
}

// mergePlatformAssets preserves previously known assets for process-only and
// partial full scans. A complete full scan replaces the catalog authoritatively
// and therefore allows genuinely removed assets to disappear.
func mergePlatformAssets(discovered, previous []telemetry.AssetSummary, hasPrevious bool) []telemetry.AssetSummary {
	discovered = retireSupersededSessionBackedFallbacks(discovered)
	merged := make([]telemetry.AssetSummary, 0, len(discovered)+len(previous))
	byID := make(map[string]int, len(discovered)+len(previous))
	byIdentity := make(map[string]int, len(discovered)+len(previous))
	byName := make(map[string]int, len(discovered)+len(previous))
	add := func(asset telemetry.AssetSummary) {
		key := assetCatalogIdentity(asset)
		nameKey := assetNameIdentity(asset)
		index, found := byID[asset.ID]
		if !found && key != "" {
			index, found = byIdentity[key]
		}
		if !found && nameKey != "" {
			index, found = byName[nameKey]
		}
		if found {
			merged[index] = mergeCatalogAsset(merged[index], asset)
			byID[merged[index].ID] = index
			if key = assetCatalogIdentity(merged[index]); key != "" {
				byIdentity[key] = index
			}
			if nameKey = assetNameIdentity(merged[index]); nameKey != "" {
				byName[nameKey] = index
			}
			return
		}
		index = len(merged)
		merged = append(merged, asset)
		byID[asset.ID] = index
		if key != "" {
			byIdentity[key] = index
		}
		if nameKey != "" {
			byName[nameKey] = index
		}
	}
	for _, asset := range discovered {
		add(asset)
	}
	if !hasPrevious {
		return merged
	}
	for _, asset := range previous {
		if previousAssetSupersededBySessionBackedApplication(asset, discovered) {
			continue
		}
		add(asset)
	}
	return merged
}

func retireSupersededSessionBackedFallbacks(
	assets []telemetry.AssetSummary,
) []telemetry.AssetSummary {
	if len(assets) < 2 {
		return assets
	}
	retired := make(map[int]struct{})
	for index := range assets {
		if previousAssetSupersededBySessionBackedApplication(assets[index], assets) {
			retired[index] = struct{}{}
		}
	}
	if len(retired) == 0 {
		return assets
	}
	result := make([]telemetry.AssetSummary, 0, len(assets)-len(retired))
	for index := range assets {
		if _, found := retired[index]; !found {
			result = append(result, assets[index])
		}
	}
	return result
}

func retiredSessionBackedFallbacksForReview(
	discovered, previous []telemetry.AssetSummary,
) []telemetry.AssetSummary {
	retired := make([]telemetry.AssetSummary, 0)
	for index := range discovered {
		if previousAssetSupersededBySessionBackedApplication(
			discovered[index], discovered,
		) {
			retired = append(retired, discovered[index])
		}
	}
	for index := range previous {
		if previousAssetSupersededBySessionBackedApplication(
			previous[index], discovered,
		) {
			retired = append(retired, previous[index])
		}
	}
	return retired
}

func retireSupersededSessionBackedReviewItems(
	items []telemetry.AssetReviewItem,
	retired []telemetry.AssetSummary,
) []telemetry.AssetReviewItem {
	if len(items) == 0 || len(retired) == 0 {
		return items
	}
	pathsByName := make(map[string]map[string]bool, len(retired)*2)
	for index := range retired {
		asset := &retired[index]
		paths := make(map[string]bool)
		if strings.TrimSpace(asset.InstallPath) != "" {
			paths[filepath.Clean(strings.TrimSpace(asset.InstallPath))] = true
		}
		for _, evidence := range asset.EvidenceDetails {
			if strings.TrimSpace(evidence.Path) != "" {
				paths[filepath.Clean(strings.TrimSpace(evidence.Path))] = true
			}
		}
		for _, name := range []string{asset.Name, asset.DisplayName} {
			name = strings.ToLower(strings.TrimSpace(name))
			if name == "" {
				continue
			}
			if pathsByName[name] == nil {
				pathsByName[name] = make(map[string]bool)
			}
			for path := range paths {
				pathsByName[name][path] = true
			}
		}
	}

	result := make([]telemetry.AssetReviewItem, 0, len(items))
	for _, item := range items {
		paths, found := pathsByName[strings.ToLower(strings.TrimSpace(item.Name))]
		drop := false
		if found {
			itemPath := strings.TrimSpace(item.Path)
			if itemPath == "" {
				drop = true
			} else {
				drop = paths[filepath.Clean(itemPath)]
			}
		}
		if !drop {
			result = append(result, item)
		}
	}
	return result
}

// A partial scan intentionally retains the previous catalog so unrelated
// files, Skills and platform exports are not lost. A package-only workspace
// fallback is different: once a confirmed local transcript promotes the same
// filesystem evidence to a canonical application, re-adding the previous
// fallback would recreate the duplicate the promotion just removed. Match the
// exact filesystem evidence instead of names so only the asset backed by the
// same profile and transcript is superseded.
func previousAssetSupersededBySessionBackedApplication(
	previous telemetry.AssetSummary,
	discovered []telemetry.AssetSummary,
) bool {
	if !strings.EqualFold(strings.TrimSpace(previous.Confidence), "possible") ||
		!strings.EqualFold(strings.TrimSpace(previous.AssetType), "file") ||
		!strings.EqualFold(strings.TrimSpace(previous.Category), "ai_workspace") ||
		!strings.EqualFold(strings.TrimSpace(previous.AssetClass), "ai_artifact") {
		return false
	}
	for index := range discovered {
		candidate := &discovered[index]
		if !strings.EqualFold(strings.TrimSpace(candidate.Confidence), "confirmed") ||
			!strings.EqualFold(strings.TrimSpace(candidate.AssetType), "application") ||
			!strings.EqualFold(strings.TrimSpace(candidate.AssetClass), "ai_application") ||
			!hasConfirmedLocalConversationEvidence(*candidate) {
			continue
		}
		for _, fallbackEvidence := range previous.EvidenceDetails {
			if !strings.EqualFold(strings.TrimSpace(fallbackEvidence.Channel), "filesystem") ||
				strings.TrimSpace(fallbackEvidence.Path) == "" ||
				strings.TrimSpace(fallbackEvidence.Source) == "" {
				continue
			}
			fallbackPath := filepath.Clean(strings.TrimSpace(fallbackEvidence.Path))
			for _, candidateEvidence := range candidate.EvidenceDetails {
				if !strings.EqualFold(strings.TrimSpace(candidateEvidence.Channel), "filesystem") ||
					strings.TrimSpace(candidateEvidence.Path) == "" ||
					!strings.EqualFold(
						strings.TrimSpace(candidateEvidence.Source),
						strings.TrimSpace(fallbackEvidence.Source),
					) {
					continue
				}
				if filepath.Clean(strings.TrimSpace(candidateEvidence.Path)) == fallbackPath {
					return true
				}
			}
		}
	}
	return false
}

func hasConfirmedLocalConversationEvidence(asset telemetry.AssetSummary) bool {
	for _, evidence := range asset.EvidenceDetails {
		if strings.EqualFold(strings.TrimSpace(evidence.Channel), "local_app_data") &&
			strings.EqualFold(strings.TrimSpace(evidence.Confidence), "confirmed") {
			return true
		}
	}
	return false
}

func assetNameIdentity(asset telemetry.AssetSummary) string {
	name := strings.ToLower(strings.TrimSpace(asset.Name))
	category := strings.ToLower(strings.TrimSpace(asset.Category))
	if name == "" {
		return ""
	}
	switch category {
	case "browser", "desktop_app", "desktop_assistant", "browser_agent", "cli_agent",
		"ide_extension", "agent_framework", "ai_application":
		return "app:" + name + "\x00" + category
	default:
		return ""
	}
}

func assetCatalogIdentity(asset telemetry.AssetSummary) string {
	switch asset.AssetType {
	case "process", "binary":
		if executable := proxypolicy.CanonicalProcessPath(asset.Executable); executable != "" {
			return "exe:" + executable
		}
		if binary := proxypolicy.CanonicalProcessPath(asset.BinaryPath); binary != "" {
			return "binary:" + binary
		}
	case "ide_extension", "browser_extension":
		if extensionID := strings.ToLower(strings.TrimSpace(asset.ExtensionID)); extensionID != "" {
			return "extension:" + extensionID
		}
		if installPath := proxypolicy.CanonicalProcessPath(asset.InstallPath); installPath != "" {
			return "extension-path:" + installPath
		}
	case "config", "package", "file":
		// Desktop applications discovered as file evidence still need to join
		// their process observation. Extension/config rows use their own durable
		// identity because their host executable is shared by many assets.
		if isApplicationCategory(asset.Category) {
			if executable := proxypolicy.CanonicalProcessPath(asset.Executable); executable != "" {
				return "exe:" + executable
			}
		}
	}

	if executable := proxypolicy.CanonicalProcessPath(asset.Executable); executable != "" &&
		(asset.AssetType == "process" || asset.AssetType == "binary" || isApplicationCategory(asset.Category)) {
		return "exe:" + executable
	}
	if binary := proxypolicy.CanonicalProcessPath(asset.BinaryPath); binary != "" {
		return "binary:" + binary
	}
	id := strings.TrimSpace(asset.ID)
	if id != "" {
		return "id:" + id
	}
	name := strings.ToLower(strings.TrimSpace(firstCatalogValue(asset.Name, asset.DisplayName)))
	if name == "" {
		return ""
	}
	return "name:" + name + "\x00" + strings.ToLower(strings.TrimSpace(asset.Category))
}

func isApplicationCategory(category string) bool {
	switch strings.ToLower(strings.TrimSpace(category)) {
	case "browser", "desktop_app", "desktop_assistant", "browser_agent", "cli_agent",
		"agent_framework", "ai_application":
		return true
	default:
		return false
	}
}

func firstCatalogValue(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func mergeCatalogAsset(existing, incoming telemetry.AssetSummary) telemetry.AssetSummary {
	// Incoming assets usually come from the newest scan. Keep richer fields from
	// either side while independently retaining the strongest asset type and
	// confidence evidence. A high-confidence file observation must not downgrade
	// a running process, and a lower-confidence file observation must not erase
	// confirmed runtime evidence.
	merged := incoming
	if assetTypeRank(existing.AssetType) > assetTypeRank(incoming.AssetType) {
		merged.AssetType = existing.AssetType
	}
	if assetConfidenceQuality(existing.Confidence, existing.ConfidenceScore) >
		assetConfidenceQuality(incoming.Confidence, incoming.ConfidenceScore) {
		merged.Confidence = existing.Confidence
		merged.ConfidenceScore = existing.ConfidenceScore
		merged.ConfidenceReason = existing.ConfidenceReason
	}
	if existing.Category != "" && incoming.Category == "" {
		merged.Category = existing.Category
	}
	if existing.AssetClass != "" && incoming.AssetClass == "" {
		merged.AssetClass = existing.AssetClass
	}
	if existing.AppID != "" && incoming.AppID == "" {
		merged.AppID = existing.AppID
	}
	if existing.TeamID != "" && incoming.TeamID == "" {
		merged.TeamID = existing.TeamID
	}
	if existing.Executable != "" && incoming.Executable == "" {
		merged.Executable = existing.Executable
	}
	if existing.Executable != "" && preferExistingExecutable(existing.Executable, merged.Executable) {
		merged.Executable = existing.Executable
	}
	if existing.InstallPath != "" && incoming.InstallPath == "" {
		merged.InstallPath = existing.InstallPath
	}
	if existing.ProcessName != "" && incoming.ProcessName == "" {
		merged.ProcessName = existing.ProcessName
	}
	if existing.PID != 0 && incoming.PID == 0 {
		merged.PID = existing.PID
	}
	if existing.Version != "" && incoming.Version == "" {
		merged.Version = existing.Version
	}
	if existing.Description != "" && incoming.Description == "" {
		merged.Description = existing.Description
	}
	if existing.Risk != nil && incoming.Risk == nil {
		merged.Risk = existing.Risk
	}
	if existing.Liveness == "inactive" || incoming.Liveness == "inactive" {
		// A process-only refresh explicitly marks assets whose former runtime
		// process is no longer present. That observation is newer than a
		// persisted running record and must not be overwritten by it.
		merged.Running = false
		merged.PID = 0
		merged.ProcessName = ""
		merged.Liveness = "inactive"
	} else {
		merged.Running = existing.Running || incoming.Running
		if merged.Running {
			merged.Liveness = "running"
		}
	}
	merged.ProxyEnabled = existing.ProxyEnabled || incoming.ProxyEnabled
	merged.ProxyManageable = existing.ProxyManageable || incoming.ProxyManageable
	merged.SkillCount = max(existing.SkillCount, incoming.SkillCount)
	merged.Skills = append([]telemetry.AssetSkill(nil), existing.Skills...)
	seenSkills := make(map[string]bool, len(merged.Skills)+len(incoming.Skills))
	for _, skill := range merged.Skills {
		seenSkills[skill.Name+"\x00"+skill.FilePath] = true
	}
	for _, skill := range incoming.Skills {
		key := skill.Name + "\x00" + skill.FilePath
		if !seenSkills[key] {
			seenSkills[key] = true
			merged.Skills = append(merged.Skills, skill)
		}
	}
	merged.SkillCount = max(merged.SkillCount, len(merged.Skills))
	merged.LocalSessions = mergeAssetLocalSessions(existing.LocalSessions, incoming.LocalSessions)
	merged.Evidence = appendUniqueAssets(existing.Evidence, incoming.Evidence...)
	merged.EvidenceDetails = appendUniqueEvidence(incoming.EvidenceDetails, existing.EvidenceDetails)
	merged.Capabilities = appendUniqueAssets(existing.Capabilities, incoming.Capabilities...)
	merged.ObservedDomains = appendUniqueAssets(existing.ObservedDomains, incoming.ObservedDomains...)
	if existing.FirstSeen.Before(merged.FirstSeen) || merged.FirstSeen.IsZero() {
		merged.FirstSeen = existing.FirstSeen
	}
	if existing.LastSeen.After(merged.LastSeen) {
		merged.LastSeen = existing.LastSeen
	}
	if len(existing.Details) > 0 {
		if merged.Details == nil {
			merged.Details = make(map[string]string, len(existing.Details))
		}
		for key, value := range existing.Details {
			if strings.TrimSpace(merged.Details[key]) == "" && strings.TrimSpace(value) != "" {
				merged.Details[key] = value
			}
		}
	}
	return merged
}

func mergeAssetLocalSessions(
	existing, incoming []telemetry.AssetLocalSession,
) []telemetry.AssetLocalSession {
	if len(existing) == 0 && len(incoming) == 0 {
		return nil
	}
	byID := make(map[string]telemetry.AssetLocalSession, len(existing)+len(incoming))
	add := func(items []telemetry.AssetLocalSession) {
		for _, item := range items {
			id := strings.TrimSpace(item.ID)
			if id == "" {
				continue
			}
			item.ID = id
			previous, exists := byID[id]
			if !exists ||
				item.UpdatedAt.After(previous.UpdatedAt) ||
				(item.UpdatedAt.Equal(previous.UpdatedAt) &&
					(assetLocalSessionMessageCount(item) >
						assetLocalSessionMessageCount(previous) ||
						assetLocalSessionMessageCount(item) ==
							assetLocalSessionMessageCount(previous) &&
							assetLocalSessionContentChars(item.Content) >
								assetLocalSessionContentChars(previous.Content))) {
				byID[id] = item
			}
		}
	}
	add(existing)
	add(incoming)
	result := make([]telemetry.AssetLocalSession, 0, len(byID))
	for _, item := range byID {
		result = append(result, item)
	}
	sort.Slice(result, func(left, right int) bool {
		if !result[left].UpdatedAt.Equal(result[right].UpdatedAt) {
			return result[left].UpdatedAt.After(result[right].UpdatedAt)
		}
		return result[left].ID < result[right].ID
	})
	return result
}

func assetLocalSessionMessageCount(session telemetry.AssetLocalSession) int {
	if session.Content != nil && len(session.Content.Messages) > 0 {
		return len(session.Content.Messages)
	}
	return session.UserMessages + session.AssistantMessages
}

func assetLocalSessionContentChars(content *telemetry.AIContentStructure) int {
	if content == nil {
		return 0
	}
	count := 0
	for _, message := range content.Messages {
		count += len(message.Content)
	}
	return count
}

func assetConfidenceQuality(confidence string, score int) int {
	return assetConfidenceRank(confidence)*1000 + min(999, max(0, score))
}

func assetConfidenceRank(confidence string) int {
	switch strings.ToLower(strings.TrimSpace(confidence)) {
	case "confirmed":
		return 3
	case "possible":
		return 2
	case "ghost":
		return 1
	default:
		return 0
	}
}

func assetTypeRank(assetType string) int {
	switch strings.ToLower(strings.TrimSpace(assetType)) {
	case "process":
		return 7
	case "binary", "application":
		return 6
	case "ide_extension", "browser_extension":
		return 5
	case "config":
		return 4
	case "package":
		return 3
	case "file":
		return 2
	default:
		return 1
	}
}

func preferExistingExecutable(existing, incoming string) bool {
	if incoming == "" {
		return true
	}
	incomingTemporary := strings.Contains(strings.ToLower(incoming), "code_sign_clone") ||
		strings.Contains(incoming, "/System/Volumes/Preboot/Cryptexes/")
	existingTemporary := strings.Contains(strings.ToLower(existing), "code_sign_clone") ||
		strings.Contains(existing, "/System/Volumes/Preboot/Cryptexes/")
	return incomingTemporary && !existingTemporary
}

// normalizeAssetCatalogIDs replaces temporary launch, update and preboot
// locations with the application's stable catalog name. Executable paths are
// already canonicalized separately; without this step a running Chrome update
// clone could become the persisted asset primary key and change on the next
// scan even though it is the same installed application.
func normalizeAssetCatalogIDs(items []telemetry.AssetSummary) []telemetry.AssetSummary {
	result := make([]telemetry.AssetSummary, 0, len(items))
	byID := make(map[string]int, len(items))
	for _, asset := range items {
		if temporaryAssetIdentity(asset.ID) {
			candidate := strings.ToLower(strings.TrimSpace(asset.Name))
			if candidate != "" {
				asset.ID = candidate
				if asset.Identity == "" || temporaryAssetIdentity(asset.Identity) {
					asset.Identity = candidate
				}
			}
		}
		asset.ID = canonicalAssetCatalogID(asset.ID)
		asset.Identity = canonicalAssetCatalogID(asset.Identity)
		if index, found := byID[asset.ID]; found {
			result[index] = mergeCatalogAsset(result[index], asset)
			continue
		}
		byID[asset.ID] = len(result)
		result = append(result, asset)
	}
	return result
}

func canonicalAssetCatalogID(value string) string {
	value = strings.TrimSpace(value)
	for _, prefix := range []string{"process:", "file:", "program:"} {
		if strings.HasPrefix(strings.ToLower(value), prefix) {
			path := value[len(prefix):]
			if windowsAbsolutePath(path) {
				return prefix + strings.ToLower(path)
			}
		}
	}
	if windowsAbsolutePath(value) {
		return strings.ToLower(value)
	}
	return value
}

func windowsAbsolutePath(value string) bool {
	if strings.HasPrefix(value, `\\`) {
		return true
	}
	return len(value) >= 3 &&
		((value[0] >= 'a' && value[0] <= 'z') || (value[0] >= 'A' && value[0] <= 'Z')) &&
		value[1] == ':' &&
		(value[2] == '\\' || value[2] == '/')
}

func ensureAssetReviewQueue(
	existing []telemetry.AssetReviewItem,
	assets []telemetry.AssetSummary,
) []telemetry.AssetReviewItem {
	result := append([]telemetry.AssetReviewItem(nil), existing...)
	seen := make(map[string]bool, len(result)+len(assets))
	for _, item := range result {
		seen[strings.ToLower(strings.TrimSpace(item.Name))] = true
	}
	for _, asset := range assets {
		if strings.ToLower(strings.TrimSpace(asset.Category)) != "ai_workspace" ||
			strings.ToLower(strings.TrimSpace(asset.Confidence)) != "possible" ||
			strings.TrimSpace(asset.Liveness) != "declared_only" {
			continue
		}
		name := strings.TrimSpace(firstCatalogValue(asset.DisplayName, asset.Name))
		if name == "" || seen[strings.ToLower(name)] {
			continue
		}
		path := strings.TrimSpace(asset.InstallPath)
		if path == "" {
			for _, evidence := range asset.EvidenceDetails {
				if strings.TrimSpace(evidence.Path) != "" {
					path = strings.TrimSpace(evidence.Path)
					break
				}
			}
		}
		seen[strings.ToLower(name)] = true
		result = append(result, telemetry.AssetReviewItem{
			Name: name, Path: path, Score: 40,
			Signals: []string{
				"workspace evidence without a verified installed host",
				"requires operator confirmation before trust",
			},
		})
	}
	return result
}

func temporaryAssetIdentity(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	return strings.Contains(value, "code_sign_clone") ||
		strings.Contains(value, "/system/volumes/preboot/")
}

func appendUniqueAssets(values []string, extra ...string) []string {
	seen := make(map[string]bool, len(values)+len(extra))
	result := make([]string, 0, len(values)+len(extra))
	for _, value := range append(append([]string(nil), values...), extra...) {
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		result = append(result, value)
	}
	return result
}

func appendUniqueEvidence(first, second []telemetry.AssetEvidence) []telemetry.AssetEvidence {
	seen := make(map[string]bool, len(first)+len(second))
	result := make([]telemetry.AssetEvidence, 0, len(first)+len(second))
	for _, evidence := range append(append([]telemetry.AssetEvidence(nil), first...), second...) {
		key := evidence.Channel + "\x00" + evidence.Source + "\x00" + evidence.Path + "\x00" + evidence.Proof
		if seen[key] {
			continue
		}
		seen[key] = true
		result = append(result, evidence)
	}
	return result
}

func assetFingerprint(assets []telemetry.AssetSummary) [sha256.Size]byte {
	compact := make([]telemetry.AssetSummary, len(assets))
	copy(compact, assets)
	for index := range compact {
		// Local history is terminal-only visualization data and is not part of
		// the management inventory payload. Changes to it must not retrigger a
		// platform publish.
		compact[index].LocalSessions = nil
		if len(compact[index].Skills) == 0 {
			continue
		}
		skills := make([]telemetry.AssetSkill, len(compact[index].Skills))
		copy(skills, compact[index].Skills)
		for skillIndex := range skills {
			skills[skillIndex].Content = ""
			skills[skillIndex].Files = nil
		}
		compact[index].Skills = skills
	}
	encoded, _ := json.Marshal(compact)
	return sha256.Sum256(encoded)
}

// persistentAssetFingerprint ignores fields that legitimately change on each
// process-only refresh. A running PID or last-seen timestamp is already kept
// in dedicated process/runtime stores and does not justify rewriting the full
// persisted asset and Skill catalog.
func persistentAssetFingerprint(assets []telemetry.AssetSummary) [sha256.Size]byte {
	compact := make([]telemetry.AssetSummary, len(assets))
	copy(compact, assets)
	for index := range compact {
		compact[index].Running = false
		compact[index].PID = 0
		compact[index].Liveness = ""
		compact[index].LastSeen = time.Time{}
		compact[index].Status = ""
		compact[index].ProxyEnabled = false
		compact[index].NetworkRequests = 0
		compact[index].NetworkBytes = 0
		compact[index].LastNetworkAt = time.Time{}
		if len(compact[index].ObservedDomains) > 0 {
			domains := append([]string(nil), compact[index].ObservedDomains...)
			sort.Strings(domains)
			compact[index].ObservedDomains = domains
		}
		observations := make([]telemetry.DomainObservation, len(compact[index].DomainObservations))
		copy(observations, compact[index].DomainObservations)
		for observation := range observations {
			observations[observation].FirstSeen = time.Time{}
			observations[observation].LastSeen = time.Time{}
			observations[observation].RequestCount = 0
			sources := append([]string(nil), observations[observation].Sources...)
			sort.Strings(sources)
			observations[observation].Sources = sources
		}
		sort.Slice(observations, func(i, j int) bool {
			return observations[i].Host < observations[j].Host
		})
		compact[index].DomainObservations = observations
		if len(compact[index].Skills) == 0 {
			continue
		}
		skills := make([]telemetry.AssetSkill, len(compact[index].Skills))
		copy(skills, compact[index].Skills)
		for skillIndex := range skills {
			skills[skillIndex].Content = ""
			skills[skillIndex].Files = nil
		}
		compact[index].Skills = skills
	}
	encoded, _ := json.Marshal(compact)
	return sha256.Sum256(encoded)
}

func reportAssetFingerprint(report Report) [sha256.Size]byte {
	encoded, _ := json.Marshal(report)
	return sha256.Sum256(encoded)
}

func domainCatalogFingerprint(store *telemetry.Store) [sha256.Size]byte {
	domains, observations := store.DomainCatalog()
	encoded, _ := json.Marshal(struct {
		Domains      []string                      `json:"domains"`
		Observations []telemetry.DomainObservation `json:"observations"`
	}{Domains: domains, Observations: observations})
	return sha256.Sum256(encoded)
}

func domainCatalogPublishFingerprint(store *telemetry.Store) [sha256.Size]byte {
	domains, observations := store.DomainCatalog()
	stable := make([]telemetry.DomainObservation, len(observations))
	copy(stable, observations)
	for index := range stable {
		stable[index].FirstSeen = time.Time{}
		stable[index].LastSeen = time.Time{}
		stable[index].RequestCount = 0
		sources := append([]string(nil), stable[index].Sources...)
		sort.Strings(sources)
		stable[index].Sources = sources
	}
	sort.Slice(stable, func(i, j int) bool {
		return stable[i].Host < stable[j].Host
	})
	encoded, _ := json.Marshal(struct {
		Domains      []string                      `json:"domains"`
		Observations []telemetry.DomainObservation `json:"observations"`
	}{Domains: domains, Observations: stable})
	return sha256.Sum256(encoded)
}

func processCatalogFingerprint(store *telemetry.Store) [sha256.Size]byte {
	encoded, _ := json.Marshal(store.CurrentProcesses())
	return sha256.Sum256(encoded)
}

func processCatalogPublishFingerprint(store *telemetry.Store) [sha256.Size]byte {
	processes := append([]telemetry.ProcessInfo(nil), store.CurrentProcesses()...)
	for index := range processes {
		processes[index].PID = 0
	}
	encoded, _ := json.Marshal(processes)
	return sha256.Sum256(encoded)
}

func observeAssetProcesses(store *telemetry.Store, discovered []telemetry.AssetSummary) {
	if store == nil {
		return
	}
	processes := make([]telemetry.ProcessInfo, 0, len(discovered))
	for _, asset := range discovered {
		if !asset.Running {
			continue
		}
		executable := strings.TrimSpace(asset.Executable)
		if executable == "" {
			executable = strings.TrimSpace(asset.BinaryPath)
		}
		if executable == "" {
			continue
		}
		processes = append(processes, telemetry.ProcessInfo{
			PID:        asset.PID,
			Name:       firstCatalogValue(asset.ProcessName, asset.DisplayName, asset.Name),
			Executable: executable,
			AppID:      asset.AppID,
			TeamID:     asset.TeamID,
		})
	}
	store.ObserveProcesses(processes, 30*time.Second)
}
