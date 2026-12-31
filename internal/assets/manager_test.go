package assets

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"agentic-agent/internal/telemetry"
)

type fakeScanner struct {
	assets []telemetry.AssetSummary
	err    error
	modes  *[]ScanMode
}

type measuredScanner struct {
	fakeScanner
	metrics ScanMetrics
}

func (scanner *measuredScanner) LastScanMetrics() ScanMetrics {
	return scanner.metrics
}

type reporterScanner struct {
	assets []telemetry.AssetSummary
	report Report
}

func (scanner *reporterScanner) Scan(context.Context, ScanMode) ([]telemetry.AssetSummary, error) {
	return scanner.assets, nil
}

func (scanner *reporterScanner) LastReport() Report {
	return scanner.report
}

func (scanner fakeScanner) Scan(_ context.Context, mode ScanMode) ([]telemetry.AssetSummary, error) {
	if scanner.modes != nil {
		*scanner.modes = append(*scanner.modes, mode)
	}
	return scanner.assets, scanner.err
}

type fakePublisher struct {
	called bool
	calls  int
	assets int
}

type standalonePublisher struct {
	fakePublisher
}

func (*standalonePublisher) ManagementConfigured() bool { return false }

type gatedPublisher struct {
	started chan struct{}
	release chan struct{}
}

type blockingScanner struct {
	started chan struct{}
	release chan struct{}
}

type modeReportingScanner struct {
	modes chan ScanMode
}

func (scanner modeReportingScanner) Scan(ctx context.Context, mode ScanMode) ([]telemetry.AssetSummary, error) {
	select {
	case scanner.modes <- mode:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return nil, nil
}

type slowFullScanScanner struct {
	fullStarted  chan time.Time
	fullFinished chan time.Time
}

func (scanner slowFullScanScanner) Scan(ctx context.Context, mode ScanMode) ([]telemetry.AssetSummary, error) {
	if mode != ScanFull {
		return nil, nil
	}
	select {
	case scanner.fullStarted <- time.Now():
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	timer := time.NewTimer(40 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	select {
	case scanner.fullFinished <- time.Now():
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return nil, nil
}

type channelMeasuredScanner struct {
	modes   chan ScanMode
	metrics ScanMetrics
}

func (scanner channelMeasuredScanner) Scan(ctx context.Context, mode ScanMode) ([]telemetry.AssetSummary, error) {
	select {
	case scanner.modes <- mode:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return nil, nil
}

func (scanner channelMeasuredScanner) LastScanMetrics() ScanMetrics {
	return scanner.metrics
}

type refreshingConversationScanner struct {
	busy      bool
	calls     int
	snapshots []LocalConversationSnapshot
}

func (*refreshingConversationScanner) Scan(context.Context, ScanMode) ([]telemetry.AssetSummary, error) {
	return nil, nil
}

func (scanner *refreshingConversationScanner) RefreshLocalConversations(
	context.Context,
) ([]LocalConversationSnapshot, error) {
	scanner.calls++
	if scanner.busy {
		return nil, ErrLocalConversationRefreshBusy
	}
	return scanner.snapshots, nil
}

func (scanner blockingScanner) Scan(ctx context.Context, _ ScanMode) ([]telemetry.AssetSummary, error) {
	select {
	case scanner.started <- struct{}{}:
	default:
	}
	select {
	case <-scanner.release:
		return nil, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

type notifyingPublisher struct {
	called chan struct{}
}

func (publisher notifyingPublisher) PublishAssetInventory(context.Context, []telemetry.AssetSummary, time.Time) error {
	select {
	case publisher.called <- struct{}{}:
	default:
	}
	return nil
}

func (publisher gatedPublisher) PublishAssetInventory(context.Context, []telemetry.AssetSummary, time.Time) error {
	select {
	case publisher.started <- struct{}{}:
	default:
	}
	<-publisher.release
	return nil
}

func waitForPublisher(t *testing.T, manager *Manager) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		manager.publishMu.Lock()
		done := !manager.publishRunning && manager.pendingPublish == nil
		manager.publishMu.Unlock()
		if done {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("asset publisher did not become idle")
		}
		time.Sleep(time.Millisecond)
	}
}

func (publisher *fakePublisher) PublishAssetInventory(_ context.Context, assets []telemetry.AssetSummary, _ time.Time) error {
	publisher.called = true
	publisher.calls++
	publisher.assets = len(assets)
	return nil
}

func TestManagerPublishesDiscoveredAssets(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	publisher := &fakePublisher{}
	var modes []ScanMode
	manager := NewManager(fakeScanner{modes: &modes, assets: []telemetry.AssetSummary{
		{ID: "agent", Name: "agent", DisplayName: "Agent", Confidence: "confirmed", AssetType: "process"},
	}}, store, publisher, time.Minute, 5*time.Minute, time.Second)
	manager.Refresh(context.Background(), ScanFull)
	waitForPublisher(t, manager)

	if len(store.Snapshot(telemetry.ResourceSnapshot{}).Assets) != 1 {
		t.Fatalf("assets = %#v", store.Snapshot(telemetry.ResourceSnapshot{}).Assets)
	}
	if !publisher.called || publisher.assets != 1 {
		t.Fatalf("publisher = %#v", publisher)
	}
	if len(modes) != 1 || modes[0] != ScanFull {
		t.Fatalf("scan modes = %#v", modes)
	}
}

func TestManagerPublishesPersistedInventoryWithoutScanner(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	scannedAt := time.Now().Add(-time.Minute).UTC()
	store.ReplaceAssets([]telemetry.AssetSummary{{
		ID:          "persisted-agent",
		Name:        "persisted-agent",
		DisplayName: "Persisted Agent",
		Confidence:  "confirmed",
		AssetType:   "process",
	}}, scannedAt)
	published := make(chan struct{}, 1)
	publisher := notifyingPublisher{called: published}
	manager := NewManager(nil, store, publisher, time.Minute, 5*time.Minute, time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	manager.Start(ctx)
	select {
	case <-published:
	case <-time.After(2 * time.Second):
		t.Fatal("persisted inventory was not republished after manager start")
	}
	waitForPublisher(t, manager)
	if got := len(store.Assets()); got != 1 {
		t.Fatalf("persisted inventory count = %d, want 1", got)
	}
}

func TestMergeProcessScanReportPreservesFullCoverage(t *testing.T) {
	full := Report{
		Coverage: telemetry.AssetCoverage{
			Complete:     true,
			ScannedRoots: []string{"processes", "filesystem", "skills"},
			OutOfScope:   []string{"remote_cloud_agents"},
		},
		ReviewQueue: []telemetry.AssetReviewItem{{Name: "reviewed-agent", Score: 10}},
	}
	process := Report{
		Coverage: telemetry.AssetCoverage{
			Complete: false,
			Issues: []telemetry.AssetScanIssue{
				{Surface: "processes", Status: "unavailable", Reason: "process timeout"},
				{Surface: "inventory", Status: "truncated", Reason: "stale process-only truncation"},
			},
		},
	}
	merged := mergeProcessScanReport(full, process)
	if len(merged.Coverage.Issues) != 1 ||
		merged.Coverage.Issues[0].Surface != "processes" ||
		merged.Coverage.Issues[0].Reason != "process timeout" {
		t.Fatalf("merged issues = %#v", merged.Coverage.Issues)
	}
	if merged.Coverage.Complete ||
		!slices.Equal(merged.Coverage.ScannedRoots, full.Coverage.ScannedRoots) ||
		!slices.Equal(merged.Coverage.OutOfScope, full.Coverage.OutOfScope) ||
		len(merged.ReviewQueue) != 1 {
		t.Fatalf("full coverage was not preserved: %#v", merged)
	}

	merged = mergeProcessScanReport(full, Report{})
	if !merged.Coverage.Complete || len(merged.Coverage.Issues) != 0 {
		t.Fatalf("successful process refresh did not clear process issues: %#v", merged.Coverage)
	}
}

func TestManagerKeepsLocalInventoryWithoutFlaggingStandaloneSync(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	publisher := &standalonePublisher{}
	manager := NewManager(fakeScanner{assets: []telemetry.AssetSummary{{
		ID: "local-agent", Name: "local-agent", DisplayName: "Local Agent",
		Confidence: "confirmed", AssetType: "process",
	}}}, store, publisher, time.Minute, 5*time.Minute, time.Second)
	manager.Refresh(context.Background(), ScanFull)
	waitForPublisher(t, manager)
	snapshot := store.Snapshot(telemetry.ResourceSnapshot{})
	if len(snapshot.Assets) != 1 || snapshot.AssetScan.SyncError != "" {
		t.Fatalf("standalone inventory = %#v sync_error=%q", snapshot.Assets, snapshot.AssetScan.SyncError)
	}
	if publisher.calls != 0 {
		t.Fatalf("standalone publisher calls = %d", publisher.calls)
	}
	manager.mu.Lock()
	published := manager.hasPublished
	manager.mu.Unlock()
	if !published {
		t.Fatal("standalone inventory did not advance its local publish fingerprint")
	}
}

func TestManagerCanPauseFullScansWhileKeepingProcessDiscovery(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	modes := make(chan ScanMode, 8)
	manager := NewManager(modeReportingScanner{modes: modes}, store, nil, 10*time.Millisecond, 10*time.Millisecond, time.Second)
	manager.SetFullScanEnabled(false)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	manager.Start(ctx)
	for index := 0; index < 4; index++ {
		select {
		case mode := <-modes:
			if mode != ScanProcesses {
				t.Fatalf("scan mode %d = %q, want process-only discovery", index, mode)
			}
		case <-time.After(time.Second):
			t.Fatal("process-only asset discovery did not run")
		}
	}
}

func TestManagerIngestsUserSessionInventory(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	publisher := &fakePublisher{}
	manager := NewManager(fakeScanner{}, store, publisher, time.Minute, time.Hour, time.Second)
	scannedAt := time.Now().UTC()
	err := manager.Ingest(context.Background(), InventorySubmission{
		Assets:     []telemetry.AssetSummary{{ID: "user-agent", Name: "User Agent", Confidence: "confirmed", AssetType: "config"}},
		Report:     Report{Coverage: telemetry.AssetCoverage{Complete: true}},
		ScannedAt:  scannedAt,
		CPUPercent: 3.2,
	})
	if err != nil {
		t.Fatal(err)
	}
	waitForPublisher(t, manager)
	snapshot := store.Snapshot(telemetry.ResourceSnapshot{})
	if len(snapshot.Assets) != 1 || snapshot.AssetScan.LastMode != "full-user" {
		t.Fatalf("user inventory was not ingested: %#v", snapshot.AssetScan)
	}
	if publisher.calls != 1 {
		t.Fatalf("user inventory was not published: %#v", publisher)
	}
	if snapshot.AssetScan.CPUPercent != 3.2 ||
		snapshot.AssetScan.CPUBudgetPercent != DefaultCPUBudgetPercent ||
		snapshot.AssetScan.NextDelayMS != time.Hour.Milliseconds() {
		t.Fatalf("user inventory scan metrics = %#v", snapshot.AssetScan)
	}
}

func TestManagerIngestPublishesRunningProcessState(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	manager := NewManager(fakeScanner{}, store, nil, time.Minute, time.Hour, time.Second)
	now := time.Now().UTC()
	executable := "/opt/example-agent/bin/example-agent"
	if err := manager.Ingest(context.Background(), InventorySubmission{
		Assets: []telemetry.AssetSummary{{
			ID: "example-agent", Name: "example-agent", Confidence: "confirmed",
			AssetType: "process", Category: "cli_agent", Executable: executable, Running: true,
		}},
		Report:           Report{Coverage: telemetry.AssetCoverage{Complete: true}},
		ProcessPaths:     map[int]string{77: executable},
		ProcessParents:   map[int]int{77: 1},
		ProcessScannedAt: now,
		ScannedAt:        now,
	}); err != nil {
		t.Fatal(err)
	}
	store.BeginWithOptions("agent-flow", telemetry.BeginOptions{
		Mode: "local_mitm",
		Process: telemetry.ProcessInfo{
			PID: 77, Name: "example-agent", Executable: executable,
		},
	})
	snapshot := store.Snapshot(telemetry.ResourceSnapshot{})
	if snapshot.ProgramScanAt == nil || !snapshot.ProgramScanAt.Equal(now) {
		t.Fatalf("process scan time = %v, want %s", snapshot.ProgramScanAt, now)
	}
	for _, process := range snapshot.Processes {
		if process.ProgramPath == executable {
			if process.Running == nil || !*process.Running || process.PID != 77 {
				t.Fatalf("running process summary = %#v", process)
			}
			return
		}
	}
	t.Fatalf("ingested process missing from snapshot: %#v", snapshot.Processes)
}

func TestManagerIngestsExplicitUnlimitedUserSessionBudget(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	manager := NewManager(fakeScanner{}, store, nil, time.Minute, time.Hour, time.Second)
	budget := 0.0
	err := manager.Ingest(context.Background(), InventorySubmission{
		Assets:           []telemetry.AssetSummary{{ID: "unlimited-agent", Name: "Unlimited Agent", Confidence: "confirmed", AssetType: "config"}},
		Report:           Report{Coverage: telemetry.AssetCoverage{Complete: true}},
		ScannedAt:        time.Now().UTC(),
		CPUPercent:       98.7,
		CPUBudgetPercent: &budget,
	})
	if err != nil {
		t.Fatal(err)
	}
	snapshot := store.Snapshot(telemetry.ResourceSnapshot{})
	if snapshot.AssetScan.CPUBudgetPercent != 0 ||
		snapshot.AssetScan.CPUPercent != 98.7 {
		t.Fatalf("unlimited user inventory scan metrics = %#v", snapshot.AssetScan)
	}
}

func TestManagerProcessIngestPublishesQuickAppsWithoutDroppingFullCatalog(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	manager := NewManager(fakeScanner{}, store, nil, time.Minute, time.Hour, time.Second)
	fullAt := time.Now().UTC().Add(-time.Minute)
	if err := manager.Ingest(context.Background(), InventorySubmission{
		Mode: ScanFull,
		Assets: []telemetry.AssetSummary{
			{
				ID: "chatgpt", Name: "ChatGPT Desktop", DisplayName: "ChatGPT",
				Confidence: "confirmed", AssetType: "application", Category: "desktop_app",
				Executable: "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT", Running: false,
			},
			{
				ID: "skill-review", Name: "review", Confidence: "confirmed",
				AssetType: "skill", Category: "skill",
			},
		},
		Report: Report{Coverage: telemetry.AssetCoverage{
			Complete: true, ScannedRoots: []string{"processes", "filesystem", "skills"},
		}},
		ScannedAt: fullAt,
	}); err != nil {
		t.Fatal(err)
	}

	if err := manager.Ingest(context.Background(), InventorySubmission{
		Mode: ScanProcesses,
		Assets: []telemetry.AssetSummary{{
			ID: "chatgpt", Name: "ChatGPT Desktop", DisplayName: "ChatGPT",
			Confidence: "confirmed", AssetType: "application", Category: "desktop_app",
			Executable: "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT", Running: true,
		}},
		Report: Report{Coverage: telemetry.AssetCoverage{
			Complete: false,
			Issues: []telemetry.AssetScanIssue{{
				Surface: "metadata_scan", Status: "pending",
				Reason: "process inventory published while the full metadata scan is pending",
			}},
		}},
		ScannedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	snapshot := store.Snapshot(telemetry.ResourceSnapshot{})
	if snapshot.AssetScan.LastMode != "process-user" {
		t.Fatalf("process inventory mode = %q, want process-user", snapshot.AssetScan.LastMode)
	}
	if !snapshot.AssetScan.Coverage.Complete {
		t.Fatalf("quick process refresh invalidated previous complete coverage: %#v", snapshot.AssetScan.Coverage)
	}
	if len(snapshot.Assets) != 2 {
		t.Fatalf("quick process refresh dropped full catalog entries: %#v", snapshot.Assets)
	}
	var chatGPT, skillFound bool
	for _, asset := range snapshot.Assets {
		switch asset.ID {
		case "chatgpt":
			chatGPT = asset.Running
		case "skill-review":
			skillFound = true
		}
	}
	if !chatGPT || !skillFound {
		t.Fatalf("quick refresh did not update liveness while preserving skills: %#v", snapshot.Assets)
	}
}

func TestManagerIngestNormalizesTemporaryIdentityAndQueuesWorkspaceReview(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	publisher := &fakePublisher{}
	manager := NewManager(fakeScanner{}, store, publisher, time.Minute, time.Hour, time.Second)
	err := manager.Ingest(context.Background(), InventorySubmission{
		Assets: []telemetry.AssetSummary{
			{
				ID:   "/private/tmp/com.google.Chrome.code_sign_clone/google chrome",
				Name: "google-chrome", DisplayName: "Google Chrome",
				Confidence: "confirmed", AssetType: "process", Category: "browser",
				Executable: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			},
			{
				ID:   "deepseek-harness-workspace",
				Name: "deepseek-harness-workspace", DisplayName: "DeepSeek Harness Workspace",
				Confidence: "possible", AssetType: "file", Category: "ai_workspace",
				Liveness: "declared_only",
				EvidenceDetails: []telemetry.AssetEvidence{{
					Channel: "filesystem", Path: "/Users/example/.dsh/profiles/desktop/package.json",
				}},
			},
		},
		Report:    Report{Coverage: telemetry.AssetCoverage{Complete: true}},
		ScannedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	waitForPublisher(t, manager)
	snapshot := store.Snapshot(telemetry.ResourceSnapshot{})
	foundChrome := false
	for _, asset := range snapshot.Assets {
		if asset.Name == "google-chrome" {
			foundChrome = true
			if asset.ID != "google-chrome" {
				t.Fatalf("temporary Chrome ID was persisted: %#v", asset)
			}
		}
	}
	if !foundChrome || len(snapshot.AssetScan.ReviewQueue) != 1 ||
		snapshot.AssetScan.ReviewQueue[0].Name != "DeepSeek Harness Workspace" {
		t.Fatalf("ingested inventory = %#v", snapshot.AssetScan)
	}
}

func TestManagerObservesRunningAssetsForInitialProxySelection(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	publisher := &fakePublisher{}
	manager := NewManager(fakeScanner{assets: []telemetry.AssetSummary{{
		ID:          "chrome",
		Name:        "google-chrome",
		DisplayName: "Google Chrome",
		Confidence:  "confirmed",
		AssetType:   "process",
		ProcessName: "Google Chrome",
		Executable:  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		AppID:       "com.google.Chrome",
		Running:     true,
	}}}, store, publisher, time.Minute, 5*time.Minute, time.Second)

	manager.Refresh(context.Background(), ScanFull)
	waitForPublisher(t, manager)

	for _, process := range store.ObservedPrograms() {
		if process.AppID == "com.google.Chrome" {
			return
		}
	}
	t.Fatalf("running asset was not observed as a selectable process: %#v", store.ObservedPrograms())
}

func TestManagerPublishesProcessOnlyRuntimeChanges(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	publisher := &fakePublisher{}
	manager := NewManager(fakeScanner{assets: []telemetry.AssetSummary{{
		ID: "agent", Name: "agent", DisplayName: "Agent",
		Confidence: "confirmed", AssetType: "process",
	}}}, store, publisher, time.Minute, 5*time.Minute, time.Second)

	manager.Refresh(context.Background(), ScanFull)
	waitForPublisher(t, manager)
	firstCalls := publisher.calls

	store.ReplaceRunningProcesses([]telemetry.ProcessInfo{{
		PID: 42, Name: "agent", Executable: `C:\Agents\agent.exe`,
	}}, time.Now().UTC())
	manager.Refresh(context.Background(), ScanProcesses)
	waitForPublisher(t, manager)
	if publisher.calls != firstCalls+1 {
		t.Fatalf("process-only change did not publish: calls %d -> %d", firstCalls, publisher.calls)
	}
}

func TestManagerPeriodicallyRefreshesUnchangedProcessSnapshot(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	publisher := &fakePublisher{}
	manager := NewManager(fakeScanner{assets: []telemetry.AssetSummary{{
		ID: "agent", Name: "agent", DisplayName: "Agent",
		Confidence: "confirmed", AssetType: "process",
	}}}, store, publisher, time.Minute, 5*time.Minute, time.Second)
	store.ReplaceRunningProcesses([]telemetry.ProcessInfo{{
		PID: 42, Name: "agent", Executable: `C:\Agents\agent.exe`,
	}}, time.Now().UTC())
	manager.Refresh(context.Background(), ScanFull)
	waitForPublisher(t, manager)
	firstCalls := publisher.calls

	manager.mu.Lock()
	manager.lastPublishedAt = time.Now().Add(-publishedSnapshotMaxAge - time.Second)
	manager.mu.Unlock()
	manager.Refresh(context.Background(), ScanProcesses)
	waitForPublisher(t, manager)
	if publisher.calls != firstCalls+1 {
		t.Fatalf("unchanged snapshot was not refreshed: calls %d -> %d", firstCalls, publisher.calls)
	}
}

func TestManagerRefreshDoesNotWaitForInventoryUpload(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	publisher := gatedPublisher{started: make(chan struct{}, 1), release: make(chan struct{})}
	manager := NewManager(fakeScanner{assets: []telemetry.AssetSummary{{
		ID: "agent", Name: "agent", Confidence: "confirmed", AssetType: "process",
	}}}, store, publisher, time.Minute, 5*time.Minute, time.Second)

	returned := make(chan struct{})
	go func() {
		manager.Refresh(context.Background(), ScanFull)
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("asset refresh waited for the inventory upload")
	}
	select {
	case <-publisher.started:
	case <-time.After(time.Second):
		t.Fatal("inventory upload did not start")
	}
	close(publisher.release)
	waitForPublisher(t, manager)
}

func TestLivePublisherIsNotBlockedByFullScan(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	scanner := blockingScanner{started: make(chan struct{}, 1), release: make(chan struct{})}
	publisher := notifyingPublisher{called: make(chan struct{}, 4)}
	manager := NewManager(scanner, store, publisher, 150*time.Millisecond, time.Hour, 10*time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	manager.Start(ctx)
	select {
	case <-scanner.started:
	case <-time.After(time.Second):
		t.Fatal("full scan did not start")
	}

	store.Begin(telemetry.BeginOptions{
		ID: "live-domain", Mode: "pf_uid", Route: "gateway",
		Destination: "example.com:443", Host: "example.com:443",
	})
	store.End("live-domain", telemetry.EndOptions{State: "closed", Route: "gateway", StatusCode: 200})
	select {
	case <-publisher.called:
	case <-time.After(3 * time.Second):
		t.Fatal("live domain change waited for the blocked full scan")
	}
	close(scanner.release)
}

func TestProcessRefreshKeepsFullMetadataCoverage(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	scanner := &reporterScanner{
		assets: []telemetry.AssetSummary{{ID: "agent", Name: "agent", AssetType: "process"}},
		report: Report{Coverage: telemetry.AssetCoverage{
			Complete: false,
			Issues: []telemetry.AssetScanIssue{{
				Surface: "a2a_agent_cards", Status: "unavailable", Reason: "timeout",
			}},
		}},
	}
	manager := NewManager(scanner, store, nil, time.Minute, time.Hour, time.Second)
	manager.Refresh(context.Background(), ScanFull)
	scanner.report = Report{Coverage: telemetry.AssetCoverage{
		Complete: false,
		Issues: []telemetry.AssetScanIssue{{
			Surface: "metadata_scan", Status: "pending", Reason: "pending",
		}},
	}}
	manager.Refresh(context.Background(), ScanProcesses)
	coverage, _ := store.AssetReport()
	if len(coverage.Issues) != 1 || coverage.Issues[0].Surface != "a2a_agent_cards" {
		t.Fatalf("process refresh replaced full coverage: %#v", coverage)
	}
}

func TestManagerRestoresPersistedCoverage(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	store.SetAssetReport(telemetry.AssetCoverage{
		Complete: true, ScannedRoots: []string{"processes", "filesystem"},
	}, nil)
	manager := NewManager(fakeScanner{}, store, nil, time.Minute, time.Hour, time.Second)
	if !manager.hasLastReport || !manager.lastReport.Coverage.Complete {
		t.Fatalf("persisted coverage was not restored: %#v", manager.lastReport)
	}
}

func TestManagerDefaultsBoundFullDiscoveryFrequency(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	manager := NewManager(fakeScanner{}, store, nil, 0, 0, 0)
	if manager.interval != 30*time.Second || manager.fullInterval != 15*time.Minute {
		t.Fatalf("scan intervals = %s / %s", manager.interval, manager.fullInterval)
	}
	if manager.cpuBudgetPercent != DefaultCPUBudgetPercent {
		t.Fatalf("default CPU budget = %.1f", manager.cpuBudgetPercent)
	}
	if manager.timeout != DefaultAssetScanTimeout {
		t.Fatalf("default asset timeout = %s, want %s", manager.timeout, DefaultAssetScanTimeout)
	}
}

func TestPartialMetadataScanPreservesQuickAssets(t *testing.T) {
	merged := mergePlatformAssets(
		[]telemetry.AssetSummary{{ID: "full-only", Name: "full"}},
		[]telemetry.AssetSummary{
			{ID: "full-only", Name: "old-full"},
			{ID: "quick-only", Name: "quick"},
			{ID: "platform:identity:1", Name: "platform"},
		},
		true,
	)
	if len(merged) != 3 {
		t.Fatalf("merged assets = %#v", merged)
	}
	seen := make(map[string]bool)
	for _, asset := range merged {
		seen[asset.ID] = true
	}
	for _, id := range []string{"full-only", "quick-only", "platform:identity:1"} {
		if !seen[id] {
			t.Fatalf("missing asset %q in %#v", id, merged)
		}
	}
}

func TestPartialScanReplacesPersistedWorkspaceFallbackWithConfirmedApplication(t *testing.T) {
	profilePath := "/home/example/.dsh/profiles/web/package.json"
	transcriptPath := "/home/example/.dsh/sessions/workspace/session-1/session.v4.jsonl.zstd"
	fallback := sessionBackedWorkspaceFallback("deepseek-harness-workspace", profilePath)
	unrelated := sessionBackedWorkspaceFallback(
		"independent-ai-workspace",
		"/home/example/.other/profiles/web/package.json",
	)
	application := sessionBackedPromotedApplication(profilePath, transcriptPath)

	merged := mergePlatformAssets(
		[]telemetry.AssetSummary{application, unrelated},
		[]telemetry.AssetSummary{fallback, unrelated},
		true,
	)
	byID := make(map[string]telemetry.AssetSummary, len(merged))
	for _, asset := range merged {
		byID[asset.ID] = asset
	}
	if _, found := byID[fallback.ID]; found {
		t.Fatalf("partial scan kept superseded workspace fallback: %#v", merged)
	}
	if got := byID[application.ID]; got.Confidence != "confirmed" ||
		got.AssetClass != "ai_application" {
		t.Fatalf("confirmed application was not retained: %#v", got)
	}
	if _, found := byID[unrelated.ID]; !found {
		t.Fatalf("partial scan removed unrelated workspace: %#v", merged)
	}
}

func TestPartialScanKeepsWorkspaceFallbackWithoutConfirmedLocalEvidence(t *testing.T) {
	profilePath := "/home/example/.dsh/profiles/web/package.json"
	fallback := sessionBackedWorkspaceFallback("deepseek-harness-workspace", profilePath)
	installed := telemetry.AssetSummary{
		ID:         "deepseek-harness",
		Name:       "deepseek-harness",
		AssetType:  "application",
		Category:   "desktop_app",
		AssetClass: "ai_application",
		Confidence: "confirmed",
		EvidenceDetails: []telemetry.AssetEvidence{{
			Channel:    "filesystem",
			Source:     "deepseek-harness-workspace",
			Path:       profilePath,
			Confidence: "possible",
		}},
	}
	merged := mergePlatformAssets(
		[]telemetry.AssetSummary{installed},
		[]telemetry.AssetSummary{fallback},
		true,
	)
	if len(merged) != 2 {
		t.Fatalf("workspace without a confirmed transcript was retired: %#v", merged)
	}
}

func TestManagerPartialScanRetiresFallbackAndDoesNotRecreateIt(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	profilePath := "/home/example/.dsh/profiles/web/package.json"
	fallback := sessionBackedWorkspaceFallback("deepseek-harness-workspace", profilePath)
	application := sessionBackedPromotedApplication(
		profilePath,
		"/home/example/.dsh/sessions/workspace/session-1/session.v4.jsonl.zstd",
	)
	report := Report{Coverage: telemetry.AssetCoverage{
		Complete: false,
		Issues: []telemetry.AssetScanIssue{{
			Surface: "codex-local-session",
			Status:  "partial",
			Reason:  "file exceeds readable size",
		}},
	}, ReviewQueue: []telemetry.AssetReviewItem{
		{Name: fallback.DisplayName, Path: profilePath, Score: 40},
		{Name: "Independent Workspace", Path: "/home/example/.other/package.json"},
	}}
	scanner := &reportScanner{
		assets: []telemetry.AssetSummary{fallback},
		report: report,
	}
	manager := NewManager(scanner, store, nil, time.Minute, time.Hour, time.Minute)

	manager.Refresh(context.Background(), ScanFull)
	if !assetSummaryPresent(store.Snapshot(telemetry.ResourceSnapshot{}).Assets, fallback.ID) {
		t.Fatal("initial old-version workspace fallback was not persisted")
	}

	scanner.assets = []telemetry.AssetSummary{application}
	manager.Refresh(context.Background(), ScanFull)
	if assetSummaryPresent(store.Snapshot(telemetry.ResourceSnapshot{}).Assets, fallback.ID) {
		t.Fatal("partial full scan re-added the superseded workspace fallback")
	}
	if !assetSummaryPresent(store.Snapshot(telemetry.ResourceSnapshot{}).Assets, application.ID) {
		t.Fatal("partial full scan dropped the promoted application")
	}
	_, review := store.AssetReport()
	if assetReviewPresent(review, fallback.DisplayName, profilePath) {
		t.Fatalf("partial full scan kept stale fallback review item: %#v", review)
	}
	if !assetReviewPresent(review, "Independent Workspace", "/home/example/.other/package.json") {
		t.Fatalf("partial full scan removed unrelated review item: %#v", review)
	}

	manager.Refresh(context.Background(), ScanProcesses)
	if assetSummaryPresent(store.Snapshot(telemetry.ResourceSnapshot{}).Assets, fallback.ID) {
		t.Fatal("subsequent process refresh recreated the retired workspace fallback")
	}
	_, review = store.AssetReport()
	if assetReviewPresent(review, fallback.DisplayName, profilePath) {
		t.Fatalf("process refresh recreated stale fallback review item: %#v", review)
	}
}

func TestManagerLoadRetiresPersistedFallbackDuplicate(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	profilePath := "/home/example/.dsh/profiles/web/package.json"
	fallback := sessionBackedWorkspaceFallback("deepseek-harness-workspace", profilePath)
	application := sessionBackedPromotedApplication(
		profilePath,
		"/home/example/.dsh/sessions/workspace/session-1/session.v4.jsonl.zstd",
	)
	store.ReplaceAssets(
		[]telemetry.AssetSummary{fallback, application},
		time.Now().UTC(),
	)
	store.SetAssetReport(telemetry.AssetCoverage{}, []telemetry.AssetReviewItem{
		{Name: fallback.DisplayName, Path: profilePath},
		{Name: "Unrelated Workspace", Path: "/home/example/.other/package.json"},
	})

	NewManager(fakeScanner{}, store, nil, time.Minute, time.Hour, time.Minute)

	assets := store.Snapshot(telemetry.ResourceSnapshot{}).Assets
	if assetSummaryPresent(assets, fallback.ID) {
		t.Fatalf("manager load kept persisted fallback duplicate: %#v", assets)
	}
	if !assetSummaryPresent(assets, application.ID) {
		t.Fatalf("manager load dropped canonical application: %#v", assets)
	}
	_, review := store.AssetReport()
	if assetReviewPresent(review, fallback.DisplayName, profilePath) {
		t.Fatalf("manager load kept stale fallback review item: %#v", review)
	}
	if !assetReviewPresent(review, "Unrelated Workspace", "/home/example/.other/package.json") {
		t.Fatalf("manager load removed unrelated review item: %#v", review)
	}
}

func sessionBackedPromotedApplication(profilePath, transcriptPath string) telemetry.AssetSummary {
	return telemetry.AssetSummary{
		ID:          "deepseek-harness",
		Name:        "deepseek-harness",
		DisplayName: "DeepSeek Harness",
		AssetType:   "application",
		Category:    "desktop_app",
		AssetClass:  "ai_application",
		Confidence:  "confirmed",
		AppID:       "com.deepseek.dsh",
		EvidenceDetails: []telemetry.AssetEvidence{
			{
				Channel:    "filesystem",
				Source:     "deepseek-harness-workspace",
				Path:       profilePath,
				Proof:      "filesystem match",
				Confidence: "possible",
			},
			{
				Channel:    "local_app_data",
				Source:     "deepseek-harness-local",
				Path:       transcriptPath,
				Proof:      "confirmed local conversation",
				Confidence: "confirmed",
			},
		},
	}
}

func sessionBackedWorkspaceFallback(id, evidencePath string) telemetry.AssetSummary {
	displayName := id
	if id == "deepseek-harness-workspace" {
		displayName = "DeepSeek Harness Workspace"
	}
	return telemetry.AssetSummary{
		ID:          id,
		Name:        id,
		DisplayName: displayName,
		AssetType:   "file",
		Category:    "ai_workspace",
		AssetClass:  "ai_artifact",
		Confidence:  "possible",
		EvidenceDetails: []telemetry.AssetEvidence{{
			Channel:    "filesystem",
			Source:     id,
			Path:       evidencePath,
			Proof:      "filesystem match",
			Confidence: "possible",
		}},
	}
}

func assetSummaryPresent(items []telemetry.AssetSummary, id string) bool {
	for _, item := range items {
		if item.ID == id {
			return true
		}
	}
	return false
}

func assetReviewPresent(items []telemetry.AssetReviewItem, name, path string) bool {
	for _, item := range items {
		if item.Name == name && item.Path == path {
			return true
		}
	}
	return false
}

func TestAssetMergeCollapsesProcessAndFileEvidence(t *testing.T) {
	process := telemetry.AssetSummary{
		ID: "google-chrome", Name: "google-chrome", DisplayName: "Google Chrome",
		AssetType: "process", Category: "browser", Executable: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		AppID: "com.google.Chrome", PID: 42, Running: true, ProxyEnabled: true,
	}
	file := telemetry.AssetSummary{
		ID: "google-chrome", Name: "google-chrome", DisplayName: "Google Chrome",
		AssetType: "file", Category: "browser", Executable: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
	}
	merged := mergePlatformAssets([]telemetry.AssetSummary{process, file}, nil, false)
	if len(merged) != 1 {
		t.Fatalf("duplicate process/file assets were not collapsed: %#v", merged)
	}
	if merged[0].AssetType != "process" || merged[0].AppID != "com.google.Chrome" ||
		!merged[0].Running || !merged[0].ProxyEnabled {
		t.Fatalf("merged asset lost evidence: %#v", merged[0])
	}
}

func TestAssetMergeKeepsRuntimeTypeAndStrongestConfidence(t *testing.T) {
	file := telemetry.AssetSummary{
		ID: "google-chrome", Name: "google-chrome", DisplayName: "Google Chrome",
		AssetType: "file", Category: "browser",
		Executable: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		Confidence: "possible", ConfidenceScore: 40, ConfidenceReason: "filesystem only",
	}
	process := telemetry.AssetSummary{
		ID: "google-chrome", Name: "google-chrome", DisplayName: "Google Chrome",
		AssetType: "process", Category: "browser",
		Executable: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		PID:        42, Running: true,
		Confidence: "confirmed", ConfidenceScore: 90, ConfidenceReason: "running process observed",
	}

	for name, discovered := range map[string][]telemetry.AssetSummary{
		"file first":    {file, process},
		"process first": {process, file},
	} {
		t.Run(name, func(t *testing.T) {
			merged := mergePlatformAssets(discovered, nil, false)
			if len(merged) != 1 {
				t.Fatalf("merged assets = %#v", merged)
			}
			asset := merged[0]
			if asset.AssetType != "process" || asset.Confidence != "confirmed" ||
				asset.ConfidenceScore != 90 || !asset.Running || asset.PID != 42 {
				t.Fatalf("merged asset lost runtime identity: %#v", asset)
			}
		})
	}
}

func TestAssetMergeCollapsesTemporaryAndNormalizedAppPaths(t *testing.T) {
	assets := []telemetry.AssetSummary{
		{
			ID:   "/private/tmp/code_sign_clone/google chrome",
			Name: "google-chrome", DisplayName: "Google Chrome",
			AssetType: "process", Category: "browser",
			Executable: "/private/tmp/com.google.Chrome.code_sign_clone/Google Chrome.app/Contents/MacOS/Google Chrome",
		},
		{
			ID: "google-chrome", Name: "google-chrome", DisplayName: "Google Chrome",
			AssetType: "file", Category: "browser",
			Executable: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		},
		{
			ID: "/system/volumes/preboot/safari", Name: "apple-safari", DisplayName: "Safari",
			AssetType: "process", Category: "browser",
			Executable: "/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app/Contents/MacOS/Safari",
		},
		{
			ID: "apple-safari", Name: "apple-safari", DisplayName: "Safari",
			AssetType: "file", Category: "browser",
			Executable: "/Applications/Safari.app/Contents/MacOS/Safari",
		},
	}
	merged := mergePlatformAssets(assets, nil, false)
	if len(merged) != 2 {
		t.Fatalf("duplicate app paths were not collapsed: %#v", merged)
	}
	for _, asset := range merged {
		if strings.Contains(asset.Executable, "code_sign_clone") ||
			strings.Contains(asset.Executable, "System/Volumes/Preboot") {
			t.Fatalf("temporary executable won over canonical app path: %#v", asset)
		}
	}
}

func TestNormalizeAssetCatalogIDsReplacesTemporaryCodeSignatureClone(t *testing.T) {
	assets := []telemetry.AssetSummary{{
		ID:          "/private/var/folders/x/com.google.chrome.code_sign_clone/google chrome",
		Identity:    "/private/var/folders/x/com.google.chrome.code_sign_clone/google chrome",
		Name:        "google-chrome",
		DisplayName: "Google Chrome",
		AssetType:   "process",
		Category:    "browser",
		Executable:  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
	}}
	normalized := normalizeAssetCatalogIDs(assets)
	if len(normalized) != 1 || normalized[0].ID != "google-chrome" ||
		normalized[0].Identity != "google-chrome" ||
		normalized[0].Executable != "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" {
		t.Fatalf("normalized temporary asset = %#v", normalized)
	}
}

func TestNormalizeAssetCatalogIDsMergesWindowsPathCaseVariants(t *testing.T) {
	path := `D:\Work\Buddy\WorkBuddy.exe`
	assets := []telemetry.AssetSummary{
		{
			ID: path, Identity: path, Name: "workbuddy",
			DisplayName: "WorkBuddy", AssetType: "process",
			Category: "desktop_assistant", Executable: path,
		},
		{
			ID: strings.ToLower(path), Identity: strings.ToLower(path), Name: "workbuddy",
			DisplayName: "WorkBuddy", AssetType: "process",
			Category: "desktop_assistant", Executable: path,
		},
	}
	normalized := normalizeAssetCatalogIDs(assets)
	if len(normalized) != 1 ||
		normalized[0].ID != strings.ToLower(path) ||
		normalized[0].Identity != strings.ToLower(path) {
		t.Fatalf("duplicate Windows path assets were not merged: %#v", normalized)
	}
}

func TestAssetMergeKeepsExtensionsSeparateWhenTheyShareHostExecutable(t *testing.T) {
	host := "/Applications/Visual Studio Code.app/Contents/MacOS/Code"
	assets := []telemetry.AssetSummary{
		{
			ID:   "/Users/example/.vscode/extensions/openai.codex-audio-1",
			Name: "openai-codex-audio", DisplayName: "Codex Audio",
			AssetType: "ide_extension", Category: "ide_extension",
			ExtensionID: "openai.codex-audio", InstallPath: "/Users/example/.vscode/extensions/openai.codex-audio-1",
			Executable: host,
		},
		{
			ID:   "/Users/example/.vscode/extensions/mermaidchart.mermaid-1",
			Name: "mermaidchart-mermaid", DisplayName: "Mermaid",
			AssetType: "ide_extension", Category: "ide_extension",
			ExtensionID: "MermaidChart.vscode-mermaid-chart", InstallPath: "/Users/example/.vscode/extensions/mermaidchart.mermaid-1",
			Executable: host,
		},
	}
	merged := mergePlatformAssets(assets, nil, false)
	if len(merged) != 2 {
		t.Fatalf("extensions sharing an IDE executable were merged: %#v", merged)
	}
}

func TestManagerExtendsScanDelayToRespectCPUBudget(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	manager := NewManager(fakeScanner{}, store, nil, time.Second, 15*time.Minute, time.Second)
	if delay := manager.budgetDelay(2*time.Second, 20, 10); delay != 4*time.Second {
		t.Fatalf("delay = %s, want 4s", delay)
	}
	if delay := manager.budgetDelay(2*time.Second, 5, 10); delay != time.Second {
		t.Fatalf("below-budget delay = %s, want base interval", delay)
	}
}

func TestManagerBacksOffUnchangedScanCadence(t *testing.T) {
	manager := &Manager{interval: 30 * time.Second}
	for _, test := range []struct {
		unchanged int
		want      time.Duration
	}{
		{0, 30 * time.Second},
		{2, 60 * time.Second},
		{4, 120 * time.Second},
		{8, 240 * time.Second},
		{100, 5 * time.Minute},
	} {
		manager.unchangedScans = test.unchanged
		if got := manager.unchangedScanDelayLocked(); got != test.want {
			t.Fatalf("unchanged scans=%d delay=%s, want %s", test.unchanged, got, test.want)
		}
	}
}

func TestManagerTriggerWakesIdleScanImmediately(t *testing.T) {
	modes := make(chan ScanMode, 4)
	scanner := channelMeasuredScanner{
		modes: modes,
		metrics: ScanMetrics{
			Measured:   true,
			Duration:   20 * time.Millisecond,
			CPUPercent: 0,
		},
	}
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	manager := NewManager(scanner, store, nil, time.Hour, time.Hour, time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	manager.Start(ctx)
	select {
	case mode := <-modes:
		if mode != ScanProcesses {
			t.Fatalf("initial scan mode = %q, want processes", mode)
		}
	case <-time.After(time.Second):
		t.Fatal("initial asset scan did not run")
	}
	manager.Trigger(ScanProcesses)
	select {
	case mode := <-modes:
		if mode != ScanProcesses {
			t.Fatalf("triggered scan mode = %q, want processes", mode)
		}
	case <-time.After(time.Second):
		t.Fatal("runtime process event did not wake the idle asset scanner")
	}
}

func TestManagerTriggerDoesNotBypassCPUBudgetCooldown(t *testing.T) {
	modes := make(chan ScanMode, 8)
	scanner := channelMeasuredScanner{
		modes: modes,
		metrics: ScanMetrics{
			Measured:   true,
			CPUPercent: 30,
			Duration:   30 * time.Millisecond,
		},
	}
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	manager := NewManager(scanner, store, nil, 10*time.Millisecond, time.Hour, time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	manager.Start(ctx)

	select {
	case <-modes:
	case <-time.After(time.Second):
		t.Fatal("initial asset scan did not run")
	}
	manager.Trigger(ScanProcesses)
	// A 30ms scan at 30% against a 3% budget must cool down for 300ms.
	// Leave ample timing margin while remaining well before the timer expires.
	select {
	case <-modes:
		t.Fatal("runtime trigger bypassed the CPU budget cooldown")
	case <-time.After(100 * time.Millisecond):
	}
	select {
	case <-modes:
	case <-time.After(time.Second):
		t.Fatal("asset scan did not resume after the CPU budget cooldown")
	}
}

func TestManagerProcessTriggersDoNotStarveDueFullScan(t *testing.T) {
	modes := make(chan ScanMode, 32)
	manager := NewManager(modeReportingScanner{modes: modes},
		telemetry.NewStore(1, time.Now(), "", "", "", "", nil),
		nil, 40*time.Millisecond, time.Hour, time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	manager.Start(ctx)

	select {
	case <-modes:
	case <-time.After(time.Second):
		t.Fatal("initial asset scan did not run")
	}
	deadline := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) {
		manager.Trigger(ScanProcesses)
		select {
		case mode := <-modes:
			if mode == ScanFull {
				return
			}
		default:
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("continuous process triggers starved the due full asset scan")
}

func TestManagerOverrunningFullScanKeepsMinimumIdleGap(t *testing.T) {
	scanner := slowFullScanScanner{
		fullStarted:  make(chan time.Time, 4),
		fullFinished: make(chan time.Time, 4),
	}
	const (
		processInterval = 30 * time.Millisecond
		fullInterval    = 50 * time.Millisecond
	)
	manager := NewManager(
		scanner,
		telemetry.NewStore(1, time.Now(), "", "", "", "", nil),
		nil,
		processInterval,
		fullInterval,
		time.Second,
	)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	manager.Start(ctx)

	select {
	case <-scanner.fullStarted:
	case <-time.After(time.Second):
		t.Fatal("first full scan did not start")
	}
	select {
	case finishedAt := <-scanner.fullFinished:
		// A full scan that overran its start-to-start interval must not run
		// again immediately merely because a runtime trigger is pending.
		manager.Trigger(ScanProcesses)
		select {
		case <-scanner.fullStarted:
			t.Fatal("overrunning full scan restarted without an idle gap")
		case <-time.After(15 * time.Millisecond):
		}
		select {
		case nextStartedAt := <-scanner.fullStarted:
			if gap := nextStartedAt.Sub(finishedAt); gap < processInterval-5*time.Millisecond {
				t.Fatalf("full scan idle gap = %s, want at least %s", gap, processInterval)
			}
		case <-time.After(time.Second):
			t.Fatal("second full scan did not resume after the idle gap")
		}
	case <-time.After(time.Second):
		t.Fatal("first full scan did not finish")
	}
}

func TestManagerDefaultsCPUBudgetToThreePercent(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	manager := NewManager(fakeScanner{}, store, nil, time.Second, 15*time.Minute, time.Second)
	if manager.cpuBudgetPercent != 3 {
		t.Fatalf("default CPU budget = %.1f, want 3", manager.cpuBudgetPercent)
	}
}

func TestManagerCPUBudgetDelayUsesThreePercentDefault(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	manager := NewManager(fakeScanner{}, store, nil, 30*time.Second, 15*time.Minute, time.Second)
	if delay := manager.budgetDelay(6*time.Second, 50, 0); delay != 100*time.Second {
		t.Fatalf("default-budget scan delay = %s, want 1m40s", delay)
	}
}

func TestManagerBoundsCPUBudgetAtTenPercent(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	manager := NewManager(fakeScanner{}, store, nil, time.Second, 15*time.Minute, time.Second)
	manager.SetCPUBudget(25)
	if manager.cpuBudgetPercent != MaximumCPUBudgetPercent {
		t.Fatalf("CPU budget = %.1f, want %.1f", manager.cpuBudgetPercent, MaximumCPUBudgetPercent)
	}
}

func TestManagerRecordsCPUAndBudget(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	manager := NewManager(fakeScanner{}, store, nil, time.Millisecond, time.Minute, time.Second)
	values := []float64{1, 1.02}
	firstRead := true
	manager.processCPU = func() (float64, error) {
		if firstRead {
			firstRead = false
			// Windows can complete an in-memory scan inside the scheduler's
			// tick granularity. Give the CPU delta a measurable interval so
			// this test verifies the metric calculation deterministically.
			time.Sleep(10 * time.Millisecond)
		}
		value := values[0]
		values = values[1:]
		return value, nil
	}
	manager.Refresh(context.Background(), ScanProcesses)
	waitForPublisher(t, manager)
	snapshot := store.Snapshot(telemetry.ResourceSnapshot{}).AssetScan
	if snapshot.CPUBudgetPercent != DefaultCPUBudgetPercent || snapshot.CPUPercent <= 0 {
		t.Fatalf("asset scan CPU metrics = %#v", snapshot)
	}
}

func TestManagerUsesMeasuredScannerCPUInsteadOfGuardProcessCPU(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	scanner := &measuredScanner{
		metrics: ScanMetrics{
			Measured:   true,
			CPUPercent: 0.85,
			Duration:   2 * time.Minute,
		},
	}
	manager := NewManager(scanner, store, nil, 30*time.Second, time.Minute, time.Second)
	parentCPU := []float64{10, 20}
	manager.processCPU = func() (float64, error) {
		value := parentCPU[0]
		parentCPU = parentCPU[1:]
		return value, nil
	}
	manager.Refresh(context.Background(), ScanProcesses)
	snapshot := store.Snapshot(telemetry.ResourceSnapshot{}).AssetScan
	if snapshot.CPUPercent != 0.85 || snapshot.DurationMS != (2*time.Minute).Milliseconds() {
		t.Fatalf("asset scan metrics = %#v, want measured scanner values", snapshot)
	}
}

func TestManagerDoesNotReuseScannerMetricsAfterFailedScan(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	scanner := &measuredScanner{
		fakeScanner: fakeScanner{err: errors.New("scan failed")},
		metrics: ScanMetrics{
			Measured:   true,
			CPUPercent: 0.85,
			Duration:   2 * time.Minute,
		},
	}
	manager := NewManager(scanner, store, nil, 30*time.Second, time.Minute, time.Second)
	parentCPU := []float64{1, 1.001}
	manager.processCPU = func() (float64, error) {
		time.Sleep(10 * time.Millisecond)
		value := parentCPU[0]
		parentCPU = parentCPU[1:]
		return value, nil
	}
	manager.Refresh(context.Background(), ScanProcesses)
	snapshot := store.Snapshot(telemetry.ResourceSnapshot{}).AssetScan
	if snapshot.CPUPercent == 0.85 || snapshot.CPUPercent <= 0 {
		t.Fatalf("failed scan reused scanner metrics: %#v", snapshot)
	}
}

func TestAssetFingerprintIgnoresHighCardinalityFileCatalog(t *testing.T) {
	base := telemetry.AssetSummary{
		ID: "agent", Name: "agent", DisplayName: "Agent", Version: "1.0",
		Confidence: "confirmed", AssetType: "process",
		Skills: []telemetry.AssetSkill{{
			Name: "demo", FilePath: "/tmp/demo/SKILL.md", ContentHash: "stable",
			Files: []telemetry.AssetSkillFile{{Path: "a.txt", Size: 1}},
		}},
	}
	withManyFiles := base
	withManyFiles.Skills = append([]telemetry.AssetSkill(nil), base.Skills...)
	withManyFiles.Skills[0].Files = make([]telemetry.AssetSkillFile, 10_000)
	for index := range withManyFiles.Skills[0].Files {
		withManyFiles.Skills[0].Files[index] = telemetry.AssetSkillFile{
			Path: "fixture", Size: int64(index),
		}
	}
	if assetFingerprint([]telemetry.AssetSummary{base}) != assetFingerprint([]telemetry.AssetSummary{withManyFiles}) {
		t.Fatal("file catalog unexpectedly changed the runtime asset fingerprint")
	}
	withManyFiles.Version = "2.0"
	if assetFingerprint([]telemetry.AssetSummary{base}) == assetFingerprint([]telemetry.AssetSummary{withManyFiles}) {
		t.Fatal("material asset change did not alter the fingerprint")
	}
}

func TestManagerSkipsPersistenceForUnchangedProcessRefresh(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	publisher := &fakePublisher{}
	scanner := fakeScanner{assets: []telemetry.AssetSummary{
		{ID: "agent", Name: "agent", Confidence: "confirmed", AssetType: "process"},
	}}
	manager := NewManager(scanner, store, publisher, time.Minute, 5*time.Minute, time.Second)

	manager.Refresh(context.Background(), ScanFull)
	lastFullScan := store.AssetScanTime()
	time.Sleep(2 * time.Millisecond)
	manager.Refresh(context.Background(), ScanProcesses)
	waitForPublisher(t, manager)

	if !store.AssetScanTime().After(lastFullScan) {
		t.Fatal("process refresh did not update the last scan timestamp")
	}
	if publisher.assets != 1 {
		t.Fatalf("publisher assets = %d", publisher.assets)
	}
	if publisher.calls != 1 {
		t.Fatalf("publisher calls = %d, want 1 for unchanged inventory", publisher.calls)
	}
}

func TestManagerDoesNotPublishVolatilePIDChurn(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	publisher := &fakePublisher{}
	scanner := &mutableScanner{assets: []telemetry.AssetSummary{{
		ID: "agent", Name: "agent", Confidence: "confirmed", AssetType: "process",
		Running: true, PID: 100, Executable: "/opt/agent/bin/agent",
	}}}
	manager := NewManager(scanner, store, publisher, time.Minute, 5*time.Minute, time.Second)
	manager.Refresh(context.Background(), ScanFull)
	waitForPublisher(t, manager)
	if publisher.calls != 1 {
		t.Fatalf("initial publisher calls=%d, want 1", publisher.calls)
	}

	scanner.assets[0].PID = 200
	manager.Refresh(context.Background(), ScanProcesses)
	waitForPublisher(t, manager)
	if publisher.calls != 1 {
		manager.mu.Lock()
		publishedAsset := manager.publishedFingerprint
		publishedDomain := manager.publishedDomainFingerprint
		publishedProcess := manager.publishedProcessFingerprint
		manager.mu.Unlock()
		t.Fatalf(
			"volatile PID churn republished inventory: calls=%d asset=%x/%x domain=%x/%x process=%x/%x",
			publisher.calls,
			publishedAsset, persistentAssetFingerprint(store.Assets()),
			publishedDomain, domainCatalogPublishFingerprint(store),
			publishedProcess, processCatalogPublishFingerprint(store),
		)
	}

	scanner.assets = append(scanner.assets, telemetry.AssetSummary{
		ID: "second-agent", Name: "second-agent", Confidence: "confirmed", AssetType: "process",
	})
	manager.Refresh(context.Background(), ScanProcesses)
	waitForPublisher(t, manager)
	if publisher.calls != 2 {
		t.Fatalf("stable asset change was not published: calls=%d", publisher.calls)
	}
}

func TestManagerPublishesDomainCatalogChangeWithoutAssetChange(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	publisher := &fakePublisher{}
	scanner := &mutableScanner{assets: []telemetry.AssetSummary{{
		ID: "agent", Name: "agent", Confidence: "confirmed", AssetType: "process",
	}}}
	manager := NewManager(scanner, store, publisher, time.Minute, 5*time.Minute, time.Second)
	manager.Refresh(context.Background(), ScanFull)
	waitForPublisher(t, manager)

	store.Begin(telemetry.BeginOptions{
		ID: "qianfan-direct", Mode: "explicit", Route: "direct",
		Destination: "qianfan.baidubce.com:443", Host: "qianfan.baidubce.com:443",
		Process: telemetry.ProcessInfo{Name: "curl", Executable: "/usr/bin/curl"},
	})
	store.End("qianfan-direct", telemetry.EndOptions{State: "closed", Route: "direct"})
	manager.Refresh(context.Background(), ScanProcesses)
	waitForPublisher(t, manager)
	if publisher.calls != 2 {
		t.Fatalf("domain-only change was not published: calls=%d", publisher.calls)
	}
	manager.Refresh(context.Background(), ScanProcesses)
	waitForPublisher(t, manager)
	if publisher.calls != 2 {
		t.Fatalf("unchanged domain catalog republished: calls=%d", publisher.calls)
	}
}

func TestManagerPublishesChangedInventory(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	publisher := &fakePublisher{}
	scanner := &mutableScanner{assets: []telemetry.AssetSummary{
		{ID: "agent", Name: "agent", Confidence: "confirmed", AssetType: "process"},
	}}
	manager := NewManager(scanner, store, publisher, time.Minute, 5*time.Minute, time.Second)

	manager.Refresh(context.Background(), ScanFull)
	scanner.assets = append(scanner.assets, telemetry.AssetSummary{
		ID: "second", Name: "second", Confidence: "possible", AssetType: "file",
	})
	manager.Refresh(context.Background(), ScanProcesses)
	waitForPublisher(t, manager)

	if publisher.calls != 2 || publisher.assets != 2 {
		t.Fatalf("publisher = %#v", publisher)
	}
}

type mutableScanner struct {
	assets []telemetry.AssetSummary
}

func (scanner *mutableScanner) Scan(context.Context, ScanMode) ([]telemetry.AssetSummary, error) {
	return scanner.assets, nil
}

type reportScanner struct {
	assets []telemetry.AssetSummary
	report Report
}

func (scanner *reportScanner) Scan(context.Context, ScanMode) ([]telemetry.AssetSummary, error) {
	return scanner.assets, nil
}

func (scanner *reportScanner) LastReport() Report {
	return scanner.report
}

func TestManagerPublishesCoverageChangeWithoutAssetChange(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	publisher := &fakePublisher{}
	scanner := &reportScanner{
		assets: []telemetry.AssetSummary{{
			ID: "agent", Name: "agent", Confidence: "confirmed", AssetType: "process",
		}},
		report: Report{Coverage: telemetry.AssetCoverage{Complete: true}},
	}
	manager := NewManager(scanner, store, publisher, time.Minute, 5*time.Minute, time.Second)
	manager.Refresh(context.Background(), ScanFull)
	scanner.report = Report{Coverage: telemetry.AssetCoverage{
		Complete: false,
		Issues: []telemetry.AssetScanIssue{{
			Surface: "mcp_config", Path: "/home/a/.claude.json", Status: "degraded",
		}},
	}}
	manager.Refresh(context.Background(), ScanProcesses)
	waitForPublisher(t, manager)
	if publisher.calls != 2 {
		t.Fatalf("coverage-only change was not published: calls=%d", publisher.calls)
	}
	manager.Refresh(context.Background(), ScanProcesses)
	if publisher.calls != 2 {
		t.Fatalf("unchanged coverage republished: calls=%d", publisher.calls)
	}
	coverage, _ := store.AssetReport()
	if coverage.Complete || len(coverage.Issues) != 1 {
		t.Fatalf("coverage = %#v", coverage)
	}
}

func TestManagerRetainsPlatformAssetsAcrossProcessRefresh(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	publisher := &fakePublisher{}
	scanner := &mutableScanner{assets: []telemetry.AssetSummary{
		{ID: "local", Name: "local", Confidence: "confirmed", AssetType: "process"},
		{ID: "platform:identity:app:agent-1", Name: "Agent One", Confidence: "confirmed", AssetType: "config"},
	}}
	manager := NewManager(scanner, store, publisher, time.Minute, 5*time.Minute, time.Second)
	manager.Refresh(context.Background(), ScanFull)
	waitForPublisher(t, manager)
	if publisher.calls != 1 || publisher.assets != 2 {
		t.Fatalf("full publisher = %#v", publisher)
	}
	scanner.assets = scanner.assets[:1]
	manager.Refresh(context.Background(), ScanProcesses)
	waitForPublisher(t, manager)
	assets := store.Snapshot(telemetry.ResourceSnapshot{}).Assets
	byID := make(map[string]telemetry.AssetSummary, len(assets))
	for _, asset := range assets {
		byID[asset.ID] = asset
	}
	if _, found := byID["platform:identity:app:agent-1"]; !found {
		t.Fatalf("process refresh dropped platform asset: %#v", assets)
	}
	if publisher.calls != 1 || publisher.assets != 2 {
		t.Fatalf("unchanged merged inventory was republished: %#v", publisher)
	}
}

func TestManagerReplacesPlatformAssetWhenExportChanges(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	publisher := &fakePublisher{}
	scanner := &mutableScanner{assets: []telemetry.AssetSummary{
		{ID: "platform:identity:app:old", Name: "Old", Confidence: "confirmed", AssetType: "config"},
	}}
	manager := NewManager(scanner, store, publisher, time.Minute, 5*time.Minute, time.Second)
	manager.Refresh(context.Background(), ScanFull)
	scanner.assets = []telemetry.AssetSummary{
		{ID: "platform:identity:app:new", Name: "New", Confidence: "confirmed", AssetType: "config"},
	}
	manager.Refresh(context.Background(), ScanFull)
	assets := store.Snapshot(telemetry.ResourceSnapshot{}).Assets
	byID := make(map[string]bool, len(assets))
	for _, asset := range assets {
		byID[asset.ID] = true
	}
	if byID["platform:identity:app:old"] || !byID["platform:identity:app:new"] {
		t.Fatalf("changed export was not replaced: %#v", assets)
	}
}

// TestRuntimePIDsUseFreshReport demonstrates that a retained asset PID cannot leak into live summaries.
func TestRuntimePIDsUseFreshReport(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	const path = "/opt/test/bin/test-agent"
	now := time.Now().UTC()
	scanner := &reporterScanner{assets: []telemetry.AssetSummary{{ID: "test", Name: "Test", PID: 1, Running: true, Executable: path}},
		report: Report{ProcessPaths: map[int]string{101: path, 102: path}, ProcessScannedAt: now}}
	manager := NewManager(scanner, store, nil, time.Second, time.Minute, time.Minute)
	manager.Refresh(context.Background(), ScanProcesses)
	row := store.Snapshot(telemetry.ResourceSnapshot{}).Processes[0]
	if len(row.PIDs) != 2 || row.PID != 101 || row.Running == nil || !*row.Running {
		t.Fatalf("scan row = %+v", row)
	}
	scanner.report = Report{}
	manager.Refresh(context.Background(), ScanProcesses)
	if got := store.Snapshot(telemetry.ResourceSnapshot{}).Processes[0]; got.PID != 101 || !got.LastSeen.Equal(now) {
		t.Fatalf("unavailable listing replaced last successful scan: %+v", got)
	}
	scanner.report = Report{ProcessPaths: map[int]string{}, ProcessScannedAt: now.Add(time.Minute)}
	manager.Refresh(context.Background(), ScanProcesses)
	if got := store.Snapshot(telemetry.ResourceSnapshot{}).Processes[0]; got.PID != 0 || got.Running == nil || *got.Running || !got.LastSeen.Equal(now) {
		t.Fatalf("empty listing retained old PIDs: %+v", got)
	}
}

func TestPersistentAssetFingerprintIgnoresRuntimeOnlyChanges(t *testing.T) {
	now := time.Now().UTC()
	base := telemetry.AssetSummary{
		ID:              "agent",
		Name:            "Agent",
		AssetType:       "process",
		Confidence:      "confirmed",
		Running:         true,
		PID:             101,
		Status:          "proxied",
		ProxyEnabled:    true,
		LastSeen:        now,
		SkillCount:      1,
		Skills:          []telemetry.AssetSkill{{Name: "review", FilePath: "/skills/review/SKILL.md"}},
		ObservedDomains: []string{"api.example.test"},
		DomainObservations: []telemetry.DomainObservation{
			{Host: "api.example.test", FirstSeen: now, LastSeen: now, RequestCount: 1, Sources: []string{"local_mitm"}},
			{Host: "platform.example.test", FirstSeen: now, LastSeen: now, RequestCount: 1, Sources: []string{"guard_session"}},
		},
	}
	persistent := persistentAssetFingerprint([]telemetry.AssetSummary{base})

	runtimeOnly := base
	runtimeOnly.Running = false
	runtimeOnly.PID = 0
	runtimeOnly.Status = "unproxied"
	runtimeOnly.ProxyEnabled = false
	runtimeOnly.LastSeen = now.Add(time.Minute)
	runtimeOnly.DomainObservations = []telemetry.DomainObservation{
		{
			Host: "platform.example.test", FirstSeen: now.Add(time.Minute),
			LastSeen: now.Add(time.Minute), RequestCount: 9, Sources: []string{"guard_session"},
		},
		{
			Host: "api.example.test", FirstSeen: now, LastSeen: now.Add(time.Minute),
			RequestCount: 7, Sources: []string{"local_mitm"},
		},
	}
	if got := persistentAssetFingerprint([]telemetry.AssetSummary{runtimeOnly}); got != persistent {
		t.Fatal("runtime-only process changes altered the persisted catalog fingerprint")
	}

	metadataChanged := base
	metadataChanged.ObservedDomains = []string{"api.changed.test"}
	if got := persistentAssetFingerprint([]telemetry.AssetSummary{metadataChanged}); got == persistent {
		t.Fatal("asset metadata change was ignored by the persisted catalog fingerprint")
	}

	historyChanged := base
	historyChanged.LocalSessions = []telemetry.AssetLocalSession{{
		ID: "session-local", Title: "Local history", UpdatedAt: now,
		Content: &telemetry.AIContentStructure{
			Format: "doubao-indexeddb",
			Messages: []telemetry.AIMessagePreview{
				{Role: "user", Content: "本地明文问题"},
				{Role: "assistant", Content: "本地明文回答"},
			},
		},
	}}
	if got := assetFingerprint([]telemetry.AssetSummary{historyChanged}); got != assetFingerprint([]telemetry.AssetSummary{base}) {
		t.Fatal("terminal-only local history retriggered a platform inventory publish")
	}
	if got := persistentAssetFingerprint([]telemetry.AssetSummary{historyChanged}); got == persistent {
		t.Fatal("local history change was not persisted locally")
	}
}

func TestDomainCatalogPublishFingerprintIgnoresRecencyOrderAndCounters(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	store.Begin(telemetry.BeginOptions{ID: "first", Host: "first.example.test"})
	store.Begin(telemetry.BeginOptions{ID: "second", Host: "second.example.test"})
	store.End("first", telemetry.EndOptions{State: "closed"})
	time.Sleep(time.Millisecond)
	store.End("second", telemetry.EndOptions{State: "closed"})
	before := domainCatalogPublishFingerprint(store)

	time.Sleep(time.Millisecond)
	store.End("first", telemetry.EndOptions{State: "closed", RequestBytes: 100})
	after := domainCatalogPublishFingerprint(store)
	if before != after {
		t.Fatal("domain activity recency or byte counters changed the publish fingerprint")
	}
}

func TestMergeCatalogAssetKeepsOfflineLocalSessions(t *testing.T) {
	older := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	newer := older.Add(time.Hour)
	existing := telemetry.AssetSummary{
		ID: "deepseek-harness", Name: "deepseek-harness", AssetType: "file",
		Category: "desktop_app", Confidence: "possible",
		LocalSessions: []telemetry.AssetLocalSession{
			{ID: "session-a", Title: "First", UpdatedAt: older, UserMessages: 1},
			{ID: "session-b", Title: "Second", UpdatedAt: newer, UserMessages: 2},
		},
	}
	merged := mergeCatalogAsset(existing, telemetry.AssetSummary{
		ID: "deepseek-harness", Name: "deepseek-harness", AssetType: "process",
		Category: "desktop_app", Confidence: "confirmed", Running: true,
	})
	if len(merged.LocalSessions) != 2 || merged.LocalSessions[0].ID != "session-b" {
		t.Fatalf("local sessions were lost during a process-only refresh: %#v", merged.LocalSessions)
	}
}

func TestMergeCatalogAssetKeepsRicherLocalConversationContent(t *testing.T) {
	now := time.Date(2026, 12, 20, 4, 30, 0, 0, time.UTC)
	existing := telemetry.AssetSummary{
		ID: "doubao", Name: "doubao-pro",
		LocalSessions: []telemetry.AssetLocalSession{{
			ID: "conversation", UpdatedAt: now, UserMessages: 1, AssistantMessages: 1,
			Content: &telemetry.AIContentStructure{
				Format: "doubao-indexeddb",
				Messages: []telemetry.AIMessagePreview{
					{Role: "user", Content: "问题"},
					{Role: "assistant", Content: "短回答"},
				},
			},
		}},
	}
	merged := mergeCatalogAsset(existing, telemetry.AssetSummary{
		ID: "doubao", Name: "doubao-pro", AssetType: "process", Running: true,
		LocalSessions: []telemetry.AssetLocalSession{{
			ID: "conversation", UpdatedAt: now, UserMessages: 1, AssistantMessages: 1,
			Content: &telemetry.AIContentStructure{
				Format: "doubao-indexeddb",
				Messages: []telemetry.AIMessagePreview{
					{Role: "user", Content: "问题"},
					{Role: "assistant", Content: "这是更完整的本地回答"},
				},
			},
		}},
	})
	if len(merged.LocalSessions) != 1 || merged.LocalSessions[0].Content == nil ||
		merged.LocalSessions[0].Content.Messages[1].Content != "这是更完整的本地回答" {
		t.Fatalf("richer local conversation content was not retained: %#v", merged.LocalSessions)
	}
}

func TestMergeCatalogAssetRunningEvidenceOverridesStaleInstalledLiveness(t *testing.T) {
	current := telemetry.AssetSummary{
		ID: "deepseek-harness", Name: "deepseek-harness", AssetType: "process",
		Confidence: "confirmed", Running: true, PID: 3342, Liveness: "running",
	}
	previous := telemetry.AssetSummary{
		ID: "deepseek-harness", Name: "deepseek-harness", AssetType: "file",
		Confidence: "possible", Running: true, Liveness: "installed",
	}
	merged := mergeCatalogAsset(current, previous)
	if !merged.Running || merged.PID != 3342 || merged.Liveness != "running" {
		t.Fatalf("running liveness was lost: %#v", merged)
	}
}

func TestMergeCatalogAssetInactiveRefreshClearsStaleRunningState(t *testing.T) {
	current := telemetry.AssetSummary{
		ID: "workbuddy", Name: "workbuddy", AssetType: "application",
		Confidence: "possible", Running: false, Liveness: "inactive",
	}
	previous := telemetry.AssetSummary{
		ID: "workbuddy", Name: "workbuddy", AssetType: "process",
		Confidence: "confirmed", Running: true, PID: 3346, ProcessName: "Electron",
		Liveness: "running",
	}
	merged := mergeCatalogAsset(current, previous)
	if merged.Running || merged.PID != 0 || merged.Liveness != "inactive" {
		t.Fatalf("inactive process refresh retained stale runtime state: %#v", merged)
	}
}

func TestMergeCatalogAssetApplicationTypeOutranksConfigFile(t *testing.T) {
	app := telemetry.AssetSummary{
		ID: "workbuddy", Name: "workbuddy", AssetType: "application",
		Confidence: "confirmed", Running: true, PID: 197,
		InstallPath: "/Applications/WorkBuddy.app",
	}
	config := telemetry.AssetSummary{
		ID: "workbuddy", Name: "workbuddy", AssetType: "file",
		Confidence: "possible",
	}
	merged := mergeCatalogAsset(app, config)
	if merged.AssetType != "application" || !merged.Running ||
		merged.InstallPath != "/Applications/WorkBuddy.app" {
		t.Fatalf("application metadata was downgraded by config evidence: %#v", merged)
	}
}

type localConversationProviderScanner struct {
	snapshots []LocalConversationSnapshot
}

func (scanner localConversationProviderScanner) Scan(context.Context, ScanMode) ([]telemetry.AssetSummary, error) {
	return []telemetry.AssetSummary{{
		ID: "workbuddy", Name: "workbuddy", DisplayName: "WorkBuddy",
		AssetType: "application", Confidence: "confirmed",
	}}, nil
}

func (scanner localConversationProviderScanner) LocalConversationSnapshots() []LocalConversationSnapshot {
	return scanner.snapshots
}

type recordingLocalConversationConsumer struct {
	calls     int
	snapshots []LocalConversationSnapshot
}

func (consumer *recordingLocalConversationConsumer) ConsumeLocalConversations(
	_ context.Context,
	snapshots []LocalConversationSnapshot,
) {
	consumer.calls++
	consumer.snapshots = append([]LocalConversationSnapshot(nil), snapshots...)
}

func TestAssetManagerForwardsUnredactedLocalConversationSnapshotsToSecurityConsumer(t *testing.T) {
	store := telemetry.NewStore(1, time.Now().UTC(), "", "", "", "", nil)
	snapshot := LocalConversationSnapshot{
		Source: "workbuddy-session-jsonl", AppID: "com.tencent.workbuddy.mac",
		SessionID: "session-1",
		Messages: []telemetry.AIMessagePreview{{
			Role: "user", Content: "plain sk-TESTFIXTURE00000000000000",
		}},
	}
	scanner := localConversationProviderScanner{
		snapshots: []LocalConversationSnapshot{snapshot},
	}
	manager := NewManager(
		scanner, store, &fakePublisher{}, time.Minute, time.Hour, time.Minute,
	)
	consumer := &recordingLocalConversationConsumer{}
	manager.SetLocalConversationConsumer(consumer)
	manager.Refresh(context.Background(), ScanFull)
	if consumer.calls != 1 || len(consumer.snapshots) != 1 ||
		consumer.snapshots[0].Messages[0].Content != snapshot.Messages[0].Content {
		t.Fatalf("local conversation consumer received %#v calls=%d",
			consumer.snapshots, consumer.calls)
	}
}

func TestAssetManagerRefreshesPinnedLocalConversationsIndependently(t *testing.T) {
	snapshot := LocalConversationSnapshot{
		Source: "deepseek-harness-conversation", AppID: "com.deepseek.dsh",
		SessionID: "session-live",
		Messages: []telemetry.AIMessagePreview{{
			Role: "user", Content: "local transcript probe",
		}},
	}
	scanner := &refreshingConversationScanner{
		busy:      true,
		snapshots: []LocalConversationSnapshot{snapshot},
	}
	manager := NewManager(scanner, nil, nil, time.Minute, time.Hour, time.Minute)
	consumer := &recordingLocalConversationConsumer{}
	manager.SetLocalConversationConsumer(consumer)
	now := time.Now()

	manager.refreshLocalConversations(context.Background(), now)
	if scanner.calls != 1 || consumer.calls != 0 {
		t.Fatalf("busy refresh calls=%d consumer=%d", scanner.calls, consumer.calls)
	}
	scanner.busy = false
	manager.refreshLocalConversations(context.Background(), now)
	if scanner.calls != 2 || consumer.calls != 1 ||
		len(consumer.snapshots) != 1 ||
		consumer.snapshots[0].SessionID != "session-live" {
		t.Fatalf("local refresh calls=%d consumer=%#v", scanner.calls, consumer)
	}
	manager.refreshLocalConversations(context.Background(), now.Add(10*time.Second))
	if scanner.calls != 2 {
		t.Fatalf("refresh ignored the throttle: calls=%d", scanner.calls)
	}
	manager.refreshLocalConversations(context.Background(), now.Add(31*time.Second))
	if scanner.calls != 3 || consumer.calls != 2 {
		t.Fatalf("refresh did not resume: calls=%d consumer=%d", scanner.calls, consumer.calls)
	}
}

func TestInventorySubmissionRoundTripsTransientLocalConversations(t *testing.T) {
	submission := InventorySubmission{
		Assets: []telemetry.AssetSummary{{
			ID: "workbuddy", Name: "workbuddy",
			LocalSessions: []telemetry.AssetLocalSession{{
				ID: "session-1",
				Content: &telemetry.AIContentStructure{
					Messages: []telemetry.AIMessagePreview{{
						Role: "user", Content: "duplicate asset copy",
					}},
				},
			}},
		}},
		LocalConversations: []LocalConversationSnapshot{{
			Source: "workbuddy-session-jsonl", AppID: "com.tencent.workbuddy.mac",
			SessionID: "session-1",
			Messages: []telemetry.AIMessagePreview{{
				Role: "user", Content: "plain transport content",
			}},
		}},
	}
	encoded, err := json.Marshal(submission)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), `"LocalConversations"`) ||
		!strings.Contains(string(encoded), `"local_conversations"`) {
		t.Fatalf("local conversation IPC envelope = %s", encoded)
	}
	var decoded InventorySubmission
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.LocalConversations) != 1 ||
		decoded.LocalConversations[0].Messages[0].Content != "plain transport content" {
		t.Fatalf("decoded local conversations = %#v", decoded.LocalConversations)
	}
	store := telemetry.NewStore(1, time.Now().UTC(), "", "", "", "", nil)
	manager := NewManager(
		fakeScanner{}, store, &fakePublisher{}, time.Minute, time.Hour, time.Minute,
	)
	consumer := &recordingLocalConversationConsumer{}
	manager.SetLocalConversationConsumer(consumer)
	if err := manager.Ingest(context.Background(), decoded); err != nil {
		t.Fatal(err)
	}
	if consumer.calls != 1 || len(consumer.snapshots) != 1 ||
		consumer.snapshots[0].Messages[0].Content != "plain transport content" {
		t.Fatalf("desktop asset ingest did not forward local conversations: %#v", consumer)
	}
	assets := store.Assets()
	if len(assets) != 1 || len(assets[0].LocalSessions) != 0 {
		t.Fatalf("asset catalog retained a duplicate conversation copy: %#v", assets)
	}
}
