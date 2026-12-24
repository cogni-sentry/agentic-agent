package skillscan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"agentic-agent/internal/protocol"
	"agentic-agent/internal/telemetry"
)

type fakeRemote struct {
	mu       sync.Mutex
	policy   protocol.SkillScanPolicy
	commands []protocol.SkillScanCommand
	uploads  int
	reports  []protocol.SkillScanStatusUpdate
	result   protocol.SkillScanResult
	metadata protocol.SkillScanResult
	started  chan struct{}
	release  chan struct{}
	once     sync.Once
}

type standaloneRemote struct {
	fakeRemote
}

func (*standaloneRemote) ManagementConfigured() bool { return false }

func (r *fakeRemote) SkillScanPolicy(context.Context, string) (protocol.SkillScanPolicy, error) {
	return r.policy, nil
}

func (r *fakeRemote) SkillScanCommands(context.Context, string) ([]protocol.SkillScanCommand, error) {
	return append([]protocol.SkillScanCommand(nil), r.commands...), nil
}

func (r *fakeRemote) UploadSkillArchive(ctx context.Context, metadata protocol.SkillScanResult, path string) (protocol.SkillScanResult, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, err := os.Stat(path); err != nil {
		return metadata, err
	}
	if r.started != nil {
		r.once.Do(func() { close(r.started) })
	}
	if r.release != nil {
		select {
		case <-ctx.Done():
			return metadata, ctx.Err()
		case <-r.release:
		}
	}
	r.uploads++
	r.metadata = metadata
	result := r.result
	result.SkillID = metadata.SkillID
	result.TerminalID = metadata.TerminalID
	result.AgentID = metadata.AgentID
	result.AgentName = metadata.AgentName
	result.Name = metadata.Name
	result.FilePath = metadata.FilePath
	result.Digest = metadata.Digest
	result.AutoScan = metadata.AutoScan
	return result, nil
}

func TestManagerHonorsFetchOnlyEvenWhenAutoScanIsEnabled(t *testing.T) {
	root := t.TempDir()
	skillPath := filepath.Join(root, "SKILL.md")
	if err := os.WriteFile(skillPath, []byte("# Fetch only\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	store.ReplaceAssets([]telemetry.AssetSummary{{
		ID: "fetch-agent", DisplayName: "Fetch Agent", SkillCount: 1,
		Skills: []telemetry.AssetSkill{{Name: "fetch", FilePath: skillPath}},
	}}, time.Now())
	skillID := protocol.SkillID("terminal-fetch", "fetch-agent", skillPath)
	remote := &fakeRemote{
		policy:   protocol.SkillScanPolicy{TerminalID: "terminal-fetch", AutoScan: true},
		commands: []protocol.SkillScanCommand{{SkillID: skillID, Mode: protocol.SkillCommandFetch}},
		result:   protocol.SkillScanResult{Status: "unscanned", ArchiveCached: true},
	}
	manager, err := NewManager(
		store, remote, "terminal-fetch",
		filepath.Join(t.TempDir(), "state.jsonl"), time.Minute, 10<<20,
	)
	if err != nil {
		t.Fatal(err)
	}
	manager.Sync(context.Background())
	if remote.uploads != 1 || remote.metadata.RequestMode != protocol.SkillCommandFetch {
		t.Fatalf("fetch metadata = %#v, uploads=%d", remote.metadata, remote.uploads)
	}
}

func TestManagerPublishesLocalSkillInventoryInStandaloneMode(t *testing.T) {
	root := t.TempDir()
	skillPath := filepath.Join(root, "SKILL.md")
	if err := os.WriteFile(skillPath, []byte("# Local skill\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	store.ReplaceAssets([]telemetry.AssetSummary{{
		ID: "local-agent", DisplayName: "Local Agent", SkillCount: 1,
		Skills: []telemetry.AssetSkill{{Name: "local", FilePath: skillPath}},
	}}, time.Now())
	remote := &standaloneRemote{fakeRemote: fakeRemote{
		policy: protocol.SkillScanPolicy{TerminalID: "terminal-local", AutoScan: true},
	}}
	manager, err := NewManager(
		store, remote, "terminal-local", filepath.Join(t.TempDir(), "skill-state.jsonl"),
		time.Minute, DefaultAutoUploadLimit,
	)
	if err != nil {
		t.Fatal(err)
	}
	manager.Sync(t.Context())
	snapshot := store.Snapshot(telemetry.ResourceSnapshot{}).SkillScan
	if snapshot.Total != 1 || snapshot.Pending != 1 || snapshot.AutoScan ||
		snapshot.LastError != "" || snapshot.LastSync.IsZero() {
		t.Fatalf("standalone skill snapshot = %#v", snapshot)
	}
	if remote.uploads != 0 || len(remote.reports) != 0 {
		t.Fatalf("standalone skill sync contacted remote: uploads=%d reports=%d", remote.uploads, len(remote.reports))
	}
}

func TestManagerSyncTimeoutReleasesStuckUpload(t *testing.T) {
	root := t.TempDir()
	skillPath := filepath.Join(root, "SKILL.md")
	if err := os.WriteFile(skillPath, []byte("# Timed upload\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	store.ReplaceAssets([]telemetry.AssetSummary{{
		ID: "timeout-agent", DisplayName: "Timeout Agent", SkillCount: 1,
		Skills: []telemetry.AssetSkill{{Name: "timeout", FilePath: skillPath}},
	}}, time.Now())
	remote := &fakeRemote{
		policy:  protocol.SkillScanPolicy{TerminalID: "terminal-timeout", AutoScan: true},
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	manager, err := NewManager(
		store, remote, "terminal-timeout",
		filepath.Join(t.TempDir(), "state.jsonl"), time.Minute, 10<<20,
	)
	if err != nil {
		t.Fatal(err)
	}
	manager.syncTimeout = 50 * time.Millisecond
	done := make(chan struct{})
	go func() {
		defer close(done)
		manager.Sync(context.Background())
	}()
	<-remote.started
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("skill scan sync did not honor its timeout")
	}
	snapshot := store.Snapshot(telemetry.ResourceSnapshot{}).SkillScan
	if snapshot.Errors != 0 || snapshot.Pending != 1 || snapshot.Items[0].Status != "unscanned" {
		t.Fatalf("timed out skill scan did not return to pending state: %#v", snapshot)
	}
}

func TestRetryableSkillErrorClassification(t *testing.T) {
	for _, message := range []string{
		"Post upload: context deadline exceeded",
		"request context canceled",
		"Post upload: EOF",
		"gateway status 503 Service Unavailable",
	} {
		if !retryableSkillError(message) {
			t.Errorf("expected retryable: %q", message)
		}
	}
	for _, message := range []string{
		"gateway status 401 Unauthorized",
		"invalid skill archive",
	} {
		if retryableSkillError(message) {
			t.Errorf("unexpected retryable: %q", message)
		}
	}
}

func TestManagerPublishesProgressBeforeUploadCompletes(t *testing.T) {
	root := t.TempDir()
	skillPath := filepath.Join(root, "SKILL.md")
	if err := os.WriteFile(skillPath, []byte("# Progress\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	store.ReplaceAssets([]telemetry.AssetSummary{{
		ID: "progress-agent", DisplayName: "Progress Agent", SkillCount: 1,
		Skills: []telemetry.AssetSkill{{Name: "progress", FilePath: skillPath}},
	}}, time.Now())
	now := time.Now().UTC()
	remote := &fakeRemote{
		policy:  protocol.SkillScanPolicy{TerminalID: "terminal-progress", AutoScan: true},
		result:  protocol.SkillScanResult{Status: "completed", RiskLevel: "low", ScannedAt: &now},
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	manager, err := NewManager(
		store, remote, "terminal-progress",
		filepath.Join(t.TempDir(), "state.jsonl"), time.Minute, 10<<20,
	)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		manager.Sync(context.Background())
	}()
	<-remote.started
	snapshot := store.Snapshot(telemetry.ResourceSnapshot{}).SkillScan
	if snapshot.LastSync.IsZero() ||
		snapshot.Total != 1 ||
		len(snapshot.Items) != 1 ||
		snapshot.Items[0].Status != "scanning" {
		t.Fatalf("in-progress snapshot = %#v", snapshot)
	}
	close(remote.release)
	<-done
	snapshot = store.Snapshot(telemetry.ResourceSnapshot{}).SkillScan
	if snapshot.Scanned != 1 || snapshot.Items[0].Status != "completed" {
		t.Fatalf("completed snapshot = %#v", snapshot)
	}
}

func TestArchiveSkillUsesStableManagerTempRoot(t *testing.T) {
	skillRoot := filepath.Join(t.TempDir(), "example-skill")
	if err := os.MkdirAll(skillRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	skillPath := filepath.Join(skillRoot, "SKILL.md")
	if err := os.WriteFile(skillPath, []byte("# Example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tempRoot := filepath.Join(t.TempDir(), "guard-tmp")
	archivePath, _, _, err := archiveSkill(skillPath, 1<<20, tempRoot)
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(archivePath)
	if filepath.Dir(archivePath) != tempRoot {
		t.Fatalf("archive directory = %q, want %q", filepath.Dir(archivePath), tempRoot)
	}
	info, err := os.Stat(tempRoot)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o700 {
		t.Fatalf("archive directory mode = %o, want 700", info.Mode().Perm())
	}
}

func TestManagerMarksPendingRequestedScansQueued(t *testing.T) {
	root := t.TempDir()
	firstPath := filepath.Join(root, "first", "SKILL.md")
	secondPath := filepath.Join(root, "second", "SKILL.md")
	for _, path := range []string{firstPath, secondPath} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("---\nname: queued\n---\n\nRead files.\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	store.ReplaceAssets([]telemetry.AssetSummary{{
		ID: "queue-agent", DisplayName: "Queue Agent", SkillCount: 2,
		Skills: []telemetry.AssetSkill{
			{Name: "first", FilePath: firstPath},
			{Name: "second", FilePath: secondPath},
		},
	}}, time.Now())
	now := time.Now().UTC()
	remote := &fakeRemote{
		policy: protocol.SkillScanPolicy{TerminalID: "terminal-queue"},
		commands: []protocol.SkillScanCommand{
			{SkillID: protocol.SkillID("terminal-queue", "queue-agent", firstPath)},
			{SkillID: protocol.SkillID("terminal-queue", "queue-agent", secondPath)},
		},
		result:  protocol.SkillScanResult{Status: "completed", RiskLevel: "low", ScannedAt: &now},
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	manager, err := NewManager(
		store, remote, "terminal-queue",
		filepath.Join(t.TempDir(), "state.jsonl"), time.Minute, 10<<20,
	)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		manager.Sync(context.Background())
	}()
	<-remote.started
	snapshot := store.Snapshot(telemetry.ResourceSnapshot{}).SkillScan
	statuses := make(map[string]int)
	for _, item := range snapshot.Items {
		statuses[item.Status]++
	}
	if statuses["scanning"] != 1 || statuses["queued"] != 1 {
		t.Fatalf("requested scan statuses = %#v, snapshot=%#v", statuses, snapshot)
	}
	close(remote.release)
	<-done
	snapshot = store.Snapshot(telemetry.ResourceSnapshot{}).SkillScan
	if snapshot.Scanned != 2 || snapshot.Pending != 0 {
		t.Fatalf("completed queue snapshot = %#v", snapshot)
	}
}

func (r *fakeRemote) ReportSkillScanStatus(_ context.Context, update protocol.SkillScanStatusUpdate) error {
	r.mu.Lock()
	r.reports = append(r.reports, update)
	r.mu.Unlock()
	return nil
}

func TestManagerSerializesTracksChangesAndHonorsAutoScanPolicy(t *testing.T) {
	root := filepath.Join(t.TempDir(), "review")
	if err := os.MkdirAll(filepath.Join(root, "scripts"), 0o700); err != nil {
		t.Fatal(err)
	}
	skillPath := filepath.Join(root, "SKILL.md")
	if err := os.WriteFile(skillPath, []byte("# Review\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "scripts", "run.sh"), []byte("echo ok\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	store.ReplaceAssets([]telemetry.AssetSummary{{
		ID: "review-agent", DisplayName: "Review Agent", AssetType: "process",
		SkillCount: 1, Skills: []telemetry.AssetSkill{{
			Name: "review", FilePath: skillPath,
		}},
	}}, time.Now())
	now := time.Now().UTC()
	remote := &fakeRemote{
		policy: protocol.SkillScanPolicy{TerminalID: "terminal-1", AutoScan: true},
		result: protocol.SkillScanResult{Status: "completed", RiskLevel: "low", RiskScore: 5, ScannedAt: &now},
	}
	stateDir, err := os.MkdirTemp("", "agenticguard-skillscan-state-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for attempt := 0; attempt < 20; attempt++ {
			if os.RemoveAll(stateDir) == nil {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
	})
	statePath := filepath.Join(stateDir, "scan-state.jsonl")
	manager, err := NewManager(store, remote, "terminal-1", statePath, time.Minute, 10<<20)
	if err != nil {
		t.Fatal(err)
	}
	manager.Sync(context.Background())
	if remote.uploads != 1 {
		t.Fatalf("uploads = %d, want 1", remote.uploads)
	}
	stateData, err := os.ReadFile(statePath)
	if err != nil || !strings.Contains(string(stateData), `"status":"completed"`) {
		t.Fatalf("scan state = %q, err=%v", stateData, err)
	}
	snapshot := store.Snapshot(telemetry.ResourceSnapshot{})
	if snapshot.SkillScan.Scanned != 1 || snapshot.SkillScan.Total != 1 {
		t.Fatalf("skill scan snapshot = %#v", snapshot.SkillScan)
	}

	manager.Sync(context.Background())
	if remote.uploads != 1 {
		t.Fatalf("unchanged skill rescanned: uploads=%d", remote.uploads)
	}
	if err := os.WriteFile(filepath.Join(root, "scripts", "run.sh"), []byte("echo change\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	original := time.Now().Add(-time.Minute)
	_ = os.Chtimes(filepath.Join(root, "scripts", "run.sh"), original, original)
	manager.Sync(context.Background())
	if remote.uploads != 2 {
		t.Fatalf("same-size edit with older mtime was not rescanned: uploads=%d", remote.uploads)
	}
	if err := os.WriteFile(filepath.Join(root, "scripts", "run.sh"), []byte("echo changed\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(time.Second)
	_ = os.Chtimes(filepath.Join(root, "scripts", "run.sh"), future, future)
	manager.Sync(context.Background())
	if remote.uploads != 3 {
		t.Fatalf("changed skill uploads = %d, want 3", remote.uploads)
	}

	remote.policy.AutoScan = false
	remote.commands = nil
	manager.Sync(context.Background())
	if remote.uploads != 3 {
		t.Fatalf("manual-only policy uploaded automatically: %d", remote.uploads)
	}
	if err := os.WriteFile(filepath.Join(root, "scripts", "run.sh"), []byte("echo changed again\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	manager.Sync(context.Background())
	if remote.uploads != 3 {
		t.Fatalf("manual-only changed skill uploaded automatically: %d", remote.uploads)
	}
	if len(remote.reports) == 0 || remote.reports[len(remote.reports)-1].Status != "unscanned" {
		t.Fatalf("manual-only changed status reports = %#v", remote.reports)
	}
	remote.commands = []protocol.SkillScanCommand{{SkillID: protocol.SkillID("terminal-1", "review-agent", skillPath), Force: true}}
	manager.Sync(context.Background())
	if remote.uploads != 4 {
		t.Fatalf("requested scan uploads = %d, want 4", remote.uploads)
	}
}

func TestManagerReconcilesExistingCompletedStateWithPlatform(t *testing.T) {
	root := filepath.Join(t.TempDir(), "reconcile")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	skillPath := filepath.Join(root, "SKILL.md")
	if err := os.WriteFile(skillPath, []byte("# Reconcile\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	digest, err := digestSkill(skillPath)
	if err != nil {
		t.Fatal(err)
	}
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	store.ReplaceAssets([]telemetry.AssetSummary{{
		ID: "reconcile-agent", DisplayName: "Reconcile Agent", SkillCount: 1,
		Skills: []telemetry.AssetSkill{{Name: "reconcile", FilePath: skillPath}},
	}}, time.Now())
	remote := &fakeRemote{policy: protocol.SkillScanPolicy{
		TerminalID: "terminal-reconcile", AutoScan: true,
	}}
	manager, err := NewManager(
		store, remote, "terminal-reconcile",
		filepath.Join(t.TempDir(), "state.jsonl"), time.Minute, 10<<20,
	)
	if err != nil {
		t.Fatal(err)
	}
	scannedAt := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	skillID := protocol.SkillID("terminal-reconcile", "reconcile-agent", skillPath)
	manager.states[skillID] = State{
		SkillID: skillID, Path: skillPath, Digest: digest, Status: "completed",
		RiskLevel: "low", RiskScore: 5, Summary: "existing completed scan",
		ScannedAt: &scannedAt, UpdatedAt: scannedAt,
	}

	manager.Sync(context.Background())
	if remote.uploads != 0 {
		t.Fatalf("reconciled completed state was rescanned: uploads=%d", remote.uploads)
	}
	if len(remote.reports) != 1 {
		t.Fatalf("reconciliation reports = %#v", remote.reports)
	}
	report := remote.reports[0]
	if report.SkillID != skillID || report.Status != "completed" ||
		report.RiskLevel != "low" || report.RiskScore != 5 ||
		report.Summary != "existing completed scan" ||
		report.ScannedAt == nil || !report.ScannedAt.Equal(scannedAt) {
		t.Fatalf("completed reconciliation = %#v", report)
	}

	manager.Sync(context.Background())
	if len(remote.reports) != 1 {
		t.Fatalf("unchanged completed state was repeatedly reported: %#v", remote.reports)
	}
}

func TestFlattenSkillsDeduplicatesHostEmbeddedAndStandaloneSkill(t *testing.T) {
	path := "/home/user/.codex/skills/review/SKILL.md"
	assets := []telemetry.AssetSummary{
		{
			ID: "codex", DisplayName: "Codex", AssetType: "file", Category: "cli_agent",
			Skills: []telemetry.AssetSkill{{Name: "review", FilePath: path}},
		},
		{
			ID: "skill:review:abc123", DisplayName: "review", AssetType: "skill", Category: "skill",
			Skills: []telemetry.AssetSkill{{
				Name: "review", FilePath: path, Identity: "/home/user/.codex/skills/review",
			}},
		},
	}
	skills := flattenSkills(assets, "terminal-1")
	if len(skills) != 1 {
		t.Fatalf("flattened skills = %#v", skills)
	}
	if skills[0].AgentID != "skill:review:abc123" || !skills[0].Standalone {
		t.Fatalf("standalone skill did not win dedup: %#v", skills[0])
	}
	wantID := protocol.SkillID("terminal-1", "skill:review:abc123", path)
	if skills[0].ID != wantID {
		t.Fatalf("skill ID = %q, want %q", skills[0].ID, wantID)
	}
}

func TestManagerScansStandaloneSkillOnlyOnce(t *testing.T) {
	root := t.TempDir()
	skillPath := filepath.Join(root, "SKILL.md")
	if err := os.WriteFile(skillPath, []byte("# Review\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	store.ReplaceAssets([]telemetry.AssetSummary{
		{
			ID: "codex", DisplayName: "Codex", AssetType: "process", Category: "cli_agent",
			Skills: []telemetry.AssetSkill{{Name: "review", FilePath: skillPath}},
		},
		{
			ID: "skill:review:abc123", DisplayName: "review", AssetType: "skill", Category: "skill",
			Skills: []telemetry.AssetSkill{{
				Name: "review", FilePath: skillPath, Identity: root,
			}},
		},
	}, time.Now())
	now := time.Now().UTC()
	remote := &fakeRemote{
		policy: protocol.SkillScanPolicy{TerminalID: "terminal-once", AutoScan: true},
		result: protocol.SkillScanResult{Status: "completed", RiskLevel: "low", ScannedAt: &now},
	}
	manager, err := NewManager(
		store, remote, "terminal-once",
		filepath.Join(t.TempDir(), "state.jsonl"), time.Minute, 10<<20,
	)
	if err != nil {
		t.Fatal(err)
	}
	manager.Sync(context.Background())
	if remote.uploads != 1 {
		t.Fatalf("uploads = %d, want exactly 1", remote.uploads)
	}
	snapshot := store.Snapshot(telemetry.ResourceSnapshot{}).SkillScan
	if snapshot.Total != 1 || snapshot.Scanned != 1 {
		t.Fatalf("skill scan snapshot = %#v", snapshot)
	}
}

func TestManagerPrunesStateForReplacedAssetIdentity(t *testing.T) {
	root := t.TempDir()
	skillPath := filepath.Join(root, "SKILL.md")
	if err := os.WriteFile(skillPath, []byte("# Review\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	store.ReplaceAssets([]telemetry.AssetSummary{{
		ID: "codex", DisplayName: "Codex", SkillCount: 1,
		Skills: []telemetry.AssetSkill{{Name: "review", FilePath: skillPath}},
	}}, time.Now())
	remote := &fakeRemote{policy: protocol.SkillScanPolicy{TerminalID: "terminal-renamed"}}
	manager, err := NewManager(
		store, remote, "terminal-renamed",
		filepath.Join(t.TempDir(), "state.jsonl"), time.Minute, 10<<20,
	)
	if err != nil {
		t.Fatal(err)
	}
	manager.Sync(context.Background())

	store.ReplaceAssets([]telemetry.AssetSummary{{
		ID: "skill:review:new", DisplayName: "Review", AssetType: "skill", Category: "skill",
		SkillCount: 1,
		Skills:     []telemetry.AssetSkill{{Name: "review", FilePath: skillPath}},
	}}, time.Now())
	manager.Sync(context.Background())

	snapshot := store.Snapshot(telemetry.ResourceSnapshot{}).SkillScan
	if snapshot.Total != 1 || len(snapshot.Items) != 1 {
		t.Fatalf("replaced asset identity duplicated Skill scan state: %#v", snapshot)
	}
	wantID := protocol.SkillID("terminal-renamed", "skill:review:new", skillPath)
	if snapshot.Items[0].SkillID != wantID {
		t.Fatalf("current Skill ID = %q, want %q", snapshot.Items[0].SkillID, wantID)
	}
}

func TestManagerReportsAutomaticArchiveLimit(t *testing.T) {
	root := t.TempDir()
	skillPath := filepath.Join(root, "SKILL.md")
	if err := os.WriteFile(skillPath, []byte(strings.Repeat("sensitive instructions\n", 200)), 0o600); err != nil {
		t.Fatal(err)
	}
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	store.ReplaceAssets([]telemetry.AssetSummary{{
		ID: "large-agent", DisplayName: "Large Agent", SkillCount: 1,
		Skills: []telemetry.AssetSkill{{Name: "large", FilePath: skillPath}},
	}}, time.Now())
	remote := &fakeRemote{policy: protocol.SkillScanPolicy{TerminalID: "terminal-large", AutoScan: true}}
	manager, err := NewManager(store, remote, "terminal-large", filepath.Join(t.TempDir(), "state.jsonl"), time.Minute, 16)
	if err != nil {
		t.Fatal(err)
	}
	manager.Sync(context.Background())
	if remote.uploads != 0 {
		t.Fatalf("oversized automatic archive uploaded %d times", remote.uploads)
	}
	if len(remote.reports) != 1 || remote.reports[0].Status != "too_large" {
		t.Fatalf("status reports = %#v", remote.reports)
	}
}

func TestArchiveSkillUsesStableCacheWhenProcessTempIsGone(t *testing.T) {
	skillRoot := t.TempDir()
	skillPath := filepath.Join(skillRoot, "SKILL.md")
	if err := os.WriteFile(skillPath, []byte("---\nname: stable-temp\n---\n\nRead files.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cacheRoot := t.TempDir()
	staleTemp := filepath.Join(t.TempDir(), "PKInstallSandbox.missing", "tmp")
	for _, key := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(key, staleTemp)
	}
	for _, key := range []string{"LOCALAPPDATA", "XDG_CACHE_HOME", "HOME"} {
		t.Setenv(key, cacheRoot)
	}

	archivePath, _, _, err := archiveSkill(skillPath, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(archivePath)

	if !strings.Contains(filepath.ToSlash(archivePath), "/AgenticGuard/skill-scan-tmp/") {
		t.Fatalf("archive temp path = %q, want stable cache directory", archivePath)
	}
	if _, err := os.Stat(archivePath); err != nil {
		t.Fatalf("archive is not readable: %v", err)
	}
}

func TestManagerTreatsPartialResultAsScanned(t *testing.T) {
	root := t.TempDir()
	skillPath := filepath.Join(root, "SKILL.md")
	if err := os.WriteFile(skillPath, []byte("# Partial\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	store.ReplaceAssets([]telemetry.AssetSummary{{
		ID: "partial-agent", DisplayName: "Partial Agent", SkillCount: 1,
		Skills: []telemetry.AssetSkill{{Name: "partial", FilePath: skillPath}},
	}}, time.Now())
	now := time.Now().UTC()
	remote := &fakeRemote{
		policy: protocol.SkillScanPolicy{TerminalID: "terminal-partial", AutoScan: true},
		result: protocol.SkillScanResult{
			Status: "partial", RiskLevel: "medium", RiskScore: 55, ScannedAt: &now,
		},
	}
	manager, err := NewManager(
		store, remote, "terminal-partial",
		filepath.Join(t.TempDir(), "state.jsonl"), time.Minute, 10<<20,
	)
	if err != nil {
		t.Fatal(err)
	}
	manager.Sync(context.Background())
	manager.Sync(context.Background())
	if remote.uploads != 1 {
		t.Fatalf("partial result was rescanned: uploads=%d", remote.uploads)
	}
	snapshot := store.Snapshot(telemetry.ResourceSnapshot{}).SkillScan
	if snapshot.Scanned != 1 || snapshot.Partial != 1 || snapshot.Pending != 0 {
		t.Fatalf("partial snapshot = %#v", snapshot)
	}
}

func TestDigestSkillDetectsContentChangeWithPreservedMetadata(t *testing.T) {
	root := t.TempDir()
	skillPath := filepath.Join(root, "SKILL.md")
	scriptPath := filepath.Join(root, "run.py")
	if err := os.WriteFile(skillPath, []byte("---\nname: review\n---\n\nRead files.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(scriptPath, []byte("print('safe')\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := digestSkill(skillPath)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(scriptPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(scriptPath, []byte("print('evil')\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(scriptPath, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	after, err := digestSkill(skillPath)
	if err != nil {
		t.Fatal(err)
	}
	if before == after {
		t.Fatal("content edit with identical size and mtime did not change the skill digest")
	}
}

func TestDigestSkillSupportsLargeSourceTrees(t *testing.T) {
	root := t.TempDir()
	skillPath := filepath.Join(root, "SKILL.md")
	if err := os.WriteFile(skillPath, []byte("---\nname: large-tree\n---\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 10000; index++ {
		path := filepath.Join(root, "assets", fmt.Sprintf("%05d.txt", index))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := digestSkill(skillPath); err != nil {
		t.Fatalf("large skill tree should be hashable under the safety budget: %v", err)
	}
}
