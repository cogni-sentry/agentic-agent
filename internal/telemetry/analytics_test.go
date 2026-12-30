package telemetry

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAnalyticsUsesDedicatedSQLiteAndIncrementalRollups(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	now := time.Date(2026, time.December, 14, 12, 0, 30, 0, time.UTC)
	database, err := OpenSQLite(path, SQLiteOptions{
		MaxBytes:  16 << 20,
		Retention: 14 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	ai := &Session{
		ID: "ai", TrafficClass: "ai", State: "active",
		StartedAt: now.Add(-2 * time.Hour), UpdatedAt: now,
		RequestBytes: 100, Protocol: "llm_http", Host: "api.deepseek.com",
		Path: "/v1/responses", LocalRoute: "local_ai_gateway",
		Process:   ProcessInfo{AppID: "com.openai.codex", Name: "Codex"},
		AIContent: &AIContent{Model: "deepseek-flash"},
	}
	if err := database.SaveSession(ai); err != nil {
		t.Fatal(err)
	}
	ai.State = "closed"
	ai.ResponseBytes = 200
	ai.UpdatedAt = now
	if err := database.SaveSession(ai); err != nil {
		t.Fatal(err)
	}
	nonAI := &Session{
		ID: "non-ai", TrafficClass: "non_ai", State: "closed",
		StartedAt: now.Add(-time.Hour), UpdatedAt: now,
		RequestBytes: 20, ResponseBytes: 30, Protocol: "https",
		Host: "www.apple.com", LocalRoute: "local_direct",
		Process: ProcessInfo{AppID: "com.google.Chrome", Name: "Google Chrome"},
	}
	if err := database.SaveSession(nonAI); err != nil {
		t.Fatal(err)
	}
	if err := database.analytics.RecordResources(ResourceSnapshot{
		CPUPercent: 20, ResidentBytes: 100, MemoryTotalBytes: 1000,
		DiskUsedBytes: 500, DiskTotalBytes: 1000,
	}, now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := database.analytics.RecordResources(ResourceSnapshot{
		CPUPercent: 40, ResidentBytes: 300, MemoryTotalBytes: 1000,
		DiskUsedBytes: 600, DiskTotalBytes: 1000,
	}, now.Add(-30*time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := database.analytics.RefreshAssets([]AssetSummary{
		{AssetType: "process", AssetClass: "agent", Running: true, ProxyEnabled: true},
		{AssetType: "config", Category: "mcp_server"},
		{AssetType: "file", Category: "agent_skill", AssetClass: "agent_skill", Running: true, ProxyEnabled: true},
	}, 1, now); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path + ".analytics"); err != nil {
		t.Fatalf("dedicated analytics database was not created: %v", err)
	}

	// The statistics query path only needs the analytics database. Opening it
	// on its own proves a dashboard refresh does not scan the session table.
	analytics, err := openAnalytics(path+".analytics", SQLiteOptions{Retention: 14 * 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = analytics.Close() })
	snapshot, err := analytics.Snapshot(24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Traffic.Sessions != 2 || snapshot.Traffic.AISessions != 1 ||
		snapshot.Traffic.NonAISessions != 1 || snapshot.Traffic.ActiveSessions != 0 ||
		snapshot.Traffic.AIBytes != 300 || snapshot.Traffic.Bytes != 350 ||
		snapshot.Traffic.RetainedSessions != 2 || snapshot.Traffic.RetainedAI != 1 ||
		snapshot.Traffic.RetainedNonAI != 1 {
		t.Fatalf("traffic analytics = %#v", snapshot.Traffic)
	}
	if len(snapshot.Resources.Series) != 2 {
		t.Fatalf("resource series = %#v", snapshot.Resources.Series)
	}
	if first := snapshot.Resources.Series[0]; first.CPUPercent != 20 || first.MemoryBytes != 100 {
		t.Fatalf("first resource bucket = %#v", first)
	}
	if second := snapshot.Resources.Series[1]; second.CPUPercent != 40 || second.MemoryBytes != 300 {
		t.Fatalf("second resource bucket = %#v", second)
	}
	if snapshot.Assets.Total != 2 || snapshot.Assets.Agents != 1 ||
		snapshot.Assets.MCP != 1 || snapshot.Assets.Skills != 1 ||
		snapshot.Assets.Running != 1 || snapshot.Assets.Protected != 1 ||
		snapshot.Assets.CapturedAt.Unix() != now.Unix() {
		t.Fatalf("asset analytics = %#v", snapshot.Assets)
	}
	if len(snapshot.Traffic.Flows) != 2 {
		t.Fatalf("traffic flows = %#v", snapshot.Traffic.Flows)
	}
	flowByApp := map[string]TrafficFlow{}
	for _, flow := range snapshot.Traffic.Flows {
		flowByApp[flow.App] = flow
	}
	if flow := flowByApp["Codex"]; flow.Route != "local_ai_gateway" ||
		flow.Target != "api.deepseek.com" || flow.Kind != "model" ||
		flow.TrafficClass != "ai" || flow.Bytes != 300 {
		t.Fatalf("AI traffic flow = %#v", flow)
	}
	if flow := flowByApp["Google Chrome"]; flow.Route != "local_direct" ||
		flow.Target != "www.apple.com" || flow.Kind != "site" ||
		flow.TrafficClass != "non_ai" || flow.Bytes != 50 {
		t.Fatalf("site traffic flow = %#v", flow)
	}
}

func TestRecoverInterruptedSessionsReconcilesStaleAnalyticsActiveState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	now := time.Now().UTC()
	database, err := OpenSQLite(path, SQLiteOptions{
		Retention: 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	session := &Session{
		ID:                       "interrupted",
		Mode:                     "local_mitm",
		Route:                    "local_ai_gateway",
		Protocol:                 "https",
		State:                    "active",
		Destination:              "api.example.test:443",
		Host:                     "api.example.test",
		TrafficClass:             "non_ai",
		ClassificationConfidence: "confirmed",
		LocalRoute:               "local_direct",
		StartedAt:                now.Add(-time.Minute),
		UpdatedAt:                now,
	}
	if err := database.SaveSession(session); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := OpenSQLite(path, SQLiteOptions{
		Retention: 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	if err := reopened.RecoverInterruptedSessions(); err != nil {
		t.Fatal(err)
	}
	needed, err := reopened.analyticsReconcileNeededLocked(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !needed {
		t.Fatal("interrupted session recovery did not request analytics reconciliation")
	}
	reopened.mu.Lock()
	reconciled, err := reopened.reconcileAnalyticsLocked(context.Background())
	reopened.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if reconciled == 0 {
		t.Fatal("interrupted session analytics were not reconciled")
	}
	snapshot, err := reopened.analytics.Snapshot(24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Traffic.ActiveSessions != 0 {
		t.Fatalf("active sessions after restart = %d, want 0", snapshot.Traffic.ActiveSessions)
	}

	// Also cover installations that already closed the primary row with the
	// earlier recovery code but still left the derived analytics active.
	reopened.analytics.mu.Lock()
	_, err = reopened.analytics.db.Exec(
		`UPDATE session_facts SET active=1 WHERE session_id=?`,
		session.ID,
	)
	reopened.analytics.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := reopened.RecoverInterruptedSessions(); err != nil {
		t.Fatal(err)
	}
	needed, err = reopened.analyticsReconcileNeededLocked(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !needed {
		t.Fatal("stale derived active analytics did not request reconciliation")
	}
}

func TestNetworkTrafficAnalyticsExcludeLocalHistory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	now := time.Date(2026, time.December, 22, 0, 20, 0, 0, time.UTC)
	database, err := OpenSQLite(path, SQLiteOptions{
		MaxBytes:  16 << 20,
		Retention: 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })

	network := &Session{
		ID: "network-ai", TrafficClass: "ai", State: "closed",
		StartedAt: now.Add(-time.Minute), UpdatedAt: now,
		RequestBytes: 1000, ResponseBytes: 500, Protocol: "https",
		Host: "api.deepseek.com", LocalRoute: "local_ai_fallback",
		Process: ProcessInfo{AppID: "com.openai.codex", Name: "Codex"},
	}
	localHistory := &Session{
		ID: "local-history", TrafficClass: "ai", State: "closed",
		StartedAt: now, UpdatedAt: now,
		RequestBytes: 5000, ResponseBytes: 6000, Protocol: "https",
		Host: "codex-local-session.local", LocalRoute: "local_history",
		Process: ProcessInfo{AppID: "com.openai.codex", Name: "Codex"},
	}
	for _, session := range []*Session{network, localHistory} {
		if err := database.SaveSession(session); err != nil {
			t.Fatal(err)
		}
	}
	snapshot, err := database.analytics.Snapshot(24*time.Hour, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Traffic.AISessions != 1 || snapshot.Traffic.AIBytes != 1500 ||
		snapshot.Traffic.Sessions != 1 || snapshot.Traffic.Bytes != 1500 {
		t.Fatalf("local history leaked into network traffic totals: %#v", snapshot.Traffic)
	}
	if len(snapshot.Traffic.Flows) != 1 || snapshot.Traffic.Flows[0].Target != "api.deepseek.com" ||
		snapshot.Traffic.Flows[0].Route != "local_ai_fallback" {
		t.Fatalf("local history leaked into network traffic flows: %#v", snapshot.Traffic.Flows)
	}
}

func TestTrafficFlowsUseTheSameWindowAsHeadlineTraffic(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	now := time.Date(2026, time.December, 29, 12, 0, 0, 0, time.UTC)
	database, err := OpenSQLite(path, SQLiteOptions{
		MaxBytes: 16 << 20, Retention: 7 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	for _, session := range []*Session{
		{
			ID: "current-ai", TrafficClass: "ai", State: "closed",
			StartedAt: now.Add(-time.Hour), UpdatedAt: now,
			RequestBytes: 100, ResponseBytes: 50, Protocol: "https",
			Host: "current.example.test", LocalRoute: "local_ai_fallback",
			Process: ProcessInfo{AppID: "app:codex", Name: "Codex"},
		},
		{
			ID: "retained-old-ai", TrafficClass: "ai", State: "closed",
			StartedAt: now.Add(-3 * 24 * time.Hour), UpdatedAt: now.Add(-3 * 24 * time.Hour),
			RequestBytes: 5000, ResponseBytes: 5000, Protocol: "https",
			Host: "old.example.test", LocalRoute: "local_ai_fallback",
			Process: ProcessInfo{AppID: "app:codex", Name: "Codex"},
		},
	} {
		if err := database.SaveSession(session); err != nil {
			t.Fatal(err)
		}
	}
	snapshot, err := database.analytics.Snapshot(24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Traffic.AISessions != 1 || snapshot.Traffic.AIBytes != 150 ||
		snapshot.Traffic.RetainedAI != 2 {
		t.Fatalf("headline traffic = %#v", snapshot.Traffic)
	}
	if len(snapshot.Traffic.Flows) != 1 ||
		snapshot.Traffic.Flows[0].Target != "current.example.test" ||
		snapshot.Traffic.Flows[0].Bytes != 150 {
		t.Fatalf("traffic flows leaked retained history outside the window: %#v", snapshot.Traffic.Flows)
	}
}

func TestTrafficFlowMetadataBackfillRepairsLegacyFacts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	now := time.Now().UTC()
	database, err := OpenSQLite(path, SQLiteOptions{Retention: 7 * 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if err := database.SaveSession(&Session{
		ID: "legacy-flow", TrafficClass: "ai", State: "closed",
		StartedAt: now.Add(-time.Hour), UpdatedAt: now,
		Protocol: "mcp", Host: "tools.example", Route: "local_ai_gateway", LocalRoute: "local_ai_gateway",
		Process:      ProcessInfo{AppID: "codex", Name: "Codex"},
		RequestBytes: 100, ResponseBytes: 200,
	}); err != nil {
		t.Fatal(err)
	}
	// Older classification payloads did not always duplicate local_route.
	// The top-level sessions.route column is still authoritative in that case.
	if _, err := database.db.Exec(`
		UPDATE sessions SET classification_json='{"traffic_class":"ai"}'
		WHERE id='legacy-flow'`); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	analytics, err := openAnalytics(path+".analytics", SQLiteOptions{Retention: 7 * 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := analytics.db.Exec(`
		UPDATE session_facts SET app_key='', app_label='', route='',
			target_key='', target_label='', target_kind=''
		WHERE session_id='legacy-flow'`); err != nil {
		t.Fatal(err)
	}
	if _, err := analytics.db.Exec(`
		INSERT OR REPLACE INTO migration_state(key, value)
		VALUES('traffic_metadata_v3', 'complete'), ('traffic_metadata_v4', 'complete')`); err != nil {
		t.Fatal(err)
	}
	if _, err := analytics.db.Exec(`DELETE FROM migration_state WHERE key='traffic_metadata_v5'`); err != nil {
		t.Fatal(err)
	}
	_ = analytics.Close()
	reopened, err := OpenSQLite(path, SQLiteOptions{Retention: 7 * 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	snapshot, err := reopened.analytics.Snapshot(24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Traffic.Flows) != 1 {
		t.Fatalf("flows = %#v", snapshot.Traffic.Flows)
	}
	flow := snapshot.Traffic.Flows[0]
	if flow.App != "Codex" || flow.Route != "local_ai_gateway" ||
		flow.Target != "tools.example" || flow.Kind != "mcp" || flow.Bytes != 300 {
		t.Fatalf("backfilled flow = %#v", flow)
	}
}

func TestTrafficMetadataUsesExplicitAttributionGaps(t *testing.T) {
	meta := flowMetadataForSession(&Session{
		TrafficClass: "ai",
		LocalRoute:   "local_ai_fallback",
	})
	if meta.appKey != "unknown" || meta.appLabel != "来源待识别" ||
		meta.targetKey != "unknown" || meta.targetLabel != "目标待识别" ||
		meta.targetKind != "unknown" {
		t.Fatalf("missing attribution metadata = %#v", meta)
	}
	if kind := trafficTargetKind(&Session{
		TrafficClass: "ai", Host: "目标待识别",
		AIContent: &AIContent{Model: "example-model"},
	}); kind != "unknown" {
		t.Fatalf("placeholder target kind = %q, want unknown", kind)
	}
	main := flowMetadataForSession(&Session{
		TrafficClass: "non_ai",
		Process: ProcessInfo{
			AppID: "com.tencent.WeWorkMac", Name: "企业微信",
			Executable: "/Applications/企业微信.app/Contents/MacOS/企业微信",
		},
	})
	helper := flowMetadataForSession(&Session{
		TrafficClass: "non_ai",
		Process: ProcessInfo{
			AppID: "com.tencent.WeWorkMac", Name: "node",
			Executable: "/Applications/企业微信.app/Contents/Resources/WeDrive/bin/node",
		},
	})
	if main.appKey == "" || main.appKey != helper.appKey ||
		main.appLabel != "企业微信" || helper.appLabel != "企业微信" {
		t.Fatalf("bundle attribution split: main=%#v helper=%#v", main, helper)
	}
	normalized := flowMetadataForSession(&Session{
		TrafficClass: "ai", Protocol: "https",
		Host: "API.DeepSeek.COM.:443",
	})
	if normalized.targetKey != "api.deepseek.com" ||
		normalized.targetLabel != "api.deepseek.com" ||
		normalized.targetKind != "ai_service" {
		t.Fatalf("normalized target metadata = %#v", normalized)
	}
}

func TestTrafficTargetKindRequiresProtocolBoundaries(t *testing.T) {
	site := &Session{
		TrafficClass: "non_ai", Protocol: "https",
		Host: "cdn.example.test", Path: "/pr/v1.0.4/smcp.min.js",
		ClassificationReason: "ordinary browser request",
	}
	if kind := trafficTargetKind(site); kind != "site" {
		t.Fatalf("smcp asset kind = %q, want site", kind)
	}
	storage := &Session{
		TrafficClass: "non_ai", Protocol: "https",
		Host: "storage.example.test", Path: "/storage/fragment",
	}
	if kind := trafficTargetKind(storage); kind != "site" {
		t.Fatalf("ordinary storage/fragment kind = %q, want site", kind)
	}
	for _, session := range []*Session{
		{TrafficClass: "ai", Protocol: "mcp", Host: "tools.example"},
		{TrafficClass: "ai", Protocol: "https", Host: "tools.example", Path: "/mcp"},
		{
			TrafficClass: "ai", Protocol: "https", Host: "tools.example",
			ClassificationReason:   "JSON-RPC MCP method",
			ClassificationEvidence: []string{"method=tools/call"},
		},
	} {
		if kind := trafficTargetKind(session); kind != "mcp" {
			t.Fatalf("explicit MCP session kind = %q", kind)
		}
	}
}

func TestNormalizedTrafficTargetsPreserveIPv6(t *testing.T) {
	for input, want := range map[string]string{
		"www.apple.com:443":  "www.apple.com",
		"WWW.APPLE.COM.:80":  "www.apple.com",
		"203.0.113.39:993":   "203.0.113.39:993",
		"[2001:db8::10]:443": "[2001:db8::10]:443",
		"2001:db8::10":       "2001:db8::10",
	} {
		if got := normalizeFlowTarget(input); got != want {
			t.Fatalf("normalizeFlowTarget(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestAnalyticsAssetKindsMatchTerminalProductSemantics(t *testing.T) {
	for _, asset := range []AssetSummary{
		{AssetType: "extension", Category: "browser_extension"},
		{AssetType: "extension", Category: "ide_extension"},
	} {
		if kind := classifyAnalyticsAsset(asset); kind != "other" {
			t.Fatalf("extension %q kind = %q, want other", asset.Category, kind)
		}
	}
	if kind := classifyAnalyticsAsset(AssetSummary{
		AssetType: "network_service", Category: "ai_service",
	}); kind != "service" {
		t.Fatalf("AI service kind = %q, want service", kind)
	}
}

func TestDirectIPTargetsHaveDedicatedFlowKind(t *testing.T) {
	for _, target := range []string{"203.0.113.39:993", "203.0.113.117", "[2001:db8::10]:443"} {
		session := &Session{Destination: target, TrafficClass: "non_ai"}
		if kind := trafficTargetKind(session); kind != "ip" {
			t.Fatalf("target %q kind = %q, want ip", target, kind)
		}
	}
	session := &Session{Host: "api.example.com", Destination: "203.0.113.10:443", TrafficClass: "ai"}
	if kind := trafficTargetKind(session); kind != "ai_service" {
		t.Fatalf("domain target kind = %q, want ai_service", kind)
	}
}

func TestTerminalDatabaseQuotaCannotExceedOneGiB(t *testing.T) {
	database, err := OpenSQLite(
		filepath.Join(t.TempDir(), "guard.db"),
		SQLiteOptions{MaxBytes: 10 << 30},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if DefaultDatabaseMaxBytes != 768<<20 ||
		database.analytics.maxBytes != 768<<20 {
		t.Fatalf(
			"database quota default=%d analytics=%d, want SQLite's 768 MiB allocation",
			DefaultDatabaseMaxBytes, database.analytics.maxBytes,
		)
	}
}

func TestAnalyticsRetentionAndSharedCapacity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	now := time.Now().UTC().Truncate(time.Minute)
	database, err := OpenSQLite(path, SQLiteOptions{
		MaxBytes:  1 << 20,
		Retention: 7 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	var autoVacuum int
	if err := database.db.QueryRow(`PRAGMA auto_vacuum`).Scan(&autoVacuum); err != nil || autoVacuum != 2 {
		t.Fatalf("auto_vacuum = %d, err = %v; want incremental", autoVacuum, err)
	}

	for index := 0; index < 1200; index++ {
		at := now.Add(-time.Duration(index+2) * time.Hour)
		if err := database.analytics.RecordResources(ResourceSnapshot{
			CPUPercent: float64(index % 100), ResidentBytes: uint64(index),
			MemoryTotalBytes: 1 << 30, DiskUsedBytes: 4 << 30, DiskTotalBytes: 10 << 30,
		}, at); err != nil {
			t.Fatal(err)
		}
	}
	if err := database.SaveSession(&Session{
		ID: "expired", TrafficClass: "ai", State: "closed",
		StartedAt: now.Add(-8 * 24 * time.Hour), UpdatedAt: now.Add(-8 * 24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	result, err := database.Maintain(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if result.DeletedSessions != 1 {
		t.Fatalf("maintenance = %#v", result)
	}
	if result.AfterBytes > 1<<20 {
		t.Fatalf("combined SQLite size = %d, want <= %d", result.AfterBytes, 1<<20)
	}
}

func TestAnalyticsBackfillReconcilesExistingSessionsOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	database, err := OpenSQLite(path, SQLiteOptions{Retention: 7 * 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for _, session := range []*Session{
		{
			ID: "pre-upgrade-ai", TrafficClass: "ai", State: "closed",
			StartedAt: now.Add(-2 * time.Hour), UpdatedAt: now,
			RequestBytes: 100, ResponseBytes: 200,
		},
		{
			ID: "pre-upgrade-non-ai", TrafficClass: "non_ai", State: "closed",
			StartedAt: now.Add(-time.Hour), UpdatedAt: now,
			RequestBytes: 20, ResponseBytes: 30,
		},
	} {
		if err := database.SaveSession(session); err != nil {
			t.Fatal(err)
		}
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	// Simulate upgrading an existing installation whose primary database is
	// populated but whose dedicated analytics database does not exist yet.
	for _, suffix := range []string{".analytics", ".analytics-wal", ".analytics-shm"} {
		if err := os.Remove(path + suffix); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	upgraded, err := OpenSQLite(path, SQLiteOptions{Retention: 7 * 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := upgraded.analytics.Snapshot(24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Traffic.Sessions != 2 || snapshot.Traffic.AISessions != 1 ||
		snapshot.Traffic.NonAISessions != 1 || snapshot.Traffic.Bytes != 350 ||
		snapshot.Traffic.AIBytes != 300 {
		t.Fatalf("backfilled traffic = %#v", snapshot.Traffic)
	}
	if err := upgraded.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenSQLite(path, SQLiteOptions{Retention: 7 * 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	reconciled, err := reopened.analytics.Snapshot(24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if reconciled.Traffic.Sessions != 2 || reconciled.Traffic.Bytes != 350 {
		t.Fatalf("analytics backfill double-counted on restart: %#v", reconciled.Traffic)
	}
}

func TestSessionClearAndDeleteUpdateAnalyticsAtomically(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	now := time.Now().UTC()
	database, err := OpenSQLite(path, SQLiteOptions{Retention: 7 * 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	for _, session := range []*Session{
		{
			ID: "active-ai", TrafficClass: "ai", State: "active",
			StartedAt: now.Add(-time.Minute), UpdatedAt: now,
			RequestBytes: 10, ResponseBytes: 20,
		},
		{
			ID: "closed-non-ai", TrafficClass: "non_ai", State: "closed",
			StartedAt: now.Add(-2 * time.Minute), UpdatedAt: now,
			RequestBytes: 5, ResponseBytes: 7,
		},
	} {
		if err := database.SaveSession(session); err != nil {
			t.Fatal(err)
		}
	}
	removed, err := database.ClearClosed()
	if err != nil {
		t.Fatal(err)
	}
	if removed != 1 {
		t.Fatalf("clear removed = %d, want 1", removed)
	}
	snapshot, err := database.analytics.Snapshot(24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Traffic.Sessions != 1 || snapshot.Traffic.AISessions != 1 ||
		snapshot.Traffic.NonAISessions != 0 || snapshot.Traffic.ActiveSessions != 1 ||
		snapshot.Traffic.Bytes != 30 {
		t.Fatalf("analytics after clear = %#v", snapshot.Traffic)
	}
	if err := database.DeleteSession("active-ai"); err != nil {
		t.Fatal(err)
	}
	snapshot, err = database.analytics.Snapshot(24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Traffic.Sessions != 0 || snapshot.Traffic.ActiveSessions != 0 ||
		snapshot.Traffic.Bytes != 0 {
		t.Fatalf("analytics after delete = %#v", snapshot.Traffic)
	}
}

func TestAIContentPreviewsAreBoundedAndRedacted(t *testing.T) {
	body := `{"model":"gpt-test","messages":[{"role":"user","content":"hello Bearer secret-token-123"}]}`
	model, preview, truncated := RequestContentPreview([]byte(body))
	if model != "gpt-test" || truncated ||
		!strings.Contains(preview, "user: hello") ||
		strings.Contains(preview, "secret-token-123") ||
		!strings.Contains(preview, "Bearer [REDACTED]") {
		t.Fatalf("request preview model=%q preview=%q truncated=%v", model, preview, truncated)
	}
	long := strings.Repeat("x", MaxAIContentChars+20)
	bounded, truncated := boundPreview(long, MaxAIContentChars)
	if !truncated || len([]rune(bounded)) != MaxAIContentChars+2 {
		t.Fatalf("bounded preview length=%d truncated=%v", len([]rune(bounded)), truncated)
	}
	response, truncated := ResponseContentPreview([]byte(
		"data: {\"choices\":[{\"delta\":{\"content\":\"first\"}}]}\n\n" +
			"data: {\"choices\":[{\"delta\":{\"content\":\"second\"}}]}\n\n",
	))
	if truncated || response != "firstsecond" {
		t.Fatalf("response preview = %q, truncated=%v", response, truncated)
	}
	binaryBody := []byte{0xff, 0xfe, 0x00, 0x01, 0x02}
	if model, preview, truncated := RequestContentPreview(binaryBody); model != "" || preview != "" || truncated {
		t.Fatalf("binary request preview = model %q preview %q truncated=%v", model, preview, truncated)
	}
	if preview, truncated := ResponseContentPreview(binaryBody); preview != "" || truncated {
		t.Fatalf("binary response preview = %q truncated=%v", preview, truncated)
	}
}

func TestPreviewSecretRedactionAndBoundedUnicode(t *testing.T) {
	raw := "Bearer secret-token-123 sk-abcdefghijklmnop AIza123456789012 " +
		`api_key="assignment-secret"` + "\x00\n" + "中文内容"
	cleaned := cleanPreviewText(raw, 0)
	for _, secret := range []string{
		"secret-token-123", "sk-abcdefghijklmnop", "AIza123456789012", "assignment-secret",
	} {
		if strings.Contains(cleaned, secret) {
			t.Fatalf("preview retained secret %q: %q", secret, cleaned)
		}
	}
	for _, redacted := range []string{
		"Bearer [REDACTED]", "[REDACTED_KEY]", `api_key="[REDACTED]"`,
	} {
		if !strings.Contains(cleaned, redacted) {
			t.Fatalf("preview missing redaction %q: %q", redacted, cleaned)
		}
	}
	if strings.ContainsRune(cleaned, '\x00') {
		t.Fatalf("preview retained a control character: %q", cleaned)
	}
	if got := cleanPreviewText("a\x00中文", 2); got != "a中" {
		t.Fatalf("bounded unicode preview = %q, want %q", got, "a中")
	}
}
