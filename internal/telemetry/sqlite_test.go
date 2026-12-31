package telemetry

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"agentic-agent/internal/proxypolicy"
)

func TestSQLitePersistsSessionsPoliciesAndRuntimeState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	database, err := OpenSQLite(path, SQLiteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	store := NewStore(1, time.Now(), "gateway:8443", "gateway", "127.0.0.1:18080", "/tmp/guard.sock", nil)
	if err := store.AttachSQLite(database); err != nil {
		t.Fatal(err)
	}
	process := ProcessInfo{
		PID:        123,
		Name:       "Test",
		UID:        501,
		Executable: "/Applications/Test.app/Contents/MacOS/Test",
	}
	store.ConfigureProcessPolicy([]string{"/Applications/Test.app/"}, nil, true)
	store.SetProxyEnabled(false)
	store.SetQUICDowngradeEnabled(false)
	if _, err := store.SetLocalNonAIBypassRules([]proxypolicy.NonAIBypassRule{{
		AppID: "com.example.agent", Host: "telemetry.example.com",
		Port: 443, Enabled: true,
	}}); err != nil {
		t.Fatal(err)
	}
	store.Begin(BeginOptions{
		ID:          "persisted",
		Mode:        "pf_uid",
		Route:       "gateway",
		Source:      "192.0.2.1:50000",
		Destination: "example.com:443",
		Process:     process,
	})
	store.End("persisted", EndOptions{State: "closed", Route: "gateway", StatusCode: 200})
	policyID := store.Snapshot(ResourceSnapshot{}).Processes[0].PolicyID
	if err := store.SetProcessProxy(policyID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SetDomainProxy("*.example.com", true); err != nil {
		t.Fatal(err)
	}
	store.ReplaceAssets([]AssetSummary{{
		ID:          "persisted-agent",
		Name:        "persisted-agent",
		DisplayName: "Persisted Agent",
		Confidence:  "confirmed",
		AssetType:   "process",
		SkillCount:  1,
		Skills:      []AssetSkill{{Name: "review", FilePath: "/tmp/review/SKILL.md"}},
	}}, time.Now())
	store.SetAssetReport(AssetCoverage{
		Complete:     false,
		ScannedRoots: []string{"mcp_config", "skills"},
		Issues: []AssetScanIssue{{
			Surface: "mcp_config", Path: "/tmp/.claude.json",
			Status: "degraded", Reason: "1 of 2 declarations parsed",
		}},
		OutOfScope: []string{"execution_history_without_sensor"},
	}, []AssetReviewItem{{
		Name: "ask-corp-llm", Path: "/tmp/ask-corp-llm.sh",
		Score: 6, Signals: []string{"llm"},
	}})
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := OpenSQLite(path, SQLiteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	restored := NewStore(2, time.Now(), "gateway:8443", "gateway", "", "", nil)
	if err := restored.AttachSQLite(reopened); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = restored.Close() })
	snapshot := restored.Snapshot(ResourceSnapshot{})
	if snapshot.Guard.ProxyEnabled {
		t.Fatal("runtime proxy state was not restored")
	}
	if snapshot.Guard.QUICDowngradeEnabled {
		t.Fatal("runtime QUIC downgrade state was not restored")
	}
	if !restored.NonAIBypassAllowed(
		ProcessInfo{AppID: "com.example.agent"},
		"telemetry.example.com",
		443,
	) {
		t.Fatal("non-AI bypass whitelist was not restored")
	}
	if len(snapshot.Sessions) != 1 || snapshot.Sessions[0].ID != "persisted" || snapshot.Sessions[0].Route != "gateway" {
		t.Fatalf("sessions = %#v", snapshot.Sessions)
	}
	if len(snapshot.Processes) != 1 || snapshot.Processes[0].ProxyEnabled {
		t.Fatalf("process policy was not restored: %#v", snapshot.Processes)
	}
	if len(snapshot.Assets) != 1 || snapshot.Assets[0].Skills[0].Name != "review" {
		t.Fatalf("assets were not restored: %#v", snapshot.Assets)
	}
	if snapshot.AssetScan.Coverage.Complete ||
		len(snapshot.AssetScan.Coverage.Issues) != 1 ||
		len(snapshot.AssetScan.ReviewQueue) != 1 ||
		snapshot.AssetScan.ReviewQueue[0].Name != "ask-corp-llm" {
		t.Fatalf("asset report was not restored: %#v", snapshot.AssetScan)
	}
	if enabled, matched := restored.DomainDecision("api.example.com:443"); !matched || !enabled {
		t.Fatalf("domain policy was not restored: enabled=%v matched=%v", enabled, matched)
	}
}

func TestSQLiteMaintenancePrunesWithoutCreatingASecondFullDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	database, err := OpenSQLite(path, SQLiteOptions{MaxBytes: 1, RetainSessions: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	for index := 0; index < 5; index++ {
		session := &Session{
			ID:         string(rune('a' + index)),
			Mode:       "pf_uid",
			Protocol:   "tcp",
			State:      "closed",
			StartedAt:  time.Now().Add(time.Duration(index) * time.Second),
			UpdatedAt:  time.Now().Add(time.Duration(index) * time.Second),
			StatusCode: 200,
		}
		if err := database.SaveSession(session); err != nil {
			t.Fatal(err)
		}
	}
	result, err := database.Maintain(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if result.BackupCreated || result.DeletedSessions < 3 {
		t.Fatalf("maintenance = %#v", result)
	}
	if _, err := os.Stat(path + ".backup"); !os.IsNotExist(err) {
		t.Fatalf("completed backup was retained outside the capacity budget: %v", err)
	}
	if _, err := os.Stat(path + ".backup.tmp"); !os.IsNotExist(err) {
		t.Fatalf("temporary backup remains: %v", err)
	}
	if _, err := database.Maintain(t.Context()); err != nil {
		t.Fatal(err)
	}
	backups, err := filepath.Glob(path + ".backup*")
	if err != nil {
		t.Fatal(err)
	}
	if len(backups) != 0 {
		t.Fatalf("transient backups = %#v", backups)
	}
}

func TestSQLiteExpiredSessionMaintenanceUsesDedicatedIndex(t *testing.T) {
	database, err := OpenSQLite(filepath.Join(t.TempDir(), "guard.db"), SQLiteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	rows, err := database.db.Query(`
		EXPLAIN QUERY PLAN
		SELECT id FROM sessions
		WHERE state!='active' AND julianday(updated_at) < julianday(?)`,
		time.Now().UTC().Add(-7*24*time.Hour).Format(time.RFC3339Nano),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	found := false
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(detail, "USING INDEX sessions_closed_updated_at_jd") {
			found = true
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Fatal("expired-session maintenance does not use sessions_closed_updated_at_jd")
	}
}

func TestSQLiteMaintenancePrunesExpiredConversationHistory(t *testing.T) {
	database, err := OpenSQLite(
		filepath.Join(t.TempDir(), "guard.db"),
		SQLiteOptions{Retention: 7 * 24 * time.Hour},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Now().UTC()
	old := now.Add(-8 * 24 * time.Hour).Format(time.RFC3339Nano)
	recent := now.Add(-time.Hour).Format(time.RFC3339Nano)
	for _, message := range []struct {
		hash, seen string
	}{
		{"expired-message", old},
		{"recent-message", recent},
	} {
		if _, err := database.db.Exec(`
			INSERT INTO ai_conversation_messages(
				state_key, direction, content_hash, occurrence, content,
				first_seen_at, last_seen_at
			) VALUES('conversation', 'request', ?, 1, ?, ?, ?)`,
			message.hash, []byte("complete message"), message.seen, message.seen,
		); err != nil {
			t.Fatal(err)
		}
	}
	for _, statement := range []struct {
		query string
		args  []any
	}{
		{
			`INSERT INTO ai_audit_watermarks(
				state_key, message_count, prefix_digest, updated_at
			 ) VALUES(?, 1, ?, ?)`,
			[]any{"watermark", make([]byte, 32), old},
		},
		{
			`INSERT INTO local_conversation_state(
				state_key, content_digest, updated_at
			 ) VALUES(?, ?, ?)`,
			[]any{"local-state", make([]byte, 32), old},
		},
	} {
		if _, err := database.db.Exec(statement.query, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	result, err := database.Maintain(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if result.DeletedMessages != 1 {
		t.Fatalf("maintenance = %#v, want one deleted message", result)
	}
	var count int
	if err := database.db.QueryRow(
		`SELECT COUNT(*) FROM ai_conversation_messages`,
	).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("conversation messages = %d, want only the recent row", count)
	}
	for _, table := range []string{"ai_audit_watermarks", "local_conversation_state"} {
		if err := database.db.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Fatalf("%s rows = %d, want expired state removed", table, count)
		}
	}
}

func TestSQLiteCapacityCleanupWaitsUntilDatabaseExceedsThreshold(t *testing.T) {
	database, err := OpenSQLite(
		filepath.Join(t.TempDir(), "guard.db"),
		SQLiteOptions{Retention: 7 * 24 * time.Hour, MaxBytes: 10 << 20},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	insertConversationMessages(t, database, 7, 512<<10)
	before, err := database.FileBytes()
	if err != nil {
		t.Fatal(err)
	}
	if before <= 5<<20 || before >= 10<<20 {
		t.Fatalf("fixture SQLite size = %d, want between the old reserved target and 10 MiB", before)
	}
	result, err := database.Maintain(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if result.DeletedMessages != 0 {
		t.Fatalf("maintenance deleted history below the 10 MiB threshold: %#v", result)
	}
}

func TestSQLiteCapacityCleanupIncludesConversationMessageLedger(t *testing.T) {
	database, err := OpenSQLite(
		filepath.Join(t.TempDir(), "guard.db"),
		SQLiteOptions{Retention: 7 * 24 * time.Hour, MaxBytes: 2 << 20},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	insertConversationMessages(t, database, 8, 512<<10)
	if _, err := database.db.Exec(`
		INSERT INTO ai_audit_watermarks(
			state_key, message_count, prefix_digest, updated_at
		) VALUES('watermark', 1, ?, ?)`,
		make([]byte, 32), time.Now().UTC().Format(time.RFC3339Nano),
	); err != nil {
		t.Fatal(err)
	}
	result, err := database.Maintain(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if result.DeletedMessages != capacityCleanupBatch(8) ||
		result.AfterBytes >= result.BeforeBytes {
		t.Fatalf(
			"maintenance = %#v, want oldest %d messages removed",
			result, capacityCleanupBatch(8),
		)
	}
	var watermarks int
	if err := database.db.QueryRow(
		`SELECT COUNT(*) FROM ai_audit_watermarks`,
	).Scan(&watermarks); err != nil {
		t.Fatal(err)
	}
	if watermarks != 0 {
		t.Fatalf("watermarks after capacity cleanup = %d, want 0", watermarks)
	}
	for round := 0; round < 10 && result.AfterBytes > 2<<20; round++ {
		result, err = database.Maintain(t.Context())
		if err != nil {
			t.Fatal(err)
		}
	}
	if result.AfterBytes > 2<<20 {
		t.Fatalf("repeated bounded maintenance did not converge: %#v", result)
	}
}

func insertConversationMessages(
	t *testing.T,
	database *SQLiteDB,
	count, contentBytes int,
) {
	t.Helper()
	now := time.Now().UTC()
	content := bytes.Repeat([]byte("x"), contentBytes)
	for index := 0; index < count; index++ {
		seen := now.Add(-time.Duration(index+1) * time.Minute).Format(time.RFC3339Nano)
		if _, err := database.db.Exec(`
			INSERT INTO ai_conversation_messages(
				state_key, direction, content_hash, occurrence, content,
				first_seen_at, last_seen_at
			) VALUES(?, 'request', ?, 1, ?, ?, ?)`,
			"capacity-conversation", "message-"+string(rune('a'+index)),
			content, seen, seen,
		); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSQLiteBackfillsLocalConversationMetadataWithoutChangingContent(t *testing.T) {
	database, err := OpenSQLite(filepath.Join(t.TempDir(), "guard.db"), SQLiteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Now().UTC()
	if err := database.SaveSession(&Session{
		ID: "legacy-local-history", Mode: "local_history", Route: "local_history",
		Protocol: "local-history", State: "closed", TrafficClass: "ai",
		StartedAt: now, UpdatedAt: now,
		AIContent: &AIContent{
			RequestPreview: "existing validated transcript",
		},
	}); err != nil {
		t.Fatal(err)
	}
	updated, err := database.BackfillLocalConversationMetadata(
		"legacy-local-history",
		"session-01a29c1a-722f-7b31-ab19-3126acebb1c0",
		"Recovered local title",
		"/Users/test/workspace",
	)
	if err != nil || !updated {
		t.Fatalf("backfill updated=%v err=%v", updated, err)
	}
	session, err := database.SessionByID("legacy-local-history")
	if err != nil {
		t.Fatal(err)
	}
	if session.CaptureSource != CaptureSourceLocalHistory ||
		session.SourceSessionID != "01a29c1a-722f-7b31-ab19-3126acebb1c0" ||
		session.ConversationTitle != "Recovered local title" ||
		session.Workspace != "/Users/test/workspace" ||
		session.AIContent == nil ||
		session.AIContent.RequestPreview != "existing validated transcript" {
		t.Fatalf("backfilled local conversation = %#v", session)
	}
}

func TestSQLiteInitializationBackfillsLegacyMITMCaptureProvenance(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	database, err := OpenSQLite(path, SQLiteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := database.SaveSession(&Session{
		ID: "legacy-mitm", Mode: "local_mitm", Route: "local_ai_fallback",
		Protocol: "https", State: "closed", TrafficClass: "ai",
		ChatSessionID: "01a29c1a-722f-7b31-ab19-3126acebb1c0",
		StartedAt:     now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenSQLite(path, SQLiteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	session, err := reopened.SessionByID("legacy-mitm")
	if err != nil {
		t.Fatal(err)
	}
	if session.CaptureSource != CaptureSourceMITM ||
		session.SourceSessionID != "01a29c1a-722f-7b31-ab19-3126acebb1c0" {
		t.Fatalf("legacy MITM provenance = %#v", session)
	}
}

func TestLegacyProviderHostMigrationPreservesContentBasedAISession(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	database, err := OpenSQLite(path, SQLiteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Now().UTC()
	sessions := []*Session{
		{
			ID: "legacy-websocket", Mode: "local_mitm", Route: "local_ai_gateway",
			Protocol: "https", State: "closed", Host: "socket.example.test",
			Path: "/ws/v2", TrafficClass: "ai",
			ClassificationConfidence: "confirmed",
			ClassificationReason:     "registered AI provider browser WebSocket",
			AIContent:                &AIContent{RequestPreview: "control payload"},
			StartedAt:                now, UpdatedAt: now,
		},
		{
			ID: "content-ai", Mode: "local_mitm", Route: "local_ai_gateway",
			Protocol: "https", State: "closed", Host: "api.example.test",
			Path: "/chat/completion", TrafficClass: "ai",
			ClassificationConfidence: "confirmed",
			ClassificationReason:     "registered AI provider browser conversation endpoint",
			AIContent:                &AIContent{RequestPreview: "model question"},
			StartedAt:                now, UpdatedAt: now,
		},
		{
			ID: "legacy-websocket-with-messages", Mode: "local_mitm", Route: "local_ai_gateway",
			Protocol: "websocket", State: "closed", Host: "socket.example.test",
			Path: "/ws/v2", TrafficClass: "ai",
			ClassificationConfidence: "confirmed",
			ClassificationReason:     "registered AI provider browser WebSocket",
			AIContent: &AIContent{
				ResponseStructure: &AIContentStructure{
					Format: "messages",
					Messages: []AIMessagePreview{{
						Role: "assistant", Content: "persisted answer",
					}},
				},
			},
			StartedAt: now, UpdatedAt: now,
		},
	}
	if err := database.SaveSessions(sessions); err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.Exec(
		`DELETE FROM migration_state WHERE key='legacy_provider_websocket_host_heuristic_non_ai_v1'`,
	); err != nil {
		t.Fatal(err)
	}
	if err := database.reclassifyLegacyProviderWebSocketHeuristic(); err != nil {
		t.Fatal(err)
	}
	control, err := database.SessionByID("legacy-websocket")
	if err != nil {
		t.Fatal(err)
	}
	if control.TrafficClass != "non_ai" ||
		control.Route != "local_direct" ||
		control.AIContent != nil ||
		control.ClassificationReason != "legacy host-based WebSocket heuristic is not model evidence" {
		t.Fatalf("reclassified legacy WebSocket session = %#v", control)
	}
	chat, err := database.SessionByID("content-ai")
	if err != nil {
		t.Fatal(err)
	}
	if chat.TrafficClass != "ai" ||
		chat.AIContent == nil ||
		chat.AIContent.RequestPreview != "model question" {
		t.Fatalf("content-based AI session changed = %#v", chat)
	}
	websocket, err := database.SessionByID("legacy-websocket-with-messages")
	if err != nil {
		t.Fatal(err)
	}
	if websocket.TrafficClass != "ai" ||
		websocket.AIContent == nil ||
		websocket.AIContent.ResponseStructure == nil ||
		len(websocket.AIContent.ResponseStructure.Messages) != 1 ||
		websocket.AIContent.ResponseStructure.Messages[0].Content != "persisted answer" {
		t.Fatalf("structured WebSocket AI session changed = %#v", websocket)
	}
}

func TestMITMHistorySupersedesButKeepsTrueFallback(t *testing.T) {
	if !preferredMITMAppCompatible(
		"com.bot.neotix.doubao.browser.helper",
		"com.bot.neotix.doubao",
	) {
		t.Fatal("Doubao helper and main application identities did not match")
	}
	path := filepath.Join(t.TempDir(), "guard.db")
	database, err := OpenSQLite(path, SQLiteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Now().UTC()
	sessions := []*Session{
		{
			ID: "doubao-local-superseded", Mode: "local_history",
			Route: "local_history", Protocol: "local-history", State: "closed",
			TrafficClass: "ai", CaptureSource: CaptureSourceLocalHistory,
			SourceSessionID: "38461842897992450",
			Process:         ProcessInfo{Name: "Doubao", AppID: "com.bot.neotix.doubao"},
			StartedAt:       now, UpdatedAt: now,
		},
		{
			ID: "doubao-mitm-preferred", Mode: "local_mitm",
			Route: "local_ai_gateway", Protocol: "https", State: "closed",
			TrafficClass: "ai", CaptureSource: CaptureSourceMITM,
			SourceSessionID: "38461842897992450",
			Process: ProcessInfo{
				Name:  "Doubao Browser Helper",
				AppID: "com.bot.neotix.doubao.browser.helper",
			},
			StartedAt: now, UpdatedAt: now,
		},
		{
			ID: "doubao-local-fallback", Mode: "local_history",
			Route: "local_history", Protocol: "local-history", State: "closed",
			TrafficClass: "ai", CaptureSource: CaptureSourceLocalHistory,
			SourceSessionID: "38461842897999999",
			Process:         ProcessInfo{Name: "Doubao", AppID: "com.bot.neotix.doubao"},
			StartedAt:       now, UpdatedAt: now,
		},
		{
			ID: "workbuddy-local-superseded", Mode: "local_history",
			Route: "local_history", Protocol: "local-history", State: "closed",
			TrafficClass: "ai", CaptureSource: CaptureSourceLocalHistory,
			SourceSessionID: "ab14f438-1620-4eb9-b0de-18a051404c69",
			Process: ProcessInfo{
				Name: "WorkBuddy", AppID: "com.tencent.workbuddy.mac",
			},
			StartedAt: now, UpdatedAt: now,
		},
		{
			ID: "workbuddy-mitm-preferred", Mode: "local_mitm",
			Route: "local_ai_gateway", Protocol: "https", State: "closed",
			TrafficClass: "ai", CaptureSource: CaptureSourceMITM,
			SourceSessionID: "ab14f438-1620-4eb9-b0de-18a051404c69",
			Process: ProcessInfo{
				Name: "Electron", AppID: "com.tencent.workbuddy.mac",
			},
			StartedAt: now, UpdatedAt: now,
		},
	}
	if err := database.SaveSessions(sessions); err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.Exec(
		`DELETE FROM migration_state WHERE key='mitm_preferred_history_v1'`,
	); err != nil {
		t.Fatal(err)
	}
	if err := database.removeSupersededLocalHistory(); err != nil {
		t.Fatal(err)
	}
	if _, err := database.SessionByID("doubao-local-superseded"); err == nil {
		t.Fatal("superseded Doubao local history was not removed")
	}
	if _, err := database.SessionByID("doubao-mitm-preferred"); err != nil {
		t.Fatalf("preferred MITM capture was removed: %v", err)
	}
	if _, err := database.SessionByID("doubao-local-fallback"); err != nil {
		t.Fatalf("true local-only fallback was removed: %v", err)
	}
	if _, err := database.SessionByID("workbuddy-local-superseded"); err == nil {
		t.Fatal("superseded WorkBuddy local history was not removed")
	}
	if _, err := database.SessionByID("workbuddy-mitm-preferred"); err != nil {
		t.Fatalf("preferred WorkBuddy MITM capture was removed: %v", err)
	}
}
