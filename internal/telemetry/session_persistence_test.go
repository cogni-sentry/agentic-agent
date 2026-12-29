package telemetry

import (
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"agentic-agent/internal/aimatch"
)

func TestSessionPersistenceQueueCoalescesSnapshotsBySession(t *testing.T) {
	var mu sync.Mutex
	writes := make([]*Session, 0)
	queue := newSessionPersistenceQueue(
		func(session *Session) error {
			mu.Lock()
			writes = append(writes, cloneSessionForPersistence(session))
			mu.Unlock()
			return nil
		},
		nil,
		time.Hour,
	)
	defer queue.Close()

	session := &Session{
		ID:        "coalesced",
		Mode:      "pf_uid",
		Protocol:  "tls",
		State:     "active",
		StartedAt: time.Now().UTC(),
		Process: ProcessInfo{
			PID:       42,
			Name:      "client",
			Ancestors: []ProcessInfo{{PID: 1, Name: "init"}},
		},
	}
	for revision := 1; revision <= 100; revision++ {
		session.ResponseBytes = int64(revision)
		session.UpdatedAt = session.StartedAt.Add(time.Duration(revision) * time.Millisecond)
		if revision == 100 {
			session.AIContent = &AIContent{
				Model: "test-model",
				RequestStructure: &AIContentStructure{
					Messages: []AIMessagePreview{{
						Role:      "user",
						Content:   "bounded request",
						ToolCalls: []string{"search"},
					}},
					Tools: []string{"search"},
				},
			}
		}
		if !queue.enqueue(session) {
			t.Fatal("queue unexpectedly rejected an open session")
		}
	}
	// Mutating the live object after enqueue must not change the queued copy.
	session.ResponseBytes = 9999
	session.AIContent.RequestStructure.Messages[0].Content = "mutated"
	queue.Flush()

	mu.Lock()
	defer mu.Unlock()
	if len(writes) != 1 {
		t.Fatalf("persisted snapshots = %d, want 1 coalesced snapshot", len(writes))
	}
	got := writes[0]
	if got.ResponseBytes != 100 {
		t.Fatalf("response bytes = %d, want final queued revision 100", got.ResponseBytes)
	}
	if got.AIContent == nil ||
		got.AIContent.RequestStructure == nil ||
		len(got.AIContent.RequestStructure.Messages) != 1 ||
		got.AIContent.RequestStructure.Messages[0].Content != "bounded request" {
		t.Fatalf("persisted AI content was not cloned: %#v", got.AIContent)
	}
	if len(got.Process.Ancestors) != 1 || got.Process.Ancestors[0].PID != 1 {
		t.Fatalf("persisted process ancestry was not cloned: %#v", got.Process.Ancestors)
	}
}

func TestSessionPersistenceQueueFlushesOnClose(t *testing.T) {
	writes := 0
	queue := newSessionPersistenceQueue(
		func(*Session) error {
			writes++
			return nil
		},
		nil,
		time.Hour,
	)
	if !queue.enqueue(&Session{ID: "shutdown", StartedAt: time.Now().UTC()}) {
		t.Fatal("queue unexpectedly rejected session")
	}
	queue.Close()
	if writes != 1 {
		t.Fatalf("shutdown writes = %d, want 1", writes)
	}
	if queue.enqueue(&Session{ID: "after-close", StartedAt: time.Now().UTC()}) {
		t.Fatal("closed queue accepted another session")
	}
}

func TestSessionPersistenceExplicitReadForcesNewPendingWrites(t *testing.T) {
	var mu sync.Mutex
	writes := make([]string, 0)
	queue := newSessionPersistenceQueue(
		func(session *Session) error {
			mu.Lock()
			writes = append(writes, session.ID)
			mu.Unlock()
			return nil
		},
		nil,
		time.Hour,
	)
	defer queue.Close()
	now := time.Now().UTC()
	queue.enqueue(&Session{ID: "first", StartedAt: now, UpdatedAt: now})
	queue.Flush()
	queue.enqueue(&Session{ID: "read-your-writes", StartedAt: now, UpdatedAt: now})
	queue.Flush()
	mu.Lock()
	beforeRead := append([]string(nil), writes...)
	mu.Unlock()
	if len(beforeRead) != 1 {
		t.Fatalf("interval-aware flush wrote too early: %#v", beforeRead)
	}
	queue.FlushNow()
	mu.Lock()
	defer mu.Unlock()
	if len(writes) != 2 || writes[1] != "read-your-writes" {
		t.Fatalf("explicit read did not flush the newest session: %#v", writes)
	}
}

func TestSessionPersistenceDropCancelsSupersededLocalCapture(t *testing.T) {
	var mu sync.Mutex
	writes := make([]string, 0)
	queue := newSessionPersistenceQueue(
		func(session *Session) error {
			mu.Lock()
			writes = append(writes, session.ID)
			mu.Unlock()
			return nil
		},
		nil,
		time.Hour,
	)
	defer queue.Close()
	now := time.Now().UTC()
	queue.enqueue(&Session{ID: "superseded-local-capture", StartedAt: now, UpdatedAt: now})
	queue.DropSessions([]string{"superseded-local-capture"})
	queue.FlushNow()
	mu.Lock()
	defer mu.Unlock()
	if len(writes) != 0 {
		t.Fatalf("superseded local capture was persisted: %#v", writes)
	}
}

func TestCaptureSessionIDCanonicalizesKnownLocalTranscriptPrefixes(t *testing.T) {
	const conversation = "01a29c1a-722f-7b31-ab19-3126acebb1c0"
	for _, value := range []string{
		conversation,
		"rollout-2026-12-22T12-55-08-" + conversation,
		"session-" + conversation,
	} {
		if got := canonicalCaptureSessionID(value); got != conversation {
			t.Fatalf("canonicalCaptureSessionID(%q) = %q, want %q", value, got, conversation)
		}
	}
	if got := canonicalCaptureSessionID("session-offline-one"); got != "session-offline-one" {
		t.Fatalf("non-UUID local identifier changed to %q", got)
	}
}

func TestLateLocalCaptureIsDiscardedWhenMITMAlreadyOwnsConversation(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	const (
		conversation = "01a29c1a-722f-7b31-ab19-3126acebb1c0"
		rollout      = "rollout-2026-12-22T12-55-08-" + conversation
	)
	store.BeginWithOptions("late-local", BeginOptions{
		Mode: "local_history", Route: "local_history",
		Process: ProcessInfo{Name: "DeepSeek Harness", AppID: "com.deepseek.dsh"},
	})
	store.BeginWithOptions("preferred-mitm", BeginOptions{
		Mode: "local_mitm", Route: "local_ai_fallback",
		Process: ProcessInfo{Name: "DeepSeek Harness", AppID: "com.deepseek.dsh"},
	})
	store.SetClassification(
		"preferred-mitm", "ai", "confirmed", "confirmed model request",
		[]string{"messages"}, "local_ai_fallback",
	)
	store.SetChatSessionID("preferred-mitm", conversation)
	if store.SetCaptureProvenance(
		"late-local", CaptureSourceLocalHistory, rollout,
	) {
		t.Fatal("late local capture was accepted after MITM owned the conversation")
	}
	if _, found := store.SessionByID("late-local"); found {
		t.Fatal("late local capture remained in memory")
	}
	page := store.QuerySessions(SessionQuery{
		Class: "ai", AppIDs: []string{"com.deepseek.dsh"}, Page: 1, PageSize: 10,
	})
	if page.Total != 1 || page.Items[0].ID != "preferred-mitm" {
		t.Fatalf("preferred MITM session = %#v", page)
	}
}

func TestSessionPersistenceQueueFlushesOneCoalescedBatch(t *testing.T) {
	var mu sync.Mutex
	var batches [][]string
	queue := newSessionPersistenceQueue(
		func(*Session) error {
			t.Fatal("per-session save was called despite a batch writer")
			return nil
		},
		nil,
		time.Hour,
		func(sessions []*Session) error {
			mu.Lock()
			defer mu.Unlock()
			ids := make([]string, 0, len(sessions))
			for _, session := range sessions {
				if session != nil {
					ids = append(ids, session.ID)
				}
			}
			batches = append(batches, ids)
			return nil
		},
	)
	defer queue.Close()
	now := time.Now().UTC()
	queue.enqueue(&Session{ID: "second", StartedAt: now, UpdatedAt: now})
	queue.enqueue(&Session{ID: "first", StartedAt: now, UpdatedAt: now})
	queue.enqueue(&Session{ID: "second", StartedAt: now, UpdatedAt: now, ResponseBytes: 64})
	queue.Flush()

	mu.Lock()
	defer mu.Unlock()
	if len(batches) != 1 {
		t.Fatalf("batch writes = %d, want 1", len(batches))
	}
	if len(batches[0]) != 2 || batches[0][0] != "first" || batches[0][1] != "second" {
		t.Fatalf("batch order = %#v, want [first second]", batches[0])
	}
}

func TestSQLiteSaveSessionsPersistsRowsAndAnalyticsTogether(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	database, err := OpenSQLite(path, SQLiteOptions{Retention: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Now().UTC()
	sessions := []*Session{
		{
			ID: "batch-ai", Mode: "pf_uid", Protocol: "tls", State: "closed",
			TrafficClass: "ai", ClassificationConfidence: "confirmed",
			Host: "api.example.test", StartedAt: now, UpdatedAt: now,
		},
		{
			ID: "batch-non-ai", Mode: "pf_uid", Protocol: "tls", State: "closed",
			TrafficClass: "non_ai", ClassificationConfidence: "confirmed",
			Host: "static.example.test", StartedAt: now, UpdatedAt: now,
		},
	}
	if err := database.SaveSessions(sessions); err != nil {
		t.Fatal(err)
	}
	loaded, err := database.LoadSessions(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded) != 2 {
		t.Fatalf("persisted sessions = %d, want 2", len(loaded))
	}
	snapshot, err := database.analytics.Snapshot(24*time.Hour, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Traffic.Sessions != 2 || snapshot.Traffic.AISessions != 1 ||
		snapshot.Traffic.NonAISessions != 1 {
		t.Fatalf("batched analytics = %+v, want one AI and one non-AI session", snapshot.Traffic)
	}
}

func TestSQLiteSaveSessionsBatchesMultipleRowsAndUpsertsConflicts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	database, err := OpenSQLite(path, SQLiteOptions{Retention: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Now().UTC()
	const count = saveSessionBatchSize*2 + 3
	sessions := make([]*Session, count)
	for index := range sessions {
		sessions[index] = &Session{
			ID:            fmt.Sprintf("batch-%03d", index),
			Mode:          "local_mitm",
			Route:         "local_direct",
			Protocol:      "https",
			State:         "closed",
			TrafficClass:  "non_ai",
			Destination:   "static.example.test:443",
			StartedAt:     now.Add(time.Duration(index) * time.Millisecond),
			UpdatedAt:     now,
			ResponseBytes: 1024,
		}
	}
	if err := database.SaveSessions(sessions); err != nil {
		t.Fatal(err)
	}
	loaded, err := database.LoadSessions(count + 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded) != count {
		t.Fatalf("persisted sessions = %d, want %d", len(loaded), count)
	}
	sessions[0].UpdatedAt = now.Add(time.Minute)
	sessions[0].ResponseBytes = 4096
	sessions[0].Error = "updated"
	if err := database.SaveSessions(sessions[:1]); err != nil {
		t.Fatal(err)
	}
	updated, err := database.SessionByID(sessions[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.ResponseBytes != 4096 || updated.Error != "updated" {
		t.Fatalf("upserted session = %#v", updated)
	}
	snapshot, err := database.analytics.Snapshot(24*time.Hour, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Traffic.Sessions != count {
		t.Fatalf("analytics sessions = %d, want %d after conflict update", snapshot.Traffic.Sessions, count)
	}
}

func TestLoadSessionsRetainsTerminalAndPlatformMatchEvidenceAfterRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	database, err := OpenSQLite(path, SQLiteOptions{Retention: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	session := &Session{
		ID: "persisted-regex", Mode: "local_mitm", Protocol: "https",
		State: "closed", Host: "api.example.test", TrafficClass: "ai",
		StartedAt: now, UpdatedAt: now,
		AIContent: &AIContent{
			Model: "deepseek-chat",
			RequestMatch: func() *aimatch.Result {
				result := currentAIRegexResultForTest()
				result.Status = "complete"
				result.Matches = []aimatch.Match{{
					RuleID: "secret.provider-token", RuleVersion: 1,
					Category: "credential", Severity: "high",
					UnitID: "unit-1", UnitKind: aimatch.UnitText,
					MatchedText: "sk-proj-abcdefghijklmnop1234",
				}}
				return &result
			}(),
		},
	}
	if err := database.SaveSession(session); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenSQLite(path, SQLiteOptions{Retention: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	loaded, err := reopened.LoadSessions(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded) != 1 || loaded[0].AIContent == nil ||
		loaded[0].AIContent.RequestMatch == nil ||
		len(loaded[0].AIContent.RequestMatch.Matches) != 1 ||
		loaded[0].AIContent.RequestMatch.Matches[0].MatchedText != "sk-proj-abcdefghijklmnop1234" {
		t.Fatalf("restored match evidence = %#v", loaded)
	}
}
