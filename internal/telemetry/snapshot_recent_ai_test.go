package telemetry

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

func TestSnapshotReadsRecentAIActivityFromPrimaryStore(t *testing.T) {
	database, err := OpenSQLite(filepath.Join(t.TempDir(), "guard.db"), SQLiteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	if err := store.AttachSQLite(database); err != nil {
		t.Fatal(err)
	}
	store.BeginWithOptions("recent-ai", BeginOptions{
		Mode: "local_mitm", Route: "local_ai_gateway",
		Process: ProcessInfo{Name: "example-agent", AppID: "com.example.agent"},
		Method:  "POST", Host: "api.vendor.example", Path: "/v1/chat/completions",
	})
	store.SetClassification(
		"recent-ai", "ai", "confirmed", "synthetic OpenAI chat request",
		nil, "local_ai_gateway",
	)
	store.SetAIContent("recent-ai", AIContent{
		Model: "synthetic-model", RequestPreview: `{"messages":[{"role":"user","content":"hello"}]}`,
	})
	store.End("recent-ai", EndOptions{
		State: "closed", Route: "local_ai_gateway", StatusCode: 200,
	})
	store.flushSessionPersistenceNow()

	// A busy terminal can evict a parsed AI flow from the bounded in-memory
	// cache before the dashboard polls. The primary store remains authoritative.
	store.mu.Lock()
	store.sessions = make(map[string]*Session)
	store.mu.Unlock()

	snapshot := store.Snapshot(ResourceSnapshot{})
	for _, session := range snapshot.Sessions {
		if session.ID == "recent-ai" && session.TrafficClass == "ai" &&
			session.AIContent != nil && session.AIContent.Model == "synthetic-model" {
			return
		}
	}
	t.Fatalf("snapshot omitted persisted AI activity: %#v", snapshot.Sessions)
}

func TestSnapshotCompactionRetainsAIActivityAlongsideActiveFlows(t *testing.T) {
	now := time.Now().UTC()
	sessions := make([]Session, 0, 115)
	for index := 0; index < 8; index++ {
		sessions = append(sessions, Session{
			ID: fmt.Sprintf("ai-%02d", index), State: "closed",
			TrafficClass: "ai", StartedAt: now.Add(time.Duration(index-200) * time.Second),
			AIContent: &AIContent{Model: "synthetic-model"},
		})
	}
	for index := 0; index < 110; index++ {
		sessions = append(sessions, Session{
			ID: fmt.Sprintf("active-%03d", index), State: "active",
			TrafficClass: "non_ai", StartedAt: now.Add(time.Duration(index) * time.Second),
		})
	}
	compacted := compactSessionsForSnapshot(sessions, maxSnapshotSessions)
	if len(compacted) != maxSnapshotSessions {
		t.Fatalf("compacted length = %d, want %d", len(compacted), maxSnapshotSessions)
	}
	aiCount, activeCount := 0, 0
	for _, session := range compacted {
		if session.TrafficClass == "ai" {
			aiCount++
		}
		if session.State == "active" {
			activeCount++
		}
	}
	if aiCount != 8 || activeCount == 0 {
		t.Fatalf("AI activity=%d active flows=%d", aiCount, activeCount)
	}
}
