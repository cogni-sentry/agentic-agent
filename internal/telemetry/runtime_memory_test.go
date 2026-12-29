package telemetry

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRuntimeStorePersistsStructuredContentWithoutKeepingItResident(t *testing.T) {
	database, err := OpenSQLite(
		filepath.Join(t.TempDir(), "guard.db"),
		SQLiteOptions{Retention: 24 * time.Hour},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	if err := store.AttachSQLite(database); err != nil {
		t.Fatal(err)
	}
	process := ProcessInfo{
		PID: 42, Name: "codex",
		Executable: "/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex",
		AppID:      "com.openai.codex",
	}
	store.Begin(BeginOptions{
		ID: "resident-memory-test", Mode: "local_mitm", Route: "local_ai_gateway",
		Protocol: "https", Process: process, Method: "POST",
		Host: "api.deepseek.com", Path: "/responses",
	})
	store.SetClassification("resident-memory-test", "ai", "confirmed", "recognized response schema", []string{"schema"}, "local_ai_gateway")
	store.SetAIContent("resident-memory-test", AIContent{
		Model: "deepseek-flash",
		RequestStructure: &AIContentStructure{
			Format:   "responses",
			Messages: []AIMessagePreview{{Role: "user", Content: "request body"}},
		},
	})
	store.RecordAIResponse(
		"resident-memory-test", "response preview",
		&AIContentStructure{
			Format:   "sse",
			Stream:   true,
			Messages: []AIMessagePreview{{Role: "assistant", Content: "response body"}},
		},
		false, "",
	)
	store.flushSessionPersistence()

	store.mu.RLock()
	resident := *store.sessions["resident-memory-test"].AIContent
	store.mu.RUnlock()
	if resident.RequestStructure != nil || resident.ResponseStructure != nil {
		t.Fatalf("runtime cache retained full structures: request=%v response=%v",
			resident.RequestStructure != nil, resident.ResponseStructure != nil)
	}
	persisted, err := database.SessionByID("resident-memory-test")
	if err != nil {
		t.Fatal(err)
	}
	if persisted.AIContent == nil ||
		persisted.AIContent.RequestStructure == nil ||
		persisted.AIContent.RequestStructure.Messages[0].Content != "request body" ||
		persisted.AIContent.ResponseStructure == nil ||
		persisted.AIContent.ResponseStructure.Messages[0].Content != "response body" {
		t.Fatalf("persisted structured content was lost: %#v", persisted.AIContent)
	}
}

func TestMaintenanceTruncatesWALAfterCapacityCompaction(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	database, err := OpenSQLite(path, SQLiteOptions{
		Retention: 24 * time.Hour,
		MaxBytes:  4 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Now().UTC()
	for index := 0; index < 24; index++ {
		if err := database.SaveSession(&Session{
			ID:           "large-session-" + string(rune('a'+index)),
			Mode:         "local_mitm",
			Protocol:     "https",
			State:        "closed",
			TrafficClass: "ai",
			StartedAt:    now.Add(-time.Duration(index+1) * time.Minute),
			UpdatedAt:    now.Add(-time.Duration(index+1) * time.Minute),
			AIContent: &AIContent{
				RequestPreview: strings.Repeat("bounded-preview-", 20_000),
			},
		}); err != nil {
			t.Fatal(err)
		}
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	result, err := database.Maintain(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if result.DeletedSessions != capacityCleanupBatch(24) ||
		after.Size() >= before.Size() {
		t.Fatalf("maintenance did not remove the oldest fifth: before=%d after=%d deleted=%d",
			before.Size(), after.Size(), result.DeletedSessions)
	}
	wal, err := os.Stat(path + "-wal")
	if err != nil {
		t.Fatal(err)
	}
	if wal.Size() >= 1<<20 {
		t.Fatalf("maintenance left oversized WAL: %d bytes", wal.Size())
	}
	for round := 0; round < 10 && result.AfterBytes > 4<<20; round++ {
		result, err = database.Maintain(context.Background())
		if err != nil {
			t.Fatal(err)
		}
	}
	if result.AfterBytes > 4<<20 {
		t.Fatalf("repeated bounded maintenance did not converge: %#v", result)
	}
}

func TestMaintenanceTrimsActiveConversationContentBeforeExceedingQuota(t *testing.T) {
	database, err := OpenSQLite(
		filepath.Join(t.TempDir(), "guard.db"),
		SQLiteOptions{Retention: 7 * 24 * time.Hour, MaxBytes: 4 << 20},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Now().UTC()
	const sessionCount = 18
	for index := 0; index < sessionCount; index++ {
		if err := database.SaveSession(&Session{
			ID:           fmt.Sprintf("active-%02d", index),
			Mode:         "local_mitm",
			Protocol:     "https",
			State:        "active",
			TrafficClass: "ai",
			StartedAt:    now.Add(-time.Duration(index+1) * time.Minute),
			UpdatedAt:    now.Add(-time.Duration(index+1) * time.Minute),
			AIContent: &AIContent{
				Model:          "deepseek-flash",
				RequestPreview: strings.Repeat("active-conversation-", 14_000),
			},
		}); err != nil {
			t.Fatal(err)
		}
	}
	result, err := database.Maintain(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	wantFirstBatch := capacityCleanupBatch(sessionCount)
	if result.TrimmedSessions != wantFirstBatch || result.AfterBytes >= result.BeforeBytes {
		t.Fatalf(
			"active-session first cleanup = %#v, want oldest %d",
			result, wantFirstBatch,
		)
	}
	for round := 0; round < 10 && result.AfterBytes > 4<<20; round++ {
		result, err = database.Maintain(context.Background())
		if err != nil {
			t.Fatal(err)
		}
	}
	if result.AfterBytes > 4<<20 {
		t.Fatalf("active-session capacity cleanup = %#v, want <= 4 MiB", result)
	}
	sessions, err := database.LoadSessions(sessionCount)
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != sessionCount {
		t.Fatalf("active session metadata was deleted: got %d want %d", len(sessions), sessionCount)
	}
	trimmed, err := database.SessionByID(fmt.Sprintf("active-%02d", sessionCount-1))
	if err != nil {
		t.Fatal(err)
	}
	if trimmed.State != "active" || trimmed.AIContent == nil ||
		!trimmed.AIContent.Truncated || trimmed.AIContent.RequestPreview != "" ||
		trimmed.AIContent.Model != "deepseek-flash" {
		t.Fatalf("oldest active session was not compacted safely: %#v", trimmed.AIContent)
	}
}
