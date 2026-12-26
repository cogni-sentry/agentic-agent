package telemetry

import (
	"bytes"
	"path/filepath"
	"testing"
	"time"
)

func TestAIConversationMessagesPersistCompleteContentAndIndependentState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	database, err := OpenSQLite(path, SQLiteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	if err := store.AttachSQLite(database); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	stateKey := "session-a\x00api.example.test\x00/v1/responses\x00input"
	firstContent := []byte(`{"role":"user","content":"完整消息内容"}`)
	secondContent := []byte(`{"role":"user","content":"重复但不合并"}`)
	messages := []AIConversationMessage{
		{
			StateKey: stateKey, Direction: AIConversationDirectionRequest,
			ContentHash: "hash-a", Occurrence: 1, Role: "user",
			Content: firstContent, FirstSeenAt: now, LastSeenAt: now,
		},
		{
			StateKey: stateKey, Direction: AIConversationDirectionRequest,
			ContentHash: "hash-a", Occurrence: 2, Role: "user",
			Content: secondContent, FirstSeenAt: now, LastSeenAt: now,
		},
	}
	if err := store.SaveAIConversationMessages(messages); err != nil {
		t.Fatal(err)
	}
	loaded, err := store.LoadAIConversationMessages(
		stateKey, AIConversationDirectionRequest,
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded) != 2 ||
		!bytes.Equal(loaded[0].Content, firstContent) ||
		!bytes.Equal(loaded[1].Content, secondContent) ||
		loaded[0].AnalysisComplete || loaded[0].ReportAcknowledged {
		t.Fatalf("stored messages = %#v", loaded)
	}

	if err := store.MarkAIConversationMessagesAnalyzed(
		stateKey, AIConversationDirectionRequest, "rules-v2",
		[]string{loaded[0].ID()}, now.Add(time.Second),
	); err != nil {
		t.Fatal(err)
	}
	if err := store.MarkAIConversationMessagesAcknowledged(
		stateKey, AIConversationDirectionRequest,
		[]string{loaded[1].ID()},
	); err != nil {
		t.Fatal(err)
	}
	// Re-observing a message must preserve both independent completed states.
	if err := store.SaveAIConversationMessages(messages); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := OpenSQLite(path, SQLiteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	restored := NewStore(2, time.Now(), "", "", "", "", nil)
	if err := restored.AttachSQLite(reopened); err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	loaded, err = restored.LoadAIConversationMessages(
		stateKey, AIConversationDirectionRequest,
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded) != 2 {
		t.Fatalf("restored messages = %#v", loaded)
	}
	if !loaded[0].AnalysisComplete ||
		loaded[0].AnalysisRuleset != "rules-v2" ||
		!loaded[0].AnalysisCheckedAt.Equal(now.Add(time.Second)) ||
		loaded[0].ReportAcknowledged {
		t.Fatalf("local analysis state = %#v", loaded[0])
	}
	if loaded[1].AnalysisComplete || !loaded[1].ReportAcknowledged ||
		loaded[1].ReportAcknowledgedAt.IsZero() {
		t.Fatalf("platform delivery state = %#v", loaded[1])
	}
	if !bytes.Equal(loaded[0].Content, firstContent) ||
		!bytes.Equal(loaded[1].Content, secondContent) {
		t.Fatal("complete message content changed after persistence")
	}
}

func TestSQLiteReopenRemovesLegacyStreamingResponseFragments(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	database, err := OpenSQLite(path, SQLiteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	if err := store.AttachSQLite(database); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	stateKey := "streaming-cleanup"
	if err := store.SaveAIConversationMessages([]AIConversationMessage{
		{
			StateKey: stateKey, Direction: AIConversationDirectionResponse,
			ContentHash: "delta-reasoning", Occurrence: 1, Role: "assistant",
			Event: "response.reasoning_text.delta", Content: []byte(`{"text":"fragment"}`),
			FirstSeenAt: now, LastSeenAt: now,
		},
		{
			StateKey: stateKey, Direction: AIConversationDirectionResponse,
			ContentHash: "delta-output", Occurrence: 1, Role: "assistant",
			Event: "response.output_text.delta", Content: []byte(`{"text":"fragment"}`),
			FirstSeenAt: now, LastSeenAt: now,
		},
		{
			StateKey: stateKey, Direction: AIConversationDirectionResponse,
			ContentHash: "logical-message", Occurrence: 1, Role: "assistant",
			Event: "message", Content: []byte(`{"text":"complete answer"}`),
			FirstSeenAt: now, LastSeenAt: now,
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := OpenSQLite(path, SQLiteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	restored := NewStore(2, time.Now(), "", "", "", "", nil)
	if err := restored.AttachSQLite(reopened); err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	messages, err := restored.LoadAIConversationMessages(
		stateKey, AIConversationDirectionResponse,
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(messages) != 1 || messages[0].Event != "message" {
		t.Fatalf("messages after streaming cleanup = %#v", messages)
	}
}
