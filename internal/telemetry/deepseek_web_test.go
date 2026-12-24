package telemetry

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func deepSeekWebFrame(t *testing.T, value any) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return "data: " + string(encoded) + "\n\n"
}

func deepSeekWebStream(t *testing.T, final bool) string {
	t.Helper()
	var body strings.Builder
	body.WriteString("event: ready\n")
	body.WriteString(deepSeekWebFrame(t, map[string]any{
		"request_message_id": 7, "response_message_id": 8,
	}))
	body.WriteString("event: update_session\n")
	body.WriteString(deepSeekWebFrame(t, map[string]any{"updated_at": 1700000000}))
	body.WriteString(deepSeekWebFrame(t, map[string]any{"v": map[string]any{
		"response": map[string]any{
			"message_id": 8,
			"parent_id":  7,
			"fragments": []any{
				map[string]any{"type": "SEARCH", "content": "搜索摘要"},
				map[string]any{"type": "RESPONSE", "content": "第一段"},
			},
		},
	}}))
	body.WriteString(deepSeekWebFrame(t, map[string]any{"v": "\n\n第二"}))
	body.WriteString(deepSeekWebFrame(t, map[string]any{
		"p": "response/fragments/-1/content", "o": "APPEND", "v": "段。",
	}))
	if final {
		body.WriteString(deepSeekWebFrame(t, map[string]any{
			"p": "response/fragments", "o": "SET",
			"v": []any{
				map[string]any{"type": "SEARCH", "content": "搜索摘要"},
				map[string]any{"type": "RESPONSE", "content": "第一段\n\n第二段。"},
				map[string]any{"type": "TIP", "content": "推荐追问"},
			},
		}))
	}
	return body.String()
}

func TestDeepSeekWebSSEDecodesFinalResponseWithoutProtocolEnvelope(t *testing.T) {
	body := []byte(deepSeekWebStream(t, true))
	preview, truncated := ResponseContentPreview(body)
	if truncated || preview != "第一段\n\n第二段。" {
		t.Fatalf("preview = %q truncated=%v", preview, truncated)
	}
	structure := ResponseStructure(body, preview)
	if structure == nil || structure.Format != "sse" || !structure.Stream ||
		len(structure.Messages) != 1 || structure.Messages[0].Content != preview {
		t.Fatalf("structure = %#v", structure)
	}
	if strings.Contains(structure.Messages[0].Content, "data:") ||
		strings.Contains(structure.Messages[0].Content, "event:") {
		t.Fatalf("protocol envelope leaked into model response: %q", structure.Messages[0].Content)
	}
}

func TestDeepSeekWebSSEReconstructsInterruptedStream(t *testing.T) {
	body := []byte(deepSeekWebStream(t, false))
	preview, _ := ResponseContentPreview(body)
	if preview != "第一段\n\n第二段。" {
		t.Fatalf("interrupted stream preview = %q", preview)
	}
}

func TestLegacyDeepSeekSSEIsNormalizedWhenRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	database, err := OpenSQLite(path, SQLiteOptions{Retention: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Now().UTC()
	raw := deepSeekWebStream(t, true)
	session := &Session{
		ID: "legacy-deepseek", Mode: "local_mitm", Protocol: "https",
		State: "closed", Host: "chat.deepseek.com", Path: "/api/v0/chat/completion",
		Method: "POST", TrafficClass: "ai", StartedAt: now, UpdatedAt: now,
		AIContent: &AIContent{
			ResponsePreview: raw,
			ResponseStructure: &AIContentStructure{
				Format: "response",
				Messages: []AIMessagePreview{{
					Role: "assistant", Content: raw,
				}},
			},
		},
	}
	if err := database.SaveSession(session); err != nil {
		t.Fatal(err)
	}
	loaded, err := database.SessionByID(session.ID)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.AIContent == nil || loaded.AIContent.ResponseStructure == nil ||
		loaded.AIContent.ResponseStructure.Format != "sse" ||
		len(loaded.AIContent.ResponseStructure.Messages) != 1 ||
		loaded.AIContent.ResponseStructure.Messages[0].Content != "第一段\n\n第二段。" {
		t.Fatalf("legacy response was not normalized: %#v", loaded.AIContent)
	}
	if strings.Contains(loaded.AIContent.ResponsePreview, "data:") {
		t.Fatalf("legacy preview still contains protocol frames: %q", loaded.AIContent.ResponsePreview)
	}
}

func TestSessionGroupReturnsEveryAgentTurnOldestFirstAcrossConversations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	database, err := OpenSQLite(path, SQLiteOptions{Retention: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Now().UTC()
	process := ProcessInfo{PID: 42, Name: "Safari", Executable: "/Applications/Safari.app/Contents/MacOS/Safari"}
	create := func(id, conversation string, age time.Duration, process ProcessInfo) *Session {
		session := &Session{
			ID: id, Mode: "local_mitm", Protocol: "https", State: "closed",
			Host: "chat.deepseek.com", Path: "/api/v0/chat/completion", Method: "POST",
			Process: process, TrafficClass: "ai", ChatSessionID: conversation,
			StartedAt: now.Add(-age), UpdatedAt: now.Add(-age),
		}
		if err := database.SaveSession(session); err != nil {
			t.Fatal(err)
		}
		return session
	}
	create("older", "conversation-a", 3*time.Minute, process)
	create("newer", "conversation-a", time.Minute, process)
	create("newest-unattributed", "conversation-a", 30*time.Second, ProcessInfo{})
	create("other-conversation", "conversation-b", 2*time.Minute, process)
	create("legacy-one", "", 5*time.Minute, process)
	create("legacy-two", "", 4*time.Minute, process)

	items, err := database.SessionGroupByID("older", 200)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 6 || items[0].ID != "legacy-one" || items[1].ID != "legacy-two" ||
		items[2].ID != "older" || items[3].ID != "other-conversation" ||
		items[4].ID != "newer" || items[5].ID != "newest-unattributed" {
		t.Fatalf("conversation group = %#v", items)
	}
	legacy, err := database.SessionGroupByID("legacy-one", 200)
	if err != nil {
		t.Fatal(err)
	}
	if len(legacy) != 6 || legacy[0].ID != "legacy-one" {
		t.Fatalf("agent history for an unmarked conversation = %#v", legacy)
	}
	listed, err := database.QuerySessions(SessionQuery{Class: "ai", PageSize: 100, Summary: true})
	if err != nil {
		t.Fatal(err)
	}
	if listed.Total != 1 {
		t.Fatalf("grouped total = %d, want one Safari agent row", listed.Total)
	}
	for _, item := range listed.Items {
		if item.ID == "newest-unattributed" {
			if item.Group == nil || item.Group.Count != 6 {
				t.Fatalf("summary group for %s = %#v, want count 6", item.ID, item.Group)
			}
			if item.Process.Name != "Safari" ||
				item.Process.Executable != "/Applications/Safari.app/Contents/MacOS/Safari" {
				t.Fatalf("summary process for %s = %#v, want the attributed app", item.ID, item.Process)
			}
		}
	}
}

func TestSetChatSessionIDPersistsWithAIClassification(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	database, err := OpenSQLite(path, SQLiteOptions{Retention: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	store := NewStore(1, time.Now().UTC(), "", "", "", "", nil)
	if err := store.AttachSQLite(database); err != nil {
		t.Fatal(err)
	}
	store.Begin(BeginOptions{ID: "turn", Mode: "local_mitm", Host: "chat.deepseek.com", Path: "/api/v0/chat/completion"})
	store.SetClassification("turn", "ai", "confirmed", "test", nil, "local_direct")
	store.SetChatSessionID("turn", "browser-conversation-1")
	session, found := store.SessionByID("turn")
	if !found || session.ChatSessionID != "browser-conversation-1" {
		t.Fatalf("session = %#v found=%v", session, found)
	}
}
