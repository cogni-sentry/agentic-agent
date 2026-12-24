package assetdiscovery

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWorkBuddyJSONLAdapterDiscoversPlaintextAndSeparatesRedactedPreview(t *testing.T) {
	home := t.TempDir()
	sessionID := "8b1ac360-96f1-4e2c-90e4-083f4144dc93"
	path := filepath.Join(
		home, ".workbuddy", "projects", "workspace-project",
		sessionID+".jsonl",
	)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	created := time.Date(2026, 12, 20, 6, 0, 0, 0, time.UTC)
	updated := created.Add(3 * time.Second)
	const (
		userMarker      = "WORKBUDDY-LOCAL-USER-MARKER"
		reasoningMarker = "WORKBUDDY-LOCAL-REASONING-MARKER"
		assistantMarker = "WORKBUDDY-LOCAL-ASSISTANT-MARKER"
		secret          = "sk-proj-abcdefghijklmnop1234"
	)
	lines := []map[string]any{
		{
			"type": "session-meta", "sessionId": sessionID,
			"timestamp": created.UnixMilli(), "cwd": "/tmp/workbuddy-project",
		},
		{
			"type": "ai-title", "sessionId": sessionID,
			"aiTitle": "本地会话安全检查", "timestamp": created.UnixMilli(),
		},
		{
			"type": "message", "id": "user-1", "sessionId": sessionID,
			"role": "user", "timestamp": created.UnixMilli(),
			"content": []map[string]any{{
				"type": "input_text",
				"text": userMarker + " " + secret,
			}},
		},
		{
			"type": "reasoning", "id": "reasoning-1", "sessionId": sessionID,
			"timestamp": created.Add(time.Second).UnixMilli(),
			"rawContent": []map[string]any{{
				"type": "reasoning_text", "text": reasoningMarker,
			}},
		},
		{
			"type": "message", "id": "assistant-1", "sessionId": sessionID,
			"role": "assistant", "status": "completed",
			"timestamp": updated.UnixMilli(),
			"content": []map[string]any{{
				"type": "output_text", "text": assistantMarker,
			}},
			"providerData": map[string]any{"requestModelName": "Hy4 flash"},
		},
	}
	var encoded strings.Builder
	for _, line := range lines {
		raw, err := json.Marshal(line)
		if err != nil {
			t.Fatal(err)
		}
		encoded.Write(raw)
		encoded.WriteByte('\n')
	}
	if err := os.WriteFile(path, []byte(encoded.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	records := (workBuddyLocalConversationAdapter{}).discoverForOS(
		context.Background(), []string{home}, "darwin",
	)
	if len(records) != 1 {
		t.Fatalf("records = %#v", records)
	}
	discovered := discoverLocalConversationHistory(
		context.Background(), []string{home},
	)
	if len(discovered[home]) != 1 ||
		discovered[home][0].Session.Source != workBuddyLocalConversationKind {
		t.Fatalf("registered adapter discovery = %#v", discovered)
	}
	record := records[0]
	if record.Home != home || record.AppID != workBuddyAppID ||
		record.Evidence.Source != workBuddyLocalConversationKind ||
		record.Evidence.Path != path ||
		record.Session.ID != sessionID ||
		record.Session.Title != "本地会话安全检查" ||
		record.Session.Model != "Hy4 flash" ||
		!record.Session.CreatedAt.Equal(created) ||
		!record.Session.UpdatedAt.Equal(updated) {
		t.Fatalf("record metadata = %#v", record)
	}
	if record.Session.Content == nil ||
		len(record.Session.Content.Messages) != 2 ||
		record.Session.Content.Messages[0].Role != "user" ||
		record.Session.Content.Messages[1].Role != "assistant" ||
		!strings.Contains(record.Session.Content.Messages[0].Content, "[REDACTED_KEY]") {
		t.Fatalf("display-safe content = %#v", record.Session.Content)
	}
	var analysis strings.Builder
	for _, message := range record.Analysis {
		analysis.WriteString(message.Role)
		analysis.WriteByte(':')
		analysis.WriteString(message.Content)
		analysis.WriteByte('\n')
	}
	all := analysis.String()
	for _, marker := range []string{
		userMarker, reasoningMarker, assistantMarker, secret,
	} {
		if !strings.Contains(all, marker) {
			t.Fatalf("security analysis lost %q: %q", marker, all)
		}
	}
	if len(record.Analysis) != 3 || record.Analysis[1].Event != "reasoning" {
		t.Fatalf("reasoning event semantics were lost: %#v", record.Analysis)
	}
	if record.Session.UserMessages != 1 ||
		record.Session.AssistantMessages != 1 {
		t.Fatalf("visible message counts = %#v", record.Session)
	}
	plugin := New()
	plugin.localConversations = map[string][]localConversationRecord{
		home: records,
	}
	snapshots := plugin.LocalConversationSnapshots()
	if len(snapshots) != 1 || snapshots[0].Provider != "workbuddy" ||
		snapshots[0].TargetHost != "www.workbuddy.cn" ||
		snapshots[0].Protocol != "local-workbuddy" ||
		len(snapshots[0].Messages) != 3 ||
		!strings.Contains(snapshots[0].Messages[0].Content, secret) {
		t.Fatalf("local conversation provider snapshot = %#v", snapshots)
	}
}

func TestWorkBuddyContentBlocksRetainStructuredToolCallDetails(t *testing.T) {
	raw := json.RawMessage(`[
		{"type":"output_text","text":"开始检查"},
		{"type":"tool_use","id":"call-workbuddy-1","name":"exec_command","input":{"cmd":"pwd"}}
	]`)
	text, calls, details := workBuddyContentValue(raw)
	if text != "开始检查" || len(calls) != 1 || len(details) != 1 {
		t.Fatalf("content text=%q calls=%#v details=%#v", text, calls, details)
	}
	if details[0].ID != "call-workbuddy-1" ||
		details[0].Name != "exec_command" ||
		!strings.Contains(details[0].Arguments, `"cmd":"pwd"`) {
		t.Fatalf("tool detail = %#v", details[0])
	}
}
