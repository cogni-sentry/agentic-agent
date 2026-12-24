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

func TestPluginRefreshLocalConversationsPicksUpNewTurnWithoutFullScan(t *testing.T) {
	home := t.TempDir()
	const sessionID = "10bf41f4-1bb2-4a1d-81b3-a66dcaf23c51"
	path := filepath.Join(home, ".workbuddy", "projects", "demo", sessionID+".jsonl")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	write := func(lines []map[string]any) {
		t.Helper()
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
	}
	message := func(id, role, text string, timestamp time.Time) map[string]any {
		blockType := "input_text"
		if role == "assistant" {
			blockType = "output_text"
		}
		return map[string]any{
			"type": "message", "id": id, "sessionId": sessionID,
			"role": role, "timestamp": timestamp.UnixMilli(),
			"content": []map[string]any{{"type": blockType, "text": text}},
		}
	}
	write([]map[string]any{
		{"type": "session-meta", "sessionId": sessionID, "timestamp": now.UnixMilli()},
		message("user-1", "user", "first user turn", now),
		message("assistant-1", "assistant", "first assistant reply", now.Add(time.Second)),
	})

	plugin := New().WithHomeDirectories([]string{home})
	first, err := plugin.RefreshLocalConversations(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 1 || len(first[0].Messages) != 2 {
		t.Fatalf("initial lightweight refresh = %#v", first)
	}

	write([]map[string]any{
		{"type": "session-meta", "sessionId": sessionID, "timestamp": now.UnixMilli()},
		message("user-1", "user", "first user turn", now),
		message("assistant-1", "assistant", "first assistant reply", now.Add(time.Second)),
		message("user-2", "user", "REFRESHED-USER-MARKER", now.Add(2*time.Second)),
		message("assistant-2", "assistant", "REFRESHED-ASSISTANT-MARKER", now.Add(3*time.Second)),
	})
	second, err := plugin.RefreshLocalConversations(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(second) != 1 || len(second[0].Messages) != 4 {
		t.Fatalf("updated lightweight refresh = %#v", second)
	}
	var content strings.Builder
	for _, item := range second[0].Messages {
		content.WriteString(item.Content)
	}
	if !strings.Contains(content.String(), "REFRESHED-USER-MARKER") ||
		!strings.Contains(content.String(), "REFRESHED-ASSISTANT-MARKER") {
		t.Fatalf("new local turns were not refreshed: %q", content.String())
	}
}
