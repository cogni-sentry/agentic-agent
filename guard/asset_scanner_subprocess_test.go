//go:build linux || darwin || windows

package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSubprocessScannerRefreshesLocalHistoryWithoutExplicitHomes(t *testing.T) {
	home := t.TempDir()
	t.Setenv("AGENTICGUARD_ASSET_HOMES", home)
	sessionID := "doubao-refresh-test"
	path := filepath.Join(home, ".workbuddy", "projects", "demo", sessionID+".jsonl")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	writeTurns := func(extra bool) {
		t.Helper()
		now := time.Now().UTC()
		lines := []map[string]any{
			{"type": "session-meta", "sessionId": sessionID, "timestamp": now.UnixMilli()},
			{
				"type": "message", "id": "user-1", "sessionId": sessionID,
				"role": "user", "timestamp": now.UnixMilli(),
				"content": []map[string]any{{"type": "input_text", "text": "first"}},
			},
			{
				"type": "message", "id": "assistant-1", "sessionId": sessionID,
				"role": "assistant", "timestamp": now.Add(time.Second).UnixMilli(),
				"content": []map[string]any{{"type": "output_text", "text": "reply"}},
			},
		}
		if extra {
			lines = append(lines,
				map[string]any{"type": "message", "id": "user-2", "sessionId": sessionID,
					"role": "user", "timestamp": now.Add(2 * time.Second).UnixMilli(),
					"content": []map[string]any{{"type": "input_text", "text": "new question"}}},
				map[string]any{"type": "message", "id": "assistant-2", "sessionId": sessionID,
					"role": "assistant", "timestamp": now.Add(3 * time.Second).UnixMilli(),
					"content": []map[string]any{{"type": "output_text", "text": "new answer"}}},
			)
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
	}
	writeTurns(false)
	scanner := newSubprocessAssetScanner("guard", assetScannerOptions{}, "").(*subprocessAssetScanner)
	first, err := scanner.RefreshLocalConversations(context.Background())
	if err != nil || len(first) != 1 || len(first[0].Messages) != 2 {
		t.Fatalf("first local refresh = %#v, err=%v", first, err)
	}
	writeTurns(true)
	second, err := scanner.RefreshLocalConversations(context.Background())
	if err != nil || len(second) != 1 || len(second[0].Messages) != 4 {
		t.Fatalf("updated local refresh = %#v, err=%v", second, err)
	}
}
