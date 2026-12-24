//go:build manual_e2e

package assetdiscovery

import (
	"context"
	"os"
	"strings"
	"testing"
)

func TestManualWorkBuddyLocalConversationE2E(t *testing.T) {
	home := strings.TrimSpace(os.Getenv("WORKBUDDY_E2E_HOME"))
	if home == "" {
		t.Skip("WORKBUDDY_E2E_HOME is not set")
	}
	marker := strings.TrimSpace(os.Getenv("WORKBUDDY_E2E_MARKER"))
	records := (workBuddyLocalConversationAdapter{}).discoverForOS(
		context.Background(), []string{home}, "darwin",
	)
	files, _ := discoverWorkBuddySessionFiles(context.Background(), home, "darwin")
	sessions, userMessages, assistantMessages, toolCalls, markerSessions := 0, 0, 0, 0, 0
	for _, record := range records {
		sessionMessages := 0
		matched := false
		for _, message := range record.Analysis {
			sessionMessages++
			toolCalls += len(message.ToolCalls)
			switch message.Role {
			case "user":
				userMessages++
			case "assistant":
				assistantMessages++
			}
			if marker != "" && strings.Contains(message.Content, marker) {
				matched = true
			}
		}
		if sessionMessages > 0 {
			sessions++
		}
		if matched {
			markerSessions++
		}
	}
	t.Logf(
		"files=%d records=%d sessions=%d user_messages=%d assistant_messages=%d tool_calls=%d marker_sessions=%d",
		len(files), len(records), sessions, userMessages, assistantMessages, toolCalls, markerSessions,
	)
	if len(files) == 0 || sessions == 0 || marker != "" && markerSessions == 0 {
		t.Fatal("real WorkBuddy inventory did not contain the normalized local transcript")
	}
}
