//go:build manual_e2e

package assetdiscovery

import (
	"context"
	"os"
	"strings"
	"testing"
)

func TestManualCodexLocalConversationE2E(t *testing.T) {
	home := strings.TrimSpace(os.Getenv("CODEX_LOCAL_E2E_HOME"))
	if home == "" {
		t.Skip("CODEX_LOCAL_E2E_HOME is not set")
	}
	records := (codexLocalConversationAdapter{}).Discover(
		context.Background(), []string{home},
	)
	sessions, messages, toolCalls, toolResults := 0, 0, 0, 0
	for _, record := range records {
		if record.Session.Content == nil || len(record.Session.Content.Messages) == 0 {
			continue
		}
		sessions++
		for _, message := range record.Session.Content.Messages {
			messages++
			toolCalls += len(message.ToolCallDetails)
			if message.Event == "tool_result" {
				toolResults++
			}
		}
	}
	t.Logf(
		"records=%d sessions=%d visible_messages=%d tool_calls=%d tool_results=%d",
		len(records), sessions, messages, toolCalls, toolResults,
	)
	if sessions == 0 || messages == 0 || toolCalls == 0 || toolResults == 0 {
		t.Fatal("real Codex history did not contain normalized messages and tool calls")
	}
}
