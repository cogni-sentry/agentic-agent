//go:build manual_e2e

package assetdiscovery

import (
	"context"
	"os"
	"strings"
	"testing"
)

func TestManualDeepSeekHarnessLocalConversationE2E(t *testing.T) {
	home := strings.TrimSpace(os.Getenv("DEEPSEEK_HARNESS_E2E_HOME"))
	if home == "" {
		t.Skip("DEEPSEEK_HARNESS_E2E_HOME is not set")
	}
	records := (deepSeekHarnessLocalConversationAdapter{}).Discover(
		context.Background(), []string{home},
	)
	sessions, messages, userMessages, assistantMessages, toolCalls, toolResults := 0, 0, 0, 0, 0, 0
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
			switch message.Role {
			case "user":
				userMessages++
			case "assistant":
				assistantMessages++
			}
		}
	}
	t.Logf(
		"records=%d sessions=%d messages=%d user_messages=%d assistant_messages=%d tool_calls=%d tool_results=%d",
		len(records), sessions, messages, userMessages, assistantMessages, toolCalls, toolResults,
	)
	if sessions == 0 || messages == 0 {
		t.Fatal("real DeepSeek Harness history did not contain normalized messages")
	}
}
