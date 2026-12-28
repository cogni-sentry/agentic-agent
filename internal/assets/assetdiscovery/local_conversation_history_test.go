package assetdiscovery

import (
	"strings"
	"testing"

	"agentic-agent/internal/telemetry"
)

func TestBoundLocalConversationAnalysisCountsAndDropsOversizedToolArguments(t *testing.T) {
	messages := []telemetry.AIMessagePreview{{
		Role: "assistant", Event: "tool_use",
		ToolCallDetails: []telemetry.AIToolCallDetail{{
			ID: "call-1", Name: "write_file",
			Arguments: `{"content":"` +
				strings.Repeat("x", maxLocalConversationAnalysisBytes+1024) + `"}`,
		}},
	}}

	analysis, truncated := boundLocalConversationAnalysis(messages)
	if !truncated || len(analysis) != 1 {
		t.Fatalf("oversized tool call was not represented as clipped: truncated=%v analysis=%#v", truncated, analysis)
	}
	retained := analysis[0]
	if !retained.Truncated || len(retained.ToolCallDetails) != 0 {
		t.Fatalf("oversized tool arguments escaped the analysis budget: %#v", retained)
	}
	measured := len(retained.Role) + len(retained.Content)
	for _, call := range retained.ToolCalls {
		measured += len(call)
	}
	for _, call := range retained.ToolCallDetails {
		measured += len(call.ID) + len(call.Name) + len(call.Arguments)
	}
	if measured > maxLocalConversationAnalysisBytes {
		t.Fatalf("retained analysis message measures %d bytes, limit %d", measured, maxLocalConversationAnalysisBytes)
	}
}
