package assetdiscovery

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"agentic-agent/internal/telemetry"
)

const deepSeekLocalConversationKind = "deepseek-harness-conversation"

type deepSeekHarnessLocalConversationAdapter struct{}

func (deepSeekHarnessLocalConversationAdapter) Name() string {
	return deepSeekLocalConversationKind
}

func (deepSeekHarnessLocalConversationAdapter) Discover(
	ctx context.Context,
	homes []string,
) []localConversationRecord {
	records, _ := (deepSeekHarnessLocalConversationAdapter{}).DiscoverWithIssues(
		ctx, homes,
	)
	return records
}

func (deepSeekHarnessLocalConversationAdapter) DiscoverWithIssues(
	ctx context.Context,
	homes []string,
) ([]localConversationRecord, []localConversationIssue) {
	var records []localConversationRecord
	collector := newLocalConversationIssueCollector(deepSeekLocalConversationKind)
	for _, home := range homes {
		if ctx.Err() != nil {
			collector.addError(home, "scan DeepSeek Harness local conversations", ctx.Err())
			break
		}
		parsedResults, issues := discoverDeepSeekConversationResultsWithIssues(ctx, home)
		collector.issues = append(collector.issues, issues...)
		for _, parsed := range parsedResults {
			records = append(records, localConversationRecord{
				Home:                home,
				AppID:               deepSeekAppID,
				AssetNames:          []string{"deepseek-harness", "DeepSeek Harness"},
				ApplicationCategory: "desktop_app",
				// On Linux the package inventory can only prove that a DeepSeek
				// Harness profile/workspace exists. Confirmed local transcripts
				// are application evidence and must promote that fallback to
				// the canonical application identity.
				FallbackAssetNames: []string{"deepseek-harness-workspace"},
				Evidence: telemetry.AssetEvidence{
					Channel:    "local_app_data",
					Source:     deepSeekSessionSource,
					Path:       parsed.EvidencePath,
					Proof:      "role-aware messages, reasoning and tool events normalized from DeepSeek Harness session transcripts",
					Confidence: "confirmed",
				},
				Session:       parsed.Session,
				Analysis:      parsed.Analysis,
				AnalysisTrunc: parsed.AnalysisTruncated,
			})
		}
	}
	return records, collector.issues
}

type deepSeekLocalConversationResult struct {
	Session           telemetry.AssetLocalSession
	Analysis          []telemetry.AIMessagePreview
	AnalysisTruncated bool
	EvidencePath      string
}

type deepSeekContentBlock struct {
	Type      string          `json:"type"`
	Text      string          `json:"text"`
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

type deepSeekUserMessageData struct {
	ID      string          `json:"id"`
	Role    string          `json:"role"`
	Content json.RawMessage `json:"content"`
}

type deepSeekAssistantMessageData struct {
	Message json.RawMessage `json:"message"`
}

type deepSeekToolCallData struct {
	Arguments json.RawMessage `json:"arguments"`
	CallID    string          `json:"callId"`
	Name      string          `json:"name"`
}

type deepSeekToolResultData struct {
	Message struct {
		ID         string          `json:"id"`
		Role       string          `json:"role"`
		ToolCallID string          `json:"toolCallId"`
		IsError    bool            `json:"isError"`
		Content    json.RawMessage `json:"content"`
	} `json:"message"`
}

type deepSeekConversationBuilder struct {
	messages  []telemetry.AIMessagePreview
	callNames map[string]string
	callIDs   map[string]bool
	toolCalls int
}

func newDeepSeekConversationBuilder() *deepSeekConversationBuilder {
	return &deepSeekConversationBuilder{
		callNames: make(map[string]string),
		callIDs:   make(map[string]bool),
	}
}

func (builder *deepSeekConversationBuilder) appendUser(raw json.RawMessage) bool {
	var data deepSeekUserMessageData
	if json.Unmarshal(raw, &data) != nil {
		return false
	}
	content := deepSeekTextContent(data.Content)
	if content == "" {
		return false
	}
	builder.messages = append(builder.messages, telemetry.AIMessagePreview{
		Role: "user", Content: content,
	})
	return true
}

func (builder *deepSeekConversationBuilder) appendAssistant(raw json.RawMessage) bool {
	var data deepSeekAssistantMessageData
	if json.Unmarshal(raw, &data) != nil {
		return false
	}
	before := len(builder.messages)
	var direct string
	if json.Unmarshal(data.Message, &direct) == nil {
		if text := strings.TrimSpace(direct); text != "" {
			builder.messages = append(builder.messages, telemetry.AIMessagePreview{
				Role: "assistant", Content: text,
			})
		}
		return len(builder.messages) > before
	}
	var message struct {
		ID      string          `json:"id"`
		Role    string          `json:"role"`
		Content json.RawMessage `json:"content"`
	}
	if json.Unmarshal(data.Message, &message) != nil {
		return false
	}
	content := message.Content
	var blocks []deepSeekContentBlock
	if json.Unmarshal(content, &blocks) != nil {
		return false
	}
	var textParts []string
	flushText := func() {
		text := strings.TrimSpace(strings.Join(textParts, "\n"))
		textParts = nil
		if text != "" {
			builder.messages = append(builder.messages, telemetry.AIMessagePreview{
				Role: "assistant", Content: text,
			})
		}
	}
	for _, block := range blocks {
		switch strings.ToLower(strings.TrimSpace(block.Type)) {
		case "reasoning", "thinking":
			flushText()
			if text := strings.TrimSpace(block.Text); text != "" {
				builder.messages = append(builder.messages, telemetry.AIMessagePreview{
					Role: "assistant", Event: "reasoning", Content: text,
				})
			}
		case "text", "output_text":
			if text := strings.TrimSpace(block.Text); text != "" {
				textParts = append(textParts, text)
			}
		case "tool-call", "tool_call", "tool_use", "function_call":
			flushText()
			call := telemetry.AIToolCallDetail{
				ID:        strings.TrimSpace(block.ID),
				Name:      strings.TrimSpace(block.Name),
				Arguments: encodedDeepSeekArguments(block.Arguments),
			}
			if call.ID != "" && builder.callIDs[call.ID] {
				continue
			}
			if call.ID != "" {
				builder.callIDs[call.ID] = true
				if call.Name != "" {
					builder.callNames[call.ID] = call.Name
				}
			}
			builder.toolCalls++
			builder.messages = append(builder.messages, telemetry.AIMessagePreview{
				Role: "assistant", Event: "tool_use", ToolName: call.Name,
				ToolUseID: call.ID, ToolCalls: nonEmptyDeepSeekStrings(call.Name),
				ToolCallDetails: []telemetry.AIToolCallDetail{call},
			})
		}
	}
	flushText()
	return len(builder.messages) > before
}

func (builder *deepSeekConversationBuilder) appendToolCall(raw json.RawMessage) bool {
	var data deepSeekToolCallData
	if json.Unmarshal(raw, &data) != nil {
		return false
	}
	id := strings.TrimSpace(data.CallID)
	if id != "" && builder.callIDs[id] {
		return false
	}
	if id != "" {
		builder.callIDs[id] = true
		if name := strings.TrimSpace(data.Name); name != "" {
			builder.callNames[id] = name
		}
	}
	builder.toolCalls++
	call := telemetry.AIToolCallDetail{
		ID: id, Name: strings.TrimSpace(data.Name),
		Arguments: encodedDeepSeekArguments(data.Arguments),
	}
	builder.messages = append(builder.messages, telemetry.AIMessagePreview{
		Role: "assistant", Event: "tool_use", ToolName: call.Name,
		ToolUseID: call.ID, ToolCalls: nonEmptyDeepSeekStrings(call.Name),
		ToolCallDetails: []telemetry.AIToolCallDetail{call},
	})
	return true
}

func (builder *deepSeekConversationBuilder) appendAnonymousToolCall() {
	builder.toolCalls++
	builder.messages = append(builder.messages, telemetry.AIMessagePreview{
		Role: "assistant", Event: "tool_use",
		ToolCallDetails: []telemetry.AIToolCallDetail{{Name: "tool_call"}},
	})
}

func (builder *deepSeekConversationBuilder) appendToolResult(raw json.RawMessage) bool {
	var data deepSeekToolResultData
	if json.Unmarshal(raw, &data) != nil {
		return false
	}
	content := deepSeekTextContent(data.Message.Content)
	if content == "" && strings.TrimSpace(data.Message.ToolCallID) == "" {
		return false
	}
	callID := strings.TrimSpace(data.Message.ToolCallID)
	builder.messages = append(builder.messages, telemetry.AIMessagePreview{
		Role: "tool", Event: "tool_result", Content: content,
		ToolUseID: callID, ToolName: builder.callNames[callID],
		IsError: data.Message.IsError,
	})
	return true
}

func (builder *deepSeekConversationBuilder) normalized() []telemetry.AIMessagePreview {
	return builder.messages
}

func (builder *deepSeekConversationBuilder) toolCallCount() int {
	return builder.toolCalls
}

func deepSeekTextContent(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	var direct string
	if json.Unmarshal(raw, &direct) == nil {
		return strings.TrimSpace(direct)
	}
	var blocks []deepSeekContentBlock
	if json.Unmarshal(raw, &blocks) != nil {
		return ""
	}
	parts := make([]string, 0, len(blocks))
	for _, block := range blocks {
		if text := strings.TrimSpace(block.Text); text != "" {
			parts = append(parts, text)
		}
	}
	return strings.TrimSpace(strings.Join(parts, "\n"))
}

func encodedDeepSeekArguments(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	var direct string
	if json.Unmarshal(raw, &direct) == nil {
		return strings.TrimSpace(direct)
	}
	var compact bytes.Buffer
	if json.Compact(&compact, raw) == nil {
		return compact.String()
	}
	return trimmed
}

func nonEmptyDeepSeekStrings(values ...string) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			result = append(result, value)
		}
	}
	return result
}

func deepSeekFallbackTitle(sessionID string) string {
	identifier := strings.TrimPrefix(strings.TrimSpace(sessionID), "session-")
	if len(identifier) > 8 {
		identifier = identifier[:8]
	}
	if identifier == "" {
		return "DeepSeek Harness 会话"
	}
	return fmt.Sprintf("DeepSeek Harness 会话 %s", identifier)
}
