package telemetry

import (
	"bytes"
	"encoding/json"
	"strings"
	"unicode/utf8"

	"agentic-agent/internal/sessionproto"
	"agentic-agent/internal/streamparse"
)

const (
	maxAIToolIDChars        = 128
	maxAIToolNameChars      = 96
	maxAIToolArgumentsChars = 4096
)

func collectMessageToolCallDetails(message map[string]any) []AIToolCallDetail {
	var result []AIToolCallDetail
	for _, key := range []string{"tool_calls", "function_call"} {
		raw, exists := message[key]
		if !exists {
			continue
		}
		items, ok := raw.([]any)
		if !ok {
			items = []any{raw}
		}
		for _, rawItem := range items {
			item, ok := rawItem.(map[string]any)
			if !ok {
				continue
			}
			function, _ := item["function"].(map[string]any)
			name := firstNonEmptyText(
				function["name"], item["name"], item["tool_name"],
			)
			if name == "" {
				name = firstNonEmptyText(item["type"])
			}
			arguments := firstNonNilValue(
				function["arguments"], item["arguments"], item["input"],
			)
			call := AIToolCallDetail{
				ID:        firstNonEmptyText(item["id"], item["call_id"], item["tool_use_id"]),
				Name:      name,
				Arguments: encodedToolArguments(arguments),
			}
			call.ID = cleanPreviewText(call.ID, maxAIToolIDChars)
			call.Name = cleanPreviewText(call.Name, maxAIToolNameChars)
			call.Arguments, call.Truncated = cleanToolArguments(call.Arguments)
			if call.ID == "" && call.Name == "" && call.Arguments == "" {
				continue
			}
			result = append(result, call)
		}
	}
	return result
}

func firstNonNilValue(values ...any) any {
	for _, value := range values {
		if value != nil {
			return value
		}
	}
	return nil
}

func encodedToolArguments(value any) string {
	switch typed := value.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(typed)
	default:
		encoded, err := json.Marshal(typed)
		if err != nil || bytes.Equal(encoded, []byte("null")) {
			return ""
		}
		return string(encoded)
	}
}

func toolCallNames(details []AIToolCallDetail) []string {
	result := make([]string, 0, len(details))
	for _, call := range details {
		if key := strings.ToLower(strings.TrimSpace(call.Name)); key != "" {
			result = append(result, call.Name)
		}
	}
	return result
}

func nonEmptyStrings(values ...string) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			result = append(result, value)
		}
	}
	return result
}

// structuredContentBlockMessages preserves the order of Anthropic-style
// content blocks. A tool invocation is a distinct assistant event and its
// result is a distinct tool event instead of being flattened into surrounding
// prose.
func structuredContentBlockMessages(content any, role string) ([]AIMessagePreview, bool) {
	blocks, ok := content.([]any)
	if !ok {
		return nil, false
	}
	hasStructuredBlock := false
	for _, raw := range blocks {
		block, _ := raw.(map[string]any)
		kind := strings.ToLower(strings.TrimSpace(firstNonEmptyText(block["type"])))
		if kind == "tool_use" || kind == "tool_result" || kind == "reasoning" ||
			kind == "thinking" || kind == "function_call" || kind == "function_result" {
			hasStructuredBlock = true
			break
		}
	}
	if !hasStructuredBlock {
		return nil, false
	}
	result := make([]AIMessagePreview, 0, len(blocks))
	var textParts []string
	textEvent := ""
	flushText := func() {
		text := strings.TrimSpace(strings.Join(textParts, "\n"))
		textParts = nil
		if text == "" {
			return
		}
		result = append(result, AIMessagePreview{
			Role: role, Event: textEvent, Content: text,
		})
		textEvent = ""
	}
	for _, raw := range blocks {
		block, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		kind := strings.ToLower(strings.TrimSpace(firstNonEmptyText(block["type"])))
		switch kind {
		case "tool_use", "function_call", "tool_call":
			flushText()
			call := AIToolCallDetail{
				ID:   firstNonEmptyText(block["id"], block["call_id"], block["tool_use_id"]),
				Name: firstNonEmptyText(block["name"], block["tool_name"]),
				Arguments: encodedToolArguments(firstNonNilValue(
					block["input"], block["arguments"],
				)),
			}
			call.ID = cleanPreviewText(call.ID, maxAIToolIDChars)
			call.Name = cleanPreviewText(call.Name, maxAIToolNameChars)
			call.Arguments, call.Truncated = cleanToolArguments(call.Arguments)
			result = append(result, AIMessagePreview{
				Role: "assistant", Event: "tool_use",
				Content: call.Arguments, ToolName: call.Name, ToolUseID: call.ID,
				ToolCalls:       nonEmptyStrings(call.Name),
				ToolCallDetails: []AIToolCallDetail{call},
				Truncated:       call.Truncated,
			})
		case "tool_result", "function_result", "tool_output":
			flushText()
			text := contentText(firstNonNilValue(block["content"], block["output"]), 0)
			if text == "" {
				text = contentText(block["text"], 0)
			}
			result = append(result, AIMessagePreview{
				Role: "tool", Event: "tool_result", Content: text,
				ToolUseID: firstNonEmptyText(block["tool_use_id"], block["call_id"]),
				IsError:   boolValue(block["is_error"]),
			})
		case "reasoning", "thinking":
			flushText()
			text := contentText(firstNonNilValue(block["reasoning"], block["thinking"], block["text"]), 0)
			if text != "" {
				result = append(result, AIMessagePreview{
					Role: role, Event: "reasoning", Content: text,
				})
			}
		case "text", "input_text", "output_text":
			if text := contentText(block["text"], 0); text != "" {
				textParts = append(textParts, text)
			}
		default:
			if text := contentText(block["content"], 0); text != "" {
				textParts = append(textParts, text)
			}
		}
	}
	flushText()
	linkAIToolMessageNames(result)
	return result, true
}

func linkAIToolMessageNames(messages []AIMessagePreview) {
	namesByID := make(map[string]string)
	for _, message := range messages {
		name := firstNonEmptyText(message.ToolName)
		if name == "" && len(message.ToolCallDetails) > 0 {
			name = message.ToolCallDetails[0].Name
		}
		if message.ToolUseID != "" && name != "" {
			namesByID[message.ToolUseID] = name
		}
		for _, call := range message.ToolCallDetails {
			if call.ID != "" && call.Name != "" {
				namesByID[call.ID] = call.Name
			}
		}
	}
	for index := range messages {
		if messages[index].Event != "tool_result" ||
			messages[index].ToolName != "" || messages[index].ToolUseID == "" {
			continue
		}
		messages[index].ToolName = namesByID[messages[index].ToolUseID]
	}
}

func cleanToolArguments(value string) (string, bool) {
	cleaned := cleanPreviewText(value, 0)
	if utf8.RuneCountInString(cleaned) <= maxAIToolArgumentsChars {
		return cleaned, false
	}
	return truncatePreviewRunes(cleaned, maxAIToolArgumentsChars), true
}

func responseToolMessagesFromBody(body []byte) []AIMessagePreview {
	hasTools := containsFoldASCII(body, []byte("tool_calls")) ||
		containsFoldASCII(body, []byte("tool_use")) ||
		containsFoldASCII(body, []byte(`"function_call"`)) ||
		containsFoldASCII(body, []byte(`"custom_tool_call"`)) ||
		containsFoldASCII(body, []byte(`"tool_result"`)) ||
		containsFoldASCII(body, []byte(`"functionCall"`)) ||
		containsFoldASCII(body, []byte(`"functionResponse"`))
	hasReasoning := containsFoldASCII(body, []byte(`"reasoning_content"`)) ||
		containsFoldASCII(body, []byte(`"reasoning"`)) ||
		containsFoldASCII(body, []byte(`"thinking"`)) ||
		containsFoldASCII(body, []byte(`"thought"`))
	looksLikeSSE := sessionproto.LooksLikeSSE(body)
	if !hasTools && !hasReasoning && !looksLikeSSE {
		return nil
	}
	headers := map[string][]string{}
	if looksLikeSSE {
		headers["Content-Type"] = []string{"text/event-stream"}
	} else {
		headers["Content-Type"] = []string{"application/json"}
	}
	parsed := streamparse.Analyze(nil, body, nil, headers, 200)
	result := make([]AIMessagePreview, 0, len(parsed.Messages))
	lastTextIndex := -1
	lastTextFamily := ""
	for _, message := range parsed.Messages {
		if message.Direction != "response" {
			continue
		}
		event := strings.ToLower(strings.TrimSpace(message.Event))
		preview := AIMessagePreview{
			Role:      normalizeAIMessageRole(message.Role),
			Event:     event,
			Content:   message.Text,
			ToolUseID: message.ToolUseID,
			IsError:   message.IsError,
		}
		switch event {
		case "tool_use":
			lastTextIndex = -1
			lastTextFamily = ""
			preview.Role = "assistant"
			preview.ToolName = message.ToolName
			preview.ToolCalls = nonEmptyStrings(message.ToolName)
			preview.ToolCallDetails = []AIToolCallDetail{{
				ID: message.ToolUseID, Name: message.ToolName,
				Arguments: message.Text,
			}}
			preview.Content = ""
		case "tool_result":
			lastTextIndex = -1
			lastTextFamily = ""
			preview.Role = "tool"
			preview.ToolName = message.ToolName
		}
		if preview.Content == "" && preview.ToolName == "" &&
			len(preview.ToolCalls) == 0 && preview.ToolUseID == "" {
			continue
		}
		if preview.Role == "user" || preview.Role == "message" {
			// Browser protocols may echo the submitted prompt inside the
			// response. It is owned by RequestStructure, not the model reply.
			continue
		}
		family := streamMessageTextFamily(parsed.StreamType, event, preview.Role)
		if family != "" && preview.Content != "" &&
			lastTextIndex >= 0 && family == lastTextFamily &&
			preview.ToolName == "" && preview.ToolUseID == "" &&
			len(preview.ToolCalls) == 0 && len(preview.ToolCallDetails) == 0 {
			existing := result[lastTextIndex]
			snapshot := strings.HasSuffix(event, ".done") ||
				strings.HasSuffix(event, ".completed")
			existing.Content = mergeStreamingText(existing.Content, preview.Content, snapshot)
			existing.Truncated = existing.Truncated || preview.Truncated
			existing.IsError = existing.IsError || preview.IsError
			result[lastTextIndex] = existing
			continue
		}
		result = append(result, preview)
		if family != "" && preview.Content != "" {
			lastTextIndex = len(result) - 1
			lastTextFamily = family
		} else {
			lastTextIndex = -1
			lastTextFamily = ""
		}
	}
	linkAIToolMessageNames(result)
	return result
}

func streamMessageTextFamily(streamType, event, role string) string {
	if !strings.EqualFold(strings.TrimSpace(streamType), "SSE") ||
		(role != "assistant" && role != "model" && role != "ai") {
		return ""
	}
	lower := strings.ToLower(strings.TrimSpace(event))
	switch {
	case strings.Contains(lower, "reasoning"):
		return "reasoning"
	case strings.Contains(lower, "output_text"),
		strings.Contains(lower, "refusal"),
		strings.Contains(lower, "content_block"),
		strings.Contains(lower, "message_delta"),
		strings.Contains(lower, "stream_msg"),
		strings.Contains(lower, "stream_chunk"),
		strings.Contains(lower, "chunk_delta"),
		strings.Contains(lower, "delta"),
		strings.HasSuffix(lower, ".done"),
		lower == "", lower == "message":
		return "output"
	default:
		return ""
	}
}

func mergeStreamingText(existing, incoming string, snapshot bool) string {
	switch {
	case incoming == "" || incoming == existing || strings.HasPrefix(existing, incoming):
		return existing
	case strings.HasPrefix(incoming, existing):
		return incoming
	case snapshot:
		return incoming
	default:
		return existing + incoming
	}
}
