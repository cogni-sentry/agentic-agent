package streamparse

import (
	"bufio"
	"bytes"
	"compress/flate"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/tiktoken-go/tokenizer"

	"agentic-agent/internal/sessionproto"
)

// Inline protocol messages are bounded before reaching the parser, and
// compressed WebSocket frames must obey the same hard decoded-size limit so a
// small permessage-deflate payload cannot expand without bound in memory.
const maxDecodedFrameBytes = 16 << 20

type Message struct {
	Direction string `json:"direction"`
	Role      string `json:"role,omitempty"`
	Kind      string `json:"kind"`
	Event     string `json:"event,omitempty"`
	Text      string `json:"text"`
	Bytes     int    `json:"bytes"`
	Dialog    string `json:"-"`
	ToolName  string `json:"tool_name,omitempty"`
	ToolUseID string `json:"tool_use_id,omitempty"`
	IsError   bool   `json:"is_error,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
}

type Result struct {
	StreamType       string                 `json:"stream_type"`
	Prompt           string                 `json:"prompt,omitempty"`
	Response         string                 `json:"response,omitempty"`
	Messages         []Message              `json:"messages,omitempty"`
	Usage            Usage                  `json:"usage,omitempty"`
	ProtocolAnalysis *sessionproto.Analysis `json:"protocol_analysis,omitempty"`
	Complete         bool                   `json:"complete,omitempty"`
	CompletionEvent  string                 `json:"completion_event,omitempty"`
}

type Usage struct {
	Model            string `json:"model,omitempty"`
	PromptTokens     int    `json:"prompt_tokens,omitempty"`
	CompletionTokens int    `json:"completion_tokens,omitempty"`
	CachedTokens     int    `json:"cached_tokens,omitempty"`
	ReasoningTokens  int    `json:"reasoning_tokens,omitempty"`
	TotalTokens      int    `json:"total_tokens,omitempty"`
	Reported         bool   `json:"reported,omitempty"`
	Estimated        bool   `json:"estimated,omitempty"`
}

func Analyze(
	requestBody []byte,
	responseBody []byte,
	requestHeaders map[string][]string,
	responseHeaders map[string][]string,
	statusCode int,
) Result {
	contentType := strings.ToLower(headerValue(responseHeaders, "Content-Type"))
	upgrade := strings.ToLower(headerValue(responseHeaders, "Upgrade"))
	eventStream := strings.Contains(contentType, "text/event-stream") ||
		sessionproto.LooksLikeSSE(responseBody)
	var result Result
	switch {
	case statusCode == http.StatusSwitchingProtocols || upgrade == "websocket":
		result = analyzeWebSocket(requestBody, responseBody)
	case eventStream:
		result = analyzeSSE(requestBody, responseBody)
	default:
		result = Result{StreamType: "HTTP"}
		result.Messages = append(
			conversationFromJSON(requestBody, "request", "http"),
			conversationFromJSON(responseBody, "response", "http")...,
		)
		result.Prompt = firstRoleText(result.Messages, "user")
		if result.Prompt == "" {
			result.Prompt = ExtractRequestPrompt(requestBody)
		}
		result.Response = joinRoleText(result.Messages, "assistant")
	}
	protocolRequest, protocolResponse := requestBody, responseBody
	if statusCode == http.StatusSwitchingProtocols ||
		strings.EqualFold(headerValue(responseHeaders, "Upgrade"), "websocket") {
		protocolRequest = webSocketJSONPayloads(requestBody)
		protocolResponse = webSocketJSONPayloads(responseBody)
	}
	protocolAnalysis := sessionproto.Analyze(
		protocolRequest, protocolResponse,
		requestHeaders, responseHeaders, statusCode,
	)
	if protocolAnalysis.API != sessionproto.APIUnknown ||
		len(protocolAnalysis.Blocks) > 0 || protocolAnalysis.Error != nil {
		result.ProtocolAnalysis = &protocolAnalysis
	}
	// JSON-RPC content has protocol-specific request and result shapes. Use
	// exactly one adapter for it so the generic JSON decoder cannot invent an
	// assistant response beside an MCP tool result. The analyzer above already
	// validated the dialect, including standard MCP sampling.
	if (protocolAnalysis.API == sessionproto.APIMCP ||
		protocolAnalysis.API == sessionproto.APIA2A) &&
		(protocolAnalysis.Transport == sessionproto.TransportHTTPJSON ||
			protocolAnalysis.Transport == sessionproto.TransportSSE) {
		if protocolAnalysis.Transport == sessionproto.TransportSSE {
			result.StreamType = "SSE"
			result.Messages = jsonRPCSSEConversation(requestBody, responseBody)
		} else {
			result.Messages = jsonRPCConversation(requestBody, responseBody)
		}
		result.Prompt = firstRoleText(result.Messages, "user")
		result.Response = joinRoleText(result.Messages, "assistant")
	} else if protocolAnalysis.API == sessionproto.APIUnknown {
		// Response-only captures have no method to disambiguate MCP from A2A.
		// A recognizable JSON-RPC result is still stronger evidence than the
		// generic JSON decoder, which cannot represent A2A parts or MCP tool
		// results. Empty/control envelopes produce no dedicated messages and
		// leave the generic result untouched.
		var dedicated []Message
		if protocolAnalysis.Transport == sessionproto.TransportSSE {
			dedicated = jsonRPCSSEConversation(requestBody, responseBody)
		} else {
			dedicated = jsonRPCConversation(requestBody, responseBody)
		}
		if len(dedicated) > 0 {
			result.Messages = dedicated
			result.Prompt = firstRoleText(result.Messages, "user")
			result.Response = joinRoleText(result.Messages, "assistant")
		}
	}
	result.Usage = usageFromPayloads(requestBody, responseBody, result.Messages)
	return result
}

func usageFromPayloads(requestBody []byte, responseBody []byte, messages []Message) Usage {
	usage := Usage{}
	applyUsageFromJSON(requestBody, &usage, false)
	applyUsageFromJSON(responseBody, &usage, true)
	if sessionproto.LooksLikeSSE(responseBody) {
		for _, event := range sessionproto.ParseSSEEvents(normalizeSSEBody(responseBody)) {
			data := strings.TrimSpace(event.Data)
			if data == "" || data == "[DONE]" {
				continue
			}
			applyUsageFromJSON([]byte(data), &usage, true)
		}
	}
	if usage.TotalTokens == 0 {
		usage.TotalTokens = usage.PromptTokens + usage.CompletionTokens
	}
	if !usage.Reported {
		usage = estimateUsageFromPayloads(requestBody, messages, usage)
	}
	return usage
}

var streamUsageTokenCodec = func() tokenizer.Codec {
	codec, _ := tokenizer.Get(tokenizer.Cl100kBase)
	return codec
}()

func estimateUsageTextTokens(value string) int {
	if strings.TrimSpace(value) == "" {
		return 0
	}
	if streamUsageTokenCodec != nil {
		if count, err := streamUsageTokenCodec.Count(value); err == nil && count > 0 {
			return count
		}
	}
	ascii, nonASCII := 0, 0
	for _, char := range value {
		if char <= 0x7f {
			ascii++
		} else {
			nonASCII++
		}
	}
	return (ascii+3)/4 + nonASCII
}

func estimateUsageFromPayloads(requestBody []byte, messages []Message, usage Usage) Usage {
	var requestText, responseText strings.Builder
	for _, message := range messages {
		switch strings.ToLower(strings.TrimSpace(message.Direction)) {
		case "request", "input":
			requestText.WriteString(message.Text)
			requestText.WriteByte('\n')
		case "response", "output", "assistant":
			responseText.WriteString(message.Text)
			responseText.WriteByte('\n')
		}
	}
	promptText := strings.TrimSpace(requestText.String())
	if promptText == "" {
		promptText = string(requestBody)
	}
	prompt := estimateUsageTextTokens(promptText)
	completion := estimateUsageTextTokens(strings.TrimSpace(responseText.String()))
	if prompt == 0 && completion == 0 {
		return usage
	}
	usage.PromptTokens = prompt
	usage.CompletionTokens = completion
	usage.TotalTokens = prompt + completion
	usage.Reported = true
	usage.Estimated = true
	return usage
}

func applyUsageFromJSON(body []byte, usage *Usage, response bool) {
	if usage == nil || len(body) == 0 {
		return
	}
	var value map[string]any
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	if decoder.Decode(&value) != nil {
		return
	}
	if model := stringValue(value["model"]); model != "" && (usage.Model == "" || response) {
		usage.Model = model
	}
	for _, key := range []string{"usage", "usageMetadata", "usage_metadata"} {
		if child, ok := value[key].(map[string]any); ok {
			applyUsageObject(child, usage)
		}
	}
	for _, key := range []string{"response", "result", "data"} {
		if child, ok := value[key].(map[string]any); ok {
			if model := stringValue(child["model"]); model != "" && response {
				usage.Model = model
			}
			for _, usageKey := range []string{"usage", "usageMetadata", "usage_metadata"} {
				if item, ok := child[usageKey].(map[string]any); ok {
					applyUsageObject(item, usage)
				}
			}
		}
	}
}

func applyUsageObject(value map[string]any, usage *Usage) {
	intValue := func(value any) int {
		return int(numericValue(value))
	}
	firstInt := func(keys ...string) int {
		for _, key := range keys {
			if parsed := intValue(value[key]); parsed > 0 {
				return parsed
			}
		}
		return 0
	}
	prompt := firstInt("prompt_tokens", "input_tokens", "promptTokenCount")
	completion := firstInt("completion_tokens", "output_tokens", "candidatesTokenCount")
	total := firstInt("total_tokens", "totalTokenCount")
	cached := firstInt("cached_tokens", "cache_read_input_tokens", "cachedContentTokenCount")
	if details, ok := value["prompt_tokens_details"].(map[string]any); ok {
		cached = max(cached, intValue(details["cached_tokens"]))
	}
	if details, ok := value["input_tokens_details"].(map[string]any); ok {
		cached = max(cached, intValue(details["cached_tokens"]))
	}
	reasoning := firstInt("reasoning_tokens")
	if details, ok := value["completion_tokens_details"].(map[string]any); ok {
		reasoning = max(reasoning, intValue(details["reasoning_tokens"]))
	}
	if estimated, ok := value["estimated"].(bool); ok && estimated {
		usage.Estimated = true
	}
	if prompt == 0 && completion == 0 && total == 0 {
		return
	}
	usage.PromptTokens = max(usage.PromptTokens, prompt)
	usage.CompletionTokens = max(usage.CompletionTokens, completion)
	usage.CachedTokens = max(usage.CachedTokens, cached)
	usage.ReasoningTokens = max(usage.ReasoningTokens, reasoning)
	usage.TotalTokens = max(usage.TotalTokens, total)
	usage.Reported = true
}

func ExtractRequestPrompt(body []byte) string {
	var value any
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err != nil {
		return ""
	}
	return promptFromJSON(value)
}

func promptFromJSON(value any) string {
	typed, ok := value.(map[string]any)
	if !ok {
		return ""
	}
	for _, key := range []string{"messages", "input", "conversation"} {
		if messages, ok := typed[key].([]any); ok {
			if text := promptFromMessageList(messages); text != "" {
				return text
			}
		}
	}
	if choices, ok := typed["choices"].([]any); ok {
		for index := len(choices) - 1; index >= 0; index-- {
			choice, ok := choices[index].(map[string]any)
			if !ok {
				continue
			}
			if message, ok := choice["message"].(map[string]any); ok {
				if text := messageContentText(message["content"]); text != "" {
					return boundedText(text)
				}
			}
		}
	}
	for _, key := range []string{"prompt", "query", "question", "input"} {
		if text, ok := typed[key].(string); ok && strings.TrimSpace(text) != "" {
			return boundedText(text)
		}
	}
	for _, key := range []string{"data", "response", "result", "input"} {
		if child, ok := typed[key].(map[string]any); ok {
			if text := promptFromJSON(child); text != "" {
				return text
			}
		}
	}
	return ""
}

func promptFromMessageList(messages []any) string {
	for index := len(messages) - 1; index >= 0; index-- {
		message, ok := messages[index].(map[string]any)
		if !ok {
			continue
		}
		role := stringValue(message["role"])
		if role != "" && !strings.EqualFold(role, "user") {
			continue
		}
		content := message["content"]
		if content == nil {
			content = message["content_block"]
		}
		if content == nil {
			content = message["text"]
		}
		if text := messageContentText(content); text != "" {
			return boundedText(text)
		}
	}
	return ""
}

func messageContentText(value any) string {
	switch typed := value.(type) {
	case string:
		return strings.TrimSpace(typed)
	case []any:
		for _, item := range typed {
			block, ok := item.(map[string]any)
			if !ok {
				continue
			}
			blockType := strings.ToLower(stringValue(block["type"]))
			if blockType != "" && blockType != "text" && blockType != "input_text" {
				continue
			}
			if text := strings.TrimSpace(stringValue(block["text"])); text != "" {
				return text
			}
			if text := strings.TrimSpace(stringValue(block["content"])); text != "" {
				return text
			}
			content, ok := block["content"].(map[string]any)
			if !ok {
				continue
			}
			if textBlock, ok := content["text_block"].(map[string]any); ok {
				if text := strings.TrimSpace(stringValue(textBlock["text"])); text != "" {
					return text
				}
			}
			if text := strings.TrimSpace(stringValue(content["text"])); text != "" {
				return text
			}
		}
	}
	return ""
}

func analyzeSSE(requestBody, responseBody []byte) Result {
	result := Result{
		StreamType: "SSE",
		Prompt:     ExtractRequestPrompt(requestBody),
		Messages:   conversationFromJSON(requestBody, "request", "sse"),
	}
	if prompt := firstRoleText(result.Messages, "user"); prompt != "" {
		result.Prompt = prompt
	}
	toolUses := make(map[int64]*sseToolUseState)
	openAIToolUses := make(map[int64]*sseToolUseState)
	responsesToolUses := make(map[int64]*sseToolUseState)
	responseBody = normalizeSSEBody(responseBody)
	scanner := bufio.NewScanner(bytes.NewReader(responseBody))
	scanner.Buffer(make([]byte, 64<<10), maxDecodedFrameBytes)
	eventName := "message"
	var dataLines []string
	qianwenResponseIndex := -1
	flush := func() {
		if len(dataLines) == 0 {
			eventName = "message"
			return
		}
		data := strings.Join(dataLines, "\n")
		if completion := sseCompletionEvent(eventName, data); completion != "" {
			result.Complete = true
			result.CompletionEvent = completion
		}
		var event map[string]any
		if json.Unmarshal([]byte(data), &event) == nil &&
			consumeSSEToolUseEvent(event, toolUses, &result) {
			dataLines = nil
			eventName = "message"
			return
		}
		if json.Unmarshal([]byte(data), &event) == nil &&
			consumeOpenAIToolEvent(event, openAIToolUses) {
			dataLines = nil
			eventName = "message"
			return
		}
		if json.Unmarshal([]byte(data), &event) == nil &&
			consumeResponsesToolEvent(event, responsesToolUses) {
			dataLines = nil
			eventName = "message"
			return
		}
		if json.Unmarshal([]byte(data), &event) == nil &&
			qianwenSSEComplete(event) {
			result.Complete = true
			if result.CompletionEvent == "" {
				result.CompletionEvent = "qianwen_complete"
			}
		}
		if strings.EqualFold(eventName, "FULL_MSG_NOTIFY") {
			if text := doubaoFullMessageText(event); text != "" &&
				text != strings.TrimSpace(result.Prompt) {
				// Doubao may send both an incremental reply stream and a final
				// cumulative FULL_MSG_NOTIFY. Prefer the complete snapshot so a
				// capture that begins between stream chunks cannot lose a prefix.
				result.Response = mergeAssistantStreamText(result.Response, text, true)
			}
			dataLines = nil
			eventName = "message"
			return
		}
		if text := qianwenSSEText(event); text != "" {
			if qianwenResponseIndex >= 0 {
				previous := result.Messages[qianwenResponseIndex].Text
				switch {
				case strings.HasPrefix(text, previous):
					result.Messages[qianwenResponseIndex].Text = text
					result.Messages[qianwenResponseIndex].Bytes = len(text)
				case strings.HasPrefix(previous, text):
					// A shorter cumulative snapshot has no new content.
				default:
					result.Messages = append(result.Messages, Message{
						Direction: "response",
						Role:      "assistant",
						Kind:      "sse",
						Event:     eventName,
						Text:      text,
						Bytes:     len(text),
					})
					qianwenResponseIndex = len(result.Messages) - 1
				}
			} else {
				result.Messages = append(result.Messages, Message{
					Direction: "response",
					Role:      "assistant",
					Kind:      "sse",
					Event:     eventName,
					Text:      text,
					Bytes:     len(text),
				})
				qianwenResponseIndex = len(result.Messages) - 1
			}
			dataLines = nil
			eventName = "message"
			return
		}
		messages := sseEventMessages(eventName, data)
		finalResponsesSnapshot := isFinalResponsesSnapshotEvent(eventName, event)
		if finalResponsesSnapshot && len(messages) > 0 {
			// response.completed/done is the authoritative final output for
			// each text family it contains. Replace only the families present
			// in the snapshot so a provider that omits reasoning from its final
			// envelope does not erase the streamed reasoning item.
			replaceReasoning, replaceVisible := false, false
			for _, message := range messages {
				if sseMessageIsReasoning(message) {
					replaceReasoning = true
				} else if strings.EqualFold(message.Role, "assistant") {
					replaceVisible = true
				}
			}
			kept := result.Messages[:0]
			for _, message := range result.Messages {
				if message.Direction == "response" &&
					strings.EqualFold(message.Role, "assistant") &&
					strings.EqualFold(message.Kind, "sse") {
					if (sseMessageIsReasoning(message) && replaceReasoning) ||
						(!sseMessageIsReasoning(message) && replaceVisible) {
						continue
					}
				}
				kept = append(kept, message)
			}
			result.Messages = kept
		}
		for _, message := range messages {
			result.Messages = append(result.Messages, message)
			if !finalResponsesSnapshot &&
				message.Role == "assistant" && !sseMessageIsReasoning(message) {
				result.Response = mergeAssistantStreamText(
					result.Response, message.Text, sseMessageIsSnapshot(message),
				)
			}
		}
		if finalResponsesSnapshot {
			result.Response = joinRoleText(result.Messages, "assistant")
		}
		dataLines = nil
		eventName = "message"
	}
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, "event:") {
			eventName = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			continue
		}
		if strings.HasPrefix(line, "data:") {
			dataLines = append(dataLines, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
		}
	}
	flush()
	indices := make([]int64, 0, len(toolUses))
	for index := range toolUses {
		indices = append(indices, index)
	}
	sort.Slice(indices, func(i, j int) bool { return indices[i] < indices[j] })
	for _, index := range indices {
		appendSSEToolUse(&result, toolUses[index])
	}
	openAIIndices := make([]int64, 0, len(openAIToolUses))
	for index := range openAIToolUses {
		openAIIndices = append(openAIIndices, index)
	}
	sort.Slice(openAIIndices, func(i, j int) bool { return openAIIndices[i] < openAIIndices[j] })
	for _, index := range openAIIndices {
		appendSSEToolUse(&result, openAIToolUses[index])
	}
	responsesIndices := make([]int64, 0, len(responsesToolUses))
	for index := range responsesToolUses {
		responsesIndices = append(responsesIndices, index)
	}
	sort.Slice(responsesIndices, func(i, j int) bool { return responsesIndices[i] < responsesIndices[j] })
	for _, index := range responsesIndices {
		appendSSEToolUse(&result, responsesToolUses[index])
	}
	result.Response = boundedText(result.Response)
	if qianwenResponseIndex >= 0 {
		result.Response = joinRoleText(result.Messages, "assistant")
	}
	return result
}

func normalizeSSEBody(body []byte) []byte {
	body = bytes.TrimPrefix(body, []byte("\xef\xbb\xbf"))
	body = bytes.ReplaceAll(body, []byte("\r\n"), []byte("\n"))
	return bytes.ReplaceAll(body, []byte("\r"), []byte("\n"))
}

func sseCompletionEvent(eventName, data string) string {
	eventName = strings.TrimSpace(eventName)
	data = strings.TrimSpace(data)
	if data == "[DONE]" {
		return "[DONE]"
	}
	var event map[string]any
	if json.Unmarshal([]byte(data), &event) == nil {
		if result, ok := event["result"].(map[string]any); ok {
			final, _ := result["final"].(bool)
			status, _ := result["status"].(map[string]any)
			state := strings.ToLower(strings.TrimSpace(stringValue(status["state"])))
			if final || state == "completed" || state == "failed" || state == "canceled" {
				return "jsonrpc_final"
			}
		}
		eventType := strings.ToLower(strings.TrimSpace(stringValue(event["type"])))
		switch eventType {
		case "response.completed", "response.done", "response.failed",
			"response.incomplete", "message_stop":
			return eventType
		}
		for _, choice := range openAIChoices(event) {
			if finish := strings.ToLower(strings.TrimSpace(stringValue(choice["finish_reason"]))); finish != "" {
				return "finish_reason:" + finish
			}
		}
		if candidates, ok := event["candidates"].([]any); ok {
			for _, rawCandidate := range candidates {
				candidate, ok := rawCandidate.(map[string]any)
				if !ok {
					continue
				}
				finish := strings.ToLower(strings.TrimSpace(firstNonEmptyValue(
					candidate["finishReason"], candidate["finish_reason"],
				)))
				if finish != "" && finish != "finish_reason_unspecified" {
					return "gemini_finish_reason:" + finish
				}
			}
		}
	}
	switch strings.ToLower(eventName) {
	case "response.completed", "response.done", "response.failed",
		"response.incomplete", "message_stop", "full_msg_notify", "sse_reply_end",
		"complete":
		return strings.ToLower(eventName)
	default:
		return ""
	}
}

// consumeResponsesToolEvent preserves function calls emitted by the OpenAI
// Responses API. Responses reports calls as output items plus argument deltas,
// not as chat-completions tool_calls deltas. Without this projection, the call
// is missing from the response and can only be inferred later from replayed
// request history.
func consumeResponsesToolEvent(
	event map[string]any,
	toolUses map[int64]*sseToolUseState,
) bool {
	eventType := strings.ToLower(strings.TrimSpace(stringValue(event["type"])))
	index := numericValue(event["output_index"])
	state := toolUses[index]
	switch eventType {
	case "response.output_item.added", "response.output_item.done":
		item, ok := event["item"].(map[string]any)
		if !ok {
			return false
		}
		kind := strings.ToLower(strings.TrimSpace(stringValue(item["type"])))
		if kind != "function_call" && kind != "custom_tool_call" {
			return false
		}
		if state == nil {
			state = &sseToolUseState{}
			toolUses[index] = state
		}
		if id := firstNonEmptyValue(item["call_id"], item["id"]); id != "" {
			state.id = id
		}
		if name := strings.TrimSpace(stringValue(item["name"])); name != "" {
			state.name = name
		}
		if arguments := firstNonEmptyValue(item["arguments"], item["input"]); arguments != "" {
			state.inputJSON.Reset()
			state.inputJSON.WriteString(arguments)
		}
		return true
	case "response.function_call_arguments.delta", "response.custom_tool_call_input.delta":
		if state == nil {
			state = &sseToolUseState{}
			toolUses[index] = state
		}
		if id := firstNonEmptyValue(event["item_id"], event["call_id"]); id != "" && state.id == "" {
			state.id = id
		}
		state.inputJSON.WriteString(stringValue(event["delta"]))
		return true
	case "response.function_call_arguments.done", "response.custom_tool_call_input.done":
		if state == nil {
			state = &sseToolUseState{}
			toolUses[index] = state
		}
		if id := firstNonEmptyValue(event["item_id"], event["call_id"]); id != "" && state.id == "" {
			state.id = id
		}
		if arguments := firstNonEmptyValue(event["arguments"], event["input"]); arguments != "" {
			state.inputJSON.Reset()
			state.inputJSON.WriteString(arguments)
		}
		return true
	default:
		return false
	}
}

func firstNonEmptyValue(values ...any) string {
	for _, value := range values {
		if text := strings.TrimSpace(stringValue(value)); text != "" {
			return text
		}
	}
	return ""
}

func consumeOpenAIToolEvent(
	event map[string]any,
	toolUses map[int64]*sseToolUseState,
) bool {
	touched := false
	for _, choice := range openAIChoices(event) {
		for _, key := range []string{"message", "delta"} {
			container, ok := choice[key].(map[string]any)
			if !ok {
				continue
			}
			calls, ok := container["tool_calls"].([]any)
			if !ok || len(calls) == 0 {
				continue
			}
			for _, rawCall := range calls {
				call, ok := rawCall.(map[string]any)
				if !ok {
					continue
				}
				index := numericValue(call["index"])
				state := toolUses[index]
				if state == nil {
					state = &sseToolUseState{}
					toolUses[index] = state
				}
				if id := stringValue(call["id"]); id != "" {
					state.id = id
				}
				if function, ok := call["function"].(map[string]any); ok {
					if name := stringValue(function["name"]); name != "" {
						state.name = name
					}
					state.inputJSON.WriteString(stringValue(function["arguments"]))
				}
				touched = true
			}
		}
	}
	return touched
}

type sseToolUseState struct {
	name      string
	id        string
	inputJSON strings.Builder
}

func consumeSSEToolUseEvent(
	event map[string]any,
	toolUses map[int64]*sseToolUseState,
	result *Result,
) bool {
	eventType := strings.ToLower(stringValue(event["type"]))
	index := numericValue(event["index"])
	switch eventType {
	case "content_block_start":
		block, ok := event["content_block"].(map[string]any)
		if !ok || strings.ToLower(stringValue(block["type"])) != "tool_use" {
			return false
		}
		state := &sseToolUseState{
			name: stringValue(block["name"]),
			id:   stringValue(block["id"]),
		}
		if input, ok := block["input"].(map[string]any); ok && len(input) > 0 {
			if encoded, err := json.Marshal(input); err == nil {
				state.inputJSON.Write(encoded)
			}
		}
		toolUses[index] = state
		return true
	case "content_block_delta":
		state := toolUses[index]
		if state == nil {
			return false
		}
		delta, ok := event["delta"].(map[string]any)
		if !ok || strings.ToLower(stringValue(delta["type"])) != "input_json_delta" {
			return false
		}
		state.inputJSON.WriteString(stringValue(delta["partial_json"]))
		return true
	case "content_block_stop":
		state := toolUses[index]
		if state == nil {
			return false
		}
		appendSSEToolUse(result, state)
		delete(toolUses, index)
		return true
	default:
		return false
	}
}

func appendSSEToolUse(result *Result, state *sseToolUseState) {
	if result == nil || state == nil {
		return
	}
	text := prettyToolInput(state.inputJSON.String())
	for _, existing := range result.Messages {
		if existing.Role != "tool" ||
			!strings.EqualFold(existing.Event, "tool_use") {
			continue
		}
		if state.id != "" && existing.ToolUseID == state.id {
			return
		}
		if state.id == "" &&
			existing.ToolName == state.name && existing.Text == text {
			return
		}
	}
	result.Messages = append(result.Messages, Message{
		Direction: "response",
		Role:      "tool",
		Kind:      "sse",
		Event:     "tool_use",
		Text:      text,
		Bytes:     len(text),
		ToolName:  state.name,
		ToolUseID: state.id,
	})
	if result.Response != "" && text != "" {
		result.Response += "\n"
	}
	result.Response += text
}

func sseEventMessages(eventName, data string) []Message {
	trimmed := strings.TrimSpace(data)
	if trimmed == "" || trimmed == "[DONE]" {
		return nil
	}
	message := func(role, event, text string) Message {
		return Message{
			Direction: "response",
			Role:      role,
			Kind:      "sse",
			Event:     event,
			Text:      boundedTextFragment(text),
			Bytes:     len(data),
		}
	}
	reasoning := func(event, text string) Message {
		return message("assistant", event, text)
	}
	visible := func(event, text string) Message {
		return message("assistant", event, text)
	}
	var event map[string]any
	if json.Unmarshal([]byte(data), &event) != nil {
		return []Message{visible(eventName, boundedText(data))}
	}
	eventType := strings.ToLower(strings.TrimSpace(stringValue(event["type"])))
	if eventType == "" && strings.HasPrefix(strings.ToLower(eventName), "response.") {
		eventType = strings.ToLower(strings.TrimSpace(eventName))
	}
	switch eventType {
	case "response.output_text.delta", "response.refusal.delta":
		return nonEmptySSEMessages(visible(eventType, stringValue(event["delta"])))
	case "response.output_text.done", "response.refusal.done":
		return nonEmptySSEMessages(visible(
			eventType, firstNonEmptyValue(event["text"], event["refusal"]),
		))
	case "response.reasoning_summary_text.delta", "response.reasoning_text.delta":
		return nonEmptySSEMessages(reasoning(eventType, stringValue(event["delta"])))
	case "response.reasoning_summary_text.done", "response.reasoning_text.done":
		return nonEmptySSEMessages(reasoning(
			eventType, firstNonEmptyValue(event["text"], event["delta"]),
		))
	case "response.completed", "response.done":
		return responsesResponseSnapshotMessages(event, eventType, visible, reasoning)
	}

	choices := openAIChoices(event)
	if len(choices) > 0 {
		var messages []Message
		for _, choice := range choices {
			for _, key := range []string{"delta", "message"} {
				container, ok := choice[key].(map[string]any)
				if !ok {
					continue
				}
				reasoningText := sseFragmentText(container["reasoning_content"])
				if reasoningText == "" {
					reasoningText = sseFragmentText(container["reasoning"])
				}
				if reasoningText != "" {
					messages = append(messages, reasoning("reasoning", reasoningText))
				}
				if text := sseFragmentText(container["content"]); text != "" {
					messages = append(messages, visible("message", text))
				}
			}
			if text := stringValue(choice["text"]); strings.TrimSpace(text) != "" {
				messages = append(messages, visible("message", text))
			}
		}
		return messages
	}

	if messages, handled := geminiSSEMessages(event); handled {
		return messages
	}

	switch strings.ToUpper(eventName) {
	case "FULL_MSG_NOTIFY", "SSE_ACK", "SSE_HEARTBEAT", "SSE_REPLY_END":
		return nil
	case "STREAM_MSG_NOTIFY", "STREAM_CHUNK", "CHUNK_DELTA":
		return nonEmptySSEMessages(visible(eventName, doubaoSSEText(event)))
	}

	var messages []Message
	if text := deepseekSSEText(event); text != "" {
		messages = append(messages, visible(eventName, text))
	}
	if delta, ok := event["delta"].(map[string]any); ok {
		if text := sseFragmentText(firstNonNilValue(delta["thinking"], delta["reasoning"])); text != "" {
			messages = append(messages, reasoning("reasoning", text))
		}
		if text := sseFragmentText(delta["text"]); text != "" {
			messages = append(messages, visible(eventName, text))
		}
		if text := sseFragmentText(delta["content"]); text != "" {
			messages = append(messages, visible(eventName, text))
		}
	}
	if block, ok := event["content_block"].(map[string]any); ok {
		blockType := strings.ToLower(strings.TrimSpace(stringValue(block["type"])))
		if blockType == "thinking" || blockType == "reasoning" {
			if text := fullContentText(firstNonNilValue(
				block["thinking"], block["reasoning"], block["text"],
			)); text != "" {
				messages = append(messages, reasoning("reasoning", text))
			}
		} else if text := fullContentText(block["text"]); text != "" {
			messages = append(messages, visible(eventName, text))
		}
	}
	if text := nestedString(event, "message", "content"); text != "" {
		messages = append(messages, visible(eventName, text))
	}
	return messages
}

func sseFragmentText(value any) string {
	if text, ok := value.(string); ok {
		return text
	}
	return fullContentText(value)
}

func firstNonNilValue(values ...any) any {
	for _, value := range values {
		if value != nil {
			return value
		}
	}
	return nil
}

func nonEmptySSEMessages(messages ...Message) []Message {
	result := make([]Message, 0, len(messages))
	for _, message := range messages {
		if message.Text != "" {
			result = append(result, message)
		}
	}
	return result
}

func isFinalResponsesSnapshotEvent(
	eventName string,
	event map[string]any,
) bool {
	eventType := ""
	if event != nil {
		eventType = strings.ToLower(strings.TrimSpace(stringValue(event["type"])))
	}
	if eventType == "" {
		eventType = strings.ToLower(strings.TrimSpace(eventName))
	}
	return eventType == "response.completed" || eventType == "response.done"
}

func sseMessageIsReasoning(message Message) bool {
	event := strings.ToLower(strings.TrimSpace(message.Event))
	return event == "reasoning" || event == "thinking" ||
		strings.Contains(event, "reasoning")
}

func sseMessageIsSnapshot(message Message) bool {
	switch strings.ToLower(strings.TrimSpace(message.Event)) {
	case "response.completed", "response.done",
		"response.output_text.done", "response.refusal.done":
		return true
	default:
		return false
	}
}

func responsesResponseSnapshotMessages(
	event map[string]any,
	eventType string,
	visible func(string, string) Message,
	reasoning func(string, string) Message,
) []Message {
	response, ok := event["response"].(map[string]any)
	if !ok {
		return nil
	}
	output, ok := response["output"].([]any)
	if !ok {
		return nil
	}
	result := make([]Message, 0, len(output))
	for _, rawItem := range output {
		item, ok := rawItem.(map[string]any)
		if !ok {
			continue
		}
		switch strings.ToLower(stringValue(item["type"])) {
		case "reasoning":
			var text strings.Builder
			for _, key := range []string{"summary", "content", "reasoning", "text"} {
				if value := fullContentText(item[key]); value != "" {
					appendText(&text, value)
				}
			}
			if snapshot := boundedTextFragment(text.String()); snapshot != "" {
				result = append(result, reasoning(
					"response.reasoning_text.done", snapshot,
				))
			}
		case "message":
			var text strings.Builder
			blocks, _ := item["content"].([]any)
			for _, rawBlock := range blocks {
				block, ok := rawBlock.(map[string]any)
				if !ok {
					continue
				}
				appendText(&text, firstNonEmptyValue(block["text"], block["refusal"]))
			}
			if snapshot := boundedTextFragment(text.String()); snapshot != "" {
				result = append(result, visible(eventType, snapshot))
			}
		case "function_call", "custom_tool_call":
			arguments := firstNonEmptyValue(item["arguments"], item["input"])
			text := prettyToolInput(fullJSONText(arguments))
			result = append(result, Message{
				Direction: "response", Role: "tool", Kind: "sse",
				Event: "tool_use", Text: text, Bytes: len(text),
				ToolName:  firstNonEmptyValue(item["name"]),
				ToolUseID: firstNonEmptyValue(item["call_id"], item["id"]),
			})
		default:
			result = append(
				result,
				responsesServerToolMessages(item, "response", "sse")...,
			)
		}
	}
	return result
}

// responsesServerToolMessages keeps provider-executed tool evidence in the
// normalized timeline. These items do not have an assistant role in the wire
// response, but they are still the exact tool calls (and, when present, their
// output/error) that shaped the model's visible answer.
func responsesServerToolMessages(
	item map[string]any,
	direction string,
	kind string,
) []Message {
	itemType := strings.ToLower(stringValue(item["type"]))
	var name string
	var arguments any
	var output any
	isError := false
	switch itemType {
	case "mcp_call":
		label := stringValue(item["server_label"])
		toolName := stringValue(item["name"])
		switch {
		case label != "" && toolName != "":
			name = "mcp." + label + "." + toolName
		case label != "":
			name = "mcp." + label
		case toolName != "":
			name = toolName
		default:
			name = "mcp_call"
		}
		arguments = firstNonNilValue(item["arguments"], item["input"])
		output = firstNonNilValue(item["output"], item["result"])
		if value, exists := item["error"]; exists && value != nil {
			output = value
			isError = true
		}
	case "web_search_call":
		name = "web_search"
		arguments = firstNonNilValue(item["action"], item["query"], item["queries"])
		output = firstNonNilValue(item["results"], item["output"])
	case "file_search_call":
		name = "file_search"
		arguments = firstNonNilValue(item["queries"], item["query"])
		output = firstNonNilValue(item["results"], item["output"])
	case "computer_call":
		name = "computer"
		arguments = firstNonNilValue(item["action"], item["input"])
		output = firstNonNilValue(item["output"], item["result"])
	case "code_interpreter_call":
		name = "code_interpreter"
		arguments = firstNonNilValue(item["code"], item["action"], item["input"])
		output = firstNonNilValue(item["outputs"], item["output"])
	case "image_generation_call":
		name = "image_generation"
		arguments = firstNonNilValue(
			item["revised_prompt"], item["prompt"], item["size"],
		)
		if status := stringValue(item["status"]); status != "" {
			output = status
		}
	case "local_shell_call":
		name = "local_shell"
		arguments = firstNonNilValue(item["action"], item["input"])
		output = firstNonNilValue(item["output"], item["result"])
	default:
		return nil
	}
	if name == "" {
		name = itemType
	}
	callID := firstNonEmptyValue(item["call_id"], item["id"])
	argumentText := prettyToolInput(fullJSONText(arguments))
	result := []Message{{
		Direction: direction, Role: "tool", Kind: kind,
		Event: "tool_use", Text: argumentText, Bytes: len(argumentText),
		ToolName: name, ToolUseID: callID,
	}}
	if output != nil {
		outputText := fullContentText(output)
		if outputText == "" {
			outputText = fullJSONText(output)
		}
		if outputText != "" || isError {
			result = append(result, Message{
				Direction: direction, Role: "tool", Kind: kind,
				Event: "tool_result", Text: outputText, Bytes: len(outputText),
				ToolName: name, ToolUseID: callID, IsError: isError,
			})
		}
	}
	return result
}

func geminiSSEMessages(event map[string]any) ([]Message, bool) {
	candidates, ok := event["candidates"].([]any)
	if !ok {
		return nil, false
	}
	var messages []Message
	for _, child := range candidates {
		candidate, ok := child.(map[string]any)
		if !ok {
			continue
		}
		content, ok := candidate["content"].(map[string]any)
		if !ok {
			continue
		}
		parts, _ := content["parts"].([]any)
		role := normalizeRole(stringValue(content["role"]))
		if role == "" {
			role = "assistant"
		}
		for _, rawPart := range parts {
			part, ok := rawPart.(map[string]any)
			if !ok {
				continue
			}
			if message, ok := geminiPartMessage(part, "response", "sse", role); ok {
				message.Bytes = len(geminiTraceValue(part))
				messages = append(messages, message)
			}
		}
	}
	return messages, true
}

func geminiTraceValue(value map[string]any) string {
	encoded, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	return string(encoded)
}

func geminiPartMessage(
	part map[string]any,
	direction, kind, defaultRole string,
) (Message, bool) {
	if raw, exists := part["functionCall"]; exists {
		call, _ := raw.(map[string]any)
		text := prettyToolInput(fullJSONText(firstNonNilValue(
			call["args"], call["arguments"], part["args"], part["arguments"],
		)))
		return Message{
			Direction: direction, Role: "tool", Kind: kind,
			Event: "tool_use", Text: text, Bytes: len(text),
			ToolName:  firstNonEmptyValue(call["name"], part["name"]),
			ToolUseID: firstNonEmptyValue(call["id"], part["id"], call["call_id"]),
		}, true
	}
	if raw, exists := part["function_call"]; exists {
		call, _ := raw.(map[string]any)
		text := prettyToolInput(fullJSONText(firstNonNilValue(
			call["args"], call["arguments"], part["args"], part["arguments"],
		)))
		return Message{
			Direction: direction, Role: "tool", Kind: kind,
			Event: "tool_use", Text: text, Bytes: len(text),
			ToolName:  firstNonEmptyValue(call["name"], part["name"]),
			ToolUseID: firstNonEmptyValue(call["id"], part["id"], call["call_id"]),
		}, true
	}
	if raw, exists := part["functionResponse"]; exists {
		response, _ := raw.(map[string]any)
		text := prettyToolInput(fullJSONText(firstNonNilValue(
			response["response"], response["result"], part["response"], part["result"],
		)))
		return Message{
			Direction: direction, Role: "tool", Kind: kind,
			Event: "tool_result", Text: text, Bytes: len(text),
			ToolName:  firstNonEmptyValue(response["name"], part["name"]),
			ToolUseID: firstNonEmptyValue(response["id"], part["id"], response["call_id"]),
			IsError:   boolValue(response["is_error"]),
		}, true
	}
	if raw, exists := part["function_response"]; exists {
		response, _ := raw.(map[string]any)
		text := prettyToolInput(fullJSONText(firstNonNilValue(
			response["response"], response["result"], part["response"], part["result"],
		)))
		return Message{
			Direction: direction, Role: "tool", Kind: kind,
			Event: "tool_result", Text: text, Bytes: len(text),
			ToolName:  firstNonEmptyValue(response["name"], part["name"]),
			ToolUseID: firstNonEmptyValue(response["id"], part["id"], response["call_id"]),
			IsError:   boolValue(response["is_error"]),
		}, true
	}
	partType := strings.ToLower(strings.TrimSpace(stringValue(part["type"])))
	if boolValue(part["thought"]) || partType == "thinking" || partType == "reasoning" {
		text := fullContentText(firstNonNilValue(
			part["thinking"], part["reasoning"], part["text"],
		))
		if text == "" {
			return Message{}, false
		}
		return Message{
			Direction: direction, Role: "assistant", Kind: kind,
			Event: "reasoning", Text: text, Bytes: len(text),
		}, true
	}
	text := sseFragmentText(firstNonNilValue(part["text"], part["content"]))
	if text == "" {
		return Message{}, false
	}
	return Message{
		Direction: direction, Role: defaultRole, Kind: kind,
		Event: "message", Text: text, Bytes: len(text),
	}, true
}

func doubaoFullMessageText(event map[string]any) string {
	if message, ok := event["message"].(map[string]any); ok {
		if text := fullContentText(message["content"]); text != "" {
			return text
		}
	}
	if data, ok := event["data"].(map[string]any); ok {
		if message, ok := data["message"].(map[string]any); ok {
			if text := fullContentText(message["content"]); text != "" {
				return text
			}
		}
	}
	return ""
}

// mergeAssistantStreamText accepts both delta and cumulative provider frames.
// Cumulative frames (or a full snapshot after deltas) replace the previous
// value; duplicate notify frames and shorter snapshots never append twice.
func mergeAssistantStreamText(current, fragment string, cumulative bool) string {
	if fragment == "" {
		return current
	}
	if current == "" {
		return fragment
	}
	if cumulative || strings.HasPrefix(fragment, current) {
		return fragment
	}
	if strings.HasPrefix(current, fragment) || strings.HasSuffix(current, fragment) {
		return current
	}
	if strings.HasSuffix(fragment, current) {
		return fragment
	}
	return current + fragment
}

func openAIChoices(event map[string]any) []map[string]any {
	var raw []any
	if choices, ok := event["choices"].([]any); ok {
		raw = choices
	} else if output, ok := event["output"].(map[string]any); ok {
		raw, _ = output["choices"].([]any)
	}
	result := make([]map[string]any, 0, len(raw))
	for _, item := range raw {
		if choice, ok := item.(map[string]any); ok {
			result = append(result, choice)
		}
	}
	return result
}

// qianwenSSEText extracts the visible answer from Qianwen web's
// text/event-stream envelope. Each event carries a cumulative snapshot rather
// than an incremental delta, so callers must replace the previous snapshot.
func qianwenSSEText(event map[string]any) string {
	data, ok := event["data"].(map[string]any)
	if !ok {
		return ""
	}
	messages, ok := data["messages"].([]any)
	if !ok {
		return ""
	}
	var parts []string
	for _, item := range messages {
		message, ok := item.(map[string]any)
		if !ok {
			continue
		}
		mimeType := strings.ToLower(stringValue(message["mime_type"]))
		if mimeType != "" &&
			!strings.HasPrefix(mimeType, "text/") &&
			mimeType != "multi_load/iframe" {
			continue
		}
		if text := fullContentText(message["content"]); text != "" {
			parts = append(parts, text)
		}
	}
	return strings.Join(parts, "\n")
}

func qianwenSSEComplete(event map[string]any) bool {
	data, ok := event["data"].(map[string]any)
	if !ok {
		return false
	}
	messages, ok := data["messages"].([]any)
	if !ok {
		return false
	}
	for _, item := range messages {
		message, ok := item.(map[string]any)
		if !ok || !strings.EqualFold(stringValue(message["status"]), "complete") {
			continue
		}
		mimeType := strings.ToLower(stringValue(message["mime_type"]))
		if mimeType != "" &&
			!strings.HasPrefix(mimeType, "text/") &&
			mimeType != "multi_load/iframe" {
			continue
		}
		if strings.TrimSpace(fullContentText(message["content"])) != "" {
			return true
		}
	}
	return false
}

func deepseekSSEText(event map[string]any) string {
	path := stringValue(event["p"])
	if path != "" && path != "response/fragments/-1/content" {
		return ""
	}
	switch value := event["v"].(type) {
	case string:
		return boundedTextFragment(value)
	case map[string]any:
		response, ok := value["response"].(map[string]any)
		if !ok {
			return ""
		}
		if role := normalizeRole(stringValue(response["role"])); role != "" && role != "assistant" {
			return ""
		}
		fragments, ok := response["fragments"].([]any)
		if !ok {
			return ""
		}
		var parts []string
		for _, item := range fragments {
			fragment, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if fragmentType := strings.ToUpper(stringValue(fragment["type"])); fragmentType != "" && fragmentType != "RESPONSE" {
				continue
			}
			if text := fullContentText(fragment["content"]); text != "" {
				parts = append(parts, text)
			}
		}
		return boundedTextFragment(strings.Join(parts, ""))
	default:
		return ""
	}
}

func doubaoSSEText(event map[string]any) string {
	if text := strings.TrimSpace(stringValue(event["text"])); text != "" {
		return text
	}
	var parts []string
	content := event["content"]
	collectDoubaoBlockText(content, &parts)
	if patches, ok := event["patch_op"].([]any); ok {
		for _, patch := range patches {
			patchMap, ok := patch.(map[string]any)
			if !ok {
				continue
			}
			collectDoubaoBlockText(patchMap["patch_value"], &parts)
		}
	}
	return strings.Join(parts, "")
}

func collectDoubaoBlockText(value any, parts *[]string) {
	object, ok := value.(map[string]any)
	if !ok {
		return
	}
	blocks, ok := object["content_block"].([]any)
	if !ok {
		return
	}
	for _, block := range blocks {
		blockMap, ok := block.(map[string]any)
		if !ok {
			continue
		}
		content, ok := blockMap["content"].(map[string]any)
		if !ok {
			continue
		}
		textBlock, ok := content["text_block"].(map[string]any)
		if !ok {
			continue
		}
		if text := stringValue(textBlock["text"]); text != "" {
			*parts = append(*parts, text)
		}
	}
}

func nestedString(value map[string]any, keys ...string) string {
	var current any = value
	for _, key := range keys {
		object, ok := current.(map[string]any)
		if !ok {
			return ""
		}
		current = object[key]
	}
	return stringValue(current)
}

func analyzeWebSocket(requestBody, responseBody []byte) Result {
	result := Result{StreamType: "WebSocket"}
	requestMessages := ParseWebSocketFrames(requestBody, "request")
	responseMessages := ParseWebSocketFrames(responseBody, "response")
	for index := range requestMessages {
		requestMessages[index].Role = websocketRole(requestMessages[index], "user")
	}
	for index := range responseMessages {
		responseMessages[index].Role = websocketRole(responseMessages[index], "assistant")
	}
	result.Messages = append(requestMessages, responseMessages...)
	result.Prompt = firstRoleText(requestMessages, "user")
	result.Response = joinRoleText(responseMessages, "assistant")
	return result
}

// webSocketJSONPayloads extracts complete JSON messages from text frames and
// recognizable binary-envelope strings. The protocol analyzer can then apply
// the same schema normalization used for HTTP and SSE without depending on
// the framing implementation.
func webSocketJSONPayloads(body []byte) []byte {
	var payloads bytes.Buffer
	appendPayload := func(payload []byte) {
		trimmed := bytes.TrimSpace(payload)
		if len(trimmed) == 0 || !json.Valid(trimmed) {
			return
		}
		if trimmed[0] != '{' && trimmed[0] != '[' {
			return
		}
		if payloads.Len() > 0 {
			payloads.WriteByte('\n')
		}
		payloads.Write(trimmed)
	}
	for len(body) > 0 {
		frame, consumed, ok := parseFrame(body)
		if !ok {
			break
		}
		body = body[consumed:]
		if frame.opcode == 0x8 {
			continue
		}
		payload := frame.payload
		if frame.compressed {
			decoded, err := inflatePayload(payload)
			if err != nil {
				continue
			}
			payload = decoded
		}
		switch frame.opcode {
		case 0x1:
			appendPayload(payload)
		case 0x2:
			for _, text := range protobufStrings(payload) {
				appendPayload([]byte(text))
			}
		}
	}
	return payloads.Bytes()
}

// jsonRPCConversation turns strong MCP/A2A calls into content-bearing audit
// units. Generic JSON-RPC control messages remain excluded; they are not AI
// content merely because they use the same envelope.
func jsonRPCConversation(requestBody, responseBody []byte) []Message {
	var request map[string]any
	if json.Unmarshal(bytes.TrimSpace(requestBody), &request) != nil {
		return jsonRPCResponseOnlyConversation(responseBody)
	}
	method := strings.ToLower(strings.TrimSpace(stringValue(request["method"])))
	params, _ := request["params"].(map[string]any)
	messages := jsonRPCRequestConversation(method, params)
	var response map[string]any
	if json.Unmarshal(bytes.TrimSpace(responseBody), &response) == nil {
		if result, ok := response["result"].(map[string]any); ok {
			messages = appendJSONRPCResultMessages(messages, method, params, result)
		}
	}
	return messages
}

func jsonRPCRequestConversation(method string, params map[string]any) []Message {
	var messages []Message
	switch {
	case method == "tools/call":
		if arguments, ok := params["arguments"]; ok {
			if encoded, err := json.Marshal(arguments); err == nil {
				messages = append(messages, Message{
					Direction: "request", Role: "tool", Kind: "tool_call",
					Event: "tool_call", Text: string(encoded), Bytes: len(encoded),
					ToolName: stringValue(params["name"]),
				})
			}
		}
	case method == "sampling/createmessage":
		if system := strings.TrimSpace(stringValue(params["systemPrompt"])); system != "" {
			messages = append(messages, Message{
				Direction: "request", Role: "system", Kind: "http",
				Text: system, Bytes: len(system),
			})
		}
		if history, ok := params["messages"].([]any); ok {
			for _, raw := range history {
				entry, _ := raw.(map[string]any)
				role := strings.ToLower(strings.TrimSpace(stringValue(entry["role"])))
				if role == "" {
					role = "user"
				}
				if role == "model" {
					role = "assistant"
				}
				for _, text := range messageContentTexts(entry["content"]) {
					messages = append(messages, Message{
						Direction: "request", Role: role, Kind: "http",
						Text: text, Bytes: len(text),
					})
				}
			}
		}
	case method == "completion/complete":
		if argument, ok := params["argument"].(map[string]any); ok {
			if value := stringValue(argument["value"]); strings.TrimSpace(value) != "" {
				messages = append(messages, Message{
					Direction: "request", Role: "user", Kind: "http",
					Text: value, Bytes: len(value),
				})
			}
		}
	case isA2ACallMethod(method):
		if message, ok := params["message"].(map[string]any); ok {
			for _, text := range a2aPartTexts(message["parts"]) {
				messages = append(messages, Message{
					Direction: "request", Role: "user", Kind: "http",
					Text: text, Bytes: len(text),
				})
			}
		}
	}
	return messages
}

func appendJSONRPCResultMessages(
	messages []Message,
	method string,
	params, result map[string]any,
) []Message {
	switch {
	case isA2ACallMethod(method):
		return appendA2AResponseMessages(messages, result)
	case method == "sampling/createmessage":
		role := strings.ToLower(strings.TrimSpace(stringValue(result["role"])))
		if role == "" || role == "model" {
			role = "assistant"
		}
		for _, text := range messageContentTexts(result["content"]) {
			messages = append(messages, Message{
				Direction: "response", Role: role, Kind: "http",
				Text: text, Bytes: len(text),
			})
		}
	case method == "completion/complete":
		messages = appendMCPCompletionMessages(messages, result)
	case method == "tools/call" || method == "":
		if content, ok := result["content"].([]any); ok {
			for _, item := range content {
				entry, _ := item.(map[string]any)
				if !strings.EqualFold(strings.TrimSpace(stringValue(entry["type"])), "text") {
					continue
				}
				if text := stringValue(entry["text"]); text != "" {
					messages = append(messages, Message{
						Direction: "response", Role: "tool", Kind: "tool_result",
						Event: "tool_result", Text: text, Bytes: len(text),
						ToolName: stringValue(params["name"]),
					})
				}
			}
		} else if method == "" {
			// A response captured without its request can still carry a
			// standard MCP sampling/content object.
			if strings.TrimSpace(stringValue(result["role"])) != "" {
				for _, text := range messageContentTexts(result["content"]) {
					messages = append(messages, Message{
						Direction: "response", Role: "assistant", Kind: "http",
						Text: text, Bytes: len(text),
					})
				}
			}
		}
		if method == "" {
			messages = appendA2AResponseMessages(messages, result)
			messages = appendMCPCompletionMessages(messages, result)
		}
	default:
		// Unknown JSON-RPC methods are control traffic, not AI messages.
	}
	return messages
}

func appendMCPCompletionMessages(messages []Message, result map[string]any) []Message {
	completion, _ := result["completion"].(map[string]any)
	values, _ := completion["values"].([]any)
	for _, raw := range values {
		text, _ := raw.(string)
		if strings.TrimSpace(text) == "" {
			continue
		}
		messages = append(messages, Message{
			Direction: "response", Role: "assistant", Kind: "http",
			Text: text, Bytes: len(text),
		})
	}
	return messages
}

func messageContentTexts(value any) []string {
	switch typed := value.(type) {
	case string:
		if strings.TrimSpace(typed) != "" {
			return []string{typed}
		}
	case []any:
		var texts []string
		for _, item := range typed {
			texts = append(texts, messageContentTexts(item)...)
		}
		return texts
	case map[string]any:
		kind := strings.ToLower(strings.TrimSpace(stringValue(typed["type"])))
		if kind == "" || kind == "text" || kind == "input_text" || kind == "output_text" {
			if text := stringValue(typed["text"]); strings.TrimSpace(text) != "" {
				return []string{text}
			}
		}
	}
	return nil
}

func jsonRPCResponseOnlyConversation(responseBody []byte) []Message {
	var response map[string]any
	if json.Unmarshal(bytes.TrimSpace(responseBody), &response) != nil {
		return nil
	}
	result, _ := response["result"].(map[string]any)
	if result == nil {
		return nil
	}
	messages := appendJSONRPCResultMessages(nil, "", nil, result)
	return messages
}

func jsonRPCSSEConversation(requestBody, responseBody []byte) []Message {
	var request map[string]any
	requestAvailable := json.Unmarshal(bytes.TrimSpace(requestBody), &request) == nil
	method := strings.ToLower(strings.TrimSpace(stringValue(request["method"])))
	recognized := isA2ACallMethod(method) || method == "tools/call" ||
		method == "sampling/createmessage" || method == "completion/complete"
	if requestAvailable && !recognized {
		return nil
	}
	var messages []Message
	params, _ := request["params"].(map[string]any)
	if recognized && isA2ACallMethod(method) {
		if message, ok := params["message"].(map[string]any); ok {
			for _, text := range a2aPartTexts(message["parts"]) {
				messages = append(messages, Message{
					Direction: "request", Role: "user", Kind: "http",
					Text: text, Bytes: len(text),
				})
			}
		}
	} else if recognized {
		messages = append(messages, jsonRPCRequestConversation(method, params)...)
	}
	for _, event := range sessionproto.ParseSSEEvents(responseBody) {
		data := strings.TrimSpace(event.Data)
		if data == "" || data == "[DONE]" {
			continue
		}
		var response map[string]any
		if json.Unmarshal([]byte(data), &response) != nil {
			continue
		}
		result, _ := response["result"].(map[string]any)
		if result == nil {
			continue
		}
		if recognized {
			messages = appendJSONRPCResultMessages(messages, method, params, result)
		} else {
			messages = appendJSONRPCResultMessages(messages, "", nil, result)
		}
	}
	return messages
}

func appendA2AResponseMessages(messages []Message, result map[string]any) []Message {
	texts := a2aPartTexts(result["parts"])
	if artifacts, ok := result["artifacts"].([]any); ok {
		for _, item := range artifacts {
			artifact, _ := item.(map[string]any)
			texts = append(texts, a2aPartTexts(artifact["parts"])...)
		}
	}
	if artifact, ok := result["artifact"].(map[string]any); ok {
		texts = append(texts, a2aPartTexts(artifact["parts"])...)
	}
	for _, text := range texts {
		messages = append(messages, Message{
			Direction: "response", Role: "assistant", Kind: "http",
			Text: text, Bytes: len(text),
		})
	}
	return messages
}

func a2aPartTexts(value any) []string {
	parts, _ := value.([]any)
	texts := make([]string, 0, len(parts))
	for _, value := range parts {
		part, _ := value.(map[string]any)
		kind := a2aPartKind(part)
		if kind != "" && kind != "text" {
			continue
		}
		if text := stringValue(part["text"]); strings.TrimSpace(text) != "" {
			texts = append(texts, text)
		}
	}
	return texts
}

func a2aPartKind(part map[string]any) string {
	kind := strings.ToLower(strings.TrimSpace(stringValue(part["kind"])))
	if kind == "" {
		kind = strings.ToLower(strings.TrimSpace(stringValue(part["type"])))
	}
	if kind != "" {
		return kind
	}
	switch {
	case part["file"] != nil:
		return "file"
	case part["data"] != nil:
		return "data"
	case part["text"] != nil:
		return "text"
	default:
		return ""
	}
}

func isA2ACallMethod(method string) bool {
	return method == "message/send" || method == "message/stream"
}

func conversationFromJSON(body []byte, direction, kind string) []Message {
	var value any
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err != nil {
		return nil
	}
	var result []Message
	collectConversation(value, direction, kind, &result, 0)
	return result
}

func collectConversation(value any, direction, kind string, result *[]Message, depth int) {
	if depth > 12 {
		return
	}
	typed, ok := value.(map[string]any)
	if !ok {
		return
	}
	for _, key := range []string{"system", "developer"} {
		if child, ok := typed[key]; ok {
			if text := fullContentText(child); text != "" {
				*result = append(*result, Message{
					Direction: direction,
					Role:      normalizeRole(key),
					Kind:      kind,
					Event:     key,
					Text:      text,
					Bytes:     len(text),
				})
			}
		}
	}
	for _, key := range []string{"systemInstruction", "system_instruction"} {
		if child, ok := typed[key]; ok {
			if text := fullContentText(child); text != "" {
				*result = append(*result, Message{
					Direction: direction,
					Role:      "system",
					Kind:      kind,
					Event:     key,
					Text:      text,
					Bytes:     len(text),
				})
			}
		}
	}
	if child, ok := typed["instructions"]; ok {
		if text := fullContentText(child); text != "" {
			*result = append(*result, Message{
				Direction: direction,
				Role:      "system",
				Kind:      kind,
				Event:     "instructions",
				Text:      text,
				Bytes:     len(text),
			})
		}
	}
	for _, key := range []string{"messages", "input", "contents"} {
		if messages, ok := typed[key].([]any); ok {
			appendConversationList(messages, direction, kind, result)
			return
		}
		if text, ok := typed[key].(string); ok && strings.TrimSpace(text) != "" {
			*result = append(*result, Message{
				Direction: direction,
				Role:      "user",
				Kind:      kind,
				Event:     key,
				Text:      boundedText(text),
				Bytes:     len(text),
			})
			return
		}
	}
	if choices, ok := typed["choices"].([]any); ok {
		for _, child := range choices {
			choice, ok := child.(map[string]any)
			if !ok {
				continue
			}
			if message, ok := choice["message"].(map[string]any); ok {
				appendConversationMessage(message, direction, kind, result)
				continue
			}
			if text := stringValue(choice["text"]); strings.TrimSpace(text) != "" {
				*result = append(*result, Message{
					Direction: direction, Role: "assistant", Kind: kind,
					Event: "text", Text: boundedText(text), Bytes: len(text),
				})
			}
		}
		return
	}
	if candidates, ok := typed["candidates"].([]any); ok {
		for _, child := range candidates {
			candidate, ok := child.(map[string]any)
			if !ok {
				continue
			}
			content, ok := candidate["content"].(map[string]any)
			if !ok {
				continue
			}
			appendConversationMessage(content, direction, kind, result)
		}
		return
	}
	if content, ok := typed["content"].([]any); ok {
		appendConversationMessage(map[string]any{
			"role": "assistant", "content": content,
		}, direction, kind, result)
		return
	}
	if output, ok := typed["output"].([]any); ok {
		appendConversationList(output, direction, kind, result)
		return
	}
	if output, ok := typed["output"].(map[string]any); ok {
		collectConversation(output, direction, kind, result, depth+1)
		return
	}
	for _, key := range []string{"prompt", "query", "question"} {
		if text, ok := typed[key].(string); ok && strings.TrimSpace(text) != "" {
			*result = append(*result, Message{
				Direction: direction,
				Role:      "user",
				Kind:      kind,
				Event:     key,
				Text:      boundedText(text),
				Bytes:     len(text),
			})
			return
		}
	}
	// Provider envelopes may wrap the canonical request/response object in one
	// known container. Never recurse through arbitrary fields: tool schemas and
	// examples contain keys such as "prompt" and "messages" that are not user
	// conversation and must not enter security-audit model prompts.
	for _, key := range []string{"data", "response", "result", "input"} {
		if child, ok := typed[key].(map[string]any); ok {
			collectConversation(child, direction, kind, result, depth+1)
		}
	}
}

func appendConversationList(messages []any, direction, kind string, result *[]Message) {
	for _, child := range messages {
		message, ok := child.(map[string]any)
		if !ok {
			continue
		}
		switch strings.ToLower(stringValue(message["type"])) {
		case "function_call", "custom_tool_call":
			raw := message["arguments"]
			if raw == nil {
				raw = message["input"]
			}
			text := prettyToolInput(fullJSONText(raw))
			*result = append(*result, Message{
				Direction: direction, Role: "tool", Kind: kind,
				Event: "tool_use", Text: text, Bytes: len(text),
				ToolName:  stringValue(message["name"]),
				ToolUseID: stringValue(message["call_id"]),
			})
		case "function_call_output", "custom_tool_call_output":
			text := fullContentText(message["output"])
			if text == "" {
				continue
			}
			*result = append(*result, Message{
				Direction: direction, Role: "tool", Kind: kind,
				Event: "tool_result", Text: text, Bytes: len(text),
				ToolUseID: stringValue(message["call_id"]),
			})
		case "reasoning":
			text := fullContentText(message["summary"])
			if text == "" {
				text = fullContentText(message["content"])
			}
			if text != "" {
				*result = append(*result, Message{
					Direction: direction, Role: "assistant", Kind: kind,
					Event: "reasoning", Text: text, Bytes: len(text),
				})
			}
		default:
			if serverTools := responsesServerToolMessages(message, direction, kind); len(serverTools) > 0 {
				*result = append(*result, serverTools...)
				continue
			}
			appendConversationMessage(message, direction, kind, result)
		}
	}
}

func appendConversationMessage(message map[string]any, direction, kind string, result *[]Message) {
	role := normalizeRole(stringValue(message["role"]))
	explicitEvent := strings.ToLower(strings.TrimSpace(stringValue(message["event"])))
	truncated := boolValue(message["truncated"])
	reasoningText := fullContentText(message["reasoning_content"])
	if reasoningText == "" {
		reasoningText = fullContentText(message["reasoning"])
	}
	if reasoningText == "" && explicitEvent == "reasoning" {
		reasoningText = fullContentText(message["content"])
	}
	if reasoningText != "" {
		*result = append(*result, Message{
			Direction: direction, Role: "assistant", Kind: kind,
			Event: "reasoning", Text: reasoningText, Bytes: len(reasoningText),
			Truncated: truncated,
		})
	}
	var toolCalls []Message
	if calls, ok := message["tool_calls"].([]any); ok {
		for _, rawCall := range calls {
			call, ok := rawCall.(map[string]any)
			if !ok {
				continue
			}
			function, _ := call["function"].(map[string]any)
			text := prettyToolInput(fullJSONText(function["arguments"]))
			toolCalls = append(toolCalls, Message{
				Direction: direction, Role: "tool", Kind: kind,
				Event: "tool_use", Text: text, Bytes: len(text),
				ToolName:  stringValue(function["name"]),
				ToolUseID: stringValue(call["id"]),
				Truncated: truncated,
			})
		}
	}
	if function, ok := message["function_call"].(map[string]any); ok {
		text := prettyToolInput(fullJSONText(function["arguments"]))
		toolCalls = append(toolCalls, Message{
			Direction: direction, Role: "tool", Kind: kind,
			Event: "tool_use", Text: text, Bytes: len(text),
			ToolName: stringValue(function["name"]), Truncated: truncated,
		})
	}
	content := message["content"]
	if role == "tool" {
		toolCallID := strings.TrimSpace(stringValue(message["tool_call_id"]))
		if toolCallID != "" || explicitEvent == "tool_result" {
			text := fullContentText(content)
			isError := boolValue(message["is_error"])
			if text != "" || isError {
				*result = append(*result, Message{
					Direction: direction,
					Role:      "tool",
					Kind:      kind,
					Event:     "tool_result",
					Text:      text,
					Bytes:     len(text),
					ToolName: firstNonEmptyValue(
						message["tool_name"], message["name"],
					),
					ToolUseID: toolCallID,
					IsError:   isError,
					Truncated: truncated,
				})
			}
			return
		}
	}
	if content == nil {
		content = message["content_block"]
	}
	if content == nil {
		content = message["parts"]
	}
	if role == "" {
		role = "user"
	}
	if explicitEvent == "reasoning" {
		*result = append(*result, toolCalls...)
		return
	}
	blocks, ok := content.([]any)
	if !ok {
		if text := fullContentText(content); text != "" {
			event := "message"
			if explicitEvent != "" {
				event = explicitEvent
			}
			*result = append(*result, Message{
				Direction: direction,
				Role:      role,
				Kind:      kind,
				Event:     event,
				Text:      text,
				Bytes:     len(text),
				Truncated: truncated,
			})
		}
		*result = append(*result, toolCalls...)
		return
	}

	var textParts []string
	flushText := func() {
		if len(textParts) == 0 {
			return
		}
		text := boundedText(strings.Join(textParts, "\n"))
		textParts = nil
		if text == "" {
			return
		}
		*result = append(*result, Message{
			Direction: direction,
			Role:      role,
			Kind:      kind,
			Event:     "message",
			Text:      text,
			Bytes:     len(text),
			Truncated: truncated,
		})
	}
	for _, item := range blocks {
		block, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if functionCall, ok := block["functionCall"].(map[string]any); ok {
			flushText()
			text := prettyToolInput(fullJSONText(firstNonNilValue(
				functionCall["args"], functionCall["arguments"],
			)))
			*result = append(*result, Message{
				Direction: direction, Role: "tool", Kind: kind,
				Event: "tool_use", Text: text, Bytes: len(text),
				ToolName:  firstNonEmptyValue(functionCall["name"], block["name"]),
				ToolUseID: firstNonEmptyValue(functionCall["id"], block["id"]),
				Truncated: truncated,
			})
			continue
		}
		if functionCall, ok := block["function_call"].(map[string]any); ok {
			flushText()
			text := prettyToolInput(fullJSONText(firstNonNilValue(
				functionCall["args"], functionCall["arguments"],
				block["args"], block["arguments"],
			)))
			*result = append(*result, Message{
				Direction: direction, Role: "tool", Kind: kind,
				Event: "tool_use", Text: text, Bytes: len(text),
				ToolName: firstNonEmptyValue(functionCall["name"], block["name"]),
				ToolUseID: firstNonEmptyValue(
					functionCall["id"], block["id"], block["call_id"],
				),
				Truncated: truncated,
			})
			continue
		}
		if functionResponse, ok := block["functionResponse"].(map[string]any); ok {
			flushText()
			text := prettyToolInput(fullJSONText(firstNonNilValue(
				functionResponse["response"], functionResponse["result"],
			)))
			*result = append(*result, Message{
				Direction: direction, Role: "tool", Kind: kind,
				Event: "tool_result", Text: text, Bytes: len(text),
				ToolName:  firstNonEmptyValue(functionResponse["name"], block["name"]),
				ToolUseID: firstNonEmptyValue(functionResponse["id"], block["id"]),
				IsError:   boolValue(functionResponse["is_error"]),
				Truncated: truncated,
			})
			continue
		}
		if functionResponse, ok := block["function_response"].(map[string]any); ok {
			flushText()
			text := prettyToolInput(fullJSONText(firstNonNilValue(
				functionResponse["response"], functionResponse["result"],
			)))
			*result = append(*result, Message{
				Direction: direction, Role: "tool", Kind: kind,
				Event: "tool_result", Text: text, Bytes: len(text),
				ToolName: firstNonEmptyValue(functionResponse["name"], block["name"]),
				ToolUseID: firstNonEmptyValue(
					functionResponse["id"], block["id"], functionResponse["call_id"],
				),
				IsError:   boolValue(functionResponse["is_error"]),
				Truncated: truncated,
			})
			continue
		}
		blockType := strings.ToLower(stringValue(block["type"]))
		if boolValue(block["thought"]) || blockType == "thinking" || blockType == "reasoning" {
			flushText()
			text := fullContentText(firstNonNilValue(
				block["thinking"], block["reasoning"], block["text"], block["content"],
			))
			if text != "" {
				*result = append(*result, Message{
					Direction: direction, Role: "assistant", Kind: kind,
					Event: "reasoning", Text: text, Bytes: len(text),
					Truncated: truncated,
				})
			}
			continue
		}
		switch blockType {
		case "tool_use":
			flushText()
			text := prettyToolInput(fullJSONText(block["input"]))
			*result = append(*result, Message{
				Direction: direction,
				Role:      "tool",
				Kind:      kind,
				Event:     "tool_use",
				Text:      text,
				Bytes:     len(text),
				ToolName:  stringValue(block["name"]),
				ToolUseID: stringValue(block["id"]),
				Truncated: truncated,
			})
		case "tool_result":
			flushText()
			text := fullContentText(block["content"])
			isError := boolValue(block["is_error"])
			if text == "" && !isError {
				continue
			}
			*result = append(*result, Message{
				Direction: direction,
				Role:      "tool",
				Kind:      kind,
				Event:     "tool_result",
				Text:      text,
				Bytes:     len(text),
				ToolUseID: stringValue(block["tool_use_id"]),
				IsError:   isError,
				Truncated: truncated,
			})
		case "function_result":
			flushText()
			if text := fullContentText(block["content"]); text != "" {
				*result = append(*result, Message{
					Direction: direction,
					Role:      "function",
					Kind:      kind,
					Event:     "function_result",
					Text:      text,
					Bytes:     len(text),
					Truncated: truncated,
				})
			}
		case "text", "input_text", "output_text", "":
			if text := fullContentText(block); text != "" {
				textParts = append(textParts, text)
			}
		default:
			if text := fullContentText(firstNonNilValue(
				block["text"], block["content"],
			)); text != "" {
				textParts = append(textParts, text)
			}
		}
	}
	flushText()
	*result = append(*result, toolCalls...)
}

func prettyToolInput(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "{}"
	}
	var value any
	if json.Unmarshal([]byte(raw), &value) != nil {
		return boundedText(raw)
	}
	for depth := 0; depth < 4; depth++ {
		encoded, ok := value.(string)
		if !ok {
			break
		}
		encoded = strings.TrimSpace(encoded)
		if !strings.HasPrefix(encoded, "{") && !strings.HasPrefix(encoded, "[") {
			break
		}
		var decoded any
		if json.Unmarshal([]byte(encoded), &decoded) != nil {
			break
		}
		value = decoded
	}
	var encoded strings.Builder
	encoder := json.NewEncoder(&encoded)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(value); err != nil {
		return boundedText(raw)
	}
	return boundedText(encoded.String())
}

func fullJSONText(value any) string {
	if value == nil {
		return ""
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	return string(encoded)
}

func fullContentText(value any) string {
	switch typed := value.(type) {
	case string:
		return boundedText(typed)
	case []any:
		var parts []string
		for _, item := range typed {
			if text := fullContentText(item); text != "" {
				parts = append(parts, text)
			}
		}
		return boundedText(strings.Join(parts, "\n"))
	case map[string]any:
		for _, key := range []string{"text", "content", "thinking", "parts"} {
			if text := fullContentText(typed[key]); text != "" {
				return text
			}
		}
		if textBlock, ok := typed["text_block"].(map[string]any); ok {
			if text := stringValue(textBlock["text"]); text != "" {
				return boundedText(text)
			}
		}
		if output, ok := typed["output"].(string); ok {
			return boundedText(output)
		}
	}
	return ""
}

func normalizeRole(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "system":
		return "system"
	case "developer":
		return "developer"
	case "user", "human":
		return "user"
	case "assistant", "ai", "model":
		return "assistant"
	case "tool", "tool_result":
		return "tool"
	case "function", "function_result":
		return "function"
	default:
		return ""
	}
}

func firstRoleText(messages []Message, role string) string {
	for _, message := range messages {
		if message.Role == role && message.Text != "" {
			if message.Dialog != "" {
				return message.Dialog
			}
			return message.Text
		}
	}
	return ""
}

func joinRoleText(messages []Message, role string) string {
	var parts []string
	previous := ""
	for _, message := range messages {
		if message.Role != role || sseMessageIsReasoning(message) {
			continue
		}
		text := message.Text
		if message.Dialog != "" {
			text = message.Dialog
		}
		text = strings.TrimSpace(text)
		if text == "" || text == previous {
			continue
		}
		parts = append(parts, text)
		previous = text
	}
	return boundedText(strings.Join(parts, ""))
}

func sseRole(eventName, data string) string {
	var event map[string]any
	if json.Unmarshal([]byte(data), &event) != nil {
		return "assistant"
	}
	if block, ok := event["content_block"].(map[string]any); ok {
		switch strings.ToLower(stringValue(block["type"])) {
		case "tool_use", "tool_result":
			return "tool"
		case "function_result":
			return "function"
		}
	}
	return "assistant"
}

func websocketRole(message Message, fallback string) string {
	if role := normalizeRole(message.Role); role != "" {
		return role
	}
	if message.Dialog == "" {
		if !strings.Contains(message.Text, `"cmd"`) {
			return fallback
		}
		return ""
	}
	text := strings.ToLower(message.Dialog)
	if strings.Contains(text, `"tool_result"`) {
		return "tool"
	}
	if strings.Contains(text, `"function_result"`) {
		return "function"
	}
	return fallback
}

func deduplicateMessages(messages []Message) []Message {
	seen := make(map[string]bool)
	result := messages[:0]
	for _, message := range messages {
		key := message.Direction + "\x00" + message.Role + "\x00" + message.Event + "\x00" +
			message.ToolUseID + "\x00" + message.Text
		if seen[key] {
			continue
		}
		seen[key] = true
		result = append(result, message)
	}
	return result
}

func ParseWebSocketFrames(body []byte, direction string) []Message {
	var messages []Message
	for len(body) > 0 {
		frame, consumed, ok := parseFrame(body)
		if !ok {
			break
		}
		body = body[consumed:]
		if frame.opcode == 0x8 {
			continue
		}
		payload := frame.payload
		if frame.compressed {
			if decoded, err := inflatePayload(payload); err == nil {
				payload = decoded
			} else {
				continue
			}
		}
		messages = append(messages,
			ParseWebSocketPayload(payload, frame.opcode, direction)...)
	}
	return messages
}

// ParseWebSocketPayload extracts model-visible messages from one already
// unframed WebSocket message. Local MITM relays reconstruct complete messages
// before calling this helper, while tests and offline analyzers can pass a
// payload directly.
func ParseWebSocketPayload(
	payload []byte,
	opcode byte,
	direction string,
) []Message {
	if len(payload) == 0 {
		return nil
	}
	var texts []string
	var dialogTexts []string
	switch opcode {
	case 0x1:
		if protocolMessages := conversationFromJSON(
			payload, direction, "websocket",
		); len(protocolMessages) > 0 {
			return protocolMessages
		}
		if text := usefulText(string(payload)); text != "" {
			texts = append(texts, text)
			dialogTexts = append(dialogTexts, text)
		}
	case 0x2:
		texts = protobufStrings(payload)
		for _, text := range texts {
			if dialog := streamDialogText(text); dialog != "" {
				dialogTexts = append(dialogTexts, dialog)
			}
		}
		if len(texts) == 0 {
			if text := usefulText(string(payload)); text != "" {
				texts = append(texts, text)
			}
		}
	}
	if len(texts) == 0 {
		return nil
	}
	return []Message{{
		Direction: direction,
		Kind:      "websocket",
		Event:     websocketOpcode(opcode),
		Text:      boundedText(strings.Join(texts, "\n")),
		Bytes:     len(payload),
		Dialog:    boundedText(strings.Join(dialogTexts, "")),
	}}
}

type webSocketFrame struct {
	opcode     byte
	compressed bool
	payload    []byte
}

func parseFrame(data []byte) (webSocketFrame, int, bool) {
	if len(data) < 2 {
		return webSocketFrame{}, 0, false
	}
	first, second := data[0], data[1]
	opcode := first & 0x0f
	masked := second&0x80 != 0
	length := uint64(second & 0x7f)
	offset := 2
	switch length {
	case 126:
		if len(data) < offset+2 {
			return webSocketFrame{}, 0, false
		}
		length = uint64(binary.BigEndian.Uint16(data[offset : offset+2]))
		offset += 2
	case 127:
		if len(data) < offset+8 {
			return webSocketFrame{}, 0, false
		}
		length = binary.BigEndian.Uint64(data[offset : offset+8])
		offset += 8
	}
	if length > maxDecodedFrameBytes {
		return webSocketFrame{}, 0, false
	}
	var mask []byte
	if masked {
		if len(data) < offset+4 {
			return webSocketFrame{}, 0, false
		}
		mask = data[offset : offset+4]
		offset += 4
	}
	if uint64(len(data)-offset) < length {
		return webSocketFrame{}, 0, false
	}
	payload := append([]byte(nil), data[offset:offset+int(length)]...)
	if masked {
		for index := range payload {
			payload[index] ^= mask[index%4]
		}
	}
	return webSocketFrame{
		opcode:     opcode,
		compressed: first&0x40 != 0,
		payload:    payload,
	}, offset + int(length), true
}

func inflatePayload(payload []byte) ([]byte, error) {
	compressed := make([]byte, 0, len(payload)+4)
	compressed = append(compressed, payload...)
	compressed = append(compressed, 0x00, 0x00, 0xff, 0xff)
	reader := flate.NewReader(bytes.NewReader(compressed))
	defer reader.Close()
	decoded, err := io.ReadAll(io.LimitReader(reader, maxDecodedFrameBytes+1))
	if err != nil {
		return nil, err
	}
	if len(decoded) > maxDecodedFrameBytes {
		return nil, errors.New("WebSocket frame exceeds decoded size limit")
	}
	return decoded, nil
}

func protobufStrings(data []byte) []string {
	var result []string
	if !consumeProtobuf(data, &result, 0) {
		return nil
	}
	return deduplicate(result)
}

func consumeProtobuf(data []byte, result *[]string, depth int) bool {
	if depth > 12 || len(data) == 0 {
		return false
	}
	offset := 0
	fields := 0
	for offset < len(data) {
		key, consumed := readVarint(data[offset:])
		if consumed == 0 {
			return false
		}
		offset += consumed
		wire := key & 0x7
		switch wire {
		case 0:
			_, consumed = readVarint(data[offset:])
			if consumed == 0 {
				return false
			}
			offset += consumed
		case 1:
			if len(data)-offset < 8 {
				return false
			}
			offset += 8
		case 2:
			size, consumed := readVarint(data[offset:])
			if consumed == 0 || size > uint64(len(data)-offset-consumed) {
				return false
			}
			offset += consumed
			value := data[offset : offset+int(size)]
			offset += int(size)
			if text := usefulText(string(value)); text != "" {
				*result = append(*result, text)
			} else {
				_ = consumeProtobuf(value, result, depth+1)
			}
		case 5:
			if len(data)-offset < 4 {
				return false
			}
			offset += 4
		default:
			return false
		}
		fields++
	}
	return fields > 0
}

func readVarint(data []byte) (uint64, int) {
	var value uint64
	for index, current := range data {
		if index >= 10 {
			return 0, 0
		}
		value |= uint64(current&0x7f) << (7 * index)
		if current&0x80 == 0 {
			return value, index + 1
		}
	}
	return 0, 0
}

func usefulText(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || strings.HasPrefix(value, "x_") {
		return ""
	}
	printable := 0
	cjk := 0
	total := 0
	for _, current := range value {
		total++
		if unicode.IsPrint(current) && !unicode.IsControl(current) {
			printable++
		}
		if unicode.In(current, unicode.Han, unicode.Hiragana, unicode.Katakana, unicode.Hangul) {
			cjk++
		}
	}
	if total == 0 || printable*10 < total*9 {
		return ""
	}
	if cjk >= 2 {
		return boundedText(value)
	}
	if utf8.ValidString(value) && len(value) >= 8 &&
		(strings.Contains(value, " ") || strings.ContainsAny(value, "{}[]:")) {
		return boundedText(value)
	}
	return ""
}

func firstUsefulText(messages []Message) string {
	for _, message := range messages {
		if message.Dialog != "" {
			return message.Dialog
		}
		if message.Kind == "websocket" && !strings.Contains(message.Text, "\"cmd\"") && message.Text != "" {
			return message.Text
		}
	}
	return ""
}

func joinStreamText(messages []Message) string {
	var parts []string
	previous := ""
	for _, message := range messages {
		text := strings.TrimSpace(message.Dialog)
		if text == "" && !strings.Contains(message.Text, "\"cmd\"") {
			text = strings.TrimSpace(message.Text)
		}
		if text == "" || text == previous {
			continue
		}
		parts = append(parts, text)
		previous = text
	}
	return boundedText(strings.Join(parts, ""))
}

func streamDialogText(text string) string {
	var value map[string]any
	if json.Unmarshal([]byte(strings.TrimSpace(text)), &value) != nil {
		return ""
	}
	command := numericValue(value["cmd"])
	switch command {
	case 100011, 100012, 100013, 100018, 100019:
	default:
		return ""
	}
	var parts []string
	collectDialogStrings(value, &parts, 0)
	return boundedText(strings.Join(parts, ""))
}

func collectDialogStrings(value any, parts *[]string, depth int) {
	if depth > 8 {
		return
	}
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			switch strings.ToLower(key) {
			case "content", "text", "answer", "reply", "query", "prompt":
				if text, ok := child.(string); ok && strings.TrimSpace(text) != "" {
					*parts = append(*parts, text)
					continue
				}
			}
			collectDialogStrings(child, parts, depth+1)
		}
	case []any:
		for _, child := range typed {
			collectDialogStrings(child, parts, depth+1)
		}
	}
}

func numericValue(value any) int64 {
	switch typed := value.(type) {
	case float64:
		return int64(typed)
	case json.Number:
		parsed, _ := typed.Int64()
		return parsed
	case int:
		return int64(typed)
	case int64:
		return typed
	}
	return 0
}

func boolValue(value any) bool {
	result, _ := value.(bool)
	return result
}

func websocketOpcode(opcode byte) string {
	switch opcode {
	case 0x1:
		return "text"
	case 0x2:
		return "binary/pbbp2"
	case 0x9:
		return "ping"
	case 0xa:
		return "pong"
	default:
		return "frame"
	}
}

func deduplicate(values []string) []string {
	seen := make(map[string]bool)
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		result = append(result, value)
	}
	return result
}

func headerValue(headers map[string][]string, name string) string {
	for key, values := range headers {
		if strings.EqualFold(key, name) && len(values) > 0 {
			return values[0]
		}
	}
	return ""
}

func stringValue(value any) string {
	text, _ := value.(string)
	return text
}

func boundedText(value string) string {
	// Complete AI captures may be larger than the former inspection bound.
	// The capture store has already enforced whole-body identity and capacity;
	// truncating here would turn a complete response into a partial audit.
	return strings.TrimSpace(value)
}

func boundedTextFragment(value string) string {
	return value
}

func appendText(builder *strings.Builder, value string) {
	if value != "" {
		builder.WriteString(value)
	}
}
