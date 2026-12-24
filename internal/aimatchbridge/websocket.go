package aimatchbridge

import (
	"encoding/json"
	"strconv"
	"strings"
)

// CanonicalWebSocketResponse is a complete logical model response rebuilt
// from protocol events. Body uses the ordinary messages envelope so terminal
// and platform match the exact same content after transport restoration.
type CanonicalWebSocketResponse struct {
	ResponseID string
	Body       []byte
}

type webSocketResponseState struct {
	id        string
	texts     map[string]string
	textOrder []string
	tools     map[string]*webSocketToolState
	toolOrder []string
}

type webSocketToolState struct {
	id        string
	name      string
	arguments strings.Builder
}

// WebSocketResponseAggregator groups only events that carry the same explicit
// protocol response identity. It never pairs an upstream message with the
// latest client request and never completes a response without a protocol
// completion event.
type WebSocketResponseAggregator struct {
	responses map[string]*webSocketResponseState
}

func NewWebSocketResponseAggregator() *WebSocketResponseAggregator {
	return &WebSocketResponseAggregator{responses: make(map[string]*webSocketResponseState)}
}

func (aggregator *WebSocketResponseAggregator) Observe(payload []byte) []CanonicalWebSocketResponse {
	if aggregator == nil || len(payload) == 0 {
		return nil
	}
	var event map[string]any
	if json.Unmarshal(payload, &event) != nil {
		return nil
	}
	eventType := lowerString(event["type"])
	responseID := webSocketResponseID(event)
	if responseID == "" && strings.HasPrefix(eventType, "response.") &&
		len(aggregator.responses) == 1 {
		for id := range aggregator.responses {
			responseID = id
		}
	}
	if eventType == "" && responseID == "" {
		if body, ok := canonicalStandaloneAssistantMessage(event); ok {
			return []CanonicalWebSocketResponse{{ResponseID: "standalone:" + shortHash(body), Body: body}}
		}
		return nil
	}
	if responseID == "" {
		return nil
	}
	state := aggregator.responses[responseID]
	if state == nil {
		state = &webSocketResponseState{
			id: responseID, texts: make(map[string]string),
			tools: make(map[string]*webSocketToolState),
		}
		aggregator.responses[responseID] = state
	}
	aggregator.consumeEvent(state, eventType, event)
	if !webSocketCompletionEvent(eventType, event) {
		return nil
	}
	delete(aggregator.responses, responseID)
	body, ok := state.canonicalBody()
	if !ok {
		return nil
	}
	return []CanonicalWebSocketResponse{{ResponseID: responseID, Body: body}}
}

func (aggregator *WebSocketResponseAggregator) consumeEvent(
	state *webSocketResponseState,
	eventType string,
	event map[string]any,
) {
	switch eventType {
	case "response.output_text.delta", "response.refusal.delta":
		state.addText(webSocketTextKey(event), stringValueLocal(event["delta"]))
	case "response.output_text.done", "response.refusal.done":
		state.setText(webSocketTextKey(event), stringValueLocal(event["text"]))
	case "response.function_call_arguments.delta", "response.custom_tool_call_input.delta":
		tool := state.ensureTool(webSocketToolKey(event))
		if id := firstText(event["call_id"], event["item_id"]); id != "" && tool.id == "" {
			tool.id = id
		}
		tool.arguments.WriteString(stringValueLocal(event["delta"]))
	case "response.function_call_arguments.done", "response.custom_tool_call_input.done":
		tool := state.ensureTool(webSocketToolKey(event))
		if id := firstText(event["call_id"], event["item_id"]); id != "" && tool.id == "" {
			tool.id = id
		}
		if arguments := firstText(event["arguments"], event["input"]); arguments != "" {
			tool.arguments.Reset()
			tool.arguments.WriteString(arguments)
		}
	case "response.output_item.added", "response.output_item.done", "response.output_item.completed":
		if item, ok := event["item"].(map[string]any); ok {
			state.mergeOutputItem(item, eventType == "response.output_item.added")
		}
	case "content_block_delta":
		delta, _ := event["delta"].(map[string]any)
		key := "content:" + numericKey(event["index"])
		if delta != nil {
			if text := stringValueLocal(delta["text"]); text != "" {
				state.addText(key, text)
			}
			if partial := stringValueLocal(delta["partial_json"]); partial != "" {
				tool := state.ensureTool("tool:" + numericKey(event["index"]))
				tool.arguments.WriteString(partial)
			}
		}
	case "content_block_start":
		if block, ok := event["content_block"].(map[string]any); ok && lowerString(block["type"]) == "tool_use" {
			tool := state.ensureTool("tool:" + numericKey(event["index"]))
			tool.id = firstText(block["id"], tool.id)
			tool.name = firstText(block["name"], tool.name)
		}
	case "response.completed", "response.done":
		if response, ok := event["response"].(map[string]any); ok {
			state.mergeCompletedResponse(response)
		}
	}
}

func (state *webSocketResponseState) mergeCompletedResponse(response map[string]any) {
	if output, ok := response["output"].([]any); ok {
		for _, raw := range output {
			if item, ok := raw.(map[string]any); ok {
				state.mergeOutputItem(item, false)
			}
		}
	}
	if choices, ok := response["choices"].([]any); ok {
		for index, raw := range choices {
			choice, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			message, _ := choice["message"].(map[string]any)
			if message != nil {
				state.mergeOutputItem(message, false)
			} else {
				text := stringValueLocal(choice["text"])
				if text != "" {
					state.setText("choice:"+strconv.Itoa(index), text)
				}
			}
		}
	}
}

func (state *webSocketResponseState) mergeOutputItem(item map[string]any, provisional bool) {
	kind := lowerString(item["type"])
	id := firstText(item["id"], item["call_id"], item["item_id"])
	switch kind {
	case "function_call", "custom_tool_call":
		toolKeyID := firstText(item["call_id"], item["id"])
		tool := state.ensureTool("tool:" + toolKeyID)
		tool.id = firstText(item["call_id"], item["id"], tool.id)
		tool.name = firstText(item["name"], tool.name)
		arguments := firstText(item["arguments"], item["input"])
		if arguments != "" && !provisional {
			tool.arguments.Reset()
			tool.arguments.WriteString(arguments)
		}
	case "message", "output_text":
		text := contentTextLocal(item["content"])
		if text == "" {
			text = stringValueLocal(item["text"])
		}
		if text != "" && !provisional {
			state.setText("text:"+id, text)
		}
	default:
		if message := stringValueLocal(item["role"]); message == "assistant" {
			text := contentTextLocal(item["content"])
			if text != "" && !provisional {
				state.setText("text:"+id, text)
			}
		}
	}
	if calls, ok := item["tool_calls"].([]any); ok {
		for index, raw := range calls {
			call, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			function, _ := call["function"].(map[string]any)
			tool := state.ensureTool("tool:" + firstText(call["id"], strconv.Itoa(index)))
			tool.id = firstText(call["id"], tool.id)
			tool.name = firstText(function["name"], tool.name)
			if arguments := stringValueLocal(function["arguments"]); arguments != "" {
				tool.arguments.Reset()
				tool.arguments.WriteString(arguments)
			}
		}
	}
}

func (state *webSocketResponseState) addText(key, text string) {
	if text == "" {
		return
	}
	if _, exists := state.texts[key]; !exists {
		state.textOrder = append(state.textOrder, key)
	}
	state.texts[key] += text
}

func (state *webSocketResponseState) setText(key, text string) {
	if text == "" {
		return
	}
	if _, exists := state.texts[key]; !exists {
		state.textOrder = append(state.textOrder, key)
	}
	state.texts[key] = text
}

func (state *webSocketResponseState) ensureTool(key string) *webSocketToolState {
	tool := state.tools[key]
	if tool == nil {
		tool = &webSocketToolState{}
		state.tools[key] = tool
		state.toolOrder = append(state.toolOrder, key)
	}
	return tool
}

func (state *webSocketResponseState) canonicalBody() ([]byte, bool) {
	messages := make([]map[string]any, 0, len(state.textOrder)+len(state.toolOrder))
	for _, key := range state.textOrder {
		text := state.texts[key]
		if text != "" {
			messages = append(messages, map[string]any{"role": "assistant", "content": text})
		}
	}
	calls := make([]map[string]any, 0, len(state.toolOrder))
	for _, key := range state.toolOrder {
		tool := state.tools[key]
		if tool.arguments.Len() == 0 && tool.name == "" {
			continue
		}
		calls = append(calls, map[string]any{
			"id": tool.id, "type": "function",
			"function": map[string]any{"name": tool.name, "arguments": tool.arguments.String()},
		})
	}
	if len(calls) > 0 {
		messages = append(messages, map[string]any{"role": "assistant", "tool_calls": calls})
	}
	if len(messages) == 0 {
		return nil, false
	}
	body, err := json.Marshal(map[string]any{"messages": messages})
	return body, err == nil
}

func webSocketResponseID(event map[string]any) string {
	if id := firstText(event["response_id"], event["responseId"]); id != "" {
		return id
	}
	if response, ok := event["response"].(map[string]any); ok {
		if id := firstText(response["id"]); id != "" {
			return id
		}
	}
	if message, ok := event["message"].(map[string]any); ok {
		if id := firstText(message["id"]); id != "" {
			return id
		}
	}
	eventType := lowerString(event["type"])
	if strings.HasPrefix(eventType, "response.") || strings.HasPrefix(eventType, "message.") ||
		strings.HasPrefix(eventType, "content_block.") {
		return firstText(event["id"], event["message_id"])
	}
	return ""
}

func webSocketCompletionEvent(eventType string, event map[string]any) bool {
	switch eventType {
	case "response.completed", "response.done", "response.incomplete",
		"response.failed", "message_stop":
		return true
	}
	for _, raw := range []any{event, event["response"]} {
		container, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if lowerString(container["status"]) == "completed" || lowerString(container["status"]) == "incomplete" {
			return true
		}
	}
	return false
}

func webSocketTextKey(event map[string]any) string {
	if id := firstText(event["item_id"], event["id"]); id != "" {
		return "text:" + id
	}
	return "text:index:" + firstText(event["content_index"], event["output_index"], "0")
}

func webSocketToolKey(event map[string]any) string {
	if id := firstText(event["call_id"], event["item_id"], event["id"]); id != "" {
		return "tool:" + id
	}
	return "tool:index:" + firstText(event["output_index"], event["index"], "0")
}

func canonicalStandaloneAssistantMessage(event map[string]any) ([]byte, bool) {
	role := lowerString(event["role"])
	if role != "assistant" && role != "model" {
		return nil, false
	}
	text := contentTextLocal(event["content"])
	if text == "" {
		text = stringValueLocal(event["text"])
	}
	if text == "" && event["tool_calls"] == nil {
		return nil, false
	}
	messages := []map[string]any{{"role": "assistant", "content": text}}
	if event["tool_calls"] != nil {
		messages[0]["tool_calls"] = event["tool_calls"]
	}
	body, err := json.Marshal(map[string]any{"messages": messages})
	return body, err == nil
}

func contentTextLocal(value any) string {
	switch typed := value.(type) {
	case string:
		return typed
	case []any:
		parts := make([]string, 0, len(typed))
		for _, raw := range typed {
			part, _ := raw.(map[string]any)
			if part != nil {
				if text := firstText(part["text"], part["content"]); text != "" {
					parts = append(parts, text)
				}
			}
		}
		return strings.Join(parts, "")
	case map[string]any:
		return firstText(typed["text"], typed["content"])
	default:
		return ""
	}
}

func lowerString(value any) string {
	text, _ := value.(string)
	return strings.ToLower(strings.TrimSpace(text))
}

func stringValueLocal(value any) string {
	text, _ := value.(string)
	return text
}

func firstText(values ...any) string {
	for _, value := range values {
		switch typed := value.(type) {
		case string:
			if strings.TrimSpace(typed) != "" {
				return typed
			}
		case nil:
		default:
			return stringifyLocal(typed)
		}
	}
	return ""
}

func numericKey(value any) string {
	switch typed := value.(type) {
	case float64:
		return strconv.Itoa(int(typed))
	case json.Number:
		return typed.String()
	default:
		return firstText(value)
	}
}

func stringifyLocal(value any) string {
	encoded, _ := json.Marshal(value)
	return string(encoded)
}

func shortHash(value []byte) string {
	if len(value) > 16 {
		value = value[:16]
	}
	return strconv.QuoteToASCII(string(value))
}
