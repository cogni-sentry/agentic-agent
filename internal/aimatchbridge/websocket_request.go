package aimatchbridge

import (
	"encoding/json"
	"strconv"
	"strings"
)

// CanonicalWebSocketRequest is one complete, application-level request sent
// over a reconstructed WebSocket message. Fragmented transport frames have
// already been joined by the caller.
type CanonicalWebSocketRequest struct {
	RequestID string
	Body      []byte
}

type webSocketRequestState struct {
	id         string
	texts      map[string]string
	textOrder  []string
	textRoles  map[string]string
	tools      map[string]*webSocketToolState
	toolOrder  []string
	order      []string
	incomplete bool
	overflowed bool
}

// WebSocketRequestAggregator accepts complete logical requests and rebuilds
// protocol fragments before returning them. Streaming deltas are never
// forwarded as standalone reports.
type WebSocketRequestAggregator struct {
	requests   map[string]*webSocketRequestState
	order      []string
	incomplete bool
	sticky     bool
	overflowed bool
	bytes      int
}

func NewWebSocketRequestAggregator() *WebSocketRequestAggregator {
	return &WebSocketRequestAggregator{
		requests: make(map[string]*webSocketRequestState),
	}
}

func (aggregator *WebSocketRequestAggregator) Observe(
	payload []byte,
) []CanonicalWebSocketRequest {
	if aggregator == nil || len(payload) == 0 {
		return nil
	}
	if !aggregator.acceptPayload(payload) {
		aggregator.incomplete = true
		return nil
	}
	if aggregator.requests == nil {
		aggregator.requests = make(map[string]*webSocketRequestState)
	}
	var event map[string]any
	if json.Unmarshal(payload, &event) != nil {
		aggregator.MarkIncomplete()
		return nil
	}
	eventType := lowerString(event["type"])
	fragment := webSocketRequestFragmentEvent(eventType, event)
	if !fragment && completeWebSocketRequest(eventType, event) {
		explicitID := webSocketRequestEventID(event)
		if explicitID != "" {
			aggregator.removeRequest(explicitID)
		} else if pending := aggregator.singlePendingRequest(); pending != "" {
			aggregator.removeRequest(pending)
		}
		requestID := explicitID
		if requestID == "" {
			requestID = "standalone:" + shortHash(payload)
		}
		aggregator.updatePending()
		return []CanonicalWebSocketRequest{{
			RequestID: requestID,
			Body:      append([]byte(nil), payload...),
		}}
	}

	stateKey := webSocketRequestEventID(event)
	if stateKey == "" {
		stateKey = "stream:default"
	}
	state := aggregator.requests[stateKey]
	if state == nil && !fragment &&
		!webSocketRequestCompletionEvent(eventType, event) {
		aggregator.MarkIncomplete()
		return nil
	}
	if state == nil {
		if len(aggregator.requests) >= maxWebSocketPendingAggregates {
			aggregator.overflow()
			return nil
		}
		state = &webSocketRequestState{
			id:        stateKey,
			texts:     make(map[string]string),
			textRoles: make(map[string]string),
			tools:     make(map[string]*webSocketToolState),
		}
		aggregator.requests[stateKey] = state
		aggregator.order = append(aggregator.order, stateKey)
	}
	if state.overflowed {
		aggregator.incomplete = true
		return nil
	}
	state.incomplete = true
	aggregator.incomplete = true

	text := webSocketRequestFragmentText(eventType, event)
	completed := webSocketRequestCompletionEvent(eventType, event)
	if text != "" {
		key, role := state.textTarget(
			webSocketRequestTextKey(event), webSocketRequestRole(event),
		)
		if completed {
			state.setText(key, role, text)
		} else if webSocketRequestDelta(eventType, event) {
			state.addText(key, role, text)
		} else {
			state.setText(key, role, text)
		}
	}
	state.consumeToolFragment(eventType, event)
	state.enforceAggregateLimit()
	if state.overflowed {
		aggregator.MarkIncomplete()
		return nil
	}
	if !completed {
		return nil
	}
	if state.overflowed {
		aggregator.MarkIncomplete()
		return nil
	}

	body, ok := state.canonicalBody()
	requestID := state.id
	aggregator.removeRequest(stateKey)
	aggregator.updatePending()
	if !ok {
		return nil
	}
	if strings.HasPrefix(requestID, "stream:") {
		requestID = "reconstructed:" + shortHash(body)
	}
	return []CanonicalWebSocketRequest{{
		RequestID: requestID,
		Body:      body,
	}}
}

func (aggregator *WebSocketRequestAggregator) Pending() bool {
	return aggregator != nil &&
		(aggregator.overflowed || aggregator.incomplete ||
			aggregator.sticky || len(aggregator.requests) > 0)
}

func (aggregator *WebSocketRequestAggregator) MarkIncomplete() {
	if aggregator != nil {
		aggregator.sticky = true
		aggregator.incomplete = true
		for _, state := range aggregator.requests {
			state.discard()
		}
	}
}

func (aggregator *WebSocketRequestAggregator) acceptPayload(
	payload []byte,
) bool {
	if aggregator == nil || aggregator.overflowed {
		return false
	}
	aggregator.bytes += len(payload)
	if aggregator.bytes > maxWebSocketAggregateBytes {
		aggregator.overflow()
		return false
	}
	return true
}

func (aggregator *WebSocketRequestAggregator) overflow() {
	if aggregator == nil {
		return
	}
	aggregator.requests = make(map[string]*webSocketRequestState)
	aggregator.order = nil
	aggregator.overflowed = true
	aggregator.sticky = true
	aggregator.incomplete = true
}

func (aggregator *WebSocketRequestAggregator) singlePendingRequest() string {
	if len(aggregator.order) != 1 {
		return ""
	}
	return aggregator.order[0]
}

func (aggregator *WebSocketRequestAggregator) removeRequest(key string) {
	delete(aggregator.requests, key)
	for index, candidate := range aggregator.order {
		if candidate == key {
			aggregator.order = append(
				aggregator.order[:index], aggregator.order[index+1:]...,
			)
			break
		}
	}
}

func (aggregator *WebSocketRequestAggregator) updatePending() {
	for _, state := range aggregator.requests {
		if state.incomplete {
			aggregator.incomplete = true
			return
		}
	}
	if aggregator.sticky || aggregator.overflowed {
		aggregator.incomplete = true
		return
	}
	aggregator.incomplete = false
}

func (state *webSocketRequestState) textTarget(
	key, role string,
) (string, string) {
	base := strings.TrimSpace(key)
	if base == "" {
		base = "text"
	}
	role = strings.TrimSpace(role)
	for _, candidate := range state.textOrder {
		if !strings.HasSuffix(candidate, ":"+base) {
			continue
		}
		if role != "" && state.textRoles[candidate] != role {
			continue
		}
		if role == "" {
			role = state.textRoles[candidate]
		}
		return candidate, role
	}
	if role == "" {
		role = "user"
	}
	return role + ":" + base, role
}

func (state *webSocketRequestState) addText(key, role, text string) {
	if text == "" {
		return
	}
	if state.textRoles == nil {
		state.textRoles = make(map[string]string)
	}
	if _, exists := state.texts[key]; !exists {
		state.textOrder = append(state.textOrder, key)
	}
	state.noteOrder("text:" + key)
	if role == "" {
		role = "user"
	}
	state.textRoles[key] = role
	state.texts[key] += text
}

func (state *webSocketRequestState) setText(key, role, text string) {
	if text == "" {
		return
	}
	if state.textRoles == nil {
		state.textRoles = make(map[string]string)
	}
	if _, exists := state.texts[key]; !exists {
		state.textOrder = append(state.textOrder, key)
	}
	state.noteOrder("text:" + key)
	if role == "" {
		role = "user"
	}
	state.textRoles[key] = role
	state.texts[key] = text
}

func (state *webSocketRequestState) consumeToolFragment(
	eventType string,
	event map[string]any,
) {
	if !strings.Contains(eventType, "function_call") &&
		!strings.Contains(eventType, "tool_call") &&
		!strings.Contains(eventType, "tool_use") {
		return
	}
	delta := event["delta"]
	if nested, ok := delta.(map[string]any); ok {
		for _, key := range []string{"partial_json", "arguments"} {
			if text := stringValueLocal(nested[key]); text != "" {
				delta = text
				break
			}
		}
	}
	fragment := firstText(delta, event["partial_json"], event["arguments"])
	if fragment == "" {
		return
	}
	key := webSocketToolKey(event)
	tool := state.tools[key]
	if tool == nil {
		tool = &webSocketToolState{}
		state.tools[key] = tool
		state.toolOrder = append(state.toolOrder, key)
	}
	if id := firstText(event["call_id"], event["item_id"]); id != "" {
		if tool.id == "" {
			tool.id = id
		}
	}
	if name := firstText(event["name"]); name != "" && tool.name == "" {
		tool.name = name
	}
	state.noteOrder("tool:" + key)
	if webSocketRequestDelta(eventType, event) {
		if tool.arguments.Len()+len(fragment) > maxWebSocketAggregateBytes {
			state.overflowed = true
			return
		}
		tool.arguments.WriteString(fragment)
	} else {
		if len(fragment) > maxWebSocketAggregateBytes {
			state.overflowed = true
			return
		}
		tool.arguments.Reset()
		tool.arguments.WriteString(fragment)
	}
}

func (state *webSocketRequestState) noteOrder(key string) {
	if state == nil || key == "" {
		return
	}
	for _, existing := range state.order {
		if existing == key {
			return
		}
	}
	state.order = append(state.order, key)
}

func (state *webSocketRequestState) enforceAggregateLimit() {
	if state == nil || len(state.texts)+len(state.tools) <=
		maxWebSocketAggregateItems {
		return
	}
	state.discard()
}

func (state *webSocketRequestState) discard() {
	if state == nil {
		return
	}
	state.overflowed = true
	state.texts = make(map[string]string)
	state.textRoles = make(map[string]string)
	state.textOrder = nil
	state.tools = make(map[string]*webSocketToolState)
	state.toolOrder = nil
	state.order = nil
}

func (state *webSocketRequestState) canonicalBody() ([]byte, bool) {
	if state == nil || state.overflowed {
		return nil, false
	}
	messages := make([]map[string]any, 0, len(state.order))
	for _, entry := range state.order {
		switch {
		case strings.HasPrefix(entry, "text:"):
			key := strings.TrimPrefix(entry, "text:")
			text := state.texts[key]
			if text == "" {
				continue
			}
			role := state.textRoles[key]
			if role == "" {
				role = "user"
			}
			messages = append(messages, map[string]any{
				"role": role, "content": text,
			})
		case strings.HasPrefix(entry, "tool:"):
			key := strings.TrimPrefix(entry, "tool:")
			tool := state.tools[key]
			if tool == nil ||
				(tool.arguments.Len() == 0 && tool.name == "") {
				continue
			}
			messages = append(messages, map[string]any{
				"role": "assistant",
				"tool_calls": []map[string]any{{
					"id": tool.id, "type": "function",
					"function": map[string]any{
						"name":      tool.name,
						"arguments": tool.arguments.String(),
					},
				}},
			})
		}
	}
	if len(messages) == 0 {
		return nil, false
	}
	body, err := json.Marshal(map[string]any{"messages": messages})
	return body, err == nil
}

func webSocketRequestFragmentEvent(
	eventType string,
	event map[string]any,
) bool {
	if strings.Contains(eventType, "delta") ||
		strings.Contains(eventType, "partial") ||
		strings.Contains(eventType, "chunk") {
		return true
	}
	if strings.HasPrefix(eventType, "response.") &&
		eventType != "response.create" {
		return true
	}
	if event["delta"] != nil || event["partial"] != nil {
		return true
	}
	if choices, ok := event["choices"].([]any); ok {
		for _, raw := range choices {
			choice, _ := raw.(map[string]any)
			if choice != nil && choice["delta"] != nil {
				return true
			}
		}
	}
	return false
}

func webSocketRequestDelta(eventType string, event map[string]any) bool {
	return event["delta"] != nil ||
		strings.Contains(eventType, "delta") ||
		strings.Contains(eventType, "chunk")
}

func webSocketRequestCompletionEvent(
	eventType string,
	event map[string]any,
) bool {
	switch eventType {
	case "input_text.done", "input_text.completed", "request.completed",
		"request.done", "request.complete":
		return true
	}
	if strings.HasSuffix(eventType, ".done") ||
		strings.HasSuffix(eventType, ".completed") ||
		strings.HasSuffix(eventType, ".complete") {
		return true
	}
	for _, key := range []string{"done", "complete", "completed", "final"} {
		if boolValueLocal(event[key]) {
			return true
		}
	}
	switch lowerString(event["status"]) {
	case "completed", "complete", "done", "final":
		return true
	}
	return firstText(event["finish_reason"], event["finishReason"]) != ""
}

func webSocketRequestFragmentText(
	eventType string,
	event map[string]any,
) string {
	if delta, ok := event["delta"].(map[string]any); ok {
		if text := firstText(
			delta["text"], delta["content"], delta["input_text"],
		); text != "" {
			return text
		}
	}
	if _, isMap := event["delta"].(map[string]any); !isMap {
		if text := firstText(
			event["delta"], event["text"], event["content"],
		); text != "" {
			return text
		}
	}
	if choices, ok := event["choices"].([]any); ok {
		var text strings.Builder
		for _, raw := range choices {
			choice, _ := raw.(map[string]any)
			delta, _ := choice["delta"].(map[string]any)
			if delta != nil {
				text.WriteString(firstText(delta["content"], delta["text"]))
				continue
			}
			message, _ := choice["message"].(map[string]any)
			if message != nil {
				text.WriteString(firstText(message["content"], message["text"]))
			}
		}
		if text.Len() > 0 {
			return text.String()
		}
	}
	if strings.HasSuffix(eventType, ".done") {
		return firstText(event["text"], event["content"])
	}
	return ""
}

func webSocketRequestTextKey(event map[string]any) string {
	if key := firstText(
		event["item_id"], event["content_index"], event["output_index"],
	); key != "" {
		return key
	}
	return "text"
}

func webSocketRequestRole(event map[string]any) string {
	switch role := lowerString(event["role"]); role {
	case "system", "developer", "assistant", "user", "human", "tool", "function":
		if role == "human" {
			return "user"
		}
		return role
	default:
		return ""
	}
}

func webSocketRequestEventID(event map[string]any) string {
	return firstText(
		event["request_id"], event["requestId"],
		event["response_id"], event["responseId"],
		event["conversation_id"], event["thread_id"], event["id"],
	)
}

func completeWebSocketRequest(
	eventType string,
	event map[string]any,
) bool {
	switch eventType {
	case "response.create", "conversation.item.create":
		return true
	}
	if method := lowerString(event["method"]); method != "" &&
		lowerString(event["jsonrpc"]) != "" {
		return true
	}
	for _, key := range []string{
		"messages", "input", "contents", "prompt", "query", "question",
	} {
		if event[key] != nil {
			return true
		}
	}
	role := lowerString(event["role"])
	switch role {
	case "user", "human", "system", "developer", "tool", "function":
		return true
	default:
		return false
	}
}

func boolValueLocal(value any) bool {
	switch typed := value.(type) {
	case bool:
		return typed
	case string:
		return typed == "1" || strings.EqualFold(typed, "true")
	case float64:
		return typed != 0
	case json.Number:
		number, _ := strconv.Atoi(typed.String())
		return number != 0
	default:
		return false
	}
}
