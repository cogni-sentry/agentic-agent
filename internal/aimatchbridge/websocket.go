package aimatchbridge

import (
	"encoding/json"
	"strconv"
	"strings"
)

const (
	maxWebSocketAggregateBytes    = 8 << 20
	maxWebSocketAggregateItems    = 4096
	maxWebSocketPendingAggregates = 1024
)

// CanonicalWebSocketResponse is a complete logical model response rebuilt
// from protocol events. Streaming bodies use the ordinary messages envelope;
// a complete one-shot JSON-RPC response remains in its native form so its
// protocol-specific tool result semantics are not lost.
type CanonicalWebSocketResponse struct {
	ResponseID string
	Body       []byte
}

type webSocketResponseState struct {
	id                 string
	texts              map[string]string
	textOrder          []string
	textKinds          map[string]string
	tools              map[string]*webSocketToolState
	toolOrder          []string
	order              []string
	collectOrder       bool
	finalOrder         []string
	finalTextSlots     map[string]bool
	semanticIncomplete bool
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
	responses        map[string]*webSocketResponseState
	incomplete       bool
	stickyIncomplete bool
	observedBytes    int
	overflowed       bool
}

func NewWebSocketResponseAggregator() *WebSocketResponseAggregator {
	return &WebSocketResponseAggregator{responses: make(map[string]*webSocketResponseState)}
}

func (aggregator *WebSocketResponseAggregator) Observe(payload []byte) []CanonicalWebSocketResponse {
	if aggregator == nil || len(payload) == 0 {
		return nil
	}
	if !aggregator.acceptPayload(payload) {
		return nil
	}
	if aggregator.stickyIncomplete {
		aggregator.incomplete = true
		return nil
	}
	var event map[string]any
	if json.Unmarshal(payload, &event) != nil {
		aggregator.MarkIncomplete()
		return nil
	}
	if responseID, ok := completeWebSocketJSONRPCResponse(event); ok {
		if state := aggregator.responses[responseID]; state != nil {
			if state.semanticIncomplete {
				aggregator.incomplete = true
				return nil
			}
			delete(aggregator.responses, responseID)
			if len(aggregator.responses) == 0 && !aggregator.stickyIncomplete {
				aggregator.incomplete = false
			}
		}
		return []CanonicalWebSocketResponse{{
			ResponseID: responseID,
			Body:       append([]byte(nil), payload...),
		}}
	}
	eventType := lowerString(event["type"])
	if eventType == "" && webSocketContainsAssistantSnapshot(event) {
		return aggregator.observeAssistantSnapshot(event)
	}
	responseID := webSocketResponseID(event)
	if responseID == "" &&
		(strings.HasPrefix(eventType, "response.") ||
			strings.HasPrefix(eventType, "message.") ||
			strings.HasPrefix(eventType, "message_") ||
			strings.HasPrefix(eventType, "content_block_") ||
			strings.HasPrefix(eventType, "content_block.")) &&
		len(aggregator.responses) == 1 {
		for id := range aggregator.responses {
			responseID = id
		}
	}
	if eventType == "" && responseID == "" {
		// Once WebSocket traffic has been confirmed as AI, an unsupported or
		// malformed application message cannot be silently discarded. Keep a
		// sticky coverage gap without publishing its raw content.
		aggregator.MarkIncomplete()
		return nil
	}
	if responseID == "" {
		aggregator.MarkIncomplete()
		return nil
	}
	state := aggregator.responses[responseID]
	if state == nil {
		if len(aggregator.responses) >= maxWebSocketPendingAggregates {
			aggregator.overflow()
			return nil
		}
		state = &webSocketResponseState{
			id: responseID, texts: make(map[string]string),
			textKinds:          make(map[string]string),
			tools:              make(map[string]*webSocketToolState),
			semanticIncomplete: aggregator.stickyIncomplete,
		}
		aggregator.responses[responseID] = state
	}
	aggregator.incomplete = true
	if state.semanticIncomplete {
		return nil
	}
	aggregator.consumeEvent(state, eventType, event)
	state.enforceAggregateLimit()
	if state.semanticIncomplete {
		aggregator.incomplete = true
		return nil
	}
	if !webSocketCompletionEvent(eventType, event) {
		return nil
	}
	if !webSocketResponseSemanticallyComplete(eventType, event) {
		state.semanticIncomplete = true
		aggregator.incomplete = true
		return nil
	}
	if state.semanticIncomplete || aggregator.stickyIncomplete {
		state.semanticIncomplete = true
		aggregator.incomplete = true
		return nil
	}
	delete(aggregator.responses, responseID)
	if len(aggregator.responses) == 0 && !aggregator.stickyIncomplete {
		aggregator.incomplete = false
	}
	body, ok := state.canonicalBody()
	if !ok {
		return nil
	}
	return []CanonicalWebSocketResponse{{ResponseID: responseID, Body: body}}
}

func (aggregator *WebSocketResponseAggregator) Pending() bool {
	return aggregator != nil &&
		(aggregator.overflowed || aggregator.incomplete ||
			len(aggregator.responses) > 0)
}

func (aggregator *WebSocketResponseAggregator) PendingCount() int {
	if aggregator == nil {
		return 0
	}
	count := len(aggregator.responses)
	if (aggregator.stickyIncomplete || aggregator.overflowed) && count == 0 {
		count = 1
	}
	return count
}

func (aggregator *WebSocketResponseAggregator) acceptPayload(
	payload []byte,
) bool {
	if aggregator == nil || aggregator.overflowed {
		return false
	}
	aggregator.observedBytes += len(payload)
	if aggregator.observedBytes > maxWebSocketAggregateBytes {
		aggregator.overflow()
		return false
	}
	return true
}

func (aggregator *WebSocketResponseAggregator) overflow() {
	if aggregator == nil {
		return
	}
	aggregator.responses = make(map[string]*webSocketResponseState)
	aggregator.overflowed = true
	aggregator.stickyIncomplete = true
	aggregator.incomplete = true
}

func (aggregator *WebSocketResponseAggregator) MarkIncomplete() {
	if aggregator == nil {
		return
	}
	aggregator.incomplete = true
	if len(aggregator.responses) == 1 {
		for _, state := range aggregator.responses {
			state.semanticIncomplete = true
		}
		return
	}
	aggregator.stickyIncomplete = true
	for _, state := range aggregator.responses {
		state.semanticIncomplete = true
	}
}

// ObserveTruncated binds an incomplete transport message to the logical
// response it belongs to whenever the payload exposes an identity. If that is
// impossible, the aggregator becomes sticky-incomplete for the rest of the
// connection. A later completion event must never launder partial content
// into a complete report.
func (aggregator *WebSocketResponseAggregator) ObserveTruncated(payload []byte) {
	if aggregator == nil {
		return
	}
	if len(payload) > 0 {
		aggregator.observedBytes += len(payload)
		if aggregator.observedBytes > maxWebSocketAggregateBytes {
			aggregator.overflow()
			return
		}
	}
	if aggregator.overflowed {
		return
	}
	var event map[string]any
	if len(payload) > 0 && json.Unmarshal(payload, &event) == nil {
		responseID := webSocketResponseID(event)
		if responseID != "" {
			state := aggregator.responses[responseID]
			if state == nil {
				state = &webSocketResponseState{
					id: responseID, texts: make(map[string]string),
					textKinds:          make(map[string]string),
					tools:              make(map[string]*webSocketToolState),
					semanticIncomplete: true,
				}
				aggregator.responses[responseID] = state
			} else {
				state.semanticIncomplete = true
			}
			aggregator.incomplete = true
			return
		}
	}
	aggregator.MarkIncomplete()
}

// observeAssistantSnapshot handles providers that send cumulative assistant
// snapshots without a protocol event type. A snapshot is never emitted merely
// because it contains text: the response must carry an explicit completion
// signal. If a typed response is pending, its snapshots update that same
// logical response so they cannot produce duplicate reports.
func (aggregator *WebSocketResponseAggregator) observeAssistantSnapshot(
	event map[string]any,
) []CanonicalWebSocketResponse {
	completed := webSocketCompletionEvent("", event)
	responseID := ""
	if len(aggregator.responses) == 1 {
		for id := range aggregator.responses {
			responseID = id
		}
	} else if len(aggregator.responses) > 1 {
		// Without a response/request identity, an untyped assistant snapshot
		// cannot be assigned safely when multiple responses are in flight.
		aggregator.incomplete = true
		return nil
	}
	if responseID == "" {
		responseID = "standalone"
	}
	state := aggregator.responses[responseID]
	if state == nil {
		if len(aggregator.responses) >= maxWebSocketPendingAggregates {
			aggregator.overflow()
			return nil
		}
		state = &webSocketResponseState{
			id: responseID, texts: make(map[string]string),
			textKinds:          make(map[string]string),
			tools:              make(map[string]*webSocketToolState),
			semanticIncomplete: aggregator.stickyIncomplete,
		}
		aggregator.responses[responseID] = state
	}
	aggregator.incomplete = true
	if state.semanticIncomplete {
		return nil
	}
	mergeAssistantSnapshot(state, event)
	state.enforceAggregateLimit()
	if state.semanticIncomplete {
		aggregator.incomplete = true
		return nil
	}
	if !completed {
		return nil
	}
	if !webSocketResponseSemanticallyComplete("", event) {
		state.semanticIncomplete = true
		aggregator.incomplete = true
		return nil
	}
	if state.semanticIncomplete || aggregator.stickyIncomplete {
		state.semanticIncomplete = true
		aggregator.incomplete = true
		return nil
	}
	delete(aggregator.responses, responseID)
	if len(aggregator.responses) == 0 && !aggregator.stickyIncomplete {
		aggregator.incomplete = false
	}
	body, ok := state.canonicalBody()
	if !ok {
		return nil
	}
	if responseID == "standalone" {
		responseID = "standalone:" + shortHash(body)
	}
	return []CanonicalWebSocketResponse{{ResponseID: responseID, Body: body}}
}

func mergeAssistantSnapshot(
	state *webSocketResponseState,
	event map[string]any,
) {
	if role := lowerString(event["role"]); role == "assistant" || role == "model" {
		reasoning := webSocketSnapshotReasoningText(event)
		if reasoning != "" {
			if id := firstText(event["id"], event["item_id"]); id != "" {
				state.setTextKind("reasoning:"+id, "reasoning", reasoning, true)
			} else {
				state.setCumulativeTextKind("reasoning", reasoning)
			}
		}
		if delta, exists := event["delta"]; exists {
			if text := contentTextLocal(delta); text != "" {
				state.addTextKind(
					webSocketSnapshotKey(state, event, "text", "visible"),
					"visible", text,
				)
			}
		} else {
			state.mergeAssistantSnapshotContent(event)
		}
		if event["tool_calls"] != nil {
			state.mergeOutputItem(
				map[string]any{"role": "assistant", "tool_calls": event["tool_calls"]},
				false,
			)
		}
		return
	}
	choices, _ := event["choices"].([]any)
	for index, raw := range choices {
		choice, _ := raw.(map[string]any)
		if choice == nil {
			continue
		}
		key := "choice:" + strconv.Itoa(index)
		if delta, ok := choice["delta"].(map[string]any); ok {
			if text := contentTextLocal(firstNonEmptyPacketValue(
				delta["reasoning_content"], delta["reasoning"],
				delta["thinking"],
			)); text != "" {
				state.addTextKind("reasoning:"+key, "reasoning", text)
			}
			if text := contentTextLocal(delta["content"]); text != "" {
				state.addTextKind(key, "visible", text)
			}
			continue
		}
		if message, ok := choice["message"].(map[string]any); ok {
			if text := contentTextLocal(firstNonEmptyPacketValue(
				message["reasoning_content"], message["reasoning"],
				message["thinking"],
			)); text != "" {
				state.setTextKind(
					webSocketSnapshotKey(state, message, "choice:"+strconv.Itoa(index)+":reasoning", "reasoning"),
					"reasoning", text, true,
				)
			}
			if text := contentTextLocal(message["content"]); text != "" {
				state.setTextKind(key, "visible", text, true)
			}
			if calls := message["tool_calls"]; calls != nil {
				state.mergeOutputItem(
					map[string]any{"role": "assistant", "tool_calls": calls},
					false,
				)
			}
		} else if text := contentTextLocal(choice["text"]); text != "" {
			state.setTextKind(key, "visible", text, true)
		}
	}
	mergeWebSocketGeminiParts(state, event)
}

func (state *webSocketResponseState) mergeAssistantSnapshotContent(
	event map[string]any,
) {
	if blocks, ok := event["content"].([]any); ok {
		for index, raw := range blocks {
			block, _ := raw.(map[string]any)
			if block == nil {
				continue
			}
			kind := lowerString(block["type"])
			switch kind {
			case "tool_use":
				item := map[string]any{
					"type": "function_call", "id": block["id"],
					"name": block["name"], "arguments": block["input"],
				}
				state.mergeOutputItem(item, false)
			case "thinking", "reasoning":
				text := firstText(
					block["thinking"], block["reasoning"], block["text"],
				)
				if text != "" {
					key := firstText(block["id"])
					if key == "" {
						key = strconv.Itoa(index)
					}
					state.setTextKind(
						"reasoning:"+key, "reasoning", text, true,
					)
				}
			default:
				text := firstText(block["text"], block["content"])
				if text != "" {
					key := firstText(block["id"])
					if key == "" {
						key = strconv.Itoa(index)
					}
					state.setTextKind("text:"+key, "visible", text, true)
				}
			}
		}
		return
	}
	text := contentTextLocal(event["content"])
	if text == "" {
		text = contentTextLocal(event["text"])
	}
	if text == "" {
		return
	}
	if id := firstText(event["id"], event["item_id"]); id != "" {
		state.setTextKind("text:"+id, "visible", text, true)
	} else {
		state.setCumulativeTextKind("visible", text)
	}
}

func webSocketContainsAssistantSnapshot(event map[string]any) bool {
	if role := lowerString(event["role"]); role == "assistant" || role == "model" {
		return true
	}
	if candidates, ok := event["candidates"].([]any); ok && len(candidates) > 0 {
		return true
	}
	choices, _ := event["choices"].([]any)
	for _, raw := range choices {
		choice, _ := raw.(map[string]any)
		if choice == nil {
			continue
		}
		if delta, ok := choice["delta"].(map[string]any); ok &&
			contentTextLocal(delta["content"]) != "" {
			return true
		}
		if message, ok := choice["message"].(map[string]any); ok {
			if role := lowerString(message["role"]); role == "assistant" ||
				role == "model" {
				return true
			}
		}
	}
	return false
}

func webSocketResponseFragment(
	eventType string,
	event map[string]any,
) bool {
	if strings.Contains(eventType, "delta") ||
		strings.Contains(eventType, "partial") ||
		strings.Contains(eventType, "chunk") {
		return true
	}
	if event["delta"] != nil {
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

func (aggregator *WebSocketResponseAggregator) consumeEvent(
	state *webSocketResponseState,
	eventType string,
	event map[string]any,
) {
	switch eventType {
	case "response.output_text.delta", "response.refusal.delta":
		state.addTextKind(
			webSocketTextKey(event), "visible", stringValueLocal(event["delta"]),
		)
	case "response.output_text.done", "response.refusal.done":
		state.setTextKind(
			webSocketTextKey(event), "visible", stringValueLocal(event["text"]), true,
		)
	case "response.reasoning_text.delta", "response.reasoning_summary_text.delta":
		state.addTextKind(
			webSocketReasoningKey(event), "reasoning",
			stringValueLocal(event["delta"]),
		)
	case "response.reasoning_text.done", "response.reasoning_summary_text.done":
		state.setTextKind(
			webSocketReasoningKey(event), "reasoning",
			firstText(event["text"], event["delta"]), true,
		)
	case "response.function_call_arguments.delta", "response.custom_tool_call_input.delta":
		tool := state.ensureTool(webSocketToolKey(event))
		if id := firstText(event["call_id"], event["item_id"]); id != "" && tool.id == "" {
			tool.id = id
		}
		state.appendToolArguments(tool, stringValueLocal(event["delta"]))
	case "response.function_call_arguments.done", "response.custom_tool_call_input.done":
		tool := state.ensureTool(webSocketToolKey(event))
		if id := firstText(event["call_id"], event["item_id"]); id != "" && tool.id == "" {
			tool.id = id
		}
		if arguments := firstText(event["arguments"], event["input"]); arguments != "" {
			state.setToolArguments(tool, arguments)
		}
	case "response.output_item.added", "response.output_item.done", "response.output_item.completed":
		if item, ok := event["item"].(map[string]any); ok {
			state.mergeOutputItem(item, eventType == "response.output_item.added")
		}
	case "content_block_delta":
		delta, _ := event["delta"].(map[string]any)
		key := "content:" + numericKey(event["index"])
		if delta != nil {
			if text := stringValueLocal(firstNonEmptyPacketValue(
				delta["thinking"], delta["reasoning"],
			)); text != "" {
				state.addTextKind("reasoning:"+numericKey(event["index"]),
					"reasoning", text)
			}
			if text := stringValueLocal(delta["text"]); text != "" {
				state.addTextKind(key, "visible", text)
			}
			if partial := stringValueLocal(delta["partial_json"]); partial != "" {
				tool := state.ensureTool("tool:" + numericKey(event["index"]))
				state.appendToolArguments(tool, partial)
			}
		}
	case "content_block_start":
		if block, ok := event["content_block"].(map[string]any); ok {
			switch lowerString(block["type"]) {
			case "tool_use":
				tool := state.ensureTool("tool:" + numericKey(event["index"]))
				tool.id = firstText(block["id"], tool.id)
				tool.name = firstText(block["name"], tool.name)
			case "thinking", "reasoning":
				if text := stringValueLocal(firstNonEmptyPacketValue(
					block["thinking"], block["reasoning"], block["text"],
				)); text != "" {
					state.setTextKind(
						"reasoning:"+numericKey(event["index"]),
						"reasoning", text, true,
					)
				}
			}
		}
	case "response.completed", "response.done":
		state.beginFinalSnapshot()
		if response, ok := event["response"].(map[string]any); ok {
			state.mergeCompletedResponse(response)
		}
		state.finishFinalSnapshot()
	}
	if delta, ok := event["delta"].(map[string]any); ok {
		if text := stringValueLocal(firstNonEmptyPacketValue(
			delta["thinking"], delta["reasoning"],
		)); text != "" {
			state.addTextKind(
				webSocketReasoningKey(event), "reasoning", text,
			)
		}
		if thought, _ := delta["thought"].(bool); thought {
			if text := stringValueLocal(delta["text"]); text != "" {
				state.addTextKind(
					webSocketReasoningKey(event), "reasoning", text,
				)
			}
		}
	}
	mergeWebSocketGeminiParts(state, event)
}

func (state *webSocketResponseState) mergeCompletedResponse(response map[string]any) {
	if output, ok := response["output"].([]any); ok {
		for index, raw := range output {
			if item, ok := raw.(map[string]any); ok {
				finalItem := cloneWebSocketMap(item)
				if finalItem["output_index"] == nil {
					finalItem["output_index"] = index
				}
				state.mergeOutputItem(finalItem, false)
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
				finalMessage := cloneWebSocketMap(message)
				if finalMessage["output_index"] == nil {
					finalMessage["output_index"] = index
				}
				state.mergeOutputItem(finalMessage, false)
			} else {
				text := stringValueLocal(choice["text"])
				if text != "" {
					state.setText("choice:"+strconv.Itoa(index), text)
				}
			}
		}
	}
	mergeWebSocketGeminiParts(state, response)
}

func cloneWebSocketMap(source map[string]any) map[string]any {
	result := make(map[string]any, len(source)+1)
	for key, value := range source {
		result[key] = value
	}
	return result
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
			state.setToolArguments(tool, arguments)
		}
	case "message", "output_text":
		text := contentTextLocal(item["content"])
		if text == "" {
			text = stringValueLocal(item["text"])
		}
		if text != "" && !provisional {
			key := webSocketSnapshotKey(state, item, "text", "visible")
			state.setTextKind(key, "visible", text, true)
		}
	case "reasoning", "reasoning_text", "thinking":
		if text := webSocketReasoningItemText(item); text != "" && !provisional {
			key := webSocketSnapshotKey(
				state, item, "reasoning", "reasoning",
			)
			state.setTextKind(key, "reasoning", text, true)
		}
	default:
		if message := stringValueLocal(item["role"]); message == "assistant" {
			text := contentTextLocal(item["content"])
			if text != "" && !provisional {
				state.setTextKind("text:"+id, "visible", text, true)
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
				state.setToolArguments(tool, arguments)
			}
		}
	}
}

func (state *webSocketResponseState) addText(key, text string) {
	state.addTextKind(key, "visible", text)
}

func (state *webSocketResponseState) addTextKind(
	key, kind, text string,
) {
	if text == "" {
		return
	}
	if state.texts == nil {
		state.texts = make(map[string]string)
	}
	if state.textKinds == nil {
		state.textKinds = make(map[string]string)
	}
	if _, exists := state.texts[key]; !exists {
		state.textOrder = append(state.textOrder, key)
	}
	state.noteOrder("text:" + key)
	if kind != "" {
		state.textKinds[key] = kind
	}
	state.texts[key] += text
}

func (state *webSocketResponseState) setText(key, text string) {
	state.setTextKind(key, "visible", text, true)
}

func (state *webSocketResponseState) setTextKind(
	key, kind, text string,
	replaceSingleKind bool,
) {
	if text == "" {
		return
	}
	if state.texts == nil {
		state.texts = make(map[string]string)
	}
	if state.textKinds == nil {
		state.textKinds = make(map[string]string)
	}
	if kind == "" {
		kind = "visible"
	}
	// During a final protocol snapshot each item already carries an explicit
	// item ID or output index. Reusing the "only known slot of this kind" here
	// would map a second final message onto the first one and silently drop it.
	if replaceSingleKind && !state.collectOrder {
		if _, exists := state.texts[key]; !exists {
			existing := ""
			for _, candidate := range state.textOrder {
				if state.textKinds[candidate] != kind {
					continue
				}
				if existing != "" {
					existing = ""
					break
				}
				existing = candidate
			}
			if existing != "" && webSocketIndexedTextKey(existing) {
				key = existing
			}
		}
	}
	if _, exists := state.texts[key]; !exists {
		state.textOrder = append(state.textOrder, key)
	}
	state.noteOrder("text:" + key)
	state.textKinds[key] = kind
	state.texts[key] = text
}

func webSocketIndexedTextKey(key string) bool {
	if strings.Contains(key, ":index:") ||
		strings.Contains(key, ":gemini:") {
		return true
	}
	if index := strings.LastIndexByte(key, ':'); index >= 0 {
		_, err := strconv.Atoi(key[index+1:])
		return err == nil
	}
	return false
}

// setCumulativeTextKind replaces one protocol text family with a cumulative
// snapshot. Providers often stream into an index key and then send an
// identity-less final snapshot; keeping both keys would duplicate the same
// logical message in the reconstructed body.
func (state *webSocketResponseState) setCumulativeTextKind(
	kind, text string,
) {
	if text == "" {
		return
	}
	if state.texts == nil {
		state.texts = make(map[string]string)
	}
	if state.textKinds == nil {
		state.textKinds = make(map[string]string)
	}
	firstKey := ""
	filtered := state.textOrder[:0]
	for _, key := range state.textOrder {
		if state.textKinds[key] != kind {
			filtered = append(filtered, key)
			continue
		}
		if firstKey == "" {
			firstKey = key
			filtered = append(filtered, key)
			continue
		}
		delete(state.texts, key)
		delete(state.textKinds, key)
	}
	state.textOrder = filtered
	if firstKey == "" {
		firstKey = "text:snapshot"
		if kind == "reasoning" {
			firstKey = "reasoning:snapshot"
		}
		state.textOrder = append(state.textOrder, firstKey)
	}
	state.noteOrder("text:" + firstKey)
	state.textKinds[firstKey] = kind
	state.texts[firstKey] = text
}

func (state *webSocketResponseState) ensureTool(key string) *webSocketToolState {
	tool := state.tools[key]
	if tool == nil {
		tool = &webSocketToolState{}
		state.tools[key] = tool
		state.toolOrder = append(state.toolOrder, key)
	}
	state.noteOrder("tool:" + key)
	return tool
}

func (state *webSocketResponseState) noteOrder(key string) {
	if state == nil || key == "" {
		return
	}
	target := &state.order
	if state.collectOrder {
		target = &state.finalOrder
	}
	for _, existing := range *target {
		if existing == key {
			return
		}
	}
	*target = append(*target, key)
}

func (state *webSocketResponseState) beginFinalSnapshot() {
	if state == nil || state.collectOrder {
		return
	}
	state.order = append([]string(nil), state.order...)
	state.collectOrder = true
	state.finalOrder = nil
	state.finalTextSlots = make(map[string]bool)
}

func (state *webSocketResponseState) finishFinalSnapshot() {
	if state == nil || !state.collectOrder {
		return
	}
	final := append([]string(nil), state.finalOrder...)
	seen := make(map[string]bool, len(final)+len(state.order))
	for _, key := range final {
		seen[key] = true
	}
	// A final snapshot replaces every item it contains but some providers omit
	// earlier streamed reasoning from it. Preserve such unseen families after
	// the authoritative final order rather than dropping evidence.
	for _, key := range state.order {
		if !seen[key] {
			final = append(final, key)
			seen[key] = true
		}
	}
	state.order = final
	state.finalOrder = nil
	state.collectOrder = false
	state.finalTextSlots = nil
}

func (state *webSocketResponseState) appendToolArguments(
	tool *webSocketToolState,
	text string,
) {
	if state == nil || tool == nil || text == "" {
		return
	}
	if tool.arguments.Len()+len(text) > maxWebSocketAggregateBytes {
		state.semanticIncomplete = true
		return
	}
	tool.arguments.WriteString(text)
}

func (state *webSocketResponseState) setToolArguments(
	tool *webSocketToolState,
	text string,
) {
	if state == nil || tool == nil {
		return
	}
	if len(text) > maxWebSocketAggregateBytes {
		state.semanticIncomplete = true
		return
	}
	tool.arguments.Reset()
	tool.arguments.WriteString(text)
}

func (state *webSocketResponseState) enforceAggregateLimit() {
	if state == nil || len(state.texts)+len(state.tools) <=
		maxWebSocketAggregateItems {
		return
	}
	state.semanticIncomplete = true
	// Drop accumulated content immediately. The sticky state retains only the
	// fact that this connection needs a coverage gap, never a partial stream.
	state.texts = make(map[string]string)
	state.textKinds = make(map[string]string)
	state.textOrder = nil
	state.tools = make(map[string]*webSocketToolState)
	state.toolOrder = nil
	state.order = nil
	state.finalOrder = nil
}

func (state *webSocketResponseState) canonicalBody() ([]byte, bool) {
	if state == nil || state.semanticIncomplete {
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
			message := map[string]any{"role": "assistant", "content": text}
			if state.textKinds[key] == "reasoning" {
				message["event"] = "reasoning"
			}
			messages = append(messages, message)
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
		// Compatibility for states built before the unified order list was
		// introduced (including persisted in-memory tests). All new states
		// populate order; this branch only preserves direct state fixtures.
		for _, key := range state.textOrder {
			text := state.texts[key]
			if text == "" {
				continue
			}
			message := map[string]any{"role": "assistant", "content": text}
			if state.textKinds[key] == "reasoning" {
				message["event"] = "reasoning"
			}
			messages = append(messages, message)
		}
		for _, key := range state.toolOrder {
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
		strings.HasPrefix(eventType, "message_") ||
		strings.HasPrefix(eventType, "content_block_") ||
		strings.HasPrefix(eventType, "content_block.") {
		return firstText(event["id"], event["message_id"])
	}
	return ""
}

func completeWebSocketJSONRPCResponse(
	event map[string]any,
) (string, bool) {
	if lowerString(event["jsonrpc"]) == "" ||
		lowerString(event["method"]) != "" {
		return "", false
	}
	if event["result"] == nil && event["error"] == nil {
		return "", false
	}
	id := firstText(event["id"])
	if id == "" {
		id = "jsonrpc:" + shortHash(mustJSONLocal(event))
	}
	return id, true
}

func mustJSONLocal(value any) []byte {
	encoded, err := json.Marshal(value)
	if err != nil {
		return []byte("{}")
	}
	return encoded
}

func webSocketCompletionEvent(eventType string, event map[string]any) bool {
	switch eventType {
	case "response.completed", "response.done", "response.incomplete",
		"response.failed", "message_stop", "message.completed", "done",
		"complete", "completed", "final":
		return true
	}
	for _, key := range []string{"done", "complete", "completed", "final"} {
		if boolValueLocal(event[key]) {
			return true
		}
	}
	for _, raw := range []any{event, event["response"]} {
		container, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		switch lowerString(container["status"]) {
		case "completed", "complete", "done", "final", "incomplete", "failed":
			return true
		}
		if firstText(
			container["finish_reason"], container["finishReason"],
		) != "" {
			return true
		}
		if firstText(
			container["stop_reason"], container["stopReason"],
		) != "" {
			return true
		}
	}
	if choices, ok := event["choices"].([]any); ok {
		for _, raw := range choices {
			choice, _ := raw.(map[string]any)
			if choice != nil && firstText(
				choice["finish_reason"], choice["finishReason"],
			) != "" {
				return true
			}
		}
	}
	if candidates, ok := event["candidates"].([]any); ok {
		for _, raw := range candidates {
			candidate, _ := raw.(map[string]any)
			if candidate != nil && firstText(
				candidate["finish_reason"], candidate["finishReason"],
			) != "" {
				return true
			}
		}
	}
	return false
}

func webSocketResponseSemanticallyComplete(
	eventType string,
	event map[string]any,
) bool {
	switch eventType {
	case "response.incomplete", "response.failed":
		return false
	}
	for _, raw := range []any{event, event["response"]} {
		container, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		switch lowerString(container["status"]) {
		case "incomplete", "failed", "error":
			return false
		}
		if stopReason := lowerString(firstText(
			container["stop_reason"], container["stopReason"],
		)); stopReason != "" &&
			!webSocketStopReasonComplete(stopReason) {
			return false
		}
	}
	return true
}

func webSocketStopReasonComplete(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "end_turn", "max_tokens", "stop_sequence", "tool_use",
		"pause_turn", "refusal":
		return true
	default:
		return false
	}
}

func webSocketTextKey(event map[string]any) string {
	if id := firstText(event["item_id"], event["id"]); id != "" {
		return "text:" + id
	}
	return "text:index:" + firstText(event["content_index"], event["output_index"], "0")
}

func webSocketReasoningKey(event map[string]any) string {
	if id := firstText(event["item_id"], event["id"]); id != "" {
		return "reasoning:" + id
	}
	return "reasoning:index:" + firstText(
		event["summary_index"], event["content_index"],
		event["output_index"], "0",
	)
}

func webSocketToolKey(event map[string]any) string {
	if id := firstText(event["call_id"], event["item_id"], event["id"]); id != "" {
		return "tool:" + id
	}
	return "tool:index:" + firstText(event["output_index"], event["index"], "0")
}

func webSocketSnapshotKey(
	state *webSocketResponseState,
	event map[string]any,
	prefix, kind string,
) string {
	if id := firstText(event["id"], event["item_id"]); id != "" {
		key := prefix + ":" + id
		if state == nil || !state.collectOrder {
			return key
		}
		if _, exists := state.texts[key]; exists {
			if state.finalTextSlots == nil {
				state.finalTextSlots = make(map[string]bool)
			}
			state.finalTextSlots[key] = true
			return key
		}
		// A provider can stream an indexed reasoning delta and then assign the
		// final item an ID. Reuse that single streamed slot once so the final
		// snapshot replaces the delta instead of preserving both as evidence.
		if existing := state.claimFinalSnapshotTextSlot(kind); existing != "" {
			return existing
		}
		if state.finalTextSlots == nil {
			state.finalTextSlots = make(map[string]bool)
		}
		state.finalTextSlots[key] = true
		return key
	}
	if state != nil && state.collectOrder {
		indexed := prefix + ":index:" + firstText(
			event["summary_index"], event["content_index"],
			event["output_index"], "snapshot",
		)
		// Prefer the streamed slot with the same protocol index. If no event
		// supplied that index while streaming, let exactly one final item
		// replace the one unclaimed streamed slot; every additional final item
		// gets its own indexed key.
		if _, exists := state.texts[indexed]; exists {
			if state.finalTextSlots == nil {
				state.finalTextSlots = make(map[string]bool)
			}
			state.finalTextSlots[indexed] = true
			return indexed
		}
		if existing := state.claimFinalSnapshotTextSlot(kind); existing != "" {
			return existing
		}
		state.finalTextSlots[indexed] = true
		return indexed
	}
	if state != nil {
		existing := ""
		for _, key := range state.textOrder {
			if state.textKinds[key] != kind {
				continue
			}
			if existing != "" {
				existing = ""
				break
			}
			existing = key
		}
		if existing != "" {
			return existing
		}
	}
	return prefix + ":" + firstText(
		event["summary_index"], event["content_index"],
		event["output_index"], "snapshot",
	)
}

func (state *webSocketResponseState) claimFinalSnapshotTextSlot(
	kind string,
) string {
	if state == nil || !state.collectOrder {
		return ""
	}
	if state.finalTextSlots == nil {
		state.finalTextSlots = make(map[string]bool)
	}
	unclaimed := ""
	for _, key := range state.textOrder {
		if state.textKinds[key] != kind || state.finalTextSlots[key] {
			continue
		}
		if unclaimed != "" {
			return ""
		}
		unclaimed = key
	}
	if unclaimed != "" {
		state.finalTextSlots[unclaimed] = true
	}
	return unclaimed
}

func webSocketSnapshotReasoningText(event map[string]any) string {
	for _, value := range []any{
		event["reasoning_content"], event["reasoning"],
		event["thinking"], event["thought_text"],
	} {
		if text := contentTextLocal(value); text != "" {
			return text
		}
	}
	if delta, ok := event["delta"].(map[string]any); ok {
		for _, value := range []any{
			delta["reasoning_content"], delta["reasoning"],
			delta["thinking"],
		} {
			if text := contentTextLocal(value); text != "" {
				return text
			}
		}
	}
	return ""
}

func webSocketReasoningItemText(item map[string]any) string {
	for _, value := range []any{
		item["reasoning_content"], item["reasoning"],
		item["thinking"], item["text"], item["content"], item["summary"],
	} {
		if text := webSocketContentText(value); text != "" {
			return text
		}
	}
	return ""
}

func mergeWebSocketGeminiParts(
	state *webSocketResponseState,
	payload map[string]any,
) {
	if state == nil || payload == nil {
		return
	}
	candidates, _ := payload["candidates"].([]any)
	for candidateIndex, rawCandidate := range candidates {
		candidate, _ := rawCandidate.(map[string]any)
		if candidate == nil {
			continue
		}
		content, _ := candidate["content"].(map[string]any)
		if content == nil {
			continue
		}
		parts, _ := content["parts"].([]any)
		for partIndex, rawPart := range parts {
			part, _ := rawPart.(map[string]any)
			if part == nil {
				continue
			}
			keyBase := strconv.Itoa(candidateIndex) + ":" + strconv.Itoa(partIndex)
			if call, ok := part["functionCall"].(map[string]any); ok {
				tool := state.ensureTool(
					"gemini-tool:" + firstText(call["id"], keyBase),
				)
				tool.id = firstText(call["id"], tool.id)
				tool.name = firstText(call["name"], tool.name)
				arguments := firstText(call["args"], call["arguments"])
				if arguments != "" {
					tool.arguments.Reset()
					tool.arguments.WriteString(arguments)
				}
				continue
			}
			text := contentTextLocal(part["text"])
			if text == "" {
				continue
			}
			if thought, _ := part["thought"].(bool); thought {
				state.setTextKind(
					"reasoning:gemini:"+keyBase,
					"reasoning", text, false,
				)
			} else {
				state.setTextKind(
					"text:gemini:"+keyBase,
					"visible", text, false,
				)
			}
		}
	}
}

func webSocketContentText(value any) string {
	if text := contentTextLocal(value); text != "" {
		return text
	}
	if items, ok := value.([]any); ok {
		var texts []string
		for _, raw := range items {
			item, _ := raw.(map[string]any)
			if item != nil {
				if text := contentTextLocal(
					firstNonEmptyPacketValue(item["text"], item["content"]),
				); text != "" {
					texts = append(texts, text)
				}
			}
		}
		return strings.Join(texts, "")
	}
	return ""
}

func firstNonEmptyPacketValue(values ...any) any {
	for _, value := range values {
		if contentTextLocal(value) != "" {
			return value
		}
	}
	return nil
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
