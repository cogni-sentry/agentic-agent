package aitraffic

import (
	"bytes"
	"encoding/json"
	"net"
	"strings"
)

type Class string

const (
	ClassAI    Class = "ai"
	ClassNonAI Class = "non_ai"
)

type Confidence string

const (
	ConfidenceConfirmed Confidence = "confirmed"
)

const nonAIMatchReason = "no known large-language-model message format matched"

type Request struct {
	Method        string
	Host          string
	Path          string
	Accept        string
	ContentType   string
	UserAgent     string
	Body          []byte
	BodyTruncated bool
	WebSocket     bool
}

type Result struct {
	Class      Class
	Confidence Confidence
	Reason     string
	Evidence   []string
	Provider   string
	Protocol   string
}

// Classify performs a bounded, terminal-local routing decision. It is binary:
// decoded content matches a known LLM, MCP, or A2A schema. A hostname alone or
// an arbitrary model-like field is not evidence.
func Classify(request Request) Result {
	if match := classifyAIBody(request); match.Found {
		return Result{
			Class: ClassAI, Confidence: ConfidenceConfirmed,
			Reason: match.Reason, Evidence: []string{match.Evidence},
			Provider: normalizeHost(request.Host), Protocol: match.Protocol,
		}
	}

	return Result{
		Class: ClassNonAI, Confidence: ConfidenceConfirmed,
		Reason: nonAIMatchReason,
	}
}

type aiBodyMatch struct {
	Found    bool
	Reason   string
	Evidence string
	Protocol string
}

type aiClassifyContext struct {
	mcpEndpoint bool
	a2aEndpoint bool
}

func classifyAIBody(request Request) aiBodyMatch {
	body := request.Body
	contentType := request.ContentType
	if len(body) == 0 {
		return aiBodyMatch{}
	}
	context := aiClassifyContext{
		mcpEndpoint: hasProtocolToken(request.Host, "mcp") ||
			hasProtocolToken(request.Path, "mcp") ||
			hasProtocolToken(request.Path, "modelcontextprotocol"),
		a2aEndpoint: hasProtocolToken(request.Host, "a2a") ||
			hasProtocolToken(request.Path, "a2a"),
	}
	lowerType := strings.ToLower(strings.TrimSpace(contentType))
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return aiBodyMatch{}
	}
	if strings.Contains(lowerType, "text/event-stream") ||
		bytes.HasPrefix(trimmed, []byte("data:")) ||
		bytes.HasPrefix(trimmed, []byte("event:")) {
		for _, payload := range decodeSSEPayloads(trimmed) {
			if match := classifyJSONPayload(payload, context); match.Found {
				match.Reason = "SSE-reconstructed " + match.Reason
				match.Evidence = "SSE " + match.Evidence
				return match
			}
		}
		return aiBodyMatch{}
	}
	if !strings.Contains(lowerType, "json") &&
		trimmed[0] != '{' && trimmed[0] != '[' {
		return aiBodyMatch{}
	}
	return classifyJSONPayload(trimmed, context)
}

func classifyJSONPayload(payload []byte, context aiClassifyContext) aiBodyMatch {
	trimmed := bytes.TrimSpace(payload)
	var value any
	if json.Unmarshal(trimmed, &value) == nil {
		return classifyJSON(value, context)
	}
	repaired := closeTruncatedJSON(trimmed)
	if len(repaired) > 0 && json.Unmarshal(repaired, &value) == nil {
		return classifyJSON(value, context)
	}
	return classifyCompletedJSONPrefix(trimmed, context)
}

// classifyCompletedJSONPrefix handles a sample whose inspection boundary
// lands after a complete standard message but inside a later key or scalar.
// The direct truncation repair above can only preserve a value that is open
// at the boundary. Walk back a bounded number of token endings instead of
// scanning the sample repeatedly, then require the repaired prefix to be
// valid JSON before applying the normal classifier.
func classifyCompletedJSONPrefix(raw []byte, context aiClassifyContext) aiBodyMatch {
	candidates := 0
	for end := len(raw) - 1; end > 0 && candidates < 64; end-- {
		switch raw[end] {
		case '}', ']', '"':
			candidates++
		default:
			continue
		}
		repaired := closeTruncatedJSON(raw[:end+1])
		if len(repaired) == 0 {
			continue
		}
		var value any
		if json.Unmarshal(repaired, &value) != nil {
			continue
		}
		if match := classifyJSON(value, context); match.Found {
			return match
		}
	}
	return aiBodyMatch{}
}

// closeTruncatedJSON makes a bounded slice that ends inside a JSON document
// inspectable without requiring the bytes after the 8-MiB boundary. This is
// only used on the already-bounded sample and never causes unread bytes to be
// requested or stored.
func closeTruncatedJSON(raw []byte) []byte {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || (raw[0] != '{' && raw[0] != '[') {
		return nil
	}
	stack := make([]byte, 0, 8)
	inString := false
	escape := false
	for _, value := range raw {
		if inString {
			if escape {
				escape = false
				continue
			}
			switch value {
			case '\\':
				escape = true
			case '"':
				inString = false
			}
			continue
		}
		switch value {
		case '"':
			inString = true
		case '{', '[':
			stack = append(stack, value)
		case '}', ']':
			if len(stack) == 0 {
				return nil
			}
			stack = stack[:len(stack)-1]
		}
	}
	if len(stack) == 0 && !inString {
		return nil
	}
	repaired := append([]byte(nil), raw...)
	if inString {
		if escape {
			repaired = append(repaired, '\\')
		}
		repaired = append(repaired, '"')
	}
	for len(repaired) > 0 {
		switch repaired[len(repaired)-1] {
		case ' ', '\t', '\r', '\n':
			repaired = repaired[:len(repaired)-1]
			continue
		case ',':
			repaired = repaired[:len(repaired)-1]
		case ':':
			repaired = append(repaired, []byte("null")...)
		}
		break
	}
	for index := len(stack) - 1; index >= 0; index-- {
		if stack[index] == '{' {
			repaired = append(repaired, '}')
		} else {
			repaired = append(repaired, ']')
		}
	}
	return repaired
}

func classifyJSON(value any, context aiClassifyContext) aiBodyMatch {
	switch typed := value.(type) {
	case []any:
		for _, item := range typed {
			if match := classifyJSON(item, context); match.Found {
				return match
			}
		}
	case map[string]any:
		lower := lowerJSONMap(typed)
		_, jsonRPC := lower["jsonrpc"]
		if method, _ := lower["method"].(string); jsonRPC && method != "" {
			method = strings.ToLower(strings.TrimSpace(method))
			switch {
			case isMCPMethod(method, context.mcpEndpoint):
				return aiMessageMatch("JSON-RPC MCP method", "method="+method, "mcp")
			case isA2AMethod(method, context.a2aEndpoint):
				return aiMessageMatch("JSON-RPC A2A method", "method="+method, "a2a")
			}
		}
		if role, _ := lower["role"].(string); isLLMRole(role) && hasMessagePayload(lower) {
			role = normalizeLLMRole(role)
			return aiMessageMatch(
				"standard LLM message role and payload",
				"role="+role,
				"llm_http",
			)
		}
		if reason, evidence := standaloneMessageEvidence(lower); reason != "" {
			return aiMessageMatch(reason, evidence, "llm_http")
		}
		_, modelOK := nonEmptyString(lower["model"])
		if contents, ok := lower["contents"].([]any); ok && hasGeminiContents(contents) {
			return aiMessageMatch("Gemini content message schema", "contents+role/parts", "llm_http")
		}
		if messages, ok := lower["messages"].([]any); ok && hasLLMMessages(messages) {
			return aiMessageMatch("LLM conversation message schema", "messages+role", "llm_http")
		}
		if _, prompt := nonEmptyString(lower["prompt"]); prompt {
			for _, key := range []string{
				"chat_session_id", "conversation_id", "session_id",
			} {
				if _, ok := nonEmptyString(lower[key]); ok {
					return aiMessageMatch(
						"LLM prompt conversation schema",
						"prompt+"+key,
						"llm_http",
					)
				}
			}
		}
		if hasBlockConversationSchema(lower) {
			return aiMessageMatch(
				"block conversation schema",
				"client_meta/model_item_key+messages[].content_block",
				"llm_http",
			)
		}
		if history, ok := lower["chat_history"].([]any); ok && hasCohereChatHistory(history) {
			return aiMessageMatch("Cohere conversation message schema", "chat_history+role/message", "llm_http")
		}
		if modelOK {
			if _, ok := nonEmptyString(lower["prompt"]); ok {
				return aiMessageMatch("LLM completion request schema", "model+prompt", "llm_http")
			}
			if inputHasAIPayload(lower["input"], context) {
				return aiMessageMatch("LLM model input request schema", "model+input", "llm_http")
			}
			if tools, ok := lower["tools"].([]any); ok && len(tools) > 0 {
				return aiMessageMatch("LLM tool request schema", "model+tools", "llm_http")
			}
			if _, stream := lower["stream"].(bool); stream {
				if _, messages := lower["messages"].([]any); messages {
					return aiMessageMatch(
						"LLM streaming request schema",
						"model+messages+stream",
						"llm_http",
					)
				}
			}
		}
		if reason, evidence := responseEnvelopeEvidence(lower); reason != "" {
			return aiMessageMatch(reason, evidence, "llm_http")
		}
		// Telemetry and analytics envelopes can contain log events with generic
		// role/content fields. Recursing into them used to classify OTLP metrics
		// and provider telemetry as model conversations. Only known LLM wrapper
		// containers may be traversed below.
		for _, key := range []string{
			"resourcemetrics", "resourcelogs", "resourcespans",
			"metrics", "events",
		} {
			if _, telemetryEnvelope := lower[key]; telemetryEnvelope {
				return aiBodyMatch{}
			}
		}
		for _, item := range typed {
			if match := classifyJSON(item, context); match.Found {
				return match
			}
		}
	}
	return aiBodyMatch{}
}

func hasBlockConversationSchema(value map[string]any) bool {
	messages, ok := value["messages"].([]any)
	if !ok || len(messages) == 0 {
		return false
	}
	hasContentBlocks := false
	for _, item := range messages {
		message, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if blocks, ok := message["content_block"].([]any); ok && len(blocks) > 0 {
			hasContentBlocks = true
			break
		}
	}
	if !hasContentBlocks {
		return false
	}
	if _, ok := value["client_meta"].(map[string]any); ok {
		return true
	}
	if option, ok := value["option"].(map[string]any); ok {
		if modelConfig, ok := option["model_config"].(map[string]any); ok {
			if model, _ := nonEmptyString(modelConfig["model_item_key"]); model != "" {
				return true
			}
		}
	}
	if aggregate, ok := value["aggregate_params"].(map[string]any); ok {
		if model, _ := nonEmptyString(aggregate["model_item_key"]); model != "" {
			return true
		}
	}
	return false
}

func lowerJSONMap(value map[string]any) map[string]any {
	lower := make(map[string]any, len(value))
	for key, item := range value {
		lower[strings.ToLower(key)] = item
	}
	return lower
}

func aiMessageMatch(reason, evidence, protocol string) aiBodyMatch {
	return aiBodyMatch{
		Found: true, Reason: reason, Evidence: evidence, Protocol: protocol,
	}
}

func isMCPMethod(method string, contextual bool) bool {
	switch method {
	case "tools/call", "sampling/createmessage", "completion/complete":
		return true
	}
	if !contextual {
		return false
	}
	switch method {
	case "initialize", "ping", "tools/list",
		"resources/list", "resources/read", "resources/templates/list",
		"prompts/list", "prompts/get", "roots/list", "logging/setlevel":
		return true
	}
	return strings.HasPrefix(method, "notifications/")
}

func isA2AMethod(method string, contextual bool) bool {
	switch method {
	case "message/send", "message/stream", "agent/getauthenticatedextendedcard":
		return true
	}
	if !contextual {
		return false
	}
	return method == "tasks/get" || method == "tasks/list" ||
		method == "tasks/cancel" ||
		strings.HasPrefix(method, "tasks/pushnotificationconfig/")
}

func hasProtocolToken(value, token string) bool {
	fields := strings.FieldsFunc(strings.ToLower(value), func(current rune) bool {
		switch current {
		case '/', '\\', '.', '-', ':', '_':
			return true
		default:
			return false
		}
	})
	for _, field := range fields {
		if field == token {
			return true
		}
	}
	return false
}

func isLLMRole(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "system", "developer", "user", "assistant", "model", "tool", "function", "chatbot":
		return true
	}
	return false
}

func normalizeLLMRole(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "model" {
		return "assistant"
	}
	if value == "chatbot" {
		return "assistant"
	}
	return value
}

func hasMessagePayload(message map[string]any) bool {
	for _, key := range []string{"content", "text", "message", "arguments", "result", "output"} {
		if value, exists := message[key]; exists && value != nil {
			switch value.(type) {
			case string, []any, map[string]any:
				return true
			}
		}
	}
	for _, key := range []string{"tool_calls", "parts"} {
		if values, ok := message[key].([]any); ok && len(values) > 0 {
			if key == "parts" {
				return hasGeminiParts(values)
			}
			return true
		}
	}
	for _, key := range []string{"function_call", "tool_result", "tool_use", "function_call_output"} {
		if value, ok := message[key].(map[string]any); ok && len(value) > 0 {
			return true
		}
	}
	if value, ok := message["tool_call_id"].(string); ok && strings.TrimSpace(value) != "" {
		return true
	}
	if value, ok := message["tool_use_id"].(string); ok && strings.TrimSpace(value) != "" {
		return true
	}
	return false
}

func hasLLMMessages(messages []any) bool {
	for _, raw := range messages {
		message, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		lower := lowerJSONMap(message)
		if role, _ := lower["role"].(string); isLLMRole(role) && hasMessagePayload(lower) {
			return true
		}
		if reason, _ := standaloneMessageEvidence(lower); reason != "" {
			return true
		}
	}
	return false
}

func hasGeminiContents(contents []any) bool {
	for _, raw := range contents {
		content, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		lower := lowerJSONMap(content)
		if role, _ := lower["role"].(string); role != "" && !isGeminiRole(role) {
			continue
		}
		if parts, ok := lower["parts"].([]any); ok && hasGeminiParts(parts) {
			return true
		}
	}
	return false
}

func hasCohereChatHistory(history []any) bool {
	for _, raw := range history {
		message, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		lower := lowerJSONMap(message)
		role, _ := lower["role"].(string)
		text, _ := lower["message"].(string)
		if isLLMRole(role) && strings.TrimSpace(text) != "" {
			return true
		}
	}
	return false
}

func isGeminiRole(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "user", "model", "function", "system":
		return true
	}
	return false
}

func hasGeminiParts(parts []any) bool {
	for _, raw := range parts {
		part, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		lower := lowerJSONMap(part)
		for _, key := range []string{
			"text", "inline_data", "inlinedata", "file_data", "filedata",
			"function_call", "functioncall", "function_response",
			"functionresponse", "executable_code", "executablecode",
			"code_execution_result", "codeexecutionresult",
		} {
			if value, exists := lower[key]; exists && value != nil {
				switch typed := value.(type) {
				case string:
					if key != "text" || typed != "" || len(lower) > 1 {
						return true
					}
				case map[string]any, []any:
					return true
				}
			}
		}
	}
	return false
}

// standaloneMessageEvidence recognizes message items and content blocks whose
// meaning comes from a standard type field instead of a role. These shapes are
// used by Anthropic content blocks, OpenAI Responses items, and tool-result
// continuations where the original user/assistant role is not repeated.
func standaloneMessageEvidence(message map[string]any) (string, string) {
	kind, ok := nonEmptyString(message["type"])
	if !ok {
		return "", ""
	}
	kind = strings.ToLower(strings.TrimSpace(kind))
	switch kind {
	case "tool_result":
		if hasAnyNonEmptyString(message, "tool_use_id", "tool_call_id", "call_id") ||
			hasMessagePayload(message) {
			return "LLM tool-result content block", "type=tool_result"
		}
	case "tool_use":
		if hasAnyNonEmptyString(message, "id", "name") &&
			(message["input"] != nil || message["arguments"] != nil) {
			return "LLM tool-use content block", "type=tool_use"
		}
	case "function_call", "custom_tool_call", "computer_call":
		if hasAnyNonEmptyString(message, "call_id", "id", "name") &&
			(message["arguments"] != nil || message["input"] != nil) {
			return "LLM function-call message", "type=" + kind
		}
	case "function_call_output", "custom_tool_call_output",
		"computer_call_output", "local_shell_call_output":
		if hasAnyNonEmptyString(message, "call_id", "id") && message["output"] != nil {
			return "LLM function-result message", "type=" + kind
		}
	}
	return "", ""
}

func hasAnyNonEmptyString(value map[string]any, keys ...string) bool {
	for _, key := range keys {
		if text, ok := nonEmptyString(value[key]); ok && text != "" {
			return true
		}
	}
	return false
}

func nonEmptyString(value any) (string, bool) {
	text, ok := value.(string)
	text = strings.TrimSpace(text)
	return text, ok && text != ""
}

func inputHasAIPayload(value any, context aiClassifyContext) bool {
	switch typed := value.(type) {
	case string:
		return strings.TrimSpace(typed) != ""
	case []any:
		if len(typed) == 0 {
			return false
		}
		embeddingInputs := true
		for _, item := range typed {
			if _, ok := nonEmptyString(item); !ok {
				embeddingInputs = false
			}
			if classifyJSON(item, context).Found ||
				isResponsesInputItem(item) {
				return true
			}
		}
		return embeddingInputs
	case map[string]any:
		return classifyJSON(typed, context).Found || isResponsesInputItem(typed)
	}
	return false
}

// isResponsesInputItem recognizes the structured Responses API item types
// that do not themselves contain a role/content message. Generic arrays such
// as form rows or document records must not become AI evidence merely because
// their parent object also contains a "model" field.
func isResponsesInputItem(value any) bool {
	item, ok := value.(map[string]any)
	if !ok {
		return false
	}
	kind, ok := nonEmptyString(item["type"])
	if !ok {
		return false
	}
	switch strings.ToLower(kind) {
	case "message":
		lower := lowerJSONMap(item)
		role, _ := lower["role"].(string)
		return isLLMRole(role) && hasMessagePayload(lower)
	case "input_text", "input_image", "input_file",
		"reasoning", "item_reference",
		"function_call", "function_call_output",
		"custom_tool_call", "custom_tool_call_output",
		"computer_call", "computer_call_output",
		"file_search_call", "web_search_call",
		"code_interpreter_call", "image_generation_call",
		"local_shell_call", "local_shell_call_output":
		return true
	}
	return false
}

func responseEnvelopeEvidence(value map[string]any) (string, string) {
	if choices, ok := value["choices"].([]any); ok && hasOpenAIChoices(choices) {
		return "OpenAI chat response schema", "choices+message/delta"
	}
	if candidates, ok := value["candidates"].([]any); ok && hasGeminiCandidates(candidates) {
		return "Gemini generate-content response schema", "candidates+content/parts"
	}
	kind, _ := nonEmptyString(value["type"])
	kind = strings.ToLower(strings.TrimSpace(kind))
	switch kind {
	case "message_start":
		if message, ok := value["message"].(map[string]any); ok {
			lower := lowerJSONMap(message)
			if role, _ := lower["role"].(string); isLLMRole(role) && hasMessagePayload(lower) {
				return "Anthropic stream message schema", "type=message_start"
			}
		}
	case "content_block_start":
		if block, ok := value["content_block"].(map[string]any); ok {
			blockKind, _ := nonEmptyString(block["type"])
			switch strings.ToLower(strings.TrimSpace(blockKind)) {
			case "text", "tool_use", "thinking", "redacted_thinking",
				"server_tool_use", "web_search_tool_result":
				return "Anthropic stream content block", "type=content_block_start"
			}
		}
	case "content_block_delta":
		if delta, ok := value["delta"].(map[string]any); ok {
			deltaKind, _ := nonEmptyString(delta["type"])
			switch strings.ToLower(strings.TrimSpace(deltaKind)) {
			case "text_delta", "input_json_delta", "thinking_delta",
				"signature_delta", "citations_delta":
				return "Anthropic stream content delta", "type=content_block_delta"
			}
		}
	case "response.output_text.delta", "response.output_text.done",
		"response.function_call_arguments.delta",
		"response.function_call_arguments.done":
		if _, ok := nonEmptyString(value["delta"]); ok &&
			(hasAnyNonEmptyString(value, "item_id") || value["output_index"] != nil) {
			return "OpenAI Responses stream event", "type=" + kind
		}
	case "response.created", "response.completed":
		if response, ok := value["response"].(map[string]any); ok {
			lowerResponse := lowerJSONMap(response)
			object, _ := nonEmptyString(lowerResponse["object"])
			if object == "response" && hasAnyNonEmptyString(lowerResponse, "model") {
				return "OpenAI Responses lifecycle event", "type=" + kind
			}
		}
	}
	return "", ""
}

func hasGeminiCandidates(candidates []any) bool {
	for _, raw := range candidates {
		candidate, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		lower := lowerJSONMap(candidate)
		content, ok := lower["content"].(map[string]any)
		if !ok {
			continue
		}
		content = lowerJSONMap(content)
		if parts, ok := content["parts"].([]any); ok && hasGeminiParts(parts) {
			return true
		}
	}
	return false
}

func hasOpenAIChoices(choices []any) bool {
	for _, raw := range choices {
		choice, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		lower := lowerJSONMap(choice)
		if message, ok := lower["message"].(map[string]any); ok {
			message = lowerJSONMap(message)
			role, _ := message["role"].(string)
			if isLLMRole(role) && hasMessagePayload(message) {
				return true
			}
		}
		if delta, ok := lower["delta"].(map[string]any); ok {
			delta = lowerJSONMap(delta)
			role, _ := delta["role"].(string)
			if role != "" && isLLMRole(role) && hasMessagePayload(delta) {
				return true
			}
			if hasOpenAIStreamDelta(delta) {
				return true
			}
		}
	}
	return false
}

func hasOpenAIStreamDelta(delta map[string]any) bool {
	for _, key := range []string{"content", "refusal", "reasoning_content"} {
		if value, ok := delta[key]; ok && value != nil {
			switch typed := value.(type) {
			case string:
				if typed != "" {
					return true
				}
			case []any:
				if len(typed) > 0 {
					return true
				}
			}
		}
	}
	if calls, ok := delta["tool_calls"].([]any); ok && len(calls) > 0 {
		return true
	}
	if call, ok := delta["function_call"].(map[string]any); ok && len(call) > 0 {
		return true
	}
	return false
}


func normalizeHost(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	return strings.TrimSuffix(strings.Trim(value, "[]"), ".")
}

func normalizePath(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "/"
	}
	if index := strings.IndexByte(value, '?'); index >= 0 {
		value = value[:index]
	}
	return value
}
