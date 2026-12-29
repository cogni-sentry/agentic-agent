package sessionproto

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

// Analyze normalizes a request/response exchange. Protocol detection is based
// on content schema rather than hostname or endpoint ownership.
func Analyze(
	requestBody, responseBody []byte,
	requestHeaders, responseHeaders map[string][]string,
	statusCode int,
) Analysis {
	request := AnalyzeRequest(requestBody)
	response := analyzeResponseWithHint(
		responseBody,
		headerFirst(responseHeaders, "Content-Type"),
		statusCode,
		request.API,
	)
	merged := mergeExchange(request, response)
	switch {
	case statusCode == http.StatusSwitchingProtocols ||
		strings.EqualFold(headerFirst(responseHeaders, "Upgrade"), "websocket"):
		merged.Transport = TransportWebSocket
	case len(responseHeaders) == 0 && len(requestHeaders) == 0:
		// Content-based detection already handled SSE. Keep the JSON default
		// for direct unit callers that do not provide headers.
	}
	if merged.Transport == TransportSSE || merged.Transport == TransportWebSocket {
		merged.addFeature("streaming")
	}
	merged.finish()
	return merged
}

// AnalyzeRequest analyzes one request body without relying on a URL or host.
func AnalyzeRequest(body []byte) Analysis {
	value, ok := decodeJSONObject(body)
	if !ok {
		return Analysis{
			API: APIUnknown, RequestAPI: APIUnknown,
			Transport: TransportUnknown, Confidence: ConfidenceUnknown,
		}
	}
	analysis := AnalyzeRequestValue(value)
	analysis.finish()
	return analysis
}

// AnalyzeRequestValue is AnalyzeRequest for a caller that already decoded the
// request JSON object.
func AnalyzeRequestValue(value map[string]any) Analysis {
	analysis := Analysis{
		API: APIUnknown, RequestAPI: APIUnknown,
		Transport: TransportHTTPJSON, Confidence: ConfidenceUnknown,
	}
	if len(value) == 0 {
		return analysis
	}
	if method := lowerString(value["method"]); method != "" && value["jsonrpc"] != nil {
		switch {
		case isMCPMethod(method):
			analysis.API, analysis.RequestAPI = APIMCP, APIMCP
			analysis.Confidence = ConfidenceCertain
			analysis.addEvidence("JSON-RPC MCP method")
			analysis.addFeature("json_rpc")
			analysis.addFeature("mcp_method:" + method)
			appendJSONRPCMethod(&analysis, method, value["params"])
			analysis.finish()
			return analysis
		case isA2AMethod(method):
			analysis.API, analysis.RequestAPI = APIA2A, APIA2A
			analysis.Confidence = ConfidenceCertain
			analysis.addEvidence("JSON-RPC A2A method")
			analysis.addFeature("json_rpc")
			analysis.addFeature("a2a_method:" + method)
			appendJSONRPCBlock(&analysis, method, value["params"])
			analysis.finish()
			return analysis
		}
	}

	api, confidence := detectRequestAPI(value, &analysis)
	analysis.API, analysis.RequestAPI = api, api
	analysis.Confidence = confidence
	if model := trimmedString(value["model"]); model != "" {
		analysis.Model = identifier(model, maxNameBytes)
	}
	appendDeclaredTools(&analysis, api, value["tools"])

	switch api {
	case APIOpenAIChat:
		appendChatMessages(&analysis, "request", value["messages"])
	case APIOpenAIResponses:
		if instructions := value["instructions"]; instructions != nil {
			appendGenericContent(&analysis, "request", "system", instructions)
		}
		appendResponsesItems(&analysis, "request", value["input"])
	case APIAnthropicMessage:
		if system := value["system"]; system != nil {
			appendGenericContent(&analysis, "request", "system", system)
		}
		appendAnthropicMessages(&analysis, "request", value["messages"])
	case APIGeminiGenerate:
		if system := value["systemInstruction"]; system != nil {
			appendGeminiContent(&analysis, "request", "system", system)
		} else if system := value["system_instruction"]; system != nil {
			appendGeminiContent(&analysis, "request", "system", system)
		}
		appendGeminiContents(&analysis, "request", value["contents"])
	default:
		// A legacy completion request has no transcript, but still carries
		// useful protocol metadata.
		if prompt := value["prompt"]; prompt != nil {
			appendGenericContent(&analysis, "request", "user", prompt)
		}
	}
	analysis.finish()
	return analysis
}

// AnalyzeResponse analyzes a JSON, SSE or chunked JSON response body. Because
// an error or JSON-RPC response can be ambiguous without its request, callers
// with the paired request should use Analyze or AnalyzeExchange.
func AnalyzeResponse(body []byte, contentType string, statusCode int) Analysis {
	analysis := analyzeResponseWithHint(body, contentType, statusCode, APIUnknown)
	analysis.finish()
	return analysis
}

// AnalyzeResponseWithHint uses the paired request's dialect to disambiguate
// JSON-RPC responses. Generic JSON-RPC responses do not repeat a method name,
// so inspecting the response alone cannot safely distinguish MCP from A2A.
func AnalyzeResponseWithHint(
	body []byte,
	contentType string,
	statusCode int,
	hint API,
) Analysis {
	analysis := analyzeResponseWithHint(body, contentType, statusCode, hint)
	analysis.finish()
	return analysis
}

// AnalyzeExchange is an alias with a name that makes pairing explicit at call
// sites.
func AnalyzeExchange(
	requestBody, responseBody []byte,
	requestHeaders, responseHeaders map[string][]string,
	statusCode int,
) Analysis {
	return Analyze(
		requestBody, responseBody,
		requestHeaders, responseHeaders, statusCode,
	)
}

func analyzeResponseWithHint(
	body []byte,
	contentType string,
	statusCode int,
	hint API,
) Analysis {
	analysis := Analysis{
		API: APIUnknown, ResponseAPI: APIUnknown,
		Transport: TransportHTTPJSON, Confidence: ConfidenceUnknown,
	}
	if statusCode >= 400 && analysis.Error == nil {
		analysis.Error = &Error{Status: statusCode}
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		if hint == APIMCP || hint == APIA2A {
			analysis.API, analysis.ResponseAPI = hint, hint
			analysis.Confidence = ConfidenceLikely
			analysis.addEvidence("empty response paired with request dialect")
		}
		analysis.finish()
		return analysis
	}
	isSSE := strings.Contains(strings.ToLower(contentType), "text/event-stream") ||
		LooksLikeSSE(trimmed)
	if isSSE {
		analysis.Transport = TransportSSE
		events := readSSEEvents(trimmed)
		api, confidence := detectSSEAPI(events, hint, &analysis)
		analysis.API, analysis.ResponseAPI = api, api
		analysis.Confidence = confidence
		parseSSE(&analysis, api, events)
		analysis.finish()
		return analysis
	}
	value, ok := decodeJSONObject(trimmed)
	if !ok {
		if chunks := decodeJSONObjectLines(trimmed); len(chunks) > 0 {
			api, confidence := detectChunkAPI(chunks, hint, &analysis)
			analysis.API, analysis.ResponseAPI = api, api
			analysis.Confidence = confidence
			analysis.addEvidence("newline-delimited JSON response chunks")
			analysis.addFeature("chunked_json")
			for _, chunk := range chunks {
				parseResponseJSON(&analysis, api, chunk)
			}
			analysis.finish()
			return analysis
		}
		if hint == APIMCP || hint == APIA2A {
			analysis.API, analysis.ResponseAPI = hint, hint
			analysis.Confidence = ConfidenceLikely
			analysis.addEvidence("opaque response paired with JSON-RPC request")
		}
		analysis.finish()
		return analysis
	}
	api, confidence := detectResponseAPI(value, hint, &analysis)
	analysis.API, analysis.ResponseAPI = api, api
	analysis.Confidence = confidence
	parseResponseJSON(&analysis, api, value)
	analysis.finish()
	return analysis
}

func mergeExchange(request, response Analysis) Analysis {
	merged := request
	merged.TransferFromResponse(response)
	merged.MergeProtocolMetadata(request, response)
	return merged
}

// TransferFromResponse copies response-side data into a request analysis.
func (analysis *Analysis) TransferFromResponse(response Analysis) {
	if analysis == nil {
		return
	}
	if response.Transport != "" && response.Transport != TransportUnknown {
		analysis.Transport = response.Transport
	}
	if response.Model != "" {
		analysis.Model = response.Model
	}
	if response.StopReason != "" {
		analysis.StopReason = response.StopReason
	}
	if response.RawStopReason != "" {
		analysis.RawStopReason = response.RawStopReason
	}
	if response.RequestID != "" {
		analysis.RequestID = response.RequestID
	}
	if response.ResponseID != "" {
		analysis.ResponseID = response.ResponseID
	}
	if response.Error != nil {
		if analysis.Error == nil {
			copied := *response.Error
			analysis.Error = &copied
		} else {
			if analysis.Error.Code == "" {
				analysis.Error.Code = response.Error.Code
			}
			if analysis.Error.Type == "" {
				analysis.Error.Type = response.Error.Type
			}
			if analysis.Error.Status == 0 {
				analysis.Error.Status = response.Error.Status
			}
			if response.Error.MessageLength > analysis.Error.MessageLength {
				analysis.Error.MessageLength = response.Error.MessageLength
			}
		}
	}
	analysis.Evidence = append(analysis.Evidence, response.Evidence...)
	analysis.Features = append(analysis.Features, response.Features...)
	for _, block := range response.Blocks {
		analysis.addBlock(block)
	}
	analysis.Truncated = analysis.Truncated || response.Truncated
}

// MergeProtocolMetadata combines a request analysis with a response analysis.
func (analysis *Analysis) MergeProtocolMetadata(request, response Analysis) {
	if analysis == nil {
		return
	}
	requestAPI := request.RequestAPI
	if requestAPI == "" || requestAPI == APIUnknown {
		requestAPI = request.API
	}
	responseAPI := response.ResponseAPI
	if responseAPI == "" || responseAPI == APIUnknown {
		responseAPI = response.API
	}
	analysis.RequestAPI = requestAPI
	analysis.ResponseAPI = responseAPI
	responseDecidesAmbiguousRequest :=
		response.Confidence == ConfidenceCertain &&
			request.Confidence != ConfidenceCertain &&
			requestAPI != "" && requestAPI != APIUnknown &&
			responseAPI != "" && responseAPI != APIUnknown
	switch {
	case responseDecidesAmbiguousRequest:
		analysis.API = responseAPI
	case requestAPI != "" && requestAPI != APIUnknown:
		analysis.API = requestAPI
	case responseAPI != "" && responseAPI != APIUnknown:
		analysis.API = responseAPI
	default:
		analysis.API = APIUnknown
	}
	if response.Confidence == ConfidenceCertain || analysis.Confidence == ConfidenceUnknown {
		if response.Confidence != ConfidenceUnknown {
			analysis.Confidence = response.Confidence
		}
	}
	if requestAPI != "" && requestAPI != APIUnknown &&
		responseAPI != "" && responseAPI != APIUnknown &&
		requestAPI != responseAPI &&
		!bothJSONRPC(requestAPI, responseAPI) &&
		!responseDecidesAmbiguousRequest {
		analysis.addFeature("protocol_translation")
		analysis.addEvidence("request and response dialects differ")
	}
	analysis.finish()
}

func bothJSONRPC(left, right API) bool {
	return (left == APIMCP || left == APIA2A) && (right == APIMCP || right == APIA2A)
}

func detectRequestAPI(value map[string]any, analysis *Analysis) (API, Confidence) {
	if messages, ok := value["messages"].([]any); ok && len(messages) > 0 {
		// max_tokens is shared by OpenAI Chat-compatible APIs. It only has
		// discriminative value together with an Anthropic-specific top-level
		// or content-block schema.
		anthropicEvidence := value["system"] != nil || value["anthropic_version"] != nil ||
			messagesContainAnthropicBlocks(messages)
		if anthropicEvidence {
			analysis.addEvidence("messages with Anthropic system/content-block schema")
			return APIAnthropicMessage, ConfidenceCertain
		}
		model := strings.ToLower(strings.TrimSpace(lowerString(value["model"])))
		modelCompatible := model == "" || strings.Contains(model, "claude") ||
			strings.Contains(model, "anthropic")
		if value["max_tokens"] != nil && modelCompatible &&
			messagesUseTypedContentArrays(messages) {
			analysis.addEvidence("messages with Anthropic-compatible max_tokens/content-array schema")
			return APIAnthropicMessage, ConfidenceLikely
		}
		analysis.addEvidence("messages array")
		return APIOpenAIChat, ConfidenceCertain
	}
	if contents, ok := value["contents"].([]any); ok && (len(contents) > 0 || value["generationConfig"] != nil) {
		analysis.addEvidence("contents/parts request schema")
		return APIGeminiGenerate, ConfidenceCertain
	}
	if _, exists := value["input"]; exists &&
		(value["instructions"] != nil || value["output"] != nil || value["stream"] != nil ||
			isResponsesInput(value["input"])) {
		analysis.addEvidence("Responses input/instructions schema")
		return APIOpenAIResponses, ConfidenceCertain
	}
	if value["prompt"] != nil && value["model"] != nil {
		analysis.addEvidence("legacy prompt/model completion schema")
		return APIOpenAIChat, ConfidenceLikely
	}
	return APIUnknown, ConfidenceUnknown
}

func isResponsesInput(value any) bool {
	switch typed := value.(type) {
	case string:
		return true
	case []any:
		for _, item := range typed {
			object, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if object["type"] != nil || object["role"] != nil || object["content"] != nil {
				return true
			}
		}
	}
	return false
}

func messagesContainAnthropicBlocks(messages []any) bool {
	for _, raw := range messages {
		message, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		blocks, ok := message["content"].([]any)
		if !ok {
			continue
		}
		for _, rawBlock := range blocks {
			block, ok := rawBlock.(map[string]any)
			if !ok {
				continue
			}
			switch lowerString(block["type"]) {
			case "thinking", "redacted_thinking",
				"server_tool_use", "web_search_tool_result", "web_fetch_tool_result":
				return true
			}
		}
	}
	return false
}

func messagesUseTypedContentArrays(messages []any) bool {
	if len(messages) == 0 {
		return false
	}
	for _, raw := range messages {
		message, ok := raw.(map[string]any)
		if !ok {
			return false
		}
		role := strings.ToLower(strings.TrimSpace(lowerString(message["role"])))
		if role != "user" && role != "assistant" {
			return false
		}
		blocks, ok := message["content"].([]any)
		if !ok || len(blocks) == 0 {
			return false
		}
		for _, rawBlock := range blocks {
			block, ok := rawBlock.(map[string]any)
			if !ok || strings.TrimSpace(lowerString(block["type"])) == "" {
				return false
			}
		}
	}
	return true
}

func detectResponseAPI(value map[string]any, hint API, analysis *Analysis) (API, Confidence) {
	if method := lowerString(value["method"]); method != "" && value["jsonrpc"] != nil {
		switch {
		case isMCPMethod(method):
			analysis.addEvidence("JSON-RPC MCP method")
			return APIMCP, ConfidenceCertain
		case isA2AMethod(method):
			analysis.addEvidence("JSON-RPC A2A method")
			return APIA2A, ConfidenceCertain
		}
	}
	if value["choices"] != nil {
		analysis.addEvidence("choices array")
		return APIOpenAIChat, ConfidenceCertain
	}
	if value["candidates"] != nil || value["usageMetadata"] != nil {
		analysis.addEvidence("Gemini candidates/usageMetadata schema")
		return APIGeminiGenerate, ConfidenceCertain
	}
	if api, strong := detectAnthropicResponse(value); strong {
		analysis.addEvidence("Anthropic message/content-block schema")
		return api, ConfidenceCertain
	}
	if api, strong := detectResponsesResponse(value); strong {
		analysis.addEvidence("Responses output/status schema")
		return api, ConfidenceCertain
	}
	if (hint == APIMCP || hint == APIA2A) && value["jsonrpc"] != nil {
		analysis.addEvidence("JSON-RPC response paired with request dialect")
		return hint, ConfidenceCertain
	}
	if hint != "" && hint != APIUnknown {
		analysis.addEvidence("response paired with request dialect")
		return hint, ConfidenceLikely
	}
	return APIUnknown, ConfidenceUnknown
}

func detectAnthropicResponse(value map[string]any) (API, bool) {
	if lowerString(value["type"]) == "message" {
		return APIAnthropicMessage, true
	}
	if value["stop_reason"] != nil {
		if _, ok := value["content"].([]any); ok {
			return APIAnthropicMessage, true
		}
	}
	return APIUnknown, false
}

func detectResponsesResponse(value map[string]any) (API, bool) {
	kind := lowerString(value["object"])
	if kind == "response" || value["output"] != nil && value["status"] != nil {
		return APIOpenAIResponses, true
	}
	if value["incomplete_details"] != nil && value["output"] != nil {
		return APIOpenAIResponses, true
	}
	return APIUnknown, false
}

func detectChunkAPI(chunks []map[string]any, hint API, analysis *Analysis) (API, Confidence) {
	for _, chunk := range chunks {
		if api, confidence := detectResponseAPI(chunk, hint, analysis); api != APIUnknown {
			return api, confidence
		}
	}
	return hint, ConfidenceLikely
}

type sseEvent struct {
	Name string
	Data string
}

// SSEEvent is one decoded server-sent event. Per the SSE specification, every
// data line contributes one line to Data and multiple lines in the same event
// are joined with a newline before the payload is decoded as JSON.
type SSEEvent struct {
	Name string
	Data string
}

// ParseSSEEvents decodes event boundaries without assuming that each data
// line contains a complete JSON document. Protocol adapters and analytics
// must use this shared decoder so a valid multi-line JSON-RPC event cannot be
// present in one representation and missing from another.
func ParseSSEEvents(body []byte) []SSEEvent {
	name := ""
	var data []string
	events := make([]SSEEvent, 0, 16)
	flush := func() {
		if len(data) > 0 {
			events = append(events, SSEEvent{
				Name: name, Data: strings.Join(data, "\n"),
			})
		}
		name = ""
		data = nil
	}
	for _, line := range sseLines(body) {
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, "event:") {
			name = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			continue
		}
		if strings.HasPrefix(line, "data:") {
			data = append(data, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
		}
	}
	flush()
	return events
}

func readSSEEvents(body []byte) []sseEvent {
	events := ParseSSEEvents(body)
	result := make([]sseEvent, len(events))
	for index, event := range events {
		result[index] = sseEvent{Name: event.Name, Data: event.Data}
	}
	return result
}

// LooksLikeSSE differentiates actual SSE fields from ordinary JSON that
// happens to contain text such as "metadata:" inside a string. A complete JSON
// envelope wins because valid JSON cannot also be a stream of event fields.
func LooksLikeSSE(body []byte) bool {
	trimmed := bytes.TrimSpace(stripSSEBOM(body))
	if len(trimmed) == 0 || json.Valid(trimmed) {
		return false
	}
	for _, line := range sseLines(trimmed) {
		line = strings.TrimLeft(line, " \t")
		if strings.HasPrefix(line, "data:") ||
			strings.HasPrefix(line, "event:") {
			return true
		}
	}
	return false
}

// stripSSEBOM removes exactly one UTF-8 byte-order mark at the start of a
// decoded event stream. A BOM anywhere else is ordinary field data.
func stripSSEBOM(body []byte) []byte {
	return bytes.TrimPrefix(body, []byte{0xef, 0xbb, 0xbf})
}

// sseLines splits an event stream using the three logical line endings allowed
// by the SSE specification: LF, CRLF, and CR. It returns strings so protocol
// adapters can preserve each event's decoded field values without assuming
// that every event is a complete line of JSON.
func sseLines(body []byte) []string {
	body = stripSSEBOM(body)
	lines := make([]string, 0, bytes.Count(body, []byte{'\n'})+1)
	start := 0
	for index := 0; index < len(body); index++ {
		switch body[index] {
		case '\r':
			lines = append(lines, string(body[start:index]))
			if index+1 < len(body) && body[index+1] == '\n' {
				index++
			}
			start = index + 1
		case '\n':
			lines = append(lines, string(body[start:index]))
			start = index + 1
		}
	}
	if start < len(body) {
		lines = append(lines, string(body[start:]))
	}
	return lines
}

func detectSSEAPI(events []sseEvent, hint API, analysis *Analysis) (API, Confidence) {
	for _, item := range events {
		if strings.TrimSpace(item.Data) == "" || strings.TrimSpace(item.Data) == "[DONE]" {
			continue
		}
		value, ok := decodeJSONObject([]byte(item.Data))
		if !ok {
			continue
		}
		eventType := lowerString(value["type"])
		eventName := strings.ToLower(strings.TrimSpace(item.Name))
		switch {
		case strings.HasPrefix(eventType, "response.") ||
			strings.HasPrefix(eventName, "response."):
			analysis.addEvidence("Responses SSE event type")
			return APIOpenAIResponses, ConfidenceCertain
		case eventType == "message_start" || eventType == "content_block_start" ||
			eventType == "content_block_delta" || eventType == "message_delta" ||
			eventType == "message_stop" || eventName == "message_start" ||
			eventName == "content_block_delta":
			analysis.addEvidence("Anthropic Messages SSE event type")
			return APIAnthropicMessage, ConfidenceCertain
		case value["choices"] != nil:
			analysis.addEvidence("Chat Completions SSE choices delta")
			return APIOpenAIChat, ConfidenceCertain
		case value["candidates"] != nil || value["usageMetadata"] != nil:
			analysis.addEvidence("Gemini candidates SSE chunk")
			return APIGeminiGenerate, ConfidenceCertain
		}
	}
	if hint != "" && hint != APIUnknown {
		analysis.addEvidence("SSE paired with request dialect")
		return hint, ConfidenceLikely
	}
	return APIUnknown, ConfidenceUnknown
}

func parseSSE(analysis *Analysis, api API, events []sseEvent) {
	switch api {
	case APIOpenAIChat:
		parseChatSSE(analysis, events)
	case APIOpenAIResponses:
		parseResponsesSSE(analysis, events)
	case APIAnthropicMessage:
		parseAnthropicSSE(analysis, events)
	case APIGeminiGenerate:
		parseGeminiSSE(analysis, events)
	case APIMCP, APIA2A:
		parseJSONRPCSSE(analysis, api, events)
	default:
		for _, item := range events {
			if strings.TrimSpace(item.Data) == "[DONE]" {
				analysis.addEvidence("SSE [DONE] completion")
			}
		}
	}
}

func parseJSONRPCSSE(analysis *Analysis, api API, events []sseEvent) {
	for _, item := range events {
		data := strings.TrimSpace(item.Data)
		if data == "" {
			continue
		}
		if data == "[DONE]" {
			analysis.addEvidence("SSE [DONE] completion")
			continue
		}
		value, ok := decodeJSONObject([]byte(data))
		if !ok {
			continue
		}
		parseResponseJSON(analysis, api, value)
	}
}

func parseResponseJSON(analysis *Analysis, api API, value map[string]any) {
	switch api {
	case APIOpenAIChat:
		appendChatResponse(analysis, value)
	case APIOpenAIResponses:
		appendResponsesResponse(analysis, value)
	case APIAnthropicMessage:
		appendAnthropicResponse(analysis, value)
	case APIGeminiGenerate:
		appendGeminiResponse(analysis, value)
	case APIMCP, APIA2A:
		appendJSONRPCResponse(analysis, api, value)
	default:
		appendGenericError(analysis, value["error"])
	}
	appendGenericError(analysis, value["error"])
}

func appendJSONRPCMethod(analysis *Analysis, method string, params any) {
	switch method {
	case "tools/call":
		object, _ := params.(map[string]any)
		name := trimmedString(object["name"])
		analysis.addBlock(Block{
			Direction: "request", Role: "client", Kind: BlockToolCall,
			Name: name, Bytes: encodedLength(object["arguments"]),
		})
	case "sampling/createmessage":
		object, _ := params.(map[string]any)
		if systemPrompt := object["systemPrompt"]; systemPrompt != nil {
			appendGenericContent(analysis, "request", "system", systemPrompt)
		}
		if messages, ok := object["messages"].([]any); ok {
			for _, raw := range messages {
				message, _ := raw.(map[string]any)
				appendGenericContent(
					analysis, "request",
					normalizeRole(trimmedString(message["role"]), "user"),
					message["content"],
				)
			}
		}
	case "completion/complete":
		object, _ := params.(map[string]any)
		argument, _ := object["argument"].(map[string]any)
		if value := argument["value"]; value != nil {
			appendGenericContent(analysis, "request", "user", value)
		}
	default:
		appendJSONRPCBlock(analysis, method, params)
	}
}

func appendJSONRPCBlock(analysis *Analysis, method string, params any) {
	if method == "notifications/progress" || method == "notifications/message" {
		return
	}
	analysis.addBlock(Block{
		Direction: "request", Role: "client", Kind: BlockUnknown,
		Name: method, Bytes: encodedLength(params),
	})
}

func appendJSONRPCResponse(analysis *Analysis, api API, value map[string]any) {
	if id := scalarString(value["id"]); id != "" && analysis.ResponseID == "" {
		analysis.ResponseID = identifier(id, maxIdentifierBytes)
	}
	if result, ok := value["result"].(map[string]any); ok {
		switch api {
		case APIMCP:
			if content, ok := result["content"].([]any); ok {
				for _, item := range content {
					object, _ := item.(map[string]any)
					switch lowerString(object["type"]) {
					case "text":
						analysis.addBlock(Block{
							Direction: "response", Role: "tool", Kind: BlockText,
							Bytes: encodedLength(object["text"]),
						})
					case "image", "audio":
						kind, fallback := geminiMediaKind(lowerString(object["mimeType"]))
						if kind == "" {
							kind = BlockFile
						}
						analysis.addBlock(Block{
							Direction: "response", Role: "tool", Kind: kind,
							Name: fallback, Bytes: encodedLength(object["data"]),
						})
					case "resource":
						analysis.addBlock(Block{
							Direction: "response", Role: "tool", Kind: BlockFile,
							Bytes: encodedLength(object["resource"]),
						})
					default:
						analysis.addBlock(Block{
							Direction: "response", Role: "tool", Kind: BlockUnknown,
							Bytes: encodedLength(item),
						})
					}
				}
			} else if content, ok := result["content"].(map[string]any); ok {
				appendGenericContent(
					analysis, "response",
					normalizeRole(trimmedString(result["role"]), "assistant"),
					content,
				)
			}
			if completion, ok := result["completion"].(map[string]any); ok {
				if values, ok := completion["values"].([]any); ok {
					for _, value := range values {
						appendGenericContent(analysis, "response", "assistant", value)
					}
				}
			}
		case APIA2A:
			appendA2AResponseParts(analysis, result["parts"])
			if artifacts, ok := result["artifacts"].([]any); ok {
				for _, item := range artifacts {
					artifact, _ := item.(map[string]any)
					appendA2AResponseParts(analysis, artifact["parts"])
				}
			}
			if artifact, ok := result["artifact"].(map[string]any); ok {
				appendA2AResponseParts(analysis, artifact["parts"])
			}
			state := ""
			if status, ok := result["status"].(map[string]any); ok {
				state = trimmedString(status["state"])
			}
			if state != "" {
				applyStop(analysis, APIA2A, state)
			} else if final, _ := result["final"].(bool); final {
				applyStop(analysis, APIA2A, "completed")
			} else if _, directMessage := result["parts"].([]any); directMessage &&
				trimmedString(result["role"]) != "" {
				// A synchronous message/send response may return Message rather
				// than Task. A direct Message is the terminal response.
				applyStop(analysis, APIA2A, "completed")
			}
		}
	}
	appendGenericError(analysis, value["error"])
}

func appendA2AResponseParts(analysis *Analysis, raw any) {
	parts, _ := raw.([]any)
	for _, item := range parts {
		part, _ := item.(map[string]any)
		kind := a2aPartKind(part)
		switch kind {
		case "", "text":
			if text, ok := part["text"].(string); ok && strings.TrimSpace(text) != "" {
				analysis.addBlock(Block{
					Direction: "response", Role: "assistant", Kind: BlockText,
					Bytes: encodedLength(text),
				})
			}
		case "file", "url":
			name := trimmedString(part["name"])
			bytes := encodedLength(part)
			if file, ok := part["file"].(map[string]any); ok {
				name = firstNonEmpty(trimmedString(file["name"]), name)
				bytes = encodedLength(file)
			}
			analysis.addBlock(Block{
				Direction: "response", Role: "assistant", Kind: BlockFile,
				Name: name, Bytes: bytes,
			})
		case "data":
			analysis.addBlock(Block{
				Direction: "response", Role: "assistant", Kind: BlockUnknown,
				Name: "data", Bytes: encodedLength(part["data"]),
			})
		default:
			analysis.addBlock(Block{
				Direction: "response", Role: "assistant", Kind: BlockUnknown,
				Name: kind, Bytes: encodedLength(part),
			})
		}
	}
}

func a2aPartKind(part map[string]any) string {
	kind := lowerString(part["kind"])
	if kind == "" {
		// Preserve compatibility with persisted traffic produced before the
		// official A2A Part discriminator was recognized.
		kind = lowerString(part["type"])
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

func appendDeclaredTools(analysis *Analysis, api API, raw any) {
	tools, ok := raw.([]any)
	if !ok {
		return
	}
	for _, item := range tools {
		object, ok := item.(map[string]any)
		if !ok {
			continue
		}
		switch api {
		case APIOpenAIChat:
			if function, ok := object["function"].(map[string]any); ok {
				analysis.addTool(Tool{Name: trimmedString(function["name"]), Kind: "function"})
			} else if object["type"] != nil {
				kind := lowerString(object["type"])
				analysis.addTool(Tool{
					Name: firstNonEmpty(trimmedString(object["name"]), kind),
					Kind: kind,
				})
			}
		case APIOpenAIResponses:
			kind := lowerString(object["type"])
			if kind == "function" {
				analysis.addTool(Tool{Name: trimmedString(object["name"]), Kind: "function"})
			} else if name := trimmedString(object["name"]); name != "" {
				analysis.addTool(Tool{Name: name, Kind: kind})
			} else if kind != "" {
				analysis.addTool(Tool{Name: kind, Kind: "server"})
			}
		case APIAnthropicMessage:
			kind := lowerString(object["type"])
			name := trimmedString(object["name"])
			if name == "" {
				name = kind
			}
			if kind == "" {
				kind = "custom"
			}
			analysis.addTool(Tool{Name: name, Kind: kind})
		case APIGeminiGenerate:
			if declarations, ok := object["functionDeclarations"].([]any); ok {
				for _, rawDeclaration := range declarations {
					declaration, _ := rawDeclaration.(map[string]any)
					analysis.addTool(Tool{
						Name: trimmedString(declaration["name"]), Kind: "function",
					})
				}
				continue
			}
			for key := range object {
				if key != "functionDeclarations" {
					analysis.addTool(Tool{Name: key, Kind: "server"})
				}
			}
		}
	}
}

func appendChatMessages(analysis *Analysis, direction string, raw any) {
	messages, ok := raw.([]any)
	if !ok {
		return
	}
	for _, rawMessage := range messages {
		message, ok := rawMessage.(map[string]any)
		if !ok {
			continue
		}
		role := normalizeRole(trimmedString(message["role"]), "user")
		if reasoning := message["reasoning_content"]; reasoning != nil {
			analysis.addBlock(Block{
				Direction: direction, Role: "assistant", Kind: BlockReasoning,
				Bytes: contentLength(reasoning),
			})
		}
		if role == "tool" {
			analysis.addBlock(Block{
				Direction: direction, Role: "tool", Kind: BlockToolResult,
				ParentID: scalarString(message["tool_call_id"]),
				IsError:  boolValue(message["is_error"]),
				Bytes:    contentLength(message["content"]),
			})
		} else {
			appendChatContent(analysis, direction, role, message["content"])
		}
		if calls, ok := message["tool_calls"].([]any); ok {
			for _, rawCall := range calls {
				call, _ := rawCall.(map[string]any)
				function, _ := call["function"].(map[string]any)
				analysis.addBlock(Block{
					Direction: direction, Role: "assistant", Kind: BlockToolCall,
					Name: trimmedString(function["name"]), ID: scalarString(call["id"]),
					Bytes: encodedLength(function["arguments"]),
				})
			}
		}
		if function, ok := message["function_call"].(map[string]any); ok {
			analysis.addBlock(Block{
				Direction: direction, Role: "assistant", Kind: BlockToolCall,
				Name:  trimmedString(function["name"]),
				Bytes: encodedLength(function["arguments"]),
			})
		}
	}
}

func appendChatContent(analysis *Analysis, direction, role string, raw any) {
	switch content := raw.(type) {
	case string:
		if content != "" {
			analysis.addBlock(Block{
				Direction: direction, Role: role, Kind: BlockText, Bytes: len(content),
			})
		}
	case []any:
		for _, rawItem := range content {
			item, ok := rawItem.(map[string]any)
			if !ok {
				continue
			}
			kindName := lowerString(item["type"])
			switch kindName {
			case "text", "input_text", "output_text", "refusal":
				analysis.addBlock(Block{
					Direction: direction, Role: role, Kind: BlockText,
					Name: kindName, Bytes: encodedLength(firstNonNil(item["text"], item["refusal"])),
				})
			case "image_url", "image", "input_image":
				analysis.addBlock(Block{
					Direction: direction, Role: role, Kind: BlockImage,
					Bytes: encodedLength(firstNonNil(item["image_url"], item["source"], item["data"])),
				})
				analysis.addFeature("image_input")
			case "input_audio", "audio":
				analysis.addBlock(Block{
					Direction: direction, Role: role, Kind: BlockAudio,
					Bytes: encodedLength(firstNonNil(item["input_audio"], item["audio"])),
				})
				analysis.addFeature("audio_input")
			case "file", "document":
				analysis.addBlock(Block{
					Direction: direction, Role: role, Kind: BlockFile,
					Name:  firstNonEmpty(trimmedString(item["filename"]), trimmedString(item["name"])),
					Bytes: encodedLength(item),
				})
			case "tool_use", "function_call":
				analysis.addBlock(Block{
					Direction: direction, Role: role, Kind: BlockToolCall,
					Name: trimmedString(item["name"]), ID: scalarString(item["id"]),
					Bytes: encodedLength(firstNonNil(item["input"], item["arguments"])),
				})
			case "tool_result", "function_response":
				analysis.addBlock(Block{
					Direction: direction, Role: "tool", Kind: BlockToolResult,
					ParentID: scalarString(item["tool_use_id"]),
					IsError:  boolValue(item["is_error"]),
					Bytes:    contentLength(item["content"]),
				})
			default:
				analysis.addBlock(Block{
					Direction: direction, Role: role, Kind: BlockUnknown,
					Name: kindName, Bytes: encodedLength(item),
				})
			}
		}
	default:
		if raw != nil {
			analysis.addBlock(Block{
				Direction: direction, Role: role, Kind: BlockText,
				Bytes: encodedLength(raw),
			})
		}
	}
}

func appendResponsesItems(analysis *Analysis, direction string, raw any) {
	switch input := raw.(type) {
	case string:
		if input != "" {
			analysis.addBlock(Block{
				Direction: direction, Role: "user", Kind: BlockText, Bytes: len(input),
			})
		}
	case []any:
		for _, rawItem := range input {
			appendResponsesItem(analysis, direction, rawItem)
		}
	case map[string]any:
		appendResponsesItem(analysis, direction, input)
	}
}

func appendResponsesItem(analysis *Analysis, direction string, raw any) {
	item, ok := raw.(map[string]any)
	if !ok {
		return
	}
	kind := lowerString(item["type"])
	role := normalizeRole(trimmedString(item["role"]), "user")
	switch kind {
	case "message", "":
		appendChatContent(analysis, direction, role, item["content"])
	case "function_call", "custom_tool_call":
		analysis.addBlock(Block{
			Direction: direction, Role: "assistant", Kind: BlockToolCall,
			Name:  trimmedString(item["name"]),
			ID:    firstNonEmpty(scalarString(item["call_id"]), scalarString(item["id"])),
			Bytes: encodedLength(firstNonNil(item["arguments"], item["input"])),
		})
	case "function_call_output", "custom_tool_call_output":
		analysis.addBlock(Block{
			Direction: direction, Role: "tool", Kind: BlockToolResult,
			ParentID: scalarString(item["call_id"]), IsError: boolValue(item["is_error"]),
			Bytes: contentLength(item["output"]),
		})
	case "reasoning":
		opaque := item["encrypted_content"] != nil && trimmedString(item["encrypted_content"]) != ""
		analysis.addBlock(Block{
			Direction: direction, Role: "assistant", Kind: BlockReasoning,
			ID: scalarString(item["id"]), Opaque: opaque,
			Bytes: encodedLength(firstNonNil(
				item["summary"], item["content"], item["encrypted_content"],
			)),
		})
		if opaque {
			analysis.addFeature("encrypted_reasoning")
		}
	case "web_search_call", "file_search_call", "computer_call", "code_interpreter_call",
		"image_generation_call", "local_shell_call", "shell_call", "mcp_call":
		analysis.addBlock(Block{
			Direction: direction, Role: "assistant", Kind: BlockServerToolCall,
			Name: kind, ID: scalarString(item["id"]), Bytes: encodedLength(item["arguments"]),
		})
	case "web_search_call_output":
		analysis.addBlock(Block{
			Direction: direction, Role: "tool", Kind: BlockServerToolResult,
			Name: kind, ParentID: scalarString(item["call_id"]),
			Bytes: encodedLength(item["output"]),
		})
	case "local_shell_call_output", "shell_call_output", "mcp_call_output":
		analysis.addBlock(Block{
			Direction: direction, Role: "tool", Kind: BlockServerToolResult,
			Name: kind, ParentID: scalarString(item["call_id"]),
			Bytes: encodedLength(item["output"]),
		})
	case "item_reference":
		analysis.addBlock(Block{
			Direction: direction, Role: role, Kind: BlockUnknown,
			Name: kind, ID: scalarString(item["id"]),
		})
	default:
		analysis.addBlock(Block{
			Direction: direction, Role: role, Kind: BlockUnknown,
			Name: kind, ID: scalarString(item["id"]),
			Bytes: encodedLength(item),
		})
	}
}

func appendAnthropicMessages(analysis *Analysis, direction string, raw any) {
	messages, ok := raw.([]any)
	if !ok {
		return
	}
	for _, rawMessage := range messages {
		message, ok := rawMessage.(map[string]any)
		if !ok {
			continue
		}
		role := normalizeRole(trimmedString(message["role"]), "user")
		appendAnthropicContent(analysis, direction, role, message["content"])
	}
}

func appendAnthropicContent(analysis *Analysis, direction, role string, raw any) {
	switch content := raw.(type) {
	case string:
		if content != "" {
			analysis.addBlock(Block{
				Direction: direction, Role: role, Kind: BlockText, Bytes: len(content),
			})
		}
	case []any:
		for _, rawBlock := range content {
			block, ok := rawBlock.(map[string]any)
			if !ok {
				continue
			}
			kind := lowerString(block["type"])
			switch kind {
			case "text":
				analysis.addBlock(Block{
					Direction: direction, Role: role, Kind: BlockText,
					Bytes: encodedLength(block["text"]),
				})
			case "thinking", "redacted_thinking":
				opaque := kind == "redacted_thinking" ||
					trimmedString(block["signature"]) != "" || block["data"] != nil
				analysis.addBlock(Block{
					Direction: direction, Role: "assistant", Kind: BlockReasoning,
					Opaque: opaque,
					Bytes:  encodedLength(firstNonNil(block["thinking"], block["data"])),
				})
				if opaque {
					analysis.addFeature("signed_reasoning")
				}
			case "tool_use":
				analysis.addBlock(Block{
					Direction: direction, Role: "assistant", Kind: BlockToolCall,
					Name: trimmedString(block["name"]), ID: scalarString(block["id"]),
					Bytes: encodedLength(block["input"]),
				})
			case "tool_result":
				analysis.addBlock(Block{
					Direction: direction, Role: "tool", Kind: BlockToolResult,
					ParentID: scalarString(block["tool_use_id"]),
					IsError:  boolValue(block["is_error"]),
					Bytes:    encodedLength(block["content"]),
				})
			case "server_tool_use":
				analysis.addBlock(Block{
					Direction: direction, Role: "assistant", Kind: BlockServerToolCall,
					Name: trimmedString(block["name"]), ID: scalarString(block["id"]),
					Bytes: encodedLength(block["input"]),
				})
			case "web_search_tool_result", "web_fetch_tool_result",
				"code_execution_tool_result", "mcp_tool_result":
				analysis.addBlock(Block{
					Direction: direction, Role: "tool", Kind: BlockServerToolResult,
					Name: kind, ParentID: firstNonEmpty(
						scalarString(block["tool_use_id"]), scalarString(block["id"]),
					),
					Bytes: encodedLength(block["content"]),
				})
			case "image":
				analysis.addBlock(Block{
					Direction: direction, Role: role, Kind: BlockImage,
					Bytes: encodedLength(block["source"]), Opaque: nestedOpaque(block["source"]),
				})
				analysis.addFeature("image_input")
			case "document":
				analysis.addBlock(Block{
					Direction: direction, Role: role, Kind: BlockFile,
					Name:  firstNonEmpty(trimmedString(block["title"]), trimmedString(block["name"])),
					Bytes: encodedLength(block["source"]), Opaque: nestedOpaque(block["source"]),
				})
			case "search_result":
				analysis.addBlock(Block{
					Direction: direction, Role: role, Kind: BlockServerToolResult,
					Name: kind, Bytes: encodedLength(block),
				})
			default:
				analysis.addBlock(Block{
					Direction: direction, Role: role, Kind: BlockUnknown,
					Name: kind, Bytes: encodedLength(block),
				})
			}
		}
	default:
		if raw != nil {
			analysis.addBlock(Block{
				Direction: direction, Role: role, Kind: BlockText,
				Bytes: encodedLength(raw),
			})
		}
	}
}

func appendGeminiContents(analysis *Analysis, direction string, raw any) {
	contents, ok := raw.([]any)
	if !ok {
		return
	}
	for _, rawContent := range contents {
		content, ok := rawContent.(map[string]any)
		if !ok {
			continue
		}
		role := normalizeRole(trimmedString(content["role"]), "user")
		appendGeminiParts(analysis, direction, role, content["parts"])
	}
}

func appendGeminiContent(analysis *Analysis, direction, role string, raw any) {
	content, ok := raw.(map[string]any)
	if !ok {
		return
	}
	appendGeminiParts(analysis, direction, role, content["parts"])
}

func appendGeminiParts(analysis *Analysis, direction, role string, raw any) {
	parts, ok := raw.([]any)
	if !ok {
		return
	}
	for _, rawPart := range parts {
		part, ok := rawPart.(map[string]any)
		if !ok {
			continue
		}
		signature := trimmedString(part["thoughtSignature"])
		if signature == "" {
			signature = trimmedString(part["thought_signature"])
		}
		if boolValue(part["thought"]) {
			analysis.addBlock(Block{
				Direction: direction, Role: "assistant", Kind: BlockReasoning,
				Opaque: signature != "", Bytes: encodedLength(part["text"]),
			})
			if signature != "" {
				analysis.addFeature("thought_signature")
			}
			continue
		}
		switch {
		case part["functionCall"] != nil || part["function_call"] != nil:
			call := mapValue(firstNonNil(part["functionCall"], part["function_call"]))
			analysis.addBlock(Block{
				Direction: direction, Role: "assistant", Kind: BlockToolCall,
				Name: trimmedString(call["name"]), ID: scalarString(call["id"]),
				Bytes: encodedLength(call["args"]),
			})
		case part["functionResponse"] != nil || part["function_response"] != nil:
			result := mapValue(firstNonNil(part["functionResponse"], part["function_response"]))
			analysis.addBlock(Block{
				Direction: direction, Role: "tool", Kind: BlockToolResult,
				Name: trimmedString(result["name"]), ID: scalarString(result["id"]),
				ParentID: scalarString(result["id"]),
				Bytes:    encodedLength(result["response"]),
			})
		case part["inlineData"] != nil || part["inline_data"] != nil ||
			part["fileData"] != nil || part["file_data"] != nil:
			media := mapValue(firstNonNil(
				part["inlineData"], part["inline_data"], part["fileData"], part["file_data"],
			))
			kind, name := geminiMediaKind(lowerString(firstNonEmpty(
				trimmedString(media["mimeType"]), trimmedString(media["mime_type"]),
			)))
			if kind == "" {
				kind = BlockFile
			}
			analysis.addBlock(Block{
				Direction: direction, Role: role, Kind: kind, Name: name,
				Bytes: encodedLength(firstNonNil(media["data"], media["fileUri"], media["file_uri"])),
			})
		case part["executableCode"] != nil || part["executable_code"] != nil ||
			part["codeExecutionResult"] != nil || part["code_execution_result"] != nil:
			analysis.addBlock(Block{
				Direction: direction, Role: role, Kind: BlockCode,
				Bytes: encodedLength(part),
			})
		case part["text"] != nil:
			analysis.addBlock(Block{
				Direction: direction, Role: role, Kind: BlockText,
				Opaque: signature != "", Bytes: encodedLength(part["text"]),
			})
		default:
			analysis.addBlock(Block{
				Direction: direction, Role: role, Kind: BlockUnknown,
				Bytes: encodedLength(part),
			})
		}
	}
}

func appendGenericContent(analysis *Analysis, direction, role string, raw any) {
	appendChatContent(analysis, direction, role, raw)
}

func appendChatResponse(analysis *Analysis, value map[string]any) {
	if id := scalarString(value["id"]); id != "" {
		analysis.ResponseID = identifier(id, maxIdentifierBytes)
	}
	appendModel(analysis, value)
	choices, _ := value["choices"].([]any)
	for _, rawChoice := range choices {
		choice, _ := rawChoice.(map[string]any)
		if message, ok := choice["message"].(map[string]any); ok {
			appendChatMessages(analysis, "response", []any{message})
		}
		if text, ok := choice["text"].(string); ok && text != "" {
			analysis.addBlock(Block{
				Direction: "response", Role: "assistant", Kind: BlockText, Bytes: len(text),
			})
		}
		applyStop(analysis, APIOpenAIChat, trimmedString(choice["finish_reason"]))
	}
}

func appendResponsesResponse(analysis *Analysis, value map[string]any) {
	appendResponsesResponseMetadata(analysis, value)
	appendResponsesItems(analysis, "response", value["output"])
	rawStop := trimmedString(value["status"])
	if details, ok := value["incomplete_details"].(map[string]any); ok {
		if reason := trimmedString(details["reason"]); reason != "" {
			rawStop = reason
		}
	}
	applyStop(analysis, APIOpenAIResponses, rawStop)
	if errorValue, ok := value["error"]; ok && errorValue != nil {
		appendGenericError(analysis, errorValue)
	}
}

func appendResponsesResponseMetadata(analysis *Analysis, value map[string]any) {
	if id := scalarString(value["id"]); id != "" {
		analysis.ResponseID = identifier(id, maxIdentifierBytes)
	}
	appendModel(analysis, value)
	rawStop := trimmedString(value["status"])
	if details, ok := value["incomplete_details"].(map[string]any); ok {
		if reason := trimmedString(details["reason"]); reason != "" {
			rawStop = reason
		}
	}
	if rawStop != "" {
		applyStop(analysis, APIOpenAIResponses, rawStop)
	}
	if errorValue, ok := value["error"]; ok && errorValue != nil {
		appendGenericError(analysis, errorValue)
	}
}

func appendAnthropicResponse(analysis *Analysis, value map[string]any) {
	if id := scalarString(value["id"]); id != "" {
		analysis.ResponseID = identifier(id, maxIdentifierBytes)
	}
	appendModel(analysis, value)
	appendAnthropicContent(analysis, "response", "assistant", value["content"])
	applyStop(analysis, APIAnthropicMessage, trimmedString(value["stop_reason"]))
	if errorValue, ok := value["error"]; ok && errorValue != nil {
		appendGenericError(analysis, errorValue)
	}
}

func appendGeminiResponse(analysis *Analysis, value map[string]any) {
	if id := firstNonEmpty(
		scalarString(value["responseId"]), scalarString(value["response_id"]),
	); id != "" {
		analysis.ResponseID = identifier(id, maxIdentifierBytes)
	}
	appendModel(analysis, value)
	candidates, _ := value["candidates"].([]any)
	for _, rawCandidate := range candidates {
		candidate, _ := rawCandidate.(map[string]any)
		if content, ok := candidate["content"].(map[string]any); ok {
			appendGeminiParts(analysis, "response", normalizeRole(trimmedString(content["role"]), "assistant"), content["parts"])
		}
		applyStop(analysis, APIGeminiGenerate, trimmedString(candidate["finishReason"]))
	}
	if feedback, ok := value["promptFeedback"].(map[string]any); ok {
		if reason := trimmedString(feedback["blockReason"]); reason != "" {
			applyStop(analysis, APIGeminiGenerate, reason)
		}
	}
	if errorValue, ok := value["error"]; ok && errorValue != nil {
		appendGenericError(analysis, errorValue)
	}
}

func parseChatSSE(analysis *Analysis, events []sseEvent) {
	indices := make(map[string]int)
	for _, item := range events {
		if strings.TrimSpace(item.Data) == "[DONE]" {
			analysis.addEvidence("Chat SSE [DONE] completion")
			continue
		}
		value, ok := decodeJSONObject([]byte(item.Data))
		if !ok {
			continue
		}
		if id := scalarString(value["id"]); id != "" && analysis.ResponseID == "" {
			analysis.ResponseID = identifier(id, maxIdentifierBytes)
		}
		appendModel(analysis, value)
		choices, _ := value["choices"].([]any)
		for choiceIndex, rawChoice := range choices {
			choice, _ := rawChoice.(map[string]any)
			delta, _ := choice["delta"].(map[string]any)
			role := normalizeRole(trimmedString(delta["role"]), "assistant")
			if text := trimmedString(delta["content"]); text != "" {
				key := "text:" + itoa(choiceIndex)
				updateStreamBlock(analysis, indices, key, Block{
					Direction: "response", Role: role, Kind: BlockText,
				}, len(text))
			}
			if reasoning := trimmedString(delta["reasoning_content"]); reasoning != "" {
				key := "reasoning:" + itoa(choiceIndex)
				updateStreamBlock(analysis, indices, key, Block{
					Direction: "response", Role: "assistant", Kind: BlockReasoning,
				}, len(reasoning))
			}
			if calls, ok := delta["tool_calls"].([]any); ok {
				for _, rawCall := range calls {
					call, _ := rawCall.(map[string]any)
					function, _ := call["function"].(map[string]any)
					id := scalarString(call["id"])
					index := scalarString(call["index"])
					key := "tool:" + itoa(choiceIndex) + ":" + index
					position := updateStreamBlock(analysis, indices, key, Block{
						Direction: "response", Role: "assistant", Kind: BlockToolCall,
						Name: trimmedString(function["name"]), ID: id,
					}, 0)
					if position >= 0 && position < len(analysis.Blocks) {
						if analysis.Blocks[position].Name == "" {
							analysis.Blocks[position].Name = identifier(trimmedString(function["name"]), maxNameBytes)
						}
						if analysis.Blocks[position].ID == "" {
							analysis.Blocks[position].ID = identifier(id, maxIdentifierBytes)
						}
						analysis.Blocks[position].Bytes += len(trimmedString(function["arguments"]))
					}
				}
			}
			applyStop(analysis, APIOpenAIChat, trimmedString(choice["finish_reason"]))
		}
	}
}

func parseResponsesSSE(analysis *Analysis, events []sseEvent) {
	indices := make(map[string]int)
	sawOutputItems := false
	for _, item := range events {
		value, ok := decodeJSONObject([]byte(item.Data))
		if !ok {
			continue
		}
		eventType := strings.ToLower(trimmedString(value["type"]))
		switch eventType {
		case "response.output_item.added", "response.output_item.done":
			rawItem := value["item"]
			itemID := ""
			if object, ok := rawItem.(map[string]any); ok {
				itemID = scalarString(object["id"])
			}
			key := "item:" + itemID
			position, alreadySeen := indices[key]
			if eventType == "response.output_item.added" || !alreadySeen {
				appendResponsesItem(analysis, "response", rawItem)
				if itemID != "" {
					indices[key] = len(analysis.Blocks) - 1
				}
			} else if position >= 0 && position < len(analysis.Blocks) {
				mergeResponsesItemEvidence(&analysis.Blocks[position], rawItem)
			}
			if object, ok := rawItem.(map[string]any); ok &&
				lowerString(object["type"]) == "reasoning" &&
				trimmedString(object["encrypted_content"]) != "" {
				analysis.addFeature("encrypted_reasoning")
			}
			sawOutputItems = true
		case "response.output_text.delta":
			key := "text:" + scalarString(value["item_id"]) + ":" + scalarString(value["content_index"])
			updateStreamBlock(analysis, indices, key, Block{
				Direction: "response", Role: "assistant", Kind: BlockText,
			}, len(trimmedString(value["delta"])))
		case "response.reasoning_summary_text.delta", "response.reasoning_text.delta":
			key := "reasoning:" + scalarString(value["item_id"]) + ":" + scalarString(value["summary_index"])
			updateStreamBlock(analysis, indices, key, Block{
				Direction: "response", Role: "assistant", Kind: BlockReasoning,
			}, len(trimmedString(value["delta"])))
		case "response.function_call_arguments.delta", "response.custom_tool_call_input.delta":
			key := "item:" + firstNonEmpty(
				scalarString(value["item_id"]), scalarString(value["call_id"]),
			)
			updateStreamBlock(analysis, indices, key, Block{
				Direction: "response", Role: "assistant", Kind: BlockToolCall,
				ID: scalarString(value["call_id"]),
			}, len(trimmedString(value["delta"])))
		case "response.completed", "response.incomplete", "response.failed":
			if response, ok := value["response"].(map[string]any); ok {
				appendResponsesResponseMetadata(analysis, response)
				if !sawOutputItems {
					appendResponsesItems(analysis, "response", response["output"])
				}
			}
			applyStop(analysis, APIOpenAIResponses, strings.TrimPrefix(eventType, "response."))
		case "error":
			appendGenericError(analysis, value["error"])
		default:
			appendGenericError(analysis, value["error"])
		}
	}
}

func mergeResponsesItemEvidence(block *Block, raw any) {
	if block == nil {
		return
	}
	item, ok := raw.(map[string]any)
	if !ok {
		return
	}
	if lowerString(item["type"]) == "reasoning" &&
		trimmedString(item["encrypted_content"]) != "" {
		block.Opaque = true
		block.Bytes = max(block.Bytes, encodedLength(item["encrypted_content"]))
	}
	if name := trimmedString(item["name"]); name != "" && block.Name == "" {
		block.Name = identifier(name, maxNameBytes)
	}
	if id := firstNonEmpty(scalarString(item["call_id"]), scalarString(item["id"])); id != "" &&
		block.ID == "" {
		block.ID = identifier(id, maxIdentifierBytes)
	}
}

func parseAnthropicSSE(analysis *Analysis, events []sseEvent) {
	indices := make(map[string]int)
	for _, item := range events {
		value, ok := decodeJSONObject([]byte(item.Data))
		if !ok {
			continue
		}
		eventType := lowerString(value["type"])
		if eventType == "" {
			eventType = strings.ToLower(strings.TrimSpace(item.Name))
		}
		switch eventType {
		case "message_start":
			message, _ := value["message"].(map[string]any)
			appendModel(analysis, message)
			if id := scalarString(message["id"]); id != "" {
				analysis.ResponseID = identifier(id, maxIdentifierBytes)
			}
			if errorValue, ok := message["error"]; ok && errorValue != nil {
				appendGenericError(analysis, errorValue)
			}
		case "content_block_start":
			index := scalarString(value["index"])
			if block, ok := value["content_block"].(map[string]any); ok {
				key := "block:" + index
				position := ensureStreamBlock(analysis, indices, key)
				blockKind := lowerString(block["type"])
				template := Block{
					Direction: "response", Role: "assistant",
					Kind: anthropicBlockKind(blockKind),
				}
				switch blockKind {
				case "tool_use":
					template.Name = trimmedString(block["name"])
					template.ID = scalarString(block["id"])
					template.Bytes = encodedLength(block["input"])
				case "server_tool_use":
					template.Name = trimmedString(block["name"])
					template.ID = scalarString(block["id"])
					template.Bytes = encodedLength(block["input"])
				case "thinking":
					template.Opaque = trimmedString(block["signature"]) != ""
					template.Bytes = encodedLength(block["thinking"])
				case "redacted_thinking":
					template.Opaque = true
					template.Bytes = encodedLength(block["data"])
				default:
					template.Bytes = contentLength(block["text"])
				}
				if position >= 0 && position < len(analysis.Blocks) {
					analysis.Blocks[position] = template
				}
			}
		case "content_block_delta":
			index := scalarString(value["index"])
			key := "block:" + index
			position := ensureStreamBlock(analysis, indices, key)
			if position < 0 || position >= len(analysis.Blocks) {
				continue
			}
			delta, _ := value["delta"].(map[string]any)
			deltaType := lowerString(delta["type"])
			switch deltaType {
			case "text_delta":
				analysis.Blocks[position].Kind = BlockText
				analysis.Blocks[position].Bytes += len(trimmedString(delta["text"]))
			case "thinking_delta":
				analysis.Blocks[position].Kind = BlockReasoning
				analysis.Blocks[position].Bytes += len(trimmedString(delta["thinking"]))
			case "signature_delta":
				analysis.Blocks[position].Kind = BlockReasoning
				analysis.Blocks[position].Opaque = true
				analysis.Blocks[position].Bytes += len(trimmedString(delta["signature"]))
				analysis.addFeature("signed_reasoning")
			case "input_json_delta":
				analysis.Blocks[position].Bytes += len(trimmedString(delta["partial_json"]))
			}
		case "message_delta":
			if delta, ok := value["delta"].(map[string]any); ok {
				applyStop(analysis, APIAnthropicMessage, trimmedString(delta["stop_reason"]))
			}
		case "message_stop":
			analysis.addEvidence("Anthropic message_stop completion")
		case "error":
			if errorValue, ok := value["error"]; ok {
				appendGenericError(analysis, errorValue)
			} else {
				appendGenericError(analysis, value)
			}
		}
	}
}

func parseGeminiSSE(analysis *Analysis, events []sseEvent) {
	for _, item := range events {
		value, ok := decodeJSONObject([]byte(item.Data))
		if !ok {
			continue
		}
		if id := firstNonEmpty(scalarString(value["responseId"]), scalarString(value["response_id"])); id != "" {
			analysis.ResponseID = identifier(id, maxIdentifierBytes)
		}
		appendModel(analysis, value)
		before := len(analysis.Blocks)
		appendGeminiResponse(analysis, value)
		// Repeated text chunks are one semantic block per candidate. Tool calls
		// and signed thoughts retain their distinct identities above.
		for index := before; index < len(analysis.Blocks); index++ {
			block := &analysis.Blocks[index]
			if block.Kind != BlockText && block.Kind != BlockReasoning {
				continue
			}
			duplicate := -1
			for earlier := 0; earlier < before; earlier++ {
				previous := analysis.Blocks[earlier]
				if previous.Direction == block.Direction &&
					previous.Role == block.Role &&
					previous.Kind == block.Kind &&
					previous.Opaque == block.Opaque {
					duplicate = earlier
					break
				}
			}
			if duplicate >= 0 {
				analysis.Blocks[duplicate].Bytes += block.Bytes
				block.Bytes = 0
				block.Kind = BlockUnknown
				block.Name = "duplicate_delta"
			}
		}
	}
	compacted := analysis.Blocks[:0]
	for _, block := range analysis.Blocks {
		if block.Name == "duplicate_delta" {
			continue
		}
		compacted = append(compacted, block)
	}
	analysis.Blocks = compacted
}

func appendModel(analysis *Analysis, value map[string]any) {
	if value == nil {
		return
	}
	if model := firstNonEmpty(
		trimmedString(value["model"]), trimmedString(value["modelVersion"]),
		trimmedString(value["model_version"]),
	); model != "" {
		analysis.Model = identifier(model, maxNameBytes)
	}
}

func appendGenericError(analysis *Analysis, raw any) {
	if raw == nil {
		return
	}
	switch value := raw.(type) {
	case string:
		analysis.setError("", "", 0, len(value))
	case map[string]any:
		if nested, ok := value["error"].(map[string]any); ok {
			value = nested
		}
		code := firstNonEmpty(
			scalarString(value["code"]), scalarString(value["status"]),
		)
		errorType := firstNonEmpty(
			trimmedString(value["type"]), scalarString(value["code"]),
		)
		message := firstNonEmpty(
			trimmedString(value["message"]), trimmedString(value["detail"]),
		)
		analysis.setError(code, errorType, intValue(value["status"]), len(message))
	}
}

func applyStop(analysis *Analysis, api API, raw string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return
	}
	switch raw {
	case "null", "none", "in_progress", "queued":
		return
	}
	analysis.RawStopReason = identifier(raw, maxNameBytes)
	lower := strings.ToLower(raw)
	switch api {
	case APIOpenAIChat:
		switch lower {
		case "stop", "end_turn":
			analysis.StopReason = "stop"
		case "length", "max_tokens":
			analysis.StopReason = "length"
		case "tool_calls", "function_call", "tool_use":
			analysis.StopReason = "tool"
		case "content_filter":
			analysis.StopReason = "filter"
		default:
			analysis.StopReason = "other"
		}
	case APIOpenAIResponses:
		switch lower {
		case "completed":
			analysis.StopReason = "stop"
		case "incomplete", "max_output_tokens":
			analysis.StopReason = "length"
		case "content_filter":
			analysis.StopReason = "filter"
		case "failed":
			analysis.StopReason = "error"
		default:
			analysis.StopReason = "other"
		}
	case APIAnthropicMessage:
		switch lower {
		case "end_turn", "stop_sequence":
			analysis.StopReason = "stop"
		case "max_tokens":
			analysis.StopReason = "length"
		case "tool_use":
			analysis.StopReason = "tool"
		case "refusal":
			analysis.StopReason = "filter"
		case "error":
			analysis.StopReason = "error"
		default:
			analysis.StopReason = "other"
		}
	case APIGeminiGenerate:
		switch lower {
		case "stop", "other":
			analysis.StopReason = "stop"
		case "max_tokens":
			analysis.StopReason = "length"
		case "safety", "recitation", "blocklist", "prohibited_content", "spii", "language":
			analysis.StopReason = "filter"
		default:
			analysis.StopReason = "other"
		}
	case APIMCP, APIA2A:
		switch lower {
		case "completed", "complete", "succeeded", "success":
			analysis.StopReason = "stop"
		case "failed", "failure", "error":
			analysis.StopReason = "error"
		case "canceled", "cancelled", "rejected":
			analysis.StopReason = "other"
		default:
			analysis.StopReason = lower
		}
	default:
		analysis.StopReason = lower
	}
}

func updateStreamBlock(
	analysis *Analysis,
	indices map[string]int,
	key string,
	template Block,
	bytesToAdd int,
) int {
	position := ensureStreamBlock(analysis, indices, key)
	if position >= 0 && position < len(analysis.Blocks) {
		if analysis.Blocks[position].Kind == "" || analysis.Blocks[position].Kind == BlockUnknown {
			analysis.Blocks[position] = template
		} else {
			if analysis.Blocks[position].Role == "" {
				analysis.Blocks[position].Role = template.Role
			}
			if analysis.Blocks[position].Name == "" {
				analysis.Blocks[position].Name = template.Name
			}
			if analysis.Blocks[position].ID == "" {
				analysis.Blocks[position].ID = template.ID
			}
			if analysis.Blocks[position].ParentID == "" {
				analysis.Blocks[position].ParentID = template.ParentID
			}
			analysis.Blocks[position].Opaque = analysis.Blocks[position].Opaque || template.Opaque
		}
		analysis.Blocks[position].Bytes += bytesToAdd
	}
	return position
}

func ensureStreamBlock(analysis *Analysis, indices map[string]int, key string) int {
	if position, exists := indices[key]; exists {
		return position
	}
	if len(analysis.Blocks) >= maxBlocks {
		analysis.Truncated = true
		return -1
	}
	analysis.addBlock(Block{})
	position := len(analysis.Blocks) - 1
	indices[key] = position
	return position
}

func anthropicBlockKind(kind string) BlockKind {
	switch kind {
	case "thinking", "redacted_thinking":
		return BlockReasoning
	case "tool_use":
		return BlockToolCall
	case "tool_result":
		return BlockToolResult
	case "server_tool_use":
		return BlockServerToolCall
	case "web_search_tool_result", "web_fetch_tool_result",
		"code_execution_tool_result", "mcp_tool_result":
		return BlockServerToolResult
	case "image":
		return BlockImage
	case "document":
		return BlockFile
	case "text":
		return BlockText
	default:
		return BlockUnknown
	}
}

func geminiMediaKind(mime string) (BlockKind, string) {
	lower := strings.ToLower(strings.TrimSpace(mime))
	switch {
	case strings.HasPrefix(lower, "image/"):
		return BlockImage, lower
	case strings.HasPrefix(lower, "audio/"):
		return BlockAudio, lower
	case strings.HasPrefix(lower, "video/"):
		return BlockVideo, lower
	default:
		return BlockFile, lower
	}
}

func isMCPMethod(method string) bool {
	method = lowerString(method)
	return strings.HasPrefix(method, "notifications/") ||
		method == "initialize" || method == "ping" || method == "tools/list" ||
		method == "tools/call" || method == "resources/list" ||
		method == "resources/templates/list" || method == "resources/read" ||
		method == "resources/subscribe" || method == "resources/unsubscribe" ||
		method == "prompts/list" || method == "prompts/get" ||
		method == "logging/setlevel" || method == "sampling/createmessage" ||
		method == "roots/list" || method == "completion/complete" ||
		method == "server/discover"
}

func isA2AMethod(method string) bool {
	method = lowerString(method)
	return method == "message/send" || method == "message/stream" ||
		method == "tasks/get" || method == "tasks/list" || method == "tasks/cancel" ||
		strings.HasPrefix(method, "tasks/pushnotificationconfig/") ||
		method == "agent/getauthenticatedextendedcard" ||
		method == "agent/getcard" || method == "agent/authenticatedextendedcard"
}

func decodeJSONObject(body []byte) (map[string]any, bool) {
	if len(bytes.TrimSpace(body)) == 0 {
		return nil, false
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	var value map[string]any
	if decoder.Decode(&value) != nil || value == nil {
		return nil, false
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, false
	}
	return value, true
}

func decodeJSONObjectLines(body []byte) []map[string]any {
	var result []map[string]any
	scanner := bufio.NewScanner(bytes.NewReader(body))
	scanner.Buffer(make([]byte, 64<<10), max(len(body)+1, 64<<10))
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		value, ok := decodeJSONObject(line)
		if !ok {
			return nil
		}
		result = append(result, value)
		if len(result) == maxBlocks {
			break
		}
	}
	return result
}

func headerFirst(headers map[string][]string, name string) string {
	for key, values := range headers {
		if strings.EqualFold(key, name) && len(values) > 0 {
			return values[0]
		}
	}
	return ""
}

func normalizeRole(role, fallback string) string {
	role = strings.ToLower(strings.TrimSpace(role))
	switch role {
	case "model":
		return "assistant"
	case "function":
		return "tool"
	case "user", "assistant", "system", "developer", "tool":
		return role
	case "":
		return fallback
	default:
		return identifier(role, 32)
	}
}

func trimmedString(value any) string {
	text, _ := value.(string)
	return strings.TrimSpace(text)
}

func lowerString(value any) string {
	return strings.ToLower(trimmedString(value))
}

func scalarString(value any) string {
	switch typed := value.(type) {
	case string:
		return strings.TrimSpace(typed)
	case json.Number:
		return typed.String()
	case float64:
		if typed == float64(int64(typed)) {
			return json.Number(int64String(int64(typed))).String()
		}
	case int:
		return int64String(int64(typed))
	case int64:
		return int64String(typed)
	}
	return ""
}

func intValue(value any) int {
	switch typed := value.(type) {
	case int:
		return typed
	case int64:
		return int(typed)
	case float64:
		return int(typed)
	case json.Number:
		number, _ := typed.Int64()
		return int(number)
	}
	return 0
}

func int64String(value int64) string {
	if value == 0 {
		return "0"
	}
	digits := [24]byte{}
	index := len(digits)
	for value > 0 {
		index--
		digits[index] = byte('0' + value%10)
		value /= 10
	}
	return string(digits[index:])
}

func itoa(value int) string { return int64String(int64(value)) }

func boolValue(value any) bool {
	boolean, _ := value.(bool)
	return boolean
}

func firstNonNil(values ...any) any {
	for _, value := range values {
		if value != nil {
			return value
		}
	}
	return nil
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func mapValue(value any) map[string]any {
	if object, ok := value.(map[string]any); ok {
		return object
	}
	return map[string]any{}
}

func nestedOpaque(value any) bool {
	object, ok := value.(map[string]any)
	if !ok {
		return false
	}
	for _, key := range []string{"data", "base64", "file_id", "encrypted_content"} {
		if value := trimmedString(object[key]); value != "" {
			return true
		}
	}
	return false
}

func encodedLength(value any) int {
	if value == nil {
		return 0
	}
	if text, ok := value.(string); ok {
		return len(text)
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return 0
	}
	return len(encoded)
}

func contentLength(value any) int {
	if value == nil {
		return 0
	}
	return encodedLength(value)
}
