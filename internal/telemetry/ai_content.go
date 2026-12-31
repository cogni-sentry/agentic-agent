package telemetry

import (
	"bytes"
	"encoding/json"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"agentic-agent/internal/aimatch"
	"agentic-agent/internal/sessionproto"
	"agentic-agent/internal/streamparse"
)

const (
	MaxAIContentChars = 4096

	// AIContent is displayed in the terminal UI and persisted in SQLite.
	// Match the shared eight-MiB request/response capture boundary so the
	// terminal does not mark a captured model answer as complete while hiding
	// most of its text from the detail view.
	maxStoredAIContentMessages    = 128
	maxStoredAIContentMessageSize = 8 << 20
	maxStoredAIContentBytes       = 8 << 20
	maxRequestPreviewSourceBytes  = 64 << 10
	staleAIRegexReason            = "ruleset_changed_recheck_required"
)

// AIContent is a bounded, locally stored preview for an AI network session.
// It is never populated for non-AI sessions.
type AIContent struct {
	Model             string              `json:"model,omitempty"`
	RequestPreview    string              `json:"request_preview,omitempty"`
	ResponsePreview   string              `json:"response_preview,omitempty"`
	RequestStructure  *AIContentStructure `json:"request_structure,omitempty"`
	ResponseStructure *AIContentStructure `json:"response_structure,omitempty"`
	RequestMatch      *aimatch.Result     `json:"request_match,omitempty"`
	ResponseMatch     *aimatch.Result     `json:"response_match,omitempty"`
	Truncated         bool                `json:"truncated,omitempty"`
	CapturedAt        time.Time           `json:"captured_at,omitempty"`
}

type AIMessagePreview struct {
	Role string `json:"role"`
	// Event distinguishes a normal message from reasoning, tool invocation and
	// tool result blocks. Older records leave it empty.
	Event           string             `json:"event,omitempty"`
	Content         string             `json:"content,omitempty"`
	ToolName        string             `json:"tool_name,omitempty"`
	ToolUseID       string             `json:"tool_use_id,omitempty"`
	IsError         bool               `json:"is_error,omitempty"`
	ToolCalls       []string           `json:"tool_calls,omitempty"`
	ToolCallDetails []AIToolCallDetail `json:"tool_call_details,omitempty"`
	Truncated       bool               `json:"truncated,omitempty"`
}

// AIToolCallDetail records what an agent asked a tool to do. ToolCalls stays
// as the legacy simple-name field for old persisted records.
type AIToolCallDetail struct {
	ID        string `json:"id,omitempty"`
	Name      string `json:"name,omitempty"`
	Arguments string `json:"arguments,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
}

type AIContentStructure struct {
	Format   string                 `json:"format,omitempty"`
	Stream   bool                   `json:"stream,omitempty"`
	Messages []AIMessagePreview     `json:"messages,omitempty"`
	Tools    []string               `json:"tools,omitempty"`
	Protocol *sessionproto.Analysis `json:"protocol,omitempty"`
}

// RequestContentAnalysis is the shared result of one request-body decode. It
// keeps model/preview extraction and role-aware structure extraction from
// repeatedly unmarshalling and traversing the same multi-megabyte payload.
type RequestContentAnalysis struct {
	Model     string
	Preview   string
	SessionID string
	Truncated bool
	Structure *AIContentStructure
}

// AnalyzeRequestContent extracts all display-safe request fields with one
// decode. Callers that only need one field can continue to use the narrower
// helpers below.
func AnalyzeRequestContent(body []byte) RequestContentAnalysis {
	decoded, ok, completeJSON := decodeJSONObjectStatus(body)
	rawStructure := rawRequestStructureFromDecoded(decoded)
	model, preview, truncated := requestPreviewFromDecoded(
		decoded, ok, body, rawStructure,
	)
	structure := sanitizeRequestStructure(rawStructure)
	sessionID := ""
	if completeJSON {
		sessionID = requestSessionIDFromDecoded(decoded)
	}
	return RequestContentAnalysis{
		Model: model, Preview: preview, Truncated: truncated,
		SessionID: sessionID,
		// Preserve the existing sanitized structure contract consumed by the
		// local regex matcher and reporting path.
		Structure: structure,
	}
}

// RequestSessionID returns an explicit conversation identifier already
// present in a complete JSON request. Callers that also analyze content should
// reuse RequestContentAnalysis.SessionID instead of decoding a second time.
func RequestSessionID(body []byte) string {
	decoded, ok, complete := decodeJSONObjectStatus(body)
	if !ok || !complete {
		return ""
	}
	return requestSessionIDFromDecoded(decoded)
}

func requestSessionIDFromDecoded(decoded map[string]any) string {
	if len(decoded) == 0 {
		return ""
	}
	keys := map[string]bool{
		"chat_session_id":  true,
		"conversation_id":  true,
		"conversationid":   true,
		"session_id":       true,
		"sessionid":        true,
		"thread_id":        true,
		"threadid":         true,
		"prompt_cache_key": true,
	}
	var visit func(any, int) string
	visit = func(item any, depth int) string {
		if depth > 4 {
			return ""
		}
		switch typed := item.(type) {
		case map[string]any:
			for key, candidate := range typed {
				if keys[strings.ToLower(key)] {
					if value, ok := candidate.(string); ok {
						if cleaned := strings.TrimSpace(value); cleaned != "" && len(cleaned) <= 256 {
							return cleaned
						}
					}
				}
			}
			for _, candidate := range typed {
				if result := visit(candidate, depth+1); result != "" {
					return result
				}
			}
		case []any:
			for _, candidate := range typed {
				if result := visit(candidate, depth+1); result != "" {
					return result
				}
			}
		}
		return ""
	}
	return visit(decoded, 0)
}

// requestModelFromDecoded also understands browser clients that keep the
// selected model under nested option/model_config objects instead of using an
// OpenAI-style top-level "model" field.
func requestModelFromDecoded(decoded map[string]any) string {
	if len(decoded) == 0 {
		return ""
	}
	return nestedModelName(decoded, 0)
}

func nestedModelName(value any, depth int) string {
	if depth > 5 {
		return ""
	}
	object, ok := value.(map[string]any)
	if !ok {
		return ""
	}
	for _, key := range []string{
		"model_item_key", "model_id", "model_name", "model",
		"modelVersion", "model_version",
	} {
		if name, ok := object[key].(string); ok {
			if name = strings.TrimSpace(name); name != "" {
				return name
			}
		}
	}
	for _, key := range []string{
		"option", "options", "model_config", "aggregate_params", "config",
		"metadata", "client_meta", "parameters",
	} {
		if nested, exists := object[key]; exists {
			if name := nestedModelName(nested, depth+1); name != "" {
				return name
			}
		}
	}
	return ""
}

// RequestContentPreview extracts model and human-readable text from common
// JSON API request shapes while preserving the bounded original excerpt when
// a provider uses a custom schema.
func RequestContentPreview(body []byte) (model, preview string, truncated bool) {
	decoded, ok := decodeJSONObject(body)
	structure := rawRequestStructureFromDecoded(decoded)
	return requestPreviewFromDecoded(decoded, ok, body, structure)
}

func requestPreviewFromDecoded(
	decoded map[string]any,
	decodedOK bool,
	body []byte,
	structure *AIContentStructure,
) (model, preview string, truncated bool) {
	if decodedOK {
		model = requestModelFromDecoded(decoded)
		_, inputIsList := decoded["input"].([]any)
		structuredConversation := decoded["messages"] != nil ||
			inputIsList ||
			decoded["contents"] != nil ||
			decoded["role"] != nil
		if structuredConversation && structure != nil && len(structure.Messages) > 0 {
			preview = requestPreviewFromMessages(structure.Messages)
		} else {
			parts := collectContentPartsPreview(decoded, 0)
			if len(parts) > 0 {
				preview = strings.Join(parts, "\n")
			}
		}
	}
	if strings.TrimSpace(preview) == "" && utf8.Valid(body) {
		preview = strings.TrimSpace(string(body))
	}
	preview, truncated = boundPreview(preview, MaxAIContentChars)
	model = cleanPreviewText(model, 128)
	return model, preview, truncated
}

// RequestStructure converts a bounded request sample into role-aware data for
// the terminal UI. It also accepts the incomplete JSON produced when the
// 8-MiB inspection sample ends inside a long developer/user message.
func RequestStructure(body []byte) *AIContentStructure {
	decoded, ok := decodeJSONObject(body)
	if !ok {
		return nil
	}
	return requestStructureFromDecoded(decoded)
}

func requestStructureFromDecoded(decoded map[string]any) *AIContentStructure {
	return sanitizeRequestStructure(rawRequestStructureFromDecoded(decoded))
}

func sanitizeRequestStructure(structure *AIContentStructure) *AIContentStructure {
	if structure == nil {
		return nil
	}
	structure.Messages = boundedMessages(structure.Messages)
	return structure
}

func rawRequestStructureFromDecoded(decoded map[string]any) *AIContentStructure {
	if len(decoded) == 0 {
		return nil
	}
	structure := &AIContentStructure{
		Format: requestContentFormat(decoded),
		Stream: boolValue(decoded["stream"]),
		Tools:  collectToolNames(decoded["tools"], -1),
	}
	attachRequestProtocol(structure, decoded)
	var messages []AIMessagePreview
	for _, field := range []struct {
		key   string
		role  string
		event string
	}{
		{key: "instructions", role: "system", event: "instructions"},
		{key: "system", role: "system", event: "system"},
		{key: "developer", role: "developer", event: "developer"},
		{key: "systemInstruction", role: "system", event: "systemInstruction"},
		{key: "system_instruction", role: "system", event: "system_instruction"},
	} {
		if text := systemInstructionPreviewText(decoded[field.key]); text != "" {
			messages = append(messages, AIMessagePreview{
				Role: field.role, Event: field.event, Content: text,
			})
		}
	}
	var conversation []AIMessagePreview
	switch {
	case decoded["messages"] != nil:
		conversation = messagesFromArray(decoded["messages"], -1)
	case decoded["input"] != nil:
		conversation = responseInputMessages(decoded["input"], -1)
		if len(conversation) == 0 {
			if input, ok := decoded["input"].(map[string]any); ok {
				if nested := input["messages"]; nested != nil {
					conversation = messagesFromArray(nested, -1)
				}
			}
		}
	case decoded["contents"] != nil:
		conversation = geminiContentMessages(decoded["contents"], -1)
	case decoded["role"] != nil:
		conversation = messagesFromArray([]any{decoded}, -1)
	}
	messages = append(messages, conversation...)
	structure.Messages = retainRawMessages(messages)
	if len(structure.Messages) == 0 && len(structure.Tools) == 0 {
		switch {
		case decoded["prompt"] != nil:
			structure.Messages = retainRawMessages([]AIMessagePreview{{
				Role: "user", Content: contentText(decoded["prompt"], 0),
			}})
		case decoded["messages"] != nil || decoded["input"] != nil || decoded["contents"] != nil:
			return structure
		default:
			// Protocol-only surfaces such as MCP/A2A tools/call have no model
			// transcript, but their normalized protocol metadata still belongs
			// to AI session details.
			if structure.Protocol != nil {
				return structure
			}
			return nil
		}
	}
	return structure
}

// requestPreviewFromMessages builds only the small prefix that can survive
// MaxAIContentChars. The former implementation joined and redacted the complete
// request history before truncating it to the same 4096-character preview.
func requestPreviewFromMessages(messages []AIMessagePreview) string {
	var preview strings.Builder
	remaining := maxRequestPreviewSourceBytes
	for _, message := range messages {
		if remaining <= 0 {
			break
		}
		text := strings.TrimSpace(message.Content)
		if text == "" {
			continue
		}
		if preview.Len() > 0 {
			if remaining <= 1 {
				break
			}
			preview.WriteByte('\n')
			remaining--
		}
		role := strings.TrimSpace(message.Role)
		if role != "" {
			role += ": "
			if len(role) > remaining {
				role = previewBytePrefix(role, remaining)
			}
			preview.WriteString(role)
			remaining -= len(role)
			if remaining <= 0 {
				break
			}
		}
		if len(text) > remaining {
			text = previewBytePrefix(text, remaining)
		}
		preview.WriteString(text)
		remaining -= len(text)
	}
	return preview.String()
}

func previewBytePrefix(value string, limit int) string {
	if limit <= 0 {
		return ""
	}
	if len(value) <= limit {
		return value
	}
	for limit > 0 && !utf8.RuneStart(value[limit]) {
		limit--
	}
	return value[:limit]
}

func retainRawMessages(messages []AIMessagePreview) []AIMessagePreview {
	if len(messages) == 0 {
		return nil
	}
	result := make([]AIMessagePreview, 0, len(messages))
	for _, message := range messages {
		if message.Content == "" && len(message.ToolCalls) == 0 &&
			len(message.ToolCallDetails) == 0 && message.ToolName == "" {
			continue
		}
		result = append(result, message)
	}
	return result
}

// BoundAIContentStructureForStorage keeps the newest conversation window for
// the local UI while bounding both message count and total string bytes. It
// never changes the complete transient structure used for matching/reporting.
func BoundAIContentStructureForStorage(structure *AIContentStructure) *AIContentStructure {
	bounded, _ := BoundAIContentStructureForStorageWithStatus(structure)
	return bounded
}

// BoundAIContentStructureForStorageWithStatus performs the same storage
// bounding and also reports whether any source field was removed or truncated.
// Callers that merge the bounded structure into a session must propagate this
// status to AIContent.Truncated so an incomplete window is never presented as
// complete.
func BoundAIContentStructureForStorageWithStatus(
	structure *AIContentStructure,
) (*AIContentStructure, bool) {
	if structure == nil {
		return nil, false
	}
	result := &AIContentStructure{
		Format: structure.Format,
		Stream: structure.Stream,
	}
	result.Protocol = structure.Protocol.Clone()
	truncated := false
	if result.Protocol != nil && result.Protocol.Truncated {
		truncated = true
	}
	if len(structure.Tools) > 0 {
		result.Tools = append([]string(nil), structure.Tools...)
		if len(result.Tools) > maxStoredAIContentMessages {
			result.Tools = result.Tools[:maxStoredAIContentMessages]
			truncated = true
		}
	}
	if len(structure.Messages) == 0 {
		return result, truncated
	}
	start := len(structure.Messages) - maxStoredAIContentMessages
	if start < 0 {
		start = 0
	}
	if start > 0 {
		truncated = true
	}
	kept := make([]AIMessagePreview, 0, len(structure.Messages)-start)
	remaining := maxStoredAIContentBytes
	for index := len(structure.Messages) - 1; index >= start && remaining > 0; index-- {
		message := cloneAIMessagePreviewForStorage(structure.Messages[index])
		if message.Truncated {
			truncated = true
		}
		messageSize := len(message.Role) + len(message.Content)
		messageSize += len(message.Event) + len(message.ToolName) + len(message.ToolUseID)
		for _, call := range message.ToolCalls {
			messageSize += len(call)
		}
		for _, call := range message.ToolCallDetails {
			messageSize += len(call.ID) + len(call.Name) + len(call.Arguments)
		}
		if messageSize > remaining {
			if len(kept) > 0 {
				truncated = true
				break
			}
			truncated = true
			message.ToolCalls = nil
			message.ToolCallDetails = nil
			if len(message.Role) > remaining {
				message.Role = previewBytePrefix(message.Role, remaining)
			}
			contentLimit := remaining - len(message.Role)
			if contentLimit <= 0 {
				message.Truncated = message.Truncated || message.Content != ""
				message.Content = ""
			} else {
				message.Content, message.Truncated = truncateAIStorageText(
					message.Content, contentLimit,
				)
			}
			messageSize = len(message.Role) + len(message.Content)
		}
		kept = append(kept, message)
		remaining -= messageSize
	}
	for left, right := 0, len(kept)-1; left < right; left, right = left+1, right-1 {
		kept[left], kept[right] = kept[right], kept[left]
	}
	result.Messages = kept
	return result, truncated
}

func cloneAIMessagePreviewForStorage(message AIMessagePreview) AIMessagePreview {
	copied := message
	if len(message.ToolCalls) > 0 {
		copied.ToolCalls = append([]string(nil), message.ToolCalls...)
	}
	if len(message.ToolCallDetails) > 0 {
		copied.ToolCallDetails = append(
			[]AIToolCallDetail(nil), message.ToolCallDetails...,
		)
	}
	// Redaction needs a small lookahead so a credential ending just beyond the
	// display limit is still recognized. Never run the regex pass over an
	// arbitrarily large request message.
	sourceLimit := maxStoredAIContentMessageSize + 4<<10
	if len(copied.Content) > sourceLimit {
		copied.Content = previewBytePrefix(copied.Content, sourceLimit)
	}
	copied.Role = cleanPreviewText(copied.Role, 32)
	copied.Event = cleanPreviewText(copied.Event, 32)
	copied.ToolName = cleanPreviewText(copied.ToolName, 96)
	copied.ToolUseID = cleanPreviewText(copied.ToolUseID, 128)
	copied.Content = cleanPreviewText(copied.Content, 0)
	if len(copied.Content) > maxStoredAIContentMessageSize {
		var truncated bool
		copied.Content, truncated = truncateAIStorageText(
			copied.Content, maxStoredAIContentMessageSize,
		)
		copied.Truncated = copied.Truncated || truncated
	}
	for index, call := range copied.ToolCalls {
		copied.ToolCalls[index] = cleanPreviewText(call, 96)
	}
	for index, call := range copied.ToolCallDetails {
		copied.ToolCallDetails[index].ID = cleanPreviewText(call.ID, 128)
		copied.ToolCallDetails[index].Name = cleanPreviewText(call.Name, 96)
		copied.ToolCallDetails[index].Arguments, copied.ToolCallDetails[index].Truncated =
			cleanToolArguments(call.Arguments)
		copied.ToolCallDetails[index].Truncated =
			copied.ToolCallDetails[index].Truncated || call.Truncated
		copied.Truncated = copied.Truncated || copied.ToolCallDetails[index].Truncated
	}
	return copied
}

func truncateAIStorageText(value string, limit int) (string, bool) {
	if limit <= 0 {
		return "", value != ""
	}
	if len(value) <= limit {
		return value, false
	}
	end := limit
	for end > 0 && !utf8.RuneStart(value[end]) {
		end--
	}
	return value[:end], true
}

// ResponseStructure represents streamed text as an assistant message while
// retaining provider-specific metadata already extracted by the response
// previewer.
func ResponseStructure(body []byte, preview string) *AIContentStructure {
	if messages := responseToolMessagesFromBody(body); len(messages) > 0 {
		format, stream := responseWireFormat(body)
		return attachResponseProtocol(&AIContentStructure{
			Format:   format,
			Stream:   stream,
			Messages: boundedMessages(messages),
		}, body)
	}
	if messages, handled := doubaoResponseMessages(body); handled {
		if len(messages) == 0 {
			return nil
		}
		return attachResponseProtocol(&AIContentStructure{
			Format:   "sse",
			Stream:   true,
			Messages: boundedMessages(messages),
		}, body)
	}
	content, format, stream := decodeResponseContent(body)
	if strings.TrimSpace(content) == "" {
		content = preview
	}
	if strings.TrimSpace(content) == "" {
		return attachResponseProtocol(nil, body)
	}
	return attachResponseProtocol(&AIContentStructure{
		Format: format,
		Stream: stream,
		Messages: boundedMessages([]AIMessagePreview{{
			Role: "assistant", Content: content,
		}}),
	}, body)
}

// ResponseStructureWithProtocol retains the paired request dialect. JSON-RPC
// responses deliberately omit the method, so response-only detection cannot
// tell MCP and A2A apart and may also mistake an envelope number for content.
func ResponseStructureWithProtocol(
	body []byte,
	preview string,
	requestAPI sessionproto.API,
) *AIContentStructure {
	structure := ResponseStructure(body, preview)
	if requestAPI == sessionproto.APIUnknown {
		return structure
	}
	contentType := "application/json"
	if sessionproto.LooksLikeSSE(body) {
		contentType = "text/event-stream"
	}
	analysis := sessionproto.AnalyzeResponseWithHint(body, contentType, 0, requestAPI)
	if analysis.API != sessionproto.APIUnknown {
		if structure == nil {
			structure = &AIContentStructure{
				Format: responseWireFormatName(body), Stream: responseWireFormatStream(body),
			}
		}
		structure.Protocol = &analysis
	}
	if requestAPI != sessionproto.APIMCP && requestAPI != sessionproto.APIA2A {
		return structure
	}
	if structure == nil {
		structure = &AIContentStructure{
			Format: responseWireFormatName(body), Stream: responseWireFormatStream(body),
		}
	}
	// A JSON-RPC envelope has no generic chat "message". Replacing the
	// generic decoder's guesses with protocol-derived content prevents values
	// such as the JSON-RPC version from being presented as model output.
	structure.Messages = boundedMessages(jsonRPCResponseMessages(body, requestAPI))
	return structure
}

func responseWireFormatName(body []byte) string {
	format, _ := responseWireFormat(body)
	return format
}

func responseWireFormatStream(body []byte) bool {
	_, stream := responseWireFormat(body)
	return stream
}

func jsonRPCResponseMessages(body []byte, api sessionproto.API) []AIMessagePreview {
	var envelope map[string]any
	if json.Unmarshal(bytes.TrimSpace(body), &envelope) != nil {
		var messages []AIMessagePreview
		for _, event := range sessionproto.ParseSSEEvents(body) {
			data := strings.TrimSpace(event.Data)
			if data == "" || data == "[DONE]" {
				continue
			}
			messages = append(messages, jsonRPCResponseMessages(
				[]byte(data), api,
			)...)
		}
		return messages
	}
	result, _ := envelope["result"].(map[string]any)
	if result == nil {
		return nil
	}
	var messages []AIMessagePreview
	switch api {
	case sessionproto.APIMCP:
		if content, ok := result["content"].([]any); ok {
			for _, item := range content {
				entry, _ := item.(map[string]any)
				if !strings.EqualFold(strings.TrimSpace(jsonRPCStringValue(entry["type"])), "text") {
					continue
				}
				if text := strings.TrimSpace(jsonRPCStringValue(entry["text"])); text != "" {
					messages = append(messages, AIMessagePreview{Role: "tool", Content: text})
				}
			}
		} else if content, ok := result["content"].(map[string]any); ok {
			kind := strings.ToLower(strings.TrimSpace(jsonRPCStringValue(content["type"])))
			if kind == "" || kind == "text" {
				if text := strings.TrimSpace(jsonRPCStringValue(content["text"])); text != "" {
					role := strings.ToLower(strings.TrimSpace(jsonRPCStringValue(result["role"])))
					if role == "" || role == "model" {
						role = "assistant"
					}
					messages = append(messages, AIMessagePreview{Role: role, Content: text})
				}
			}
		}
		if completion, ok := result["completion"].(map[string]any); ok {
			if values, ok := completion["values"].([]any); ok {
				for _, value := range values {
					if text := strings.TrimSpace(jsonRPCStringValue(value)); text != "" {
						messages = append(messages, AIMessagePreview{Role: "assistant", Content: text})
					}
				}
			}
		}
	case sessionproto.APIA2A:
		messages = append(messages, a2aResponseMessagePreviews(result)...)
	}
	return messages
}

func a2aResponseMessagePreviews(result map[string]any) []AIMessagePreview {
	parts := a2aResponseParts(result["parts"])
	if artifacts, ok := result["artifacts"].([]any); ok {
		for _, artifactValue := range artifacts {
			artifact, _ := artifactValue.(map[string]any)
			parts = append(parts, a2aResponseParts(artifact["parts"])...)
		}
	}
	if artifact, ok := result["artifact"].(map[string]any); ok {
		parts = append(parts, a2aResponseParts(artifact["parts"])...)
	}
	messages := make([]AIMessagePreview, 0, len(parts))
	for _, text := range parts {
		messages = append(messages, AIMessagePreview{
			Role: "assistant", Content: text,
		})
	}
	return messages
}

func a2aResponseParts(value any) []string {
	parts, _ := value.([]any)
	texts := make([]string, 0, len(parts))
	for _, partValue := range parts {
		part, _ := partValue.(map[string]any)
		kind := a2aPartKind(part)
		if kind != "" && kind != "text" {
			continue
		}
		if text := strings.TrimSpace(jsonRPCStringValue(part["text"])); text != "" {
			texts = append(texts, text)
		}
	}
	return texts
}

func a2aPartKind(part map[string]any) string {
	kind := strings.ToLower(strings.TrimSpace(jsonRPCStringValue(part["kind"])))
	if kind == "" {
		kind = strings.ToLower(strings.TrimSpace(jsonRPCStringValue(part["type"])))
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

func jsonRPCStringValue(value any) string {
	text, _ := value.(string)
	return text
}

func attachRequestProtocol(structure *AIContentStructure, decoded map[string]any) {
	if structure == nil || len(decoded) == 0 {
		return
	}
	analysis := sessionproto.AnalyzeRequestValue(decoded)
	if analysis.API != sessionproto.APIUnknown || len(analysis.Blocks) > 0 || analysis.Error != nil {
		structure.Protocol = &analysis
	}
}

func attachResponseProtocol(structure *AIContentStructure, body []byte) *AIContentStructure {
	analysis := sessionproto.AnalyzeResponse(body, "", 0)
	if analysis.API == sessionproto.APIUnknown && len(analysis.Blocks) == 0 &&
		analysis.Error == nil {
		return structure
	}
	if structure == nil {
		format, stream := responseWireFormat(body)
		structure = &AIContentStructure{Format: format, Stream: stream}
	}
	structure.Protocol = &analysis
	return structure
}

func responseWireFormat(body []byte) (format string, stream bool) {
	if sessionproto.LooksLikeSSE(body) {
		return "sse", true
	}
	return "json", false
}

func containsFoldASCII(value, needle []byte) bool {
	if len(needle) == 0 {
		return true
	}
	if len(needle) > len(value) {
		return false
	}
	for start := 0; start+len(needle) <= len(value); start++ {
		matched := true
		for index := range needle {
			left := value[start+index]
			if left >= 'A' && left <= 'Z' {
				left += 'a' - 'A'
			}
			right := needle[index]
			if right >= 'A' && right <= 'Z' {
				right += 'a' - 'A'
			}
			if left != right {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

type doubaoSSEEvent struct {
	event string
	data  []byte
}

// doubaoResponseMessages extracts the role-bearing message blocks used by the
// Doubao browser API. Its SSE stream starts with ACK and conversation metadata
// and then carries messages in nested text_block/code_block content blocks.
// Treating that stream as one assistant text body hides the real conversation
// behind metadata and also mislabels the echoed user message as model output.
func doubaoResponseMessages(body []byte) ([]AIMessagePreview, bool) {
	if !bytes.Contains(body, []byte("content_block")) &&
		!bytes.Contains(body, []byte("text_block")) &&
		!bytes.Contains(body, []byte("FULL_MSG_NOTIFY")) &&
		!bytes.Contains(body, []byte("STREAM_MSG_NOTIFY")) {
		return nil, false
	}
	events := parseDoubaoSSEEvents(body)
	if len(events) == 0 {
		return nil, false
	}
	handled := false
	byID := make(map[string]int)
	messages := make([]AIMessagePreview, 0, 4)
	for _, event := range events {
		payload, ok := decodeJSONObject(event.data)
		if !ok {
			continue
		}
		nodes := make([]map[string]any, 0, 2)
		collectDoubaoMessageNodes(payload, 0, &nodes)
		eventHadMessage := false
		for _, node := range nodes {
			text := doubaoNodeText(node)
			if text == "" {
				continue
			}
			handled = true
			eventHadMessage = true
			message := AIMessagePreview{
				Role:    doubaoNodeRole(node),
				Content: text,
			}
			if message.Role == "user" {
				// Doubao echoes the submitted prompt. The request structure
				// owns it; a response must not duplicate it as model output.
				continue
			}
			id := firstNonEmptyText(node["message_id"], node["local_message_id"], node["id"])
			if index, exists := byID[id]; exists {
				mergeDoubaoMessage(&messages[index], message.Content)
				continue
			}
			if id == "" && len(messages) > 0 &&
				strings.EqualFold(messages[len(messages)-1].Role, message.Role) &&
				len(messages[len(messages)-1].ToolCalls) == 0 &&
				len(messages[len(messages)-1].ToolCallDetails) == 0 {
				mergeDoubaoMessage(&messages[len(messages)-1], message.Content)
				continue
			}
			if id == "" {
				id = message.Role + ":" + message.Content
			}
			byID[id] = len(messages)
			messages = append(messages, message)
		}
		if eventHadMessage {
			continue
		}
		// STREAM_MSG_NOTIFY and CHUNK_DELTA can carry a bare text delta
		// without a message object. Treat it as the continuation of the
		// current assistant turn instead of dropping the visible answer.
		if text := firstNonEmptyText(payload["text"]); text != "" &&
			(strings.EqualFold(event.event, "STREAM_MSG_NOTIFY") ||
				strings.EqualFold(event.event, "CHUNK_DELTA")) {
			handled = true
			if len(messages) > 0 &&
				strings.EqualFold(messages[len(messages)-1].Role, "assistant") &&
				len(messages[len(messages)-1].ToolCalls) == 0 &&
				len(messages[len(messages)-1].ToolCallDetails) == 0 {
				mergeDoubaoMessage(&messages[len(messages)-1], text)
			} else {
				messages = append(messages, AIMessagePreview{
					Role: "assistant", Content: text,
				})
			}
		}
	}
	return messages, handled
}

func mergeDoubaoMessage(target *AIMessagePreview, incoming string) {
	if target == nil {
		return
	}
	existing := target.Content
	switch {
	case incoming == "" || incoming == existing || strings.HasSuffix(existing, incoming):
	case strings.HasPrefix(existing, incoming):
	case strings.HasPrefix(incoming, existing):
		target.Content = incoming
	case strings.HasSuffix(incoming, existing):
		target.Content = incoming
	default:
		target.Content = existing + incoming
	}
}

func parseDoubaoSSEEvents(body []byte) []doubaoSSEEvent {
	normalized := bytes.ReplaceAll(body, []byte("\r\n"), []byte("\n"))
	blocks := bytes.Split(normalized, []byte("\n\n"))
	events := make([]doubaoSSEEvent, 0, len(blocks))
	for _, block := range blocks {
		var event string
		var data []byte
		for _, rawLine := range bytes.Split(block, []byte{'\n'}) {
			line := bytes.TrimSpace(bytes.TrimSuffix(rawLine, []byte{'\r'}))
			switch {
			case bytes.HasPrefix(line, []byte("event:")):
				event = strings.TrimSpace(string(bytes.TrimPrefix(line, []byte("event:"))))
			case bytes.HasPrefix(line, []byte("data:")):
				part := bytes.TrimSpace(bytes.TrimPrefix(line, []byte("data:")))
				if len(part) == 0 {
					continue
				}
				if len(data) > 0 {
					data = append(data, '\n')
				}
				data = append(data, part...)
			}
		}
		if len(data) > 0 {
			events = append(events, doubaoSSEEvent{event: event, data: data})
		}
	}
	return events
}

func collectDoubaoMessageNodes(value any, depth int, nodes *[]map[string]any) {
	if depth > 8 || nodes == nil {
		return
	}
	switch typed := value.(type) {
	case map[string]any:
		_, hasBlocks := typed["content_block"]
		if _, ok := typed["content_blocks"]; ok {
			typed = cloneAIObject(typed)
			typed["content_block"] = typed["content_blocks"]
			hasBlocks = true
		}
		if hasBlocks {
			*nodes = append(*nodes, typed)
		}
		if content, ok := typed["content"].(string); ok && !hasBlocks &&
			strings.HasPrefix(strings.TrimSpace(content), "[") {
			if blocks, ok := decodeJSONArray(content); ok {
				synthetic := cloneAIObject(typed)
				synthetic["content_block"] = blocks
				*nodes = append(*nodes, synthetic)
			}
		}
		for _, key := range []string{
			"message", "message_body", "messages", "v", "data", "response", "delta",
			"downlinkBody", "downlink_body", "chunk", "chunks", "content",
			"patch_op", "patch_value",
		} {
			if nested, exists := typed[key]; exists {
				collectDoubaoMessageNodes(nested, depth+1, nodes)
			}
		}
	case []any:
		for _, item := range typed {
			collectDoubaoMessageNodes(item, depth+1, nodes)
		}
	}
}

func cloneAIObject(source map[string]any) map[string]any {
	result := make(map[string]any, len(source)+1)
	for key, value := range source {
		result[key] = value
	}
	return result
}

func decodeJSONArray(value string) ([]any, bool) {
	var result []any
	if json.Unmarshal([]byte(value), &result) != nil {
		return nil, false
	}
	return result, true
}

func doubaoNodeText(node map[string]any) string {
	blocks, ok := node["content_block"].([]any)
	if !ok {
		if single, singleOK := node["content_block"].(map[string]any); singleOK {
			blocks = []any{single}
			ok = true
		}
	}
	if !ok {
		return ""
	}
	parts := make([]string, 0, len(blocks))
	for _, raw := range blocks {
		block, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		content, _ := block["content"].(map[string]any)
		for _, key := range []string{
			"text_block", "reasoning_block", "reasoning_content", "code_block",
		} {
			if text := contentText(content[key], 0); text != "" {
				parts = append(parts, text)
				break
			}
		}
		caseText := contentText(block["text"], 0)
		if caseText != "" {
			parts = append(parts, caseText)
		}
	}
	return strings.Join(parts, "\n")
}

func doubaoNodeRole(node map[string]any) string {
	if role, ok := node["role"].(string); ok && strings.TrimSpace(role) != "" {
		if strings.EqualFold(role, "user") || strings.EqualFold(role, "human") {
			return "user"
		}
		return "assistant"
	}
	switch typed := node["user_type"].(type) {
	case float64:
		if typed == 1 {
			return "user"
		}
	case string:
		if strings.TrimSpace(typed) == "1" {
			return "user"
		}
	}
	if sender, _ := node["sender_id"].(string); strings.TrimSpace(sender) == "0" {
		if _, hasUserType := node["user_type"]; hasUserType {
			return "user"
		}
	}
	return "assistant"
}

func firstNonEmptyText(values ...any) string {
	for _, value := range values {
		switch typed := value.(type) {
		case string:
			if strings.TrimSpace(typed) != "" {
				return strings.TrimSpace(typed)
			}
		case float64:
			return strconv.FormatFloat(typed, 'f', -1, 64)
		}
	}
	return ""
}

// ResponseContentPreview understands JSON responses and server-sent event
// streams. Provider-specific response shapes fall back to a bounded excerpt.
func ResponseContentPreview(body []byte) (preview string, truncated bool) {
	return boundPreview(responseContentText(body), MaxAIContentChars)
}

// ResponseModel extracts an explicitly identified model from a JSON response
// or one of its SSE data events. It only follows model-related containers so
// arbitrary message text cannot be mistaken for model metadata.
func ResponseModel(body []byte) string {
	if model := firstResponseJSONValue(body, func(object map[string]any) string {
		return nestedModelName(object, 0)
	}); model != "" {
		return cleanPreviewText(model, 128)
	}
	return ""
}

// ResponseSessionID extracts an authoritative conversation identifier from a
// structured response or SSE event. Client-side local conversation identifiers
// are intentionally ignored because they can change for every request.
func ResponseSessionID(body []byte) string {
	if value := firstResponseJSONValue(body, func(object map[string]any) string {
		return nestedConversationID(object, 0)
	}); value != "" {
		return cleanPreviewText(value, 256)
	}
	return ""
}

func firstResponseJSONValue(
	body []byte,
	extract func(map[string]any) string,
) string {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || extract == nil {
		return ""
	}
	if object, ok := decodeJSONObject(trimmed); ok {
		return extract(object)
	}
	if !bytes.Contains(trimmed, []byte("data:")) {
		return ""
	}
	// The common SSE shape carries one complete JSON object per data line.
	// Decode and return as soon as a matching value appears instead of first
	// materializing every frame in a potentially multi-megabyte response.
	for _, rawLine := range bytes.Split(trimmed, []byte{'\n'}) {
		line := bytes.TrimSpace(bytes.TrimSuffix(rawLine, []byte{'\r'}))
		if !bytes.HasPrefix(line, []byte("data:")) {
			continue
		}
		payload := bytes.TrimSpace(bytes.TrimPrefix(line, []byte("data:")))
		if len(payload) == 0 || bytes.Equal(payload, []byte("[DONE]")) {
			continue
		}
		if object, ok := decodeJSONObject(payload); ok {
			if value := extract(object); value != "" {
				return value
			}
		}
	}
	events := parseDoubaoSSEEvents(trimmed)
	for _, event := range events {
		if object, ok := decodeJSONObject(event.data); ok {
			if value := extract(object); value != "" {
				return value
			}
		}
	}
	return ""
}

func nestedConversationID(value any, depth int) string {
	if depth > 8 {
		return ""
	}
	switch typed := value.(type) {
	case map[string]any:
		for _, key := range []string{"conversation_id", "conversationId", "conversationID"} {
			if candidate, ok := typed[key].(string); ok {
				candidate = strings.TrimSpace(candidate)
				if candidate != "" && !strings.HasPrefix(strings.ToLower(candidate), "local_") {
					return candidate
				}
			}
		}
		for _, key := range []string{
			"ack_client_meta", "client_meta", "metadata", "meta", "conversation",
			"conversation_info", "extra", "data", "result", "response",
		} {
			if child, exists := typed[key]; exists {
				if candidate := nestedConversationID(child, depth+1); candidate != "" {
					return candidate
				}
			}
		}
	case []any:
		for _, child := range typed {
			if candidate := nestedConversationID(child, depth+1); candidate != "" {
				return candidate
			}
		}
	}
	return ""
}

// AIUpstreamError extracts an explicit application-level failure from a
// provider response. Some providers report quota and rate-limit failures with
// HTTP 200 and an SSE error event, so relying on the HTTP status alone would
// incorrectly count a rejected request as a successful AI session.
func AIUpstreamError(body []byte) string {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return ""
	}
	if bytes.Contains(trimmed, []byte("STREAM_TIMEOUT_CONTROL")) &&
		!bytes.Contains(trimmed, []byte("SSE_ACK")) {
		return "AI upstream stream timed out before generating a response"
	}
	event := ""
	for _, rawLine := range bytes.Split(trimmed, []byte{'\n'}) {
		line := bytes.TrimSpace(bytes.TrimSuffix(rawLine, []byte{'\r'}))
		switch {
		case bytes.HasPrefix(line, []byte("event:")):
			event = strings.TrimSpace(string(bytes.TrimPrefix(line, []byte("event:"))))
		case bytes.HasPrefix(line, []byte("data:")):
			payload := bytes.TrimSpace(bytes.TrimPrefix(line, []byte("data:")))
			if message := structuredAIUpstreamError(event, payload); message != "" {
				return message
			}
		}
	}
	if !bytes.HasPrefix(trimmed, []byte("data:")) &&
		!bytes.HasPrefix(trimmed, []byte("event:")) &&
		!bytes.HasPrefix(trimmed, []byte("id:")) {
		return structuredAIUpstreamError("", trimmed)
	}
	return ""
}

func structuredAIUpstreamError(event string, payload []byte) string {
	object, ok := decodeJSONObject(payload)
	if !ok {
		return ""
	}
	event = strings.ToLower(strings.TrimSpace(event))
	if nested, ok := object["error"].(map[string]any); ok {
		message, _ := nested["message"].(string)
		if message == "" {
			message, _ = nested["msg"].(string)
		}
		code := errorScalar(nested["code"])
		if message == "" {
			message = "request rejected"
		}
		return formatAIUpstreamError(code, message)
	}
	if nested, ok := object["error"].(string); ok && strings.TrimSpace(nested) != "" {
		return formatAIUpstreamError(errorScalar(object["code"]), nested)
	}
	message, _ := object["error_msg"].(string)
	if message == "" {
		message, _ = object["message"].(string)
	}
	code := errorScalar(object["error_code"])
	if code == "" {
		code = errorScalar(object["code"])
	}
	kind, _ := object["type"].(string)
	status, _ := object["status"].(string)
	explicitFailure := event == "error" ||
		strings.Contains(event, "stream_error") ||
		strings.Contains(event, "response.failed") ||
		strings.EqualFold(kind, "error") ||
		strings.EqualFold(status, "error") ||
		strings.EqualFold(status, "failed")
	if explicitFailure || (code != "" && code != "0" && message != "") {
		if message == "" {
			message = "request rejected"
		}
		return formatAIUpstreamError(code, message)
	}
	return ""
}

func errorScalar(value any) string {
	switch typed := value.(type) {
	case string:
		return strings.TrimSpace(typed)
	case float64:
		return strconv.FormatFloat(typed, 'f', -1, 64)
	default:
		return ""
	}
}

func formatAIUpstreamError(code, message string) string {
	message = cleanPreviewText(message, 320)
	if message == "" {
		message = "request rejected"
	}
	if code != "" {
		message += " (code " + cleanPreviewText(code, 64) + ")"
	}
	return "AI upstream rejected request: " + message
}

func responseContentText(body []byte) string {
	content, _, _ := decodeResponseContent(body)
	return content
}

func decodeResponseContent(body []byte) (content, format string, stream bool) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return "", "response", false
	}
	if decoded, ok := decodeDeepSeekWebSSE(trimmed); ok {
		return decoded, "sse", true
	}
	if messages, handled := doubaoResponseMessages(body); handled {
		parts := make([]string, 0, len(messages))
		for _, message := range messages {
			if strings.TrimSpace(message.Content) != "" {
				parts = append(parts, message.Content)
			}
		}
		return strings.Join(parts, "\n"), "sse", true
	}
	if content, ok := decodeQianwenResponseContent(trimmed); ok {
		return content, "sse", true
	}
	preview := ""
	var parts []string
	format = "response"
	if bytes.HasPrefix(trimmed, []byte("data:")) {
		format = "sse"
		stream = true
		for _, line := range bytes.Split(trimmed, []byte{'\n'}) {
			line = bytes.TrimSpace(line)
			if !bytes.HasPrefix(line, []byte("data:")) {
				continue
			}
			payload := bytes.TrimSpace(bytes.TrimPrefix(line, []byte("data:")))
			if bytes.Equal(payload, []byte("[DONE]")) {
				continue
			}
			if decoded, ok := decodeJSONObject(payload); ok {
				parts = append(parts, collectContentParts(decoded, 0)...)
			}
		}
	} else if decoded, ok := decodeJSONObject(trimmed); ok {
		format = "json"
		parts = collectContentParts(decoded, 0)
	}
	if len(parts) > 0 {
		if bytes.HasPrefix(trimmed, []byte("data:")) {
			// SSE chunks are deltas of one assistant message. Joining without
			// synthetic newlines reconstructs the model output as one pair.
			preview = strings.Join(parts, "")
		} else {
			preview = strings.Join(parts, "\n")
		}
	} else if utf8.Valid(trimmed) {
		preview = string(trimmed)
	}
	return preview, format, stream
}

func decodeQianwenResponseContent(body []byte) (string, bool) {
	// Qianwen browser SSE mixes visible text snapshots with workflow and
	// signal frames. The generic leaf collector cannot distinguish those
	// envelopes, so use the protocol-aware stream parser.
	if !bytes.HasPrefix(bytes.TrimSpace(body), []byte("data:")) ||
		!bytes.Contains(body, []byte(`"mime_type"`)) ||
		!bytes.Contains(body, []byte(`"messages"`)) {
		return "", false
	}
	parsed := streamparse.Analyze(
		nil,
		body,
		nil,
		map[string][]string{"Content-Type": {"text/event-stream"}},
		200,
	)
	content := strings.TrimSpace(parsed.Response)
	if content == "" {
		return "", false
	}
	return content, true
}

type deepSeekWebResponseState struct {
	streamed  strings.Builder
	final     string
	finalSet  bool
	initial   bool
	sawPatch  bool
	sawReady  bool
	sawStream bool
}

// DeepSeek's browser completion endpoint uses an append-only JSON patch
// protocol inside SSE data frames. The protocol envelopes are not model output:
// assistant text is carried by direct {"v":"..."} token frames, fragment
// APPEND operations, and a final response/fragments snapshot. Prefer the final
// RESPONSE fragment and reconstruct from deltas when a stream ended early.
func decodeDeepSeekWebSSE(body []byte) (string, bool) {
	if !bytes.Contains(body, []byte("data:")) {
		return "", false
	}
	state := deepSeekWebResponseState{}
	for _, rawLine := range bytes.Split(body, []byte{'\n'}) {
		line := bytes.TrimSpace(bytes.TrimSuffix(rawLine, []byte{'\r'}))
		if !bytes.HasPrefix(line, []byte("data:")) {
			continue
		}
		payload := bytes.TrimSpace(bytes.TrimPrefix(line, []byte("data:")))
		if len(payload) == 0 || bytes.Equal(payload, []byte("[DONE]")) {
			continue
		}
		decoded, ok := decodeJSONObject(payload)
		if !ok {
			continue
		}
		state.observe(decoded)
	}
	if state.finalSet && strings.TrimSpace(state.final) != "" {
		return state.final, true
	}
	if state.sawStream && strings.TrimSpace(state.streamed.String()) != "" {
		return state.streamed.String(), true
	}
	return "", false
}

func (state *deepSeekWebResponseState) observe(frame map[string]any) {
	if frame["request_message_id"] != nil || frame["response_message_id"] != nil {
		state.sawReady = true
	}
	value, hasValue := frame["v"]
	if !hasValue {
		return
	}
	path, _ := frame["p"].(string)
	operation, _ := frame["o"].(string)
	if strings.HasPrefix(path, "response") || state.sawReady {
		state.sawPatch = true
	}
	if len(frame) == 1 {
		if text, ok := value.(string); ok {
			state.sawStream = true
			state.streamed.WriteString(text)
			return
		}
	}
	if text, ok := value.(string); ok {
		if path == "response/fragments/-1/content" && strings.EqualFold(operation, "APPEND") {
			state.sawPatch = true
			state.sawStream = true
			state.streamed.WriteString(text)
		}
		return
	}
	if response, ok := value.(map[string]any); ok {
		if nested, ok := response["response"].(map[string]any); ok {
			state.sawStream = true
			state.sawPatch = true
			if fragments, ok := nested["fragments"].([]any); ok && !state.initial {
				state.streamed.WriteString(responseFragmentText(fragments))
				state.initial = true
			}
		}
		return
	}
	if patches, ok := value.([]any); ok {
		if path == "" {
			for _, raw := range patches {
				patch, _ := raw.(map[string]any)
				if len(patch) == 0 {
					continue
				}
				state.applyPatch("", "", patch)
			}
			return
		}
		state.applyPatch(path, operation, frame)
	}
}

func (state *deepSeekWebResponseState) applyPatch(path, operation string, frame map[string]any) {
	switch {
	case path == "response/fragments" && strings.EqualFold(operation, "SET"):
		fragments, _ := frame["v"].([]any)
		if len(fragments) > 0 {
			state.sawPatch = true
			state.sawStream = true
			state.final = responseFragmentText(fragments)
			state.finalSet = true
		}
	case path == "response/fragments/-1/content" && strings.EqualFold(operation, "APPEND"):
		if text, ok := frame["v"].(string); ok {
			state.sawPatch = true
			state.sawStream = true
			state.streamed.WriteString(text)
		}
	case path == "response" || path == "fragments":
		patches, _ := frame["v"].([]any)
		for _, raw := range patches {
			patch, _ := raw.(map[string]any)
			if len(patch) == 0 {
				continue
			}
			nestedPath, _ := patch["p"].(string)
			nestedOperation, _ := patch["o"].(string)
			if nestedPath == "fragments" || nestedPath == "response/fragments" {
				fragments, _ := patch["v"].([]any)
				if len(fragments) > 0 && !state.initial && !state.finalSet {
					state.sawPatch = true
					state.sawStream = true
					state.streamed.WriteString(responseFragmentText(fragments))
					state.initial = true
				}
				continue
			}
			state.applyPatch(nestedPath, nestedOperation, patch)
		}
	}
}

func responseFragmentText(raw []any) string {
	var response strings.Builder
	var fallback strings.Builder
	for _, item := range raw {
		fragment, ok := item.(map[string]any)
		if !ok {
			continue
		}
		content, _ := fragment["content"].(string)
		if content == "" {
			continue
		}
		fragmentType, _ := fragment["type"].(string)
		switch strings.ToUpper(strings.TrimSpace(fragmentType)) {
		case "RESPONSE", "ANSWER":
			response.WriteString(content)
		case "":
			fallback.WriteString(content)
		}
	}
	if response.Len() > 0 {
		return response.String()
	}
	return fallback.String()
}

func normalizeLegacyAIContent(session *Session) {
	if session == nil || session.AIContent == nil {
		return
	}
	raw := ""
	if session.AIContent.ResponseStructure != nil {
		for _, message := range session.AIContent.ResponseStructure.Messages {
			if raw != "" {
				raw += "\n"
			}
			raw += message.Content
		}
	}
	if strings.TrimSpace(raw) == "" {
		raw = session.AIContent.ResponsePreview
	}
	content, ok := decodeDeepSeekWebSSE([]byte(raw))
	if !ok {
		normalizeAssistantPreview(session)
		return
	}
	session.AIContent.ResponsePreview, _ = boundPreview(content, MaxAIContentChars)
	session.AIContent.ResponseStructure = &AIContentStructure{
		Format: "sse",
		Stream: true,
		Messages: boundedMessages([]AIMessagePreview{{
			Role: "assistant", Content: content,
		}}),
	}
}

func normalizeAssistantPreview(session *Session) bool {
	if session == nil || session.AIContent == nil {
		return false
	}
	structure := session.AIContent.ResponseStructure
	if structure == nil {
		return false
	}
	parts := make([]string, 0, len(structure.Messages))
	for _, message := range structure.Messages {
		if !strings.EqualFold(strings.TrimSpace(message.Role), "assistant") {
			continue
		}
		if content := strings.TrimSpace(message.Content); content != "" {
			parts = append(parts, content)
		}
	}
	if len(parts) == 0 {
		return false
	}
	session.AIContent.ResponsePreview, _ = boundPreview(strings.Join(parts, "\n"), MaxAIContentChars)
	return true
}

// normalizeCurrentAIRegexResult keeps persisted history intact while ensuring
// snapshots and session pages never present a result produced by an older
// engine, normalizer or rule bundle as a current complete check. The SQLite
// row keeps the original evidence; callers receive a read-only coverage gap.
func normalizeCurrentAIRegexResult(result *aimatch.Result) *aimatch.Result {
	if result == nil {
		return nil
	}
	identityMatches := result.EngineVersion == aimatch.EngineVersion &&
		result.NormalizerVersion == aimatch.NormalizerVersion &&
		result.RulesetVersion == aimatch.CurrentRulesetVersion() &&
		result.RulesetFingerprint == aimatch.CurrentRuleFingerprint()
	if identityMatches {
		return result
	}
	if result.Status == aimatch.CoverageIncomplete &&
		result.Reason == staleAIRegexReason && len(result.Matches) == 0 {
		return result
	}
	copied := cloneAIMatch(result)
	copied.Status = aimatch.CoverageIncomplete
	copied.Reason = staleAIRegexReason
	copied.UnitsEvaluated = 0
	copied.Matches = nil
	return copied
}

func normalizeCurrentAIRegexContent(content *AIContent) {
	if content == nil {
		return
	}
	content.RequestMatch = normalizeCurrentAIRegexResult(content.RequestMatch)
	content.ResponseMatch = normalizeCurrentAIRegexResult(content.ResponseMatch)
}

func decodeJSONObject(body []byte) (map[string]any, bool) {
	object, ok, _ := decodeJSONObjectStatus(body)
	return object, ok
}

func decodeJSONObjectStatus(body []byte) (map[string]any, bool, bool) {
	body = bytes.TrimSpace(body)
	var decoded any
	if json.Unmarshal(body, &decoded) == nil {
		object, ok := decoded.(map[string]any)
		return object, ok, ok
	}
	if repaired := closeTruncatedAIJSON(body); len(repaired) > 0 {
		decoded = nil
		if json.Unmarshal(repaired, &decoded) == nil {
			if object, ok := decoded.(map[string]any); ok {
				return object, true, false
			}
		}
	}
	// If the boundary landed inside a later key/scalar, retry from a small
	// number of recent token endings. Requiring valid JSON keeps this
	// conservative while still preserving complete messages before the cut.
	candidates := 0
	for end := len(body) - 1; end > 0 && candidates < 64; end-- {
		switch body[end] {
		case '}', ']', '"':
			candidates++
		default:
			continue
		}
		repaired := closeTruncatedAIJSON(body[:end+1])
		if len(repaired) == 0 {
			continue
		}
		var candidate any
		if json.Unmarshal(repaired, &candidate) != nil {
			continue
		}
		if object, ok := candidate.(map[string]any); ok {
			return object, true, false
		}
	}
	return nil, false, false
}

func closeTruncatedAIJSON(raw []byte) []byte {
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

func requestContentFormat(decoded map[string]any) string {
	if _, jsonrpc := decoded["jsonrpc"]; jsonrpc {
		method, _ := decoded["method"].(string)
		if strings.HasPrefix(strings.ToLower(method), "tools/") ||
			strings.HasPrefix(strings.ToLower(method), "resources/") ||
			strings.HasPrefix(strings.ToLower(method), "prompts/") {
			return "mcp"
		}
		if strings.HasPrefix(strings.ToLower(method), "message/") ||
			strings.HasPrefix(strings.ToLower(method), "tasks/") {
			return "a2a"
		}
	}
	switch {
	case decoded["input"] != nil:
		return "responses"
	case decoded["messages"] != nil:
		return "messages"
	case decoded["contents"] != nil:
		return "gemini"
	case decoded["prompt"] != nil:
		return "completion"
	default:
		return "json"
	}
}

func boolValue(value any) bool {
	result, _ := value.(bool)
	return result
}

func collectToolNames(value any, limit int) []string {
	items, ok := value.([]any)
	if !ok {
		return nil
	}
	result := make([]string, 0, max(0, min(len(items), limit)))
	seen := map[string]bool{}
	for _, raw := range items {
		item, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		name, _ := item["name"].(string)
		if function, ok := item["function"].(map[string]any); ok {
			if nested, _ := function["name"].(string); nested != "" {
				name = nested
			}
		}
		if name == "" {
			name, _ = item["type"].(string)
		}
		name = cleanPreviewText(name, 96)
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		result = append(result, name)
		if limit > 0 && len(result) >= limit {
			break
		}
	}
	return result
}

func messagesFromArray(value any, limit int) []AIMessagePreview {
	items, ok := value.([]any)
	if !ok {
		return nil
	}
	result := make([]AIMessagePreview, 0, max(0, min(len(items), limit)))
	for _, raw := range items {
		message, ok := raw.(map[string]any)
		if !ok || limit > 0 && len(result) >= limit {
			continue
		}
		role, _ := message["role"].(string)
		role = normalizeAIMessageRole(role)
		doubaoMessage := message
		if _, exists := message["content_block"]; !exists {
			if blocks, hasBlocks := message["content_blocks"]; hasBlocks {
				doubaoMessage = cloneAIObject(message)
				doubaoMessage["content_block"] = blocks
			}
		}
		if _, hasBlocks := doubaoMessage["content_block"]; hasBlocks {
			content := doubaoNodeText(doubaoMessage)
			if content != "" {
				if role == "" {
					// Doubao's browser request omits role on ordinary user
					// message blocks.
					role = "user"
				}
				result = append(result, AIMessagePreview{
					Role: role, Content: content,
				})
				continue
			}
		}
		if previews, structured := structuredContentBlockMessages(message["content"], role); structured {
			for _, preview := range previews {
				if limit <= 0 || len(result) < limit {
					result = append(result, preview)
				}
			}
			continue
		}
		content := contentText(message["content"], 0)
		if content == "" {
			content = contentText(message["text"], 0)
		}
		tools := collectMessageToolCalls(message)
		details := collectMessageToolCallDetails(message)
		if len(details) > 0 {
			tools = toolCallNames(details)
		}
		if role == "" && len(tools) > 0 {
			role = "assistant"
		}
		if role == "" && content == "" {
			continue
		}
		if role == "" {
			role = "message"
		}
		if reasoning := contentText(message["reasoning_content"], 0); reasoning != "" {
			result = append(result, AIMessagePreview{
				Role: "assistant", Event: "reasoning", Content: reasoning,
			})
		}
		event := ""
		toolUseID := ""
		isError := false
		if role == "tool" {
			event = "tool_result"
			toolUseID = firstNonEmptyText(message["tool_call_id"], message["tool_use_id"])
			isError = boolValue(message["is_error"])
		}
		result = append(result, AIMessagePreview{
			Role: role, Event: event, Content: content,
			ToolUseID: toolUseID, IsError: isError,
			ToolCalls: tools, ToolCallDetails: details,
		})
	}
	linkAIToolMessageNames(result)
	return result
}

func systemInstructionPreviewText(value any) string {
	if object, ok := value.(map[string]any); ok {
		for _, key := range []string{"text", "content", "parts"} {
			if text := contentText(object[key], 0); text != "" {
				return text
			}
		}
	}
	return contentText(value, 0)
}

func responseInputMessages(value any, limit int) []AIMessagePreview {
	if text, ok := value.(string); ok {
		return []AIMessagePreview{{Role: "user", Content: text}}
	}
	items, ok := value.([]any)
	if !ok {
		return nil
	}
	result := make([]AIMessagePreview, 0, max(0, min(len(items), limit)))
	for _, raw := range items {
		if limit > 0 && len(result) >= limit {
			break
		}
		if text, ok := raw.(string); ok {
			result = append(result, AIMessagePreview{Role: "user", Content: text})
			continue
		}
		item, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		role, _ := item["role"].(string)
		role = normalizeAIMessageRole(role)
		kind, _ := item["type"].(string)
		switch strings.ToLower(strings.TrimSpace(kind)) {
		case "reasoning":
			content := ""
			for _, key := range []string{"summary", "content", "reasoning", "text"} {
				if content = contentText(item[key], 0); content != "" {
					break
				}
			}
			if content == "" {
				continue
			}
			result = append(result, AIMessagePreview{
				Role: "assistant", Event: "reasoning", Content: content,
			})
			continue
		case "function_call", "custom_tool_call":
			call := AIToolCallDetail{
				ID:   firstNonEmptyText(item["call_id"], item["id"]),
				Name: firstNonEmptyText(item["name"], item["tool_name"]),
				Arguments: encodedToolArguments(firstNonNilValue(
					item["arguments"], item["input"],
				)),
			}
			call.ID = cleanPreviewText(call.ID, maxAIToolIDChars)
			call.Name = cleanPreviewText(call.Name, maxAIToolNameChars)
			call.Arguments, call.Truncated = cleanToolArguments(call.Arguments)
			result = append(result, AIMessagePreview{
				Role: "assistant", Event: "tool_use",
				ToolName: call.Name, ToolUseID: call.ID,
				ToolCalls:       nonEmptyStrings(call.Name),
				ToolCallDetails: []AIToolCallDetail{call},
				Truncated:       call.Truncated,
			})
			continue
		case "function_call_output", "custom_tool_call_output":
			content := contentText(item["output"], 0)
			if content == "" {
				content = contentText(item["result"], 0)
			}
			callID := firstNonEmptyText(item["call_id"], item["id"])
			if content == "" && callID == "" {
				continue
			}
			result = append(result, AIMessagePreview{
				Role: "tool", Event: "tool_result", Content: content,
				ToolUseID: cleanPreviewText(callID, maxAIToolIDChars),
				IsError:   boolValue(item["is_error"]),
			})
			continue
		}
		content := contentText(item["content"], 0)
		if content == "" {
			content = contentText(item["text"], 0)
		}
		if content == "" {
			content = contentText(item["output"], 0)
		}
		if content == "" {
			content = contentText(item["result"], 0)
		}
		tools := collectMessageToolCalls(item)
		details := collectMessageToolCallDetails(item)
		if len(details) > 0 {
			tools = toolCallNames(details)
		}
		if name, ok := item["name"].(string); ok && strings.Contains(strings.ToLower(kind), "call") {
			if name != "" {
				tools = append(tools, cleanPreviewText(name, 96))
			}
		}
		if role == "" && strings.Contains(strings.ToLower(kind), "output") {
			role = "tool"
		}
		if role == "" && strings.Contains(strings.ToLower(kind), "call") {
			role = "assistant"
		}
		if role == "" && content == "" {
			continue
		}
		if role == "" {
			role = "message"
		}
		result = append(result, AIMessagePreview{
			Role: role, Content: content, ToolCalls: tools,
			ToolCallDetails: details,
		})
	}
	linkAIToolMessageNames(result)
	return result
}

func geminiContentMessages(value any, limit int) []AIMessagePreview {
	items, ok := value.([]any)
	if !ok {
		return nil
	}
	result := make([]AIMessagePreview, 0, len(items))
	appendPreview := func(preview AIMessagePreview) {
		if limit <= 0 || len(result) < limit {
			result = append(result, preview)
		}
	}
	for _, raw := range items {
		item, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		role, _ := item["role"].(string)
		role = normalizeAIMessageRole(role)
		if role == "" {
			role = "user"
		}
		parts, _ := item["parts"].([]any)
		for _, rawPart := range parts {
			part, ok := rawPart.(map[string]any)
			if !ok {
				continue
			}
			for _, preview := range geminiPartPreviews(part, role) {
				appendPreview(preview)
			}
		}
	}
	return result
}

func geminiPartPreviews(
	part map[string]any,
	defaultRole string,
) []AIMessagePreview {
	for _, key := range []string{"functionCall", "function_call"} {
		call, ok := part[key].(map[string]any)
		if !ok {
			continue
		}
		arguments := encodedToolArguments(firstNonNilValue(
			call["args"], call["arguments"], part["args"], part["arguments"],
		))
		detail := AIToolCallDetail{
			ID: cleanPreviewText(firstNonEmptyText(
				call["id"], part["id"], call["call_id"],
			), maxAIToolIDChars),
			Name: cleanPreviewText(firstNonEmptyText(
				call["name"], part["name"], "tool_call",
			), maxAIToolNameChars),
		}
		detail.Arguments, detail.Truncated = cleanToolArguments(arguments)
		return []AIMessagePreview{{
			Role:            "assistant",
			Event:           "tool_use",
			Content:         detail.Arguments,
			ToolName:        detail.Name,
			ToolUseID:       detail.ID,
			ToolCalls:       nonEmptyStrings(detail.Name),
			ToolCallDetails: []AIToolCallDetail{detail},
			Truncated:       detail.Truncated,
		}}
	}
	for _, key := range []string{"functionResponse", "function_response"} {
		response, ok := part[key].(map[string]any)
		if !ok {
			continue
		}
		text := encodedToolArguments(firstNonNilValue(
			response["response"], response["result"],
			part["response"], part["result"],
		))
		return []AIMessagePreview{{
			Role:     "tool",
			Event:    "tool_result",
			Content:  text,
			ToolName: firstNonEmptyText(response["name"], part["name"]),
			ToolUseID: firstNonEmptyText(
				response["id"], part["id"], response["call_id"],
			),
			IsError: boolValue(response["is_error"]),
		}}
	}
	partType := strings.ToLower(strings.TrimSpace(firstNonEmptyText(
		part["type"],
	)))
	if boolValue(part["thought"]) || partType == "thinking" || partType == "reasoning" {
		text := contentText(firstNonNilValue(
			part["thinking"], part["reasoning"], part["text"],
		), 0)
		if text == "" {
			return nil
		}
		return []AIMessagePreview{{
			Role: "assistant", Event: "reasoning", Content: text,
		}}
	}
	text := contentText(firstNonNilValue(part["text"], part["content"]), 0)
	if text == "" {
		return nil
	}
	return []AIMessagePreview{{Role: defaultRole, Content: text}}
}

func normalizeAIMessageRole(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	switch value {
	case "model":
		return "assistant"
	case "human":
		return "user"
	case "ai":
		return "assistant"
	default:
		return value
	}
}

func collectMessageToolCalls(message map[string]any) []string {
	var result []string
	for _, key := range []string{"tool_calls", "function_call"} {
		raw, exists := message[key]
		if !exists {
			continue
		}
		items, ok := raw.([]any)
		if !ok {
			items = []any{raw}
		}
		result = append(result, collectToolNames(items, -1)...)
	}
	return result
}

func boundedMessages(messages []AIMessagePreview) []AIMessagePreview {
	result := make([]AIMessagePreview, 0, len(messages))
	for _, message := range messages {
		content := cleanPreviewText(message.Content, 0)
		message.Role = cleanPreviewText(message.Role, 32)
		message.Event = cleanPreviewText(message.Event, 32)
		message.ToolName = cleanPreviewText(message.ToolName, maxAIToolNameChars)
		message.ToolUseID = cleanPreviewText(message.ToolUseID, maxAIToolIDChars)
		message.Content = content
		for index := range message.ToolCalls {
			message.ToolCalls[index] = cleanPreviewText(message.ToolCalls[index], maxAIToolNameChars)
		}
		for index := range message.ToolCallDetails {
			message.ToolCallDetails[index].ID = cleanPreviewText(
				message.ToolCallDetails[index].ID, maxAIToolIDChars,
			)
			message.ToolCallDetails[index].Name = cleanPreviewText(
				message.ToolCallDetails[index].Name, maxAIToolNameChars,
			)
			arguments, truncated := cleanToolArguments(
				message.ToolCallDetails[index].Arguments,
			)
			message.ToolCallDetails[index].Arguments = arguments
			message.ToolCallDetails[index].Truncated =
				message.ToolCallDetails[index].Truncated || truncated
			message.Truncated = message.Truncated ||
				message.ToolCallDetails[index].Truncated
		}
		if message.Content == "" && len(message.ToolCalls) == 0 &&
			len(message.ToolCallDetails) == 0 && message.ToolName == "" {
			continue
		}
		result = append(result, message)
	}
	return result
}

func collectContentParts(value any, depth int) []string {
	if depth > 8 {
		return nil
	}
	switch typed := value.(type) {
	case map[string]any:
		role, _ := typed["role"].(string)
		for _, key := range []string{"content", "text", "prompt", "input", "output", "delta", "response"} {
			candidate, exists := typed[key]
			if !exists {
				continue
			}
			if key == "input" {
				if _, direct := candidate.(string); !direct {
					// Responses API input arrays contain role-bearing message
					// objects. Descend below so the role prefix is retained
					// instead of flattening the first text leaf at top level.
					continue
				}
			}
			text := contentText(candidate, depth+1)
			if text == "" {
				continue
			}
			if role != "" {
				text = role + ": " + text
			}
			return []string{text}
		}
		var result []string
		for _, key := range []string{"messages", "choices", "candidates", "events", "items", "output", "input", "data"} {
			if nested, exists := typed[key]; exists {
				result = append(result, collectContentParts(nested, depth+1)...)
			}
		}
		if len(result) > 0 {
			return result
		}
		// Last resort for custom provider schemas: collect textual leaves.
		for _, key := range sortedContentKeys(typed) {
			if contentMetadataKey(key) {
				continue
			}
			nested := typed[key]
			if text := contentText(nested, depth+1); text != "" {
				result = append(result, text)
			}
		}
		return result
	case []any:
		var result []string
		for _, item := range typed {
			result = append(result, collectContentParts(item, depth+1)...)
		}
		return result
	}
	return nil
}

func collectContentPartsPreview(value any, depth int) []string {
	remaining := maxRequestPreviewSourceBytes
	return collectContentPartsLimited(value, depth, &remaining)
}

func collectContentPartsLimited(value any, depth int, remaining *int) []string {
	if depth > 8 {
		return nil
	}
	switch typed := value.(type) {
	case map[string]any:
		role, _ := typed["role"].(string)
		for _, key := range []string{"content", "text", "prompt", "input", "output", "delta", "response"} {
			candidate, exists := typed[key]
			if !exists {
				continue
			}
			if key == "input" {
				if _, direct := candidate.(string); !direct {
					continue
				}
			}
			text := contentText(candidate, depth+1)
			if text == "" {
				continue
			}
			prefix := ""
			if role != "" {
				prefix = role + ": "
			}
			available := *remaining - len(prefix)
			if available <= 0 {
				return nil
			}
			if len(text) > available {
				text = previewBytePrefix(text, available)
			}
			text = prefix + text
			*remaining -= len(text)
			if text == "" {
				return nil
			}
			return []string{text}
		}
		var result []string
		for _, key := range []string{"messages", "choices", "candidates", "events", "items", "output", "input", "data"} {
			if *remaining <= 0 {
				break
			}
			if nested, exists := typed[key]; exists {
				result = append(result, collectContentPartsLimited(nested, depth+1, remaining)...)
			}
		}
		if len(result) > 0 {
			return result
		}
		for _, key := range sortedContentKeys(typed) {
			if *remaining <= 0 {
				break
			}
			if contentMetadataKey(key) {
				continue
			}
			nested := typed[key]
			if text := contentText(nested, depth+1); text != "" {
				if len(text) > *remaining {
					text = previewBytePrefix(text, *remaining)
				}
				*remaining -= len(text)
				result = append(result, text)
			}
		}
		return result
	case []any:
		var result []string
		for _, item := range typed {
			if *remaining <= 0 {
				break
			}
			result = append(result, collectContentPartsLimited(item, depth+1, remaining)...)
		}
		return result
	}
	return nil
}

func sortedContentKeys(object map[string]any) []string {
	keys := make([]string, 0, len(object))
	for key := range object {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func contentMetadataKey(key string) bool {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "model", "id", "type", "object", "index", "role", "created",
		"finish_reason", "stop_reason", "stop_sequence", "usage",
		"system_fingerprint", "service_tier":
		return true
	default:
		return false
	}
}

func contentText(value any, depth int) string {
	if depth > 8 {
		return ""
	}
	switch typed := value.(type) {
	case string:
		return typed
	case []any:
		var parts []string
		for _, item := range typed {
			if text := contentText(item, depth+1); text != "" {
				parts = append(parts, text)
			}
		}
		return strings.Join(parts, " ")
	case map[string]any:
		for _, key := range []string{"text", "content", "value", "output_text"} {
			if text := contentText(typed[key], depth+1); text != "" {
				return text
			}
		}
	}
	return ""
}

func boundPreview(value string, limit int) (string, bool) {
	if limit <= 0 {
		limit = MaxAIContentChars
	}
	value = cleanPreviewText(value, 0)
	if utf8.RuneCountInString(value) <= limit {
		return value, false
	}
	return strings.TrimSpace(truncatePreviewRunes(value, limit)) + "\n…", true
}

func cleanPreviewText(value string, limit int) string {
	value = redactPreviewSecrets(value)
	value = strings.Map(func(character rune) rune {
		switch character {
		case '\n', '\r', '\t':
			return character
		}
		if unicode.IsControl(character) {
			return -1
		}
		return character
	}, value)
	value = strings.TrimSpace(value)
	if limit > 0 {
		value = truncatePreviewRunes(value, limit)
	}
	return value
}

func truncatePreviewRunes(value string, limit int) string {
	if limit <= 0 {
		return value
	}
	count := 0
	for index := range value {
		if count == limit {
			return value[:index]
		}
		count++
	}
	return value
}

var (
	previewCredentialPattern = regexp.MustCompile(
		`(?i)Bearer\s+[A-Za-z0-9._~+/=-]+|\bsk-[A-Za-z0-9_-]{8,}|\bAIza[A-Za-z0-9_-]{12,}`,
	)
	previewAssignmentPattern = regexp.MustCompile(
		`(?i)("?(?:authorization|api[_-]?key|token)"?\s*[:=]\s*"?)[^"\s,}]+`,
	)
)

func redactPreviewSecrets(value string) string {
	value = previewCredentialPattern.ReplaceAllStringFunc(value, func(token string) string {
		if len(token) >= 6 && strings.EqualFold(token[:6], "Bearer") {
			return "Bearer [REDACTED]"
		}
		return "[REDACTED_KEY]"
	})
	return previewAssignmentPattern.ReplaceAllString(value, `${1}[REDACTED]`)
}
