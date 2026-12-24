package explicit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"agentic-agent/internal/protocol"
	"agentic-agent/internal/telemetry"
)

const (
	aiSessionExplicitIDMaxBytes = 256
	aiSessionAnchorMaxBytes     = 64 << 10
)

// aiChatSessionIdentity contains only stable identities. PIDs, flow IDs,
// connection tuples and timestamps change between requests and must not split
// one provider conversation into many management sessions.
func (p *Proxy) aiChatSessionIdentity(
	request *http.Request,
	process telemetry.ProcessInfo,
) string {
	terminalID := ""
	appID := ""
	processPath := ""
	if p != nil {
		terminalID = strings.TrimSpace(p.config.TerminalID)
		appID = strings.TrimSpace(p.config.AppID)
		processPath = strings.TrimSpace(p.config.ProcessPath)
	}
	if terminalID == "" && request != nil {
		terminalID = strings.TrimSpace(request.Header.Get(protocol.HeaderTerminalID))
	}
	if value := strings.TrimSpace(process.AppID); value != "" {
		appID = value
	}
	if value := strings.TrimSpace(process.Executable); value != "" {
		processPath = value
	}
	if appID == "" {
		appID = strings.TrimSpace(process.Name)
	}
	return strings.Join([]string{terminalID, appID, processPath}, "\x00")
}

func explicitAIChatSessionID(
	request *http.Request,
	envelope map[string]json.RawMessage,
) string {
	if request != nil {
		for _, name := range []string{
			protocol.HeaderChatSessionID,
			"X-Session-ID",
			"X-Codex-Session-ID",
			"X-OpenAI-Session-ID",
			"X-Conversation-ID",
			"Session-ID",
			"session_id",
			"conversation_id",
			"thread_id",
		} {
			if value := cleanExplicitAISessionID(request.Header.Get(name)); value != "" {
				return value
			}
		}
	}
	if value := explicitAISessionIDFromObject(envelope); value != "" {
		return value
	}
	for _, wrapper := range []string{"metadata", "client_metadata", "extra_body"} {
		raw, found := envelope[wrapper]
		if !found {
			continue
		}
		var nested map[string]json.RawMessage
		if json.Unmarshal(raw, &nested) == nil {
			if value := explicitAISessionIDFromObject(nested); value != "" {
				return value
			}
		}
	}
	return ""
}

func explicitAISessionIDFromObject(object map[string]json.RawMessage) string {
	for _, key := range []string{
		"prompt_cache_key",
		"chat_session_id",
		"conversation_id",
		"conversationId",
		"session_id",
		"sessionId",
		"thread_id",
		"threadId",
	} {
		raw, found := object[key]
		if !found {
			continue
		}
		var candidate string
		if json.Unmarshal(raw, &candidate) != nil {
			continue
		}
		if value := cleanExplicitAISessionID(candidate); value != "" {
			return value
		}
	}
	return ""
}

func cleanExplicitAISessionID(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > aiSessionExplicitIDMaxBytes ||
		!utf8.ValidString(value) || strings.ContainsRune(value, '\x00') {
		return ""
	}
	return value
}

// deriveAIChatSessionID supplies a deterministic fallback for providers that
// do not expose a conversation identifier. It deliberately requires a real
// user anchor; falling back to flow IDs or tool output would create unstable
// sessions or merge unrelated requests.
func deriveAIChatSessionID(
	request *http.Request,
	host string,
	body []byte,
	identity string,
) string {
	if request != nil {
		if value := explicitAIChatSessionID(request, nil); value != "" {
			return value
		}
	}
	if len(body) == 0 || !bytes.HasPrefix(bytes.TrimSpace(body), []byte("{")) {
		return ""
	}
	var envelope map[string]json.RawMessage
	if json.Unmarshal(body, &envelope) == nil {
		if value := explicitAIChatSessionID(nil, envelope); value != "" {
			return value
		}
		anchor := aiRequestUserAnchor(envelope)
		return stableAIChatSessionIDForRequest(
			identity, host, request, anchor,
		)
	}
	// Oversized request samples are intentionally bounded and can end in the
	// middle of the JSON body. Scan complete fields and array elements from the
	// available prefix instead of discarding the conversation identity merely
	// because the final closing brace is outside the sample.
	explicit, anchor := aiRequestSessionIdentityFromReader(
		bytes.NewReader(body),
	)
	if explicit != "" {
		return explicit
	}
	return stableAIChatSessionIDForRequest(
		identity, host, request, anchor,
	)
}

// deriveAIChatSessionIDFromReader is the disk-backed form used after a large
// request has been captured in full. It decodes one provider message at a time
// so long histories do not force the proxy to keep the complete JSON body in
// memory just to recover the stable conversation identity.
func deriveAIChatSessionIDFromReader(
	reader io.Reader,
	request *http.Request,
	host string,
	identity string,
) string {
	if request != nil {
		if value := explicitAIChatSessionID(request, nil); value != "" {
			return value
		}
	}
	if reader == nil {
		return ""
	}
	explicit, anchor := aiRequestSessionIdentityFromReader(reader)
	if explicit != "" {
		return explicit
	}
	return stableAIChatSessionIDForRequest(identity, host, request, anchor)
}

func stableAIChatSessionIDForRequest(
	identity string,
	host string,
	request *http.Request,
	anchor string,
) string {
	if anchor == "" {
		return ""
	}
	path := ""
	if request != nil && request.URL != nil {
		path = request.URL.Path
	}
	return stableAIChatSessionID(identity, host, path, anchor)
}

func aiRequestSessionIdentityFromReader(reader io.Reader) (string, string) {
	decoder := json.NewDecoder(reader)
	opening, err := decoder.Token()
	if err != nil {
		return "", ""
	}
	delim, ok := opening.(json.Delim)
	if !ok || delim != '{' {
		return "", ""
	}
	explicit := ""
	anchor := ""
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			break
		}
		key, ok := keyToken.(string)
		if !ok {
			break
		}
		switch key {
		case "messages", "input", "contents":
			valueToken, tokenErr := decoder.Token()
			if tokenErr != nil {
				return explicit, anchor
			}
			if valueDelim, isDelim := valueToken.(json.Delim); isDelim &&
				valueDelim == '[' {
				for decoder.More() {
					var raw json.RawMessage
					if err := decoder.Decode(&raw); err != nil {
						return explicit, anchor
					}
					if anchor == "" {
						anchor = firstAIUserMessageAnchor(
							[]json.RawMessage{raw},
						)
					}
				}
				if _, err := decoder.Token(); err != nil {
					return explicit, anchor
				}
				continue
			}
			if value, ok := valueToken.(string); ok && anchor == "" {
				anchor = normalizeAISessionAnchor(value)
				continue
			}
			if err := skipAISessionJSONValue(decoder, valueToken); err != nil {
				return explicit, anchor
			}
		case "prompt_cache_key", "chat_session_id", "conversation_id",
			"conversationId", "session_id", "sessionId", "thread_id",
			"threadId":
			var raw json.RawMessage
			if err := decoder.Decode(&raw); err != nil {
				return explicit, anchor
			}
			var value string
			if explicit == "" && json.Unmarshal(raw, &value) == nil {
				explicit = cleanExplicitAISessionID(value)
			}
		case "metadata", "client_metadata", "extra_body":
			var raw json.RawMessage
			if err := decoder.Decode(&raw); err != nil {
				return explicit, anchor
			}
			if explicit == "" {
				var nested map[string]json.RawMessage
				if json.Unmarshal(raw, &nested) == nil {
					explicit = explicitAISessionIDFromObject(nested)
				}
			}
		default:
			valueToken, tokenErr := decoder.Token()
			if tokenErr != nil {
				return explicit, anchor
			}
			if err := skipAISessionJSONValue(decoder, valueToken); err != nil {
				return explicit, anchor
			}
		}
	}
	return explicit, anchor
}

func skipAISessionJSONValue(decoder *json.Decoder, token json.Token) error {
	if _, ok := token.(json.Delim); !ok {
		return nil
	}
	for decoder.More() {
		child, err := decoder.Token()
		if err != nil {
			return err
		}
		if err := skipAISessionJSONValue(decoder, child); err != nil {
			return err
		}
	}
	_, err := decoder.Token()
	return err
}

func stableAIChatSessionID(
	identity string,
	host string,
	path string,
	anchor string,
) string {
	anchor = normalizeAISessionAnchor(anchor)
	if anchor == "" {
		return ""
	}
	path = normalizeAISessionPath(path)
	digest := sha256.Sum256([]byte(strings.Join([]string{
		"ai-session-v1",
		identity,
		strings.ToLower(strings.TrimSpace(host)),
		path,
		anchor,
	}, "\x00")))
	return "ai-session-" + hex.EncodeToString(digest[:])
}

func normalizeAISessionPath(path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return ""
	}
	if parsed, err := url.Parse(path); err == nil && parsed.Path != "" {
		path = parsed.Path
	}
	if len(path) > 1 {
		path = strings.TrimSuffix(path, "/")
	}
	return path
}

func normalizeAISessionAnchor(value string) string {
	fields := strings.Fields(value)
	if len(fields) == 0 {
		return ""
	}
	normalized := strings.Join(fields, " ")
	if len(normalized) <= aiSessionAnchorMaxBytes {
		return normalized
	}
	limit := aiSessionAnchorMaxBytes
	for limit > 0 && !utf8.RuneStart(normalized[limit]) {
		limit--
	}
	return normalized[:limit]
}

func aiRequestUserAnchor(envelope map[string]json.RawMessage) string {
	for _, key := range []string{"messages", "input", "contents"} {
		raw, found := envelope[key]
		if !found {
			continue
		}
		var messages []json.RawMessage
		if json.Unmarshal(raw, &messages) == nil {
			if anchor := firstAIUserMessageAnchor(messages); anchor != "" {
				return anchor
			}
			continue
		}
		var direct string
		if json.Unmarshal(raw, &direct) == nil {
			if anchor := normalizeAISessionAnchor(direct); anchor != "" {
				return anchor
			}
		}
	}
	for _, key := range []string{"prompt", "query", "question"} {
		raw, found := envelope[key]
		if !found {
			continue
		}
		var direct string
		if json.Unmarshal(raw, &direct) == nil {
			if anchor := normalizeAISessionAnchor(direct); anchor != "" {
				return anchor
			}
		}
	}
	return ""
}

func firstAIUserMessageAnchor(messages []json.RawMessage) string {
	for _, raw := range messages {
		var message struct {
			Role    string          `json:"role"`
			Type    string          `json:"type"`
			Content json.RawMessage `json:"content"`
			Parts   json.RawMessage `json:"parts"`
			Text    json.RawMessage `json:"text"`
		}
		if json.Unmarshal(raw, &message) != nil {
			continue
		}
		role := strings.ToLower(strings.TrimSpace(message.Role))
		if role != "user" && role != "human" {
			continue
		}
		content := message.Content
		if len(bytes.TrimSpace(content)) == 0 {
			content = message.Parts
		}
		if len(bytes.TrimSpace(content)) == 0 {
			content = message.Text
		}
		if contentText := aiMessageContentText(content, 0); contentText != "" {
			if anchor := normalizeAISessionAnchor(contentText); anchor != "" {
				return anchor
			}
		}
	}
	return ""
}

func aiMessageContentText(raw json.RawMessage, depth int) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || depth > 4 {
		return ""
	}
	var direct string
	if json.Unmarshal(trimmed, &direct) == nil {
		return strings.TrimSpace(direct)
	}
	var blocks []json.RawMessage
	if json.Unmarshal(trimmed, &blocks) == nil {
		parts := make([]string, 0, len(blocks))
		for _, block := range blocks {
			if text := aiMessageContentText(block, depth+1); text != "" {
				parts = append(parts, text)
			}
		}
		return strings.Join(parts, " ")
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(trimmed, &object) != nil {
		return ""
	}
	var blockType string
	if value, found := object["type"]; found {
		_ = json.Unmarshal(value, &blockType)
	}
	blockType = strings.ToLower(strings.TrimSpace(blockType))
	if strings.Contains(blockType, "tool_result") ||
		strings.Contains(blockType, "function_call_output") ||
		strings.Contains(blockType, "tool_call") {
		return ""
	}
	for _, key := range []string{"text", "value", "content", "parts"} {
		if value, found := object[key]; found {
			if text := aiMessageContentText(value, depth+1); text != "" {
				return text
			}
		}
	}
	return ""
}
