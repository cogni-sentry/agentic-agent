package networktopology

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

type parsedDocument struct {
	Value any
	Raw   []byte
}

func Analyze(exchange Exchange) Analysis {
	requestDocuments, requestParseErr := decodeDocuments(
		exchange.RequestBody,
		headerValue(exchange.RequestHeaders, "Content-Type"),
	)
	responseDocuments, responseParseErr := decodeDocuments(
		exchange.ResponseBody,
		headerValue(exchange.ResponseHeaders, "Content-Type"),
	)

	requestMethod, requestEvidence := findJSONRPCProtocolMethod(requestDocuments)
	_, responseEvidence := findJSONRPCProtocolMethod(responseDocuments)
	responseJSONRPCID := documentJSONRPCID(responseDocuments)
	protocol, reason := classifyProtocol(exchange, requestMethod)
	if protocol == "" {
		return Analysis{}
	}
	if requestParseErr != nil && len(exchange.RequestBody) > 0 {
		return analysisWithGap(exchange, protocol, "request_parse_error", requestParseErr.Error())
	}
	if responseParseErr != nil && len(exchange.ResponseBody) > 0 {
		return analysisWithGap(exchange, protocol, "response_parse_error", responseParseErr.Error())
	}

	call := ProtocolCall{
		Protocol:         protocol,
		ExchangeID:       strings.TrimSpace(exchange.ExchangeID),
		FlowID:           strings.TrimSpace(exchange.FlowID),
		NetworkSessionID: strings.TrimSpace(exchange.NetworkSessionID),
		TerminalID:       strings.TrimSpace(exchange.TerminalID),
		AppID:            strings.TrimSpace(exchange.AppID),
		TeamID:           strings.TrimSpace(exchange.TeamID),
		ProcessPath:      strings.TrimSpace(exchange.ProcessPath),
		ChatSessionID:    strings.TrimSpace(exchange.ChatSessionID),
		Method:           strings.ToUpper(strings.TrimSpace(exchange.Method)),
		Host:             normalizeHost(exchange.Host),
		Path:             normalizePath(exchange.Path),
		Decision:         strings.TrimSpace(exchange.Decision),
		RequestObserved:  len(exchange.RequestBody) > 0,
		ResponseObserved: len(exchange.ResponseBody) > 0,
		StartedAt:        exchange.ObservedAt.UTC(),
		FinishedAt:       exchange.ObservedAt.UTC(),
		Confidence:       ConfidenceInferred,
		Evidence:         append(append([]string(nil), requestEvidence...), responseEvidence...),
	}

	switch protocol {
	case ProtocolA2A:
		call.Operation = a2aOperation(requestMethod, exchange)
		call.ActualCall = isA2AActualCall(call.Operation)
		allDocuments := append(append([]parsedDocument(nil), requestDocuments...), responseDocuments...)
		call.ContextID = firstDocumentValue(allDocuments,
			"contextId", "context_id")
		call.TaskID = firstDocumentValue(allDocuments,
			"taskId", "task_id")
		call.MessageID = firstDocumentValue(allDocuments,
			"messageId", "message_id")
		if call.Operation == "" {
			call.Operation = a2aOperationFromPath(exchange.Method, exchange.Path)
		}
		if call.TaskID == "" {
			call.TaskID = firstNestedPath(responseDocuments, []string{"result", "id"})
			if call.TaskID == "" {
				call.TaskID = firstNestedPath(responseDocuments, []string{"task", "id"})
			}
			if call.TaskID == "" {
				call.TaskID = firstDocumentValue(requestDocuments, "id")
			}
		}
		call.JSONRPCID = firstDocumentValue(requestDocuments, "id")
		if call.Operation != "" && (call.TaskID != "" || call.ContextID != "" ||
			call.MessageID != "" || call.JSONRPCID != "") {
			call.Confidence = ConfidenceConfirmed
		}
	case ProtocolMCP:
		call.Operation = firstNonEmpty(requestMethod, mcpOperationFromPath(exchange.Path))
		call.ActualCall = isMCPActualCall(call.Operation)
		call.JSONRPCID = firstDocumentValue(requestDocuments, "id")
		call.MCPSessionID = firstHeader(exchange.RequestHeaders,
			"Mcp-Session-Id", "MCP-Session-Id", "MCP-Protocol-Session")
		call.ServerName = mcpServerName(responseDocuments)
		if call.ServerName == "" {
			call.ServerName = firstDocumentValue(responseDocuments,
				"server_name", "serverName")
		}
		call.ToolName = mcpToolName(requestDocuments)
		if call.ServerName == "" && call.Operation == "initialize" {
			call.ServerName = firstDocumentValue(requestDocuments,
				"serverInfo", "server_name", "serverName")
		}
		if call.Operation != "" && (call.JSONRPCID != "" || call.MCPSessionID != "") {
			call.Confidence = ConfidenceConfirmed
		}
	}

	if call.Operation == "" {
		call.Confidence = ConfidenceInferred
	}
	responseMismatch := call.JSONRPCID != "" && responseJSONRPCID != "" &&
		call.JSONRPCID != responseJSONRPCID
	if responseMismatch {
		call.ResponseObserved = false
		call.Status = "pending"
		call.Evidence = append(call.Evidence, "response_id_mismatch="+responseJSONRPCID)
	} else {
		call.Status = protocolStatus(exchange.StatusCode, responseDocuments)
	}
	call.Error = documentError(responseDocuments)
	if call.Status == "" {
		call.Status = "observed"
	}
	call.ID = protocolCallID(call)
	call.Evidence = sortedUniqueStrings(call.Evidence)
	analysis := Analysis{Calls: []ProtocolCall{call}}
	if responseMismatch {
		analysis.Gaps = append(analysis.Gaps, CoverageGap{
			Protocol: call.Protocol, Code: "response_id_mismatch",
			Reason:     "response JSON-RPC id " + responseJSONRPCID + " does not match request id " + call.JSONRPCID,
			ExchangeID: call.ExchangeID, FlowID: call.FlowID,
			TerminalID: call.TerminalID, ObservedAt: call.FinishedAt,
		})
	}
	if reason != "" {
		analysis.Gaps = append(analysis.Gaps, CoverageGap{
			Protocol:   protocol,
			Code:       "protocol_inferred",
			Reason:     reason,
			ExchangeID: call.ExchangeID,
			FlowID:     call.FlowID,
			TerminalID: call.TerminalID,
			ObservedAt: call.StartedAt,
		})
	}
	return analysis
}

func documentJSONRPCID(documents []parsedDocument) string {
	for _, document := range documents {
		object, ok := document.Value.(map[string]any)
		if !ok {
			continue
		}
		switch value := object["id"].(type) {
		case string:
			if text := strings.TrimSpace(value); text != "" {
				return text
			}
		case json.Number:
			if text := strings.TrimSpace(value.String()); text != "" {
				return text
			}
		}
	}
	return ""
}

func decodeDocuments(body []byte, contentType string) ([]parsedDocument, error) {
	if len(body) == 0 {
		return nil, nil
	}
	if len(body) > int(MaxExchangeBodyBytes) {
		return nil, fmt.Errorf("body exceeds %d bytes", MaxExchangeBodyBytes)
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, nil
	}
	if trimmed[0] == '{' || trimmed[0] == '[' {
		value, err := decodeJSONDocument(trimmed)
		if err != nil {
			return nil, err
		}
		return []parsedDocument{{Value: value, Raw: append([]byte(nil), trimmed...)}}, nil
	}
	if !strings.Contains(strings.ToLower(contentType), "text/event-stream") {
		return nil, nil
	}
	return decodeSSEDocuments(trimmed)
}

func decodeSSEDocuments(body []byte) ([]parsedDocument, error) {
	lines := bytes.Split(body, []byte{'\n'})
	result := make([]parsedDocument, 0)
	var data bytes.Buffer
	flush := func() error {
		raw := bytes.TrimSpace(data.Bytes())
		data.Reset()
		if len(raw) == 0 || bytes.Equal(raw, []byte("[DONE]")) {
			return nil
		}
		value, err := decodeJSONDocument(raw)
		if err != nil {
			return err
		}
		result = append(result, parsedDocument{Value: value, Raw: append([]byte(nil), raw...)})
		return nil
	}
	for _, line := range lines {
		line = bytes.TrimSuffix(line, []byte{'\r'})
		if len(line) == 0 {
			if err := flush(); err != nil {
				return nil, err
			}
			continue
		}
		if !bytes.HasPrefix(line, []byte("data:")) {
			continue
		}
		if data.Len() > 0 {
			data.WriteByte('\n')
		}
		data.Write(bytes.TrimSpace(line[len("data:"):]))
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return result, nil
}

func decodeJSONDocument(raw []byte) (any, error) {
	var value any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	return value, nil
}

func classifyProtocol(exchange Exchange, method string) (Protocol, string) {
	path := strings.ToLower(strings.TrimSpace(exchange.Path))
	method = strings.ToLower(strings.TrimSpace(method))
	if strings.Contains(path, "agent-card.json") || strings.Contains(path, "/a2a") ||
		strings.HasPrefix(method, "message/") || strings.HasPrefix(method, "tasks/") {
		return ProtocolA2A, ""
	}
	mcpSession := firstHeader(exchange.RequestHeaders, "Mcp-Session-Id", "MCP-Session-Id") != ""
	if strings.Contains(path, "/mcp") || mcpSession || isMCPMethod(method) {
		return ProtocolMCP, ""
	}
	if method != "" {
		return "", ""
	}
	return "", ""
}

func findJSONRPCProtocolMethod(documents []parsedDocument) (string, []string) {
	var methods []string
	var evidence []string
	for _, document := range documents {
		walkJSON(document.Value, func(key string, value any) {
			switch strings.ToLower(strings.TrimSpace(key)) {
			case "method":
				if text, ok := value.(string); ok && strings.TrimSpace(text) != "" {
					methods = append(methods, strings.TrimSpace(text))
					evidence = append(evidence, "method="+strings.TrimSpace(text))
				}
			}
		})
	}
	if len(methods) == 0 {
		return "", evidence
	}
	sort.SliceStable(methods, func(i, j int) bool {
		return methodPriority(methods[i]) > methodPriority(methods[j])
	})
	return methods[0], evidence
}

func methodPriority(method string) int {
	method = strings.ToLower(strings.TrimSpace(method))
	switch {
	case method == "tools/call":
		return 100
	case strings.HasPrefix(method, "message/"):
		return 95
	case strings.HasPrefix(method, "tasks/"):
		return 90
	case method == "initialize":
		return 80
	case method == "tools/list":
		return 70
	default:
		return 10
	}
}

func firstDocumentValue(documents []parsedDocument, keys ...string) string {
	for _, document := range documents {
		if value := nestedString(document.Value, keys...); value != "" {
			return value
		}
	}
	for _, document := range documents {
		result := ""
		walkJSON(document.Value, func(key string, value any) {
			if result != "" {
				return
			}
			for _, wanted := range keys {
				if !strings.EqualFold(strings.TrimSpace(key), wanted) {
					continue
				}
				if text, ok := value.(string); ok {
					result = strings.TrimSpace(text)
					return
				}
			}
		})
		if result != "" {
			return result
		}
	}
	return ""
}

func firstNestedPath(documents []parsedDocument, path []string) string {
	for _, document := range documents {
		value := document.Value
		for _, key := range path {
			object, ok := value.(map[string]any)
			if !ok {
				value = nil
				break
			}
			value = object[key]
		}
		if value != nil {
			switch typed := value.(type) {
			case string:
				if text := strings.TrimSpace(typed); text != "" {
					return text
				}
			case map[string]any:
				if text := firstStringValue(typed, "name", "id"); text != "" {
					return text
				}
			}
		}
	}
	return ""
}

func nestedString(value any, keys ...string) string {
	object, ok := value.(map[string]any)
	if !ok {
		return ""
	}
	for _, key := range keys {
		if raw, ok := object[key]; ok {
			switch typed := raw.(type) {
			case string:
				return strings.TrimSpace(typed)
			case map[string]any:
				if name := firstStringValue(typed, "name", "id"); name != "" {
					return name
				}
			}
		}
	}
	return ""
}

func firstStringValue(object map[string]any, keys ...string) string {
	for _, key := range keys {
		if value, ok := object[key].(string); ok && strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func walkJSON(value any, visit func(string, any)) {
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			visit(key, child)
			walkJSON(child, visit)
		}
	case []any:
		for _, child := range typed {
			walkJSON(child, visit)
		}
	}
}

func a2aOperation(method string, exchange Exchange) string {
	method = strings.TrimSpace(method)
	if method != "" {
		return method
	}
	return a2aOperationFromPath(exchange.Method, exchange.Path)
}

func a2aOperationFromPath(method, path string) string {
	method = strings.ToUpper(strings.TrimSpace(method))
	path = strings.ToLower(strings.TrimSpace(path))
	switch {
	case strings.Contains(path, "agent-card.json"):
		return "agent_card.get"
	case strings.Contains(path, "/tasks/"):
		if method == http.MethodDelete {
			return "tasks/cancel"
		}
		return "tasks/get"
	case strings.Contains(path, "/a2a"):
		if method == http.MethodPost {
			return "message/send"
		}
	}
	return ""
}

func isA2AActualCall(operation string) bool {
	operation = strings.ToLower(strings.TrimSpace(operation))
	return strings.HasPrefix(operation, "message/") ||
		strings.HasPrefix(operation, "tasks/")
}

func mcpOperationFromPath(path string) string {
	path = strings.ToLower(strings.TrimSpace(path))
	if strings.Contains(path, "/mcp") {
		return "jsonrpc"
	}
	return ""
}

func isMCPMethod(method string) bool {
	method = strings.ToLower(strings.TrimSpace(method))
	switch method {
	case "initialize", "ping", "tools/list", "tools/call", "resources/list",
		"resources/read", "prompts/list", "prompts/get":
		return true
	default:
		return strings.HasPrefix(method, "notifications/")
	}
}

func isMCPActualCall(operation string) bool {
	operation = strings.ToLower(strings.TrimSpace(operation))
	return operation == "tools/call" || operation == "resources/read" ||
		operation == "prompts/get"
}

func mcpToolName(documents []parsedDocument) string {
	for _, document := range documents {
		object, ok := document.Value.(map[string]any)
		if !ok {
			continue
		}
		params, ok := object["params"].(map[string]any)
		if !ok {
			continue
		}
		if name, ok := params["name"].(string); ok && strings.TrimSpace(name) != "" {
			return strings.TrimSpace(name)
		}
	}
	return firstDocumentValue(documents, "toolName", "tool_name")
}

func mcpServerName(documents []parsedDocument) string {
	for _, document := range documents {
		result := ""
		walkJSON(document.Value, func(key string, value any) {
			if result != "" || !strings.EqualFold(strings.TrimSpace(key), "serverInfo") {
				return
			}
			if object, ok := value.(map[string]any); ok {
				result = firstStringValue(object, "name", "title")
			}
		})
		if result != "" {
			return result
		}
	}
	return ""
}

func protocolStatus(statusCode int, documents []parsedDocument) string {
	if documentError(documents) != "" || statusCode >= 400 {
		return "error"
	}
	if statusCode >= 200 && statusCode < 400 {
		return "completed"
	}
	return ""
}

func documentError(documents []parsedDocument) string {
	for _, document := range documents {
		object, ok := document.Value.(map[string]any)
		if !ok {
			continue
		}
		if raw, exists := object["error"]; exists {
			switch typed := raw.(type) {
			case string:
				if strings.TrimSpace(typed) != "" {
					return strings.TrimSpace(typed)
				}
			case map[string]any:
				if message := firstStringValue(typed, "message", "code"); message != "" {
					return message
				}
			}
			return "protocol_error"
		}
	}
	return ""
}

func protocolCallID(call ProtocolCall) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{
		string(call.Protocol), call.ExchangeID, call.FlowID, call.ChatSessionID,
		call.Host, call.Path, call.Operation, call.JSONRPCID, call.ContextID,
		call.TaskID, call.MessageID, call.MCPSessionID, call.ToolName,
	}, "\x00")))
	return string(call.Protocol) + "-call-" + hex.EncodeToString(sum[:12])
}

func analysisWithGap(
	exchange Exchange,
	protocol Protocol,
	code string,
	reason string,
) Analysis {
	return Analysis{Gaps: []CoverageGap{{
		Protocol: protocol, Code: code, Reason: reason,
		ExchangeID: strings.TrimSpace(exchange.ExchangeID),
		FlowID:     strings.TrimSpace(exchange.FlowID),
		TerminalID: strings.TrimSpace(exchange.TerminalID),
		ObservedAt: exchange.ObservedAt.UTC(),
	}}}
}

func headerValue(headers map[string][]string, name string) string {
	return firstHeader(headers, name)
}

func firstHeader(headers map[string][]string, names ...string) string {
	for _, name := range names {
		for key, values := range headers {
			if !strings.EqualFold(strings.TrimSpace(key), strings.TrimSpace(name)) {
				continue
			}
			for _, value := range values {
				if value = strings.TrimSpace(value); value != "" {
					return value
				}
			}
		}
	}
	return ""
}

func normalizeHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	host = strings.Trim(host, "[]")
	return host
}

func normalizePath(path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return "/"
	}
	return path
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return ""
}

func sortedUniqueStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func NowUTC() time.Time {
	return time.Now().UTC()
}
