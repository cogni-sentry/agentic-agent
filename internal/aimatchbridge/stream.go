package aimatchbridge

import (
	"fmt"
	"strings"

	"agentic-agent/internal/aimatch"
	"agentic-agent/internal/securityaudit"
	"agentic-agent/internal/streamparse"
)

// FromStream maps the shared protocol adapter output to the deterministic
// matcher. Stream fragments are merged into logical messages before matching;
// malformed, incomplete and control events never become content units.
func FromStream(
	captureID string,
	direction aimatch.Direction,
	parsed streamparse.Result,
	sourceComplete bool,
	incompleteReason string,
) aimatch.Result {
	protocolName := parsed.StreamType
	if parsed.ProtocolAnalysis != nil &&
		parsed.ProtocolAnalysis.API != "" &&
		parsed.ProtocolAnalysis.API != "unknown" {
		protocolName = string(parsed.ProtocolAnalysis.API)
	}
	return fromStreamMessages(
		captureID, direction, protocolName, parsed.Messages,
		sourceComplete, incompleteReason,
	)
}

// FromAuditPayload runs the terminal matcher on the exact request/response
// representation that is submitted to the management platform. The platform
// parses the reported payload with streamparse and evaluates only messages in
// the report's direction; this helper follows the same path and therefore does
// not depend on display previews, secret redaction or provider-specific
// terminal projections.
func FromAuditPayload(
	captureID string,
	direction aimatch.Direction,
	protocolName string,
	requestBody, responseBody []byte,
	requestHeaders, responseHeaders map[string][]string,
	statusCode int,
	sourceComplete bool,
	incompleteReason string,
) aimatch.Result {
	parsed := streamparse.Analyze(
		requestBody, responseBody, requestHeaders, responseHeaders, statusCode,
	)
	if direction == aimatch.DirectionResponse {
		switch parsed.StreamType {
		case "SSE":
			if !parsed.Complete {
				sourceComplete = false
				incompleteReason = "stream_completion_not_observed"
			}
		case "WebSocket":
			sourceComplete = false
			incompleteReason = "websocket_logical_response_incomplete"
		}
	}
	if strings.TrimSpace(protocolName) == "" {
		protocolName = parsed.StreamType
		if parsed.ProtocolAnalysis != nil &&
			parsed.ProtocolAnalysis.API != "" &&
			parsed.ProtocolAnalysis.API != "unknown" {
			protocolName = string(parsed.ProtocolAnalysis.API)
		}
	}
	return fromStreamMessages(
		captureID, direction, protocolName, parsed.Messages,
		sourceComplete, incompleteReason,
	)
}

// CanonicalStreamMessages exposes the same logical-message normalization used
// by deterministic matching. Durable ledgers must store these canonical
// messages rather than raw provider deltas.
func CanonicalStreamMessages(
	messages []streamparse.Message,
	direction string,
) []streamparse.Message {
	return canonicalStreamMessages(messages, direction)
}

func fromStreamMessages(
	captureID string,
	direction aimatch.Direction,
	protocolName string,
	messages []streamparse.Message,
	sourceComplete bool,
	incompleteReason string,
) aimatch.Result {
	capture := aimatch.Capture{
		ID: captureID, Direction: direction, Protocol: protocolName,
		Complete: sourceComplete, CaptureReason: incompleteReason,
	}
	for _, message := range canonicalStreamMessages(messages, string(direction)) {
		if message.Truncated {
			capture.Complete = false
			if capture.CaptureReason == "" {
				capture.CaptureReason = "message_truncated"
			}
		}
		capture.Units = append(capture.Units, aimatch.Unit{
			ID:   fmt.Sprintf("%s:unit-%d", captureID, len(capture.Units)+1),
			Kind: auditUnitKind(message.Event),
			Role: strings.ToLower(strings.TrimSpace(message.Role)),
			Text: message.Text, Complete: !message.Truncated,
		})
	}
	if len(capture.Units) == 0 && sourceComplete {
		capture.Complete = false
		capture.CaptureReason = "no_complete_content_units"
	}
	return aimatch.Analyze(capture)
}

// auditUnitKind mirrors the platform's mapping from normalized stream events
// to aimatch units. Do not broaden it independently: rule definitions in the
// downloaded bundle are scoped by these unit kinds.
func auditUnitKind(event string) aimatch.UnitKind {
	event = strings.ToLower(strings.TrimSpace(event))
	switch {
	case event == "tool_result" || event == "function_result" ||
		event == "tool_output" || event == "function_output":
		return aimatch.UnitToolResult
	case event == "tool_use" || event == "function_call" ||
		event == "tool_call" || event == "tool_calls":
		return aimatch.UnitToolArguments
	case event == "reasoning" || strings.Contains(event, "reasoning"):
		return aimatch.UnitReasoning
	default:
		return aimatch.UnitText
	}
}

// canonicalStreamMessages mirrors the management platform's normalization
// before AI regex evaluation. Keeping this logic identical prevents the
// offline terminal from merging, deduplicating or discarding messages
// differently from the platform that consumes the same reported payload.
func canonicalStreamMessages(
	messages []streamparse.Message,
	direction string,
) []streamparse.Message {
	result := make([]streamparse.Message, 0, len(messages))
	resultSnapshots := make([]bool, 0, len(messages))
	for _, message := range messages {
		if message.Direction != direction ||
			strings.TrimSpace(message.Role) == "" {
			continue
		}
		pairEvent := normalizeStreamPairEvent(strings.ToLower(strings.TrimSpace(message.Event)))
		if message.Text == "" && pairEvent != "call" &&
			!(pairEvent == "result" && strings.TrimSpace(message.ToolUseID) != "") {
			continue
		}
		if securityaudit.SanitizeNormalizedText(message.Text) == "" &&
			pairEvent == "" {
			continue
		}
		event := strings.ToLower(strings.TrimSpace(message.Event))
		if incompleteStreamEvent(event) {
			continue
		}
		candidate := message
		textFamily := streamTextFamily(event)
		normalizedEvent := ""
		if textualStreamEvent(event) {
			normalizedEvent = "message"
			if textFamily == "reasoning" {
				normalizedEvent = "reasoning"
			}
		}
		snapshot := sseSnapshotEvent(event)
		if direction == string(aimatch.DirectionResponse) &&
			strings.EqualFold(candidate.Role, "assistant") &&
			candidate.Kind == "sse" && snapshot &&
			normalizedEvent != "" {
			keptMessages := result[:0]
			keptSnapshots := resultSnapshots[:0]
			for index, previous := range result {
				if strings.EqualFold(previous.Role, "assistant") &&
					previous.ToolName == "" && previous.ToolUseID == "" &&
					streamTextFamily(strings.ToLower(previous.Event)) == textFamily &&
					!resultSnapshots[index] {
					continue
				}
				keptMessages = append(keptMessages, previous)
				keptSnapshots = append(keptSnapshots, resultSnapshots[index])
			}
			result = keptMessages
			resultSnapshots = keptSnapshots
		}
		if direction == string(aimatch.DirectionResponse) &&
			strings.EqualFold(candidate.Role, "assistant") &&
			candidate.Kind == "sse" &&
			textualStreamEvent(event) && len(result) > 0 {
			previous := &result[len(result)-1]
			if strings.EqualFold(previous.Role, "assistant") &&
				previous.ToolName == "" && previous.ToolUseID == "" &&
				textualStreamEvent(strings.ToLower(previous.Event)) &&
				streamTextFamily(strings.ToLower(previous.Event)) == textFamily &&
				!(snapshot && resultSnapshots[len(resultSnapshots)-1]) {
				previous.Text = mergeStreamContent(
					previous.Text, candidate.Text,
					snapshot,
				)
				previous.Event = normalizedEvent
				resultSnapshots[len(resultSnapshots)-1] =
					resultSnapshots[len(resultSnapshots)-1] || snapshot
				continue
			}
		}
		if direction == string(aimatch.DirectionResponse) &&
			textualStreamEvent(event) {
			candidate.Event = normalizedEvent
		}
		result = append(result, candidate)
		resultSnapshots = append(
			resultSnapshots, snapshot,
		)
	}
	return result
}

func normalizeStreamPairEvent(event string) string {
	switch event {
	case "tool_use", "tool_call", "tool_calls", "function_call":
		return "call"
	case "tool_result", "tool_use_result", "function_result", "tool_output",
		"function_output", "tool_response", "function_response",
		"function_call_output", "function_response_snake":
		return "result"
	default:
		return ""
	}
}

func textualStreamEvent(event string) bool {
	switch event {
	case "", "message", "text", "content", "content_block", "prompt", "query",
		"question", "reasoning", "thinking", "content_block_delta", "response.output_text.delta",
		"response.output_text.done", "response.refusal.done",
		"response.reasoning_text.delta", "response.reasoning_text.done",
		"response.reasoning_summary_text.delta",
		"response.reasoning_summary_text.done",
		"response.completed", "response.done":
		return true
	default:
		return strings.Contains(event, "delta") ||
			strings.HasSuffix(event, ".text") ||
			strings.Contains(event, "reasoning_text") ||
			strings.Contains(event, "reasoning_summary_text")
	}
}

func streamTextFamily(event string) string {
	event = strings.ToLower(strings.TrimSpace(event))
	if strings.Contains(event, "reasoning") || event == "thinking" {
		return "reasoning"
	}
	return "output"
}

func sseSnapshotEvent(event string) bool {
	event = strings.ToLower(strings.TrimSpace(event))
	switch event {
	case "response.completed", "response.done",
		"response.output_text.done", "response.refusal.done":
		return true
	default:
		return strings.HasPrefix(event, "response.reasoning") &&
			strings.HasSuffix(event, ".done")
	}
}

func mergeStreamContent(current, fragment string, snapshot bool) string {
	if snapshot {
		return fragment
	}
	if current == "" || fragment == "" {
		return current + fragment
	}
	switch {
	case strings.HasPrefix(fragment, current):
		return fragment
	case strings.HasPrefix(current, fragment):
		return current
	case strings.HasSuffix(current, fragment):
		return current
	case strings.HasSuffix(fragment, current):
		return fragment
	default:
		return current + fragment
	}
}

func incompleteStreamEvent(event string) bool {
	switch event {
	case "message_start", "message_stop", "response.in_progress", "response.created",
		"response.output_item.added", "response.output_item.done", "heartbeat",
		"title":
		return true
	default:
		return strings.Contains(event, "in_progress") ||
			strings.HasSuffix(event, "started") ||
			strings.HasSuffix(event, "added")
	}
}
