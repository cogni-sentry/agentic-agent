package aimatchbridge

import (
	"testing"

	"agentic-agent/internal/aimatch"
	"agentic-agent/internal/streamparse"
)

func TestSSEChunksMergeBeforeRegex(t *testing.T) {
	body := []byte(
		"data: {\"choices\":[{\"delta\":{\"role\":\"assistant\",\"content\":\"sk-proj-abc\"}}]}\n\n" +
			"data: {\"choices\":[{\"delta\":{\"content\":\"defghijklmnop1234\"}}]}\n\n" +
			"data: [DONE]\n\n",
	)
	parsed := streamparse.Analyze(
		nil, body, nil, map[string][]string{"Content-Type": {"text/event-stream"}}, 200,
	)
	result := FromStream(
		"response-sse", aimatch.DirectionResponse, parsed,
		parsed.Complete, "stream_completion_not_observed",
	)
	if !parsed.Complete || result.Status != aimatch.CoverageComplete ||
		len(result.Matches) != 1 ||
		result.Matches[0].RuleID != "secret.provider-token" {
		t.Fatalf("SSE reconstruction/match failed: parsed=%#v result=%#v", parsed, result)
	}
}

func TestResponsesReasoningAndOutputRemainLogicalMessages(t *testing.T) {
	fullOutput := "final answer"
	body := []byte(
		"event: response.reasoning_text.delta\ndata: {\"type\":\"response.reasoning_text.delta\",\"delta\":\"plan \"}\n\n" +
			"event: response.reasoning_text.delta\ndata: {\"type\":\"response.reasoning_text.delta\",\"delta\":\"carefully\"}\n\n" +
			"event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"final \"}\n\n" +
			"event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"answer\"}\n\n" +
			"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp-1\",\"status\":\"completed\",\"output\":[{\"type\":\"message\",\"content\":[{\"type\":\"output_text\",\"text\":\"" +
			fullOutput + "\"}]}]}}\n\n",
	)
	parsed := streamparse.Analyze(
		nil, body, nil, map[string][]string{"Content-Type": {"text/event-stream"}}, 200,
	)
	messages := CanonicalStreamMessages(parsed.Messages, "response")
	if len(messages) != 2 {
		t.Fatalf("canonical messages = %#v", messages)
	}
	if messages[0].Role != "assistant" || messages[0].Event != "reasoning" ||
		messages[0].Text != "plan carefully" {
		t.Fatalf("reasoning message = %#v", messages[0])
	}
	if messages[1].Role != "assistant" || messages[1].Event != "message" ||
		messages[1].Text != fullOutput {
		t.Fatalf("output message = %#v", messages[1])
	}
}

func TestSSEWithoutCompletionCannotBecomeClean(t *testing.T) {
	body := []byte(
		"data: {\"choices\":[{\"delta\":{\"role\":\"assistant\",\"content\":\"visible prefix\"}}]}\n\n",
	)
	parsed := streamparse.Analyze(
		nil, body, nil, map[string][]string{"Content-Type": {"text/event-stream"}}, 200,
	)
	result := FromStream(
		"response-sse", aimatch.DirectionResponse, parsed,
		false, "stream_completion_not_observed",
	)
	if result.Status != aimatch.CoverageIncomplete || len(result.Matches) != 0 {
		t.Fatalf("partial SSE became a final result: %#v", result)
	}
}

func TestSSEToolArgumentsAreAccumulatedBeforeConditionalMatch(t *testing.T) {
	body := []byte(
		"data: {\"choices\":[{\"delta\":{\"role\":\"assistant\",\"tool_calls\":[{\"index\":0,\"id\":\"call-1\",\"function\":{\"name\":\"shell\",\"arguments\":\"{\\\"cmd\\\":\\\"rm \"}}]}}]}\n\n" +
			"data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"-rf /tmp/example\\\"}\"}}]}}]}\n\n" +
			"data: [DONE]\n\n",
	)
	parsed := streamparse.Analyze(
		nil, body, nil, map[string][]string{"Content-Type": {"text/event-stream"}}, 200,
	)
	result := FromStream(
		"response-sse", aimatch.DirectionResponse, parsed,
		parsed.Complete, "stream_completion_not_observed",
	)
	found := false
	for _, match := range result.Matches {
		if match.RuleID == "action.destructive-command" {
			found = true
		}
	}
	if !found {
		t.Fatalf("split tool arguments did not match as one complete call: %#v", result)
	}
}

func TestSSECompletedSnapshotReplacesDeltasWithoutDuplicateMatch(t *testing.T) {
	full := "complete sk-proj-abcdefghijklmnop1234 response"
	body := []byte(
		"data: {\"type\":\"response.output_text.delta\",\"delta\":\"complete \"}\n\n" +
			"data: {\"type\":\"response.output_text.delta\",\"delta\":\"sk-proj-abcdef\"}\n\n" +
			"data: {\"type\":\"response.output_text.delta\",\"delta\":\"ghijklmnop1234 response\"}\n\n" +
			"data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp-1\",\"status\":\"completed\",\"output\":[{\"type\":\"message\",\"content\":[{\"type\":\"output_text\",\"text\":\"" +
			full + "\"}]}]}}\n\n",
	)
	parsed := streamparse.Analyze(
		nil, body, nil, map[string][]string{"Content-Type": {"text/event-stream"}}, 200,
	)
	result := FromStream(
		"response-snapshot", aimatch.DirectionResponse, parsed,
		parsed.Complete, "stream_completion_not_observed",
	)
	if !parsed.Complete || result.Status != aimatch.CoverageComplete ||
		result.UnitsEvaluated != 1 || len(result.Matches) != 1 ||
		result.Matches[0].StartByte != len("complete ") ||
		result.Matches[0].EndByte != len("complete ")+len("sk-proj-abcdefghijklmnop1234") {
		t.Fatalf("snapshot handling failed: parsed=%#v result=%#v", parsed, result)
	}
}
