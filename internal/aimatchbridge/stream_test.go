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

func TestReasoningDoneSnapshotsReplacePriorDeltas(t *testing.T) {
	for _, event := range []string{
		"response.reasoning_text.done",
		"response.reasoning_summary_text.done",
	} {
		t.Run(event, func(t *testing.T) {
			messages := CanonicalStreamMessages([]streamparse.Message{
				{
					Direction: "response", Role: "assistant", Kind: "sse",
					Event: "response.reasoning_text.delta",
					Text:  "synthetic draft prefix",
				},
				{
					Direction: "response", Role: "assistant", Kind: "sse",
					Event: event, Text: "final synthetic reasoning",
				},
			}, "response")
			if len(messages) != 1 ||
				messages[0].Event != "reasoning" ||
				messages[0].Text != "final synthetic reasoning" {
				t.Fatalf("canonical reasoning snapshot = %#v", messages)
			}
		})
	}
}

func TestCanonicalMessagesPreserveRepeatedDiscreteText(t *testing.T) {
	messages := CanonicalStreamMessages([]streamparse.Message{
		{
			Direction: "request", Role: "user", Kind: "http",
			Event: "message", Text: "继续",
		},
		{
			Direction: "request", Role: "user", Kind: "http",
			Event: "message", Text: "继续",
		},
		{
			Direction: "response", Role: "assistant", Kind: "http",
			Event: "message", Text: "已继续",
		},
		{
			Direction: "response", Role: "assistant", Kind: "http",
			Event: "message", Text: "已继续",
		},
	}, "request")
	if len(messages) != 2 || messages[0].Text != "继续" ||
		messages[1].Text != "继续" {
		t.Fatalf("repeated request messages = %#v", messages)
	}
	responses := CanonicalStreamMessages([]streamparse.Message{
		{
			Direction: "response", Role: "assistant", Kind: "http",
			Event: "message", Text: "已继续",
		},
		{
			Direction: "response", Role: "assistant", Kind: "http",
			Event: "message", Text: "已继续",
		},
	}, "response")
	if len(responses) != 2 {
		t.Fatalf("repeated discrete responses were merged: %#v", responses)
	}
}

func TestCanonicalMessagesPropagatePerMessageTruncation(t *testing.T) {
	body := []byte(`{"messages":[
		{"role":"assistant","event":"reasoning","content":"synthetic prefix","truncated":true},
		{"role":"user","content":"synthetic question"}
	]}`)
	parsed := streamparse.Analyze(
		body, nil,
		map[string][]string{"Content-Type": {"application/json"}}, nil, 200,
	)
	result := FromStream(
		"local-history-request", aimatch.DirectionRequest, parsed,
		true, "",
	)
	if result.Status != aimatch.CoverageIncomplete {
		t.Fatalf("truncated message remained complete: %#v", result)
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

func TestCanonicalStreamMessagesPreservesMultipleFinalSnapshotItems(t *testing.T) {
	messages := CanonicalStreamMessages([]streamparse.Message{
		{Direction: "response", Role: "assistant", Kind: "sse",
			Event: "response.reasoning_text.delta", Text: "old reasoning"},
		{Direction: "response", Role: "assistant", Kind: "sse",
			Event: "response.output_text.delta", Text: "old answer"},
		{Direction: "response", Role: "assistant", Kind: "sse",
			Event: "response.reasoning_text.done", Text: "first reasoning"},
		{Direction: "response", Role: "assistant", Kind: "sse",
			Event: "response.completed", Text: "first answer"},
		{Direction: "response", Role: "tool", Kind: "sse",
			Event: "tool_use", ToolName: "read_file", ToolUseID: "call-a", Text: `{"path":"a.txt"}`},
		{Direction: "response", Role: "assistant", Kind: "sse",
			Event: "response.reasoning_text.done", Text: "second reasoning"},
		{Direction: "response", Role: "assistant", Kind: "sse",
			Event: "response.completed", Text: "second answer"},
		{Direction: "response", Role: "tool", Kind: "sse",
			Event: "tool_use", ToolName: "apply_patch", ToolUseID: "call-b", Text: "synthetic patch"},
	}, "response")
	if len(messages) != 6 {
		t.Fatalf("messages = %#v", messages)
	}
	want := []struct {
		event, text, id string
	}{
		{"reasoning", "first reasoning", ""},
		{"message", "first answer", ""},
		{"tool_use", `{"path":"a.txt"}`, "call-a"},
		{"reasoning", "second reasoning", ""},
		{"message", "second answer", ""},
		{"tool_use", "synthetic patch", "call-b"},
	}
	for index, expected := range want {
		got := messages[index]
		if got.Event != expected.event || got.Text != expected.text ||
			got.ToolUseID != expected.id {
			t.Fatalf("message[%d] = %#v, want %#v", index, got, expected)
		}
	}
}
