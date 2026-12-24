package aimatchbridge

import (
	"strings"
	"testing"

	"agentic-agent/internal/aimatch"
	"agentic-agent/internal/streamparse"
)

func TestWebSocketResponseAggregatorCompletesSplitSecret(t *testing.T) {
	aggregator := NewWebSocketResponseAggregator()
	events := []string{
		`{"type":"response.created","response":{"id":"resp-1","status":"in_progress"}}`,
		`{"type":"response.output_text.delta","item_id":"msg-1","delta":"sk-proj-abc"}`,
		`{"type":"response.output_text.delta","item_id":"msg-1","delta":"defghijklmnop1234"}`,
		`{"type":"response.completed","response":{"id":"resp-1","status":"completed"}}`,
	}
	var completed []CanonicalWebSocketResponse
	for _, event := range events {
		completed = append(completed, aggregator.Observe([]byte(event))...)
	}
	if len(completed) != 1 || completed[0].ResponseID != "resp-1" {
		t.Fatalf("completed responses = %#v", completed)
	}
	parsed := streamparse.Analyze(
		nil, completed[0].Body, nil,
		map[string][]string{"Content-Type": {"application/json"}}, 200,
	)
	result := FromStream(
		"ws-response", aimatch.DirectionResponse, parsed, true, "",
	)
	if len(result.Matches) != 1 ||
		result.Matches[0].RuleID != "secret.provider-token" {
		t.Fatalf("reconstructed WS response was not matched: %#v", result)
	}
}

func TestWebSocketResponseAggregatorKeepsConcurrentResponsesSeparate(t *testing.T) {
	aggregator := NewWebSocketResponseAggregator()
	events := []string{
		`{"type":"response.created","response":{"id":"resp-a"}}`,
		`{"type":"response.created","response":{"id":"resp-b"}}`,
		`{"type":"response.output_text.delta","response_id":"resp-a","item_id":"msg-a","delta":"sk-proj-abc"}`,
		`{"type":"response.output_text.delta","response_id":"resp-b","item_id":"msg-b","delta":"ordinary-b"}`,
		`{"type":"response.output_text.delta","response_id":"resp-a","item_id":"msg-a","delta":"defghijklmnop1234"}`,
		`{"type":"response.completed","response":{"id":"resp-a","status":"completed"}}`,
		`{"type":"response.completed","response":{"id":"resp-b","status":"completed"}}`,
	}
	completed := make(map[string]string)
	for _, event := range events {
		for _, response := range aggregator.Observe([]byte(event)) {
			completed[response.ResponseID] = string(response.Body)
		}
	}
	if len(completed) != 2 || strings.Contains(completed["resp-b"], "sk-proj") ||
		!strings.Contains(completed["resp-a"], "defghijklmnop1234") {
		t.Fatalf("concurrent response content mixed: %#v", completed)
	}
}

func TestWebSocketResponseWithoutCompletionNeverEmits(t *testing.T) {
	aggregator := NewWebSocketResponseAggregator()
	for _, event := range []string{
		`{"type":"response.created","response":{"id":"resp-1"}}`,
		`{"type":"response.output_text.delta","response_id":"resp-1","item_id":"msg","delta":"partial"}`,
	} {
		if got := aggregator.Observe([]byte(event)); len(got) != 0 {
			t.Fatalf("partial response emitted: %#v", got)
		}
	}
}

func TestWebSocketToolArgumentsAreMatchedOnlyAfterCompletion(t *testing.T) {
	aggregator := NewWebSocketResponseAggregator()
	events := []string{
		`{"type":"response.created","response":{"id":"resp-tool"}}`,
		`{"type":"response.output_item.added","response_id":"resp-tool","item":{"id":"fc-1","call_id":"call-1","type":"function_call","name":"shell"}}`,
		`{"type":"response.function_call_arguments.delta","response_id":"resp-tool","item_id":"call-1","delta":"{\"cmd\":\"rm "}`,
		`{"type":"response.function_call_arguments.delta","response_id":"resp-tool","item_id":"call-1","delta":"-rf /tmp/example\"}"}`,
		`{"type":"response.completed","response":{"id":"resp-tool","status":"completed"}}`,
	}
	var completed []CanonicalWebSocketResponse
	for _, event := range events {
		completed = append(completed, aggregator.Observe([]byte(event))...)
	}
	if len(completed) != 1 {
		t.Fatalf("completed tool response = %#v", completed)
	}
	parsed := streamparse.Analyze(
		nil, completed[0].Body, nil,
		map[string][]string{"Content-Type": {"application/json"}}, 200,
	)
	result := FromStream(
		"ws-response", aimatch.DirectionResponse, parsed, true, "",
	)
	found := false
	for _, match := range result.Matches {
		if match.RuleID == "action.destructive-command" {
			found = true
		}
	}
	if !found {
		t.Fatalf("completed tool arguments were not matched: %#v", result)
	}
}
