package aimatchbridge

import (
	"encoding/json"
	"strconv"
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

func TestWebSocketCompleteJSONRPCResponseIsNotDropped(t *testing.T) {
	aggregator := NewWebSocketResponseAggregator()
	response := []byte(
		`{"jsonrpc":"2.0","id":"rpc-1","result":{"content":[{"type":"text","text":"complete"}]}}`,
	)
	completed := aggregator.Observe(response)
	if len(completed) != 1 || completed[0].ResponseID != "rpc-1" ||
		string(completed[0].Body) != string(response) ||
		aggregator.Pending() {
		t.Fatalf("JSON-RPC response = %#v pending=%t",
			completed, aggregator.Pending())
	}
	parsed := streamparse.Analyze(
		nil, completed[0].Body, nil,
		map[string][]string{"Content-Type": {"application/json"}}, 200,
	)
	if len(parsed.Messages) != 1 ||
		parsed.Messages[0].Event != "tool_result" ||
		parsed.Messages[0].Text != "complete" {
		t.Fatalf("normalized JSON-RPC response = %#v", parsed.Messages)
	}
}

func TestWebSocketMalformedOrUnsupportedTrafficCreatesCoverageGap(t *testing.T) {
	for _, payload := range []string{
		`{"role":"assistant","content":[}`,
		`{"type":"unrecognized-provider-event"}`,
	} {
		aggregator := NewWebSocketResponseAggregator()
		if got := aggregator.Observe([]byte(payload)); len(got) != 0 ||
			!aggregator.Pending() {
			t.Fatalf("payload=%q output=%#v pending=%t",
				payload, got, aggregator.Pending())
		}
		// A sticky gap cannot be cleared by a later valid response.
		if got := aggregator.Observe([]byte(
			`{"type":"response.completed","response":{"id":"later","status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"answer"}]}]}}`,
		)); len(got) != 0 || !aggregator.Pending() {
			t.Fatalf("sticky gap cleared: input=%q output=%#v",
				payload, got)
		}
	}
}

func TestWebSocketAnthropicNonStreamingCompletionPreservesBlocks(t *testing.T) {
	aggregator := NewWebSocketResponseAggregator()
	completed := aggregator.Observe([]byte(`{
		"role":"assistant",
		"content":[
			{"type":"tool_use","id":"call-1","name":"read_file","input":{"path":"synthetic.txt"}},
			{"type":"text","text":"final answer"}
		],
		"stop_reason":"tool_use"
	}`))
	if len(completed) != 1 || aggregator.Pending() {
		t.Fatalf("Anthropic response = %#v pending=%t",
			completed, aggregator.Pending())
	}
	var body struct {
		Messages []struct {
			Content   string `json:"content"`
			ToolCalls []struct {
				ID       string `json:"id"`
				Function struct {
					Name      string `json:"name"`
					Arguments string `json:"arguments"`
				} `json:"function"`
			} `json:"tool_calls"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(completed[0].Body, &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Messages) != 2 ||
		len(body.Messages[0].ToolCalls) != 1 ||
		body.Messages[0].ToolCalls[0].ID != "call-1" ||
		body.Messages[0].ToolCalls[0].Function.Name != "read_file" ||
		!strings.Contains(body.Messages[0].ToolCalls[0].Function.Arguments, "synthetic.txt") ||
		body.Messages[1].Content != "final answer" {
		t.Fatalf("Anthropic ordered blocks = %#v", body.Messages)
	}

	unknown := NewWebSocketResponseAggregator()
	if got := unknown.Observe([]byte(
		`{"role":"assistant","content":"answer","stop_reason":"future_unknown"}`,
	)); len(got) != 0 || !unknown.Pending() {
		t.Fatalf("unknown stop_reason was treated as complete: %#v", got)
	}
}

func TestWebSocketFinalOutputPreservesToolThenTextOrder(t *testing.T) {
	aggregator := NewWebSocketResponseAggregator()
	if got := aggregator.Observe([]byte(
		`{"type":"response.output_text.delta","response_id":"resp-order","item_id":"msg-1","delta":"final answer"}`,
	)); len(got) != 0 {
		t.Fatalf("partial response emitted: %#v", got)
	}
	completed := aggregator.Observe([]byte(`{
		"type":"response.completed",
		"response":{
			"id":"resp-order",
			"status":"completed",
			"output":[
				{"type":"function_call","id":"call-1","call_id":"call-1","name":"read_file","arguments":"{\"path\":\"synthetic.txt\"}"},
				{"type":"message","id":"msg-1","role":"assistant","content":[{"type":"output_text","text":"final answer"}]}
			]
		}
	}`))
	if len(completed) != 1 {
		t.Fatalf("completed response = %#v", completed)
	}
	var body struct {
		Messages []struct {
			Content   string `json:"content"`
			ToolCalls []any  `json:"tool_calls"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(completed[0].Body, &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Messages) != 2 ||
		len(body.Messages[0].ToolCalls) != 1 ||
		body.Messages[1].Content != "final answer" {
		t.Fatalf("final output order changed: %#v", body.Messages)
	}
}

func TestWebSocketAggregationHasHardResourceLimits(t *testing.T) {
	aggregator := NewWebSocketResponseAggregator()
	oversized := make([]byte, maxWebSocketAggregateBytes+1)
	for index := range oversized {
		oversized[index] = 'x'
	}
	if got := aggregator.Observe(oversized); len(got) != 0 ||
		!aggregator.Pending() || aggregator.PendingCount() != 1 {
		t.Fatalf("oversized aggregation escaped limits: %#v pending=%t",
			got, aggregator.Pending())
	}
	if got := aggregator.Observe([]byte(
		`{"type":"response.completed","response":{"id":"later","status":"completed"}}`,
	)); len(got) != 0 {
		t.Fatalf("overflowed aggregation recovered partial content: %#v", got)
	}

	state := &webSocketResponseState{
		texts:     make(map[string]string),
		textKinds: make(map[string]string),
		tools:     make(map[string]*webSocketToolState),
	}
	for index := 0; index <= maxWebSocketAggregateItems; index++ {
		key := strconv.Itoa(index)
		state.texts[key] = "x"
		state.textKinds[key] = "visible"
	}
	state.enforceAggregateLimit()
	if !state.semanticIncomplete || len(state.texts) != 0 {
		t.Fatalf("item limit did not discard partial state: %#v", state)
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

func TestWebSocketIncompleteResponseNeverEmitsPartialCanonicalBody(t *testing.T) {
	aggregator := NewWebSocketResponseAggregator()
	for _, event := range []string{
		`{"type":"response.output_text.delta","response_id":"resp-incomplete","delta":"partial"}`,
		`{"type":"response.incomplete","response":{"id":"resp-incomplete","status":"incomplete"}}`,
	} {
		if got := aggregator.Observe([]byte(event)); len(got) != 0 {
			t.Fatalf("incomplete response emitted a canonical body: %#v", got)
		}
	}
	if !aggregator.Pending() {
		t.Fatal("incomplete terminal response was no longer treated as a coverage gap")
	}
}

func TestWebSocketRequestAggregatorWaitsForACompleteLogicalRequest(t *testing.T) {
	aggregator := NewWebSocketRequestAggregator()
	if got := aggregator.Observe(
		[]byte(`{"type":"input_text.delta","item_id":"input-1","delta":"complete "}`),
	); len(got) != 0 || !aggregator.Pending() {
		t.Fatalf("partial request emitted: %#v pending=%t", got, aggregator.Pending())
	}
	if got := aggregator.Observe(
		[]byte(`{"type":"input_text.delta","item_id":"input-1","delta":"request"}`),
	); len(got) != 0 || !aggregator.Pending() {
		t.Fatalf("second partial request emitted: %#v pending=%t", got, aggregator.Pending())
	}
	got := aggregator.Observe(
		[]byte(`{"type":"input_text.done","item_id":"input-1","done":true}`),
	)
	if len(got) != 1 ||
		!strings.Contains(string(got[0].Body), "complete request") ||
		aggregator.Pending() {
		t.Fatalf("complete request = %#v pending=%t", got, aggregator.Pending())
	}
}

func TestWebSocketTruncatedRequestGapSurvivesLaterCompleteRequest(t *testing.T) {
	aggregator := NewWebSocketRequestAggregator()
	if got := aggregator.Observe([]byte(
		`{"type":"input_text.delta","item_id":"cut","delta":"partial"}`,
	)); len(got) != 0 {
		t.Fatalf("partial request emitted: %#v", got)
	}
	aggregator.MarkIncomplete()
	if got := aggregator.Observe([]byte(
		`{"type":"input_text.done","item_id":"cut","done":true}`,
	)); len(got) != 0 {
		t.Fatalf("truncated request state was laundered: %#v", got)
	}
	complete := aggregator.Observe([]byte(
		`{"messages":[{"role":"user","content":"unrelated later request"}]}`,
	))
	if len(complete) != 1 || !aggregator.Pending() {
		t.Fatalf("later request = %#v pending=%t",
			complete, aggregator.Pending())
	}
	// The gap remains pending even though the unrelated request completed.
	if complete[0].RequestID == "" {
		t.Fatalf("later request lost identity: %#v", complete)
	}
}

func TestWebSocketAssistantSnapshotsWaitForExplicitCompletion(t *testing.T) {
	aggregator := NewWebSocketResponseAggregator()
	for _, payload := range []string{
		`{"role":"assistant","content":"server "}`,
		`{"role":"assistant","content":"server greeting"}`,
	} {
		if got := aggregator.Observe([]byte(payload)); len(got) != 0 ||
			!aggregator.Pending() {
			t.Fatalf("intermediate snapshot emitted: input=%s output=%#v",
				payload, got)
		}
	}
	completed := aggregator.Observe([]byte(
		`{"role":"assistant","content":"server greeting","finish_reason":"stop"}`,
	))
	if len(completed) != 1 ||
		!strings.Contains(string(completed[0].Body), "server greeting") ||
		strings.Contains(string(completed[0].Body), "server server") ||
		aggregator.Pending() {
		t.Fatalf("completed snapshot response = %#v pending=%t",
			completed, aggregator.Pending())
	}
}

func TestWebSocketAssistantSnapshotDoesNotCreateSecondPendingReport(t *testing.T) {
	aggregator := NewWebSocketResponseAggregator()
	for _, payload := range []string{
		`{"type":"response.created","response":{"id":"resp-snapshot","status":"in_progress"}}`,
		`{"type":"response.output_text.delta","response_id":"resp-snapshot","delta":"server "}`,
		`{"role":"assistant","content":"server greeting"}`,
	} {
		if got := aggregator.Observe([]byte(payload)); len(got) != 0 {
			t.Fatalf("partial response emitted: input=%s output=%#v", payload, got)
		}
	}
	completed := aggregator.Observe([]byte(
		`{"role":"assistant","content":"server greeting","done":true}`,
	))
	if len(completed) != 1 || completed[0].ResponseID != "resp-snapshot" ||
		!strings.Contains(string(completed[0].Body), "server greeting") ||
		strings.Contains(string(completed[0].Body), "server server") {
		t.Fatalf("completed snapshot response = %#v", completed)
	}
	var body struct {
		Messages []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(completed[0].Body, &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Messages) != 1 ||
		body.Messages[0].Content != "server greeting" {
		t.Fatalf("typed delta and cumulative snapshot duplicated: %#v", body.Messages)
	}
}

func TestWebSocketTruncatedResponseCannotBeCompletedLater(t *testing.T) {
	aggregator := NewWebSocketResponseAggregator()
	aggregator.Observe([]byte(
		`{"type":"response.output_text.delta","response_id":"resp-truncated","delta":"partial"}`,
	))
	aggregator.ObserveTruncated([]byte(
		`{"type":"response.output_text.delta","response_id":"resp-truncated","delta":"cut"}`,
	))
	if got := aggregator.Observe([]byte(
		`{"type":"response.completed","response":{"id":"resp-truncated","status":"completed"}}`,
	)); len(got) != 0 {
		t.Fatalf("truncated response became complete: %#v", got)
	}
	if !aggregator.Pending() {
		t.Fatal("truncated response was not retained as a coverage gap")
	}

	unknown := NewWebSocketResponseAggregator()
	unknown.MarkIncomplete()
	if got := unknown.Observe([]byte(
		`{"type":"response.completed","response":{"id":"resp-new","status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"looks complete"}]}]}}`,
	)); len(got) != 0 || !unknown.Pending() {
		t.Fatalf("sticky truncation was cleared by completion: %#v", got)
	}
}

func TestWebSocketResponseAggregatorPreservesReasoning(t *testing.T) {
	aggregator := NewWebSocketResponseAggregator()
	events := []string{
		`{"type":"response.reasoning_summary_text.delta","response_id":"resp-reasoning","summary_index":0,"delta":"reasoning "}`,
		`{"type":"response.reasoning_summary_text.delta","response_id":"resp-reasoning","summary_index":0,"delta":"summary"}`,
		`{"type":"response.output_text.delta","response_id":"resp-reasoning","item_id":"msg-1","delta":"visible answer"}`,
		`{"type":"response.completed","response":{"id":"resp-reasoning","status":"completed","output":[{"type":"reasoning","id":"rs-1","summary":[{"type":"summary_text","text":"reasoning summary"}]},{"type":"message","id":"msg-1","role":"assistant","content":[{"type":"output_text","text":"visible answer"}]}]}}`,
	}
	var completed []CanonicalWebSocketResponse
	for _, event := range events {
		completed = append(completed, aggregator.Observe([]byte(event))...)
	}
	if len(completed) != 1 {
		t.Fatalf("completed response = %#v", completed)
	}
	var body struct {
		Messages []struct {
			Role    string `json:"role"`
			Event   string `json:"event"`
			Content string `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(completed[0].Body, &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Messages) != 2 ||
		body.Messages[0].Event != "reasoning" ||
		body.Messages[0].Content != "reasoning summary" ||
		body.Messages[1].Event != "" ||
		body.Messages[1].Content != "visible answer" {
		t.Fatalf("reconstructed reasoning messages = %#v", body.Messages)
	}
}

func TestWebSocketCompletedResponseKeepsMultipleItemsPerKind(t *testing.T) {
	aggregator := NewWebSocketResponseAggregator()
	completed := aggregator.Observe([]byte(`{
		"type":"response.completed",
		"response":{
			"id":"resp-multiple-items",
			"status":"completed",
			"output":[
				{"type":"reasoning","id":"rs-1","summary":[{"type":"summary_text","text":"first thought"}]},
				{"type":"message","id":"msg-1","role":"assistant","content":[{"type":"output_text","text":"first answer"}]},
				{"type":"reasoning","id":"rs-2","summary":[{"type":"summary_text","text":"second thought"}]},
				{"type":"message","id":"msg-2","role":"assistant","content":[{"type":"output_text","text":"second answer"}]}
			]
		}
	}`))
	if len(completed) != 1 {
		t.Fatalf("completed response = %#v", completed)
	}
	var body struct {
		Messages []struct {
			Event   string `json:"event"`
			Content string `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(completed[0].Body, &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Messages) != 4 ||
		body.Messages[0].Event != "reasoning" ||
		body.Messages[0].Content != "first thought" ||
		body.Messages[1].Content != "first answer" ||
		body.Messages[2].Event != "reasoning" ||
		body.Messages[2].Content != "second thought" ||
		body.Messages[3].Content != "second answer" {
		t.Fatalf("multiple final items collapsed: %#v", body.Messages)
	}
}

func TestWebSocketFinalSnapshotAfterDeltasKeepsEveryOrderedItem(t *testing.T) {
	aggregator := NewWebSocketResponseAggregator()
	events := []string{
		`{"type":"response.created","response":{"id":"resp-final-items","status":"in_progress"}}`,
		`{"type":"response.reasoning_text.delta","response_id":"resp-final-items","delta":"partial reasoning"}`,
		`{"type":"response.output_text.delta","response_id":"resp-final-items","delta":"partial answer"}`,
		`{
			"type":"response.completed",
			"response":{
				"id":"resp-final-items",
				"status":"completed",
				"output":[
					{"type":"reasoning","summary":[{"type":"summary_text","text":"first thought"}]},
					{"type":"message","role":"assistant","content":[{"type":"output_text","text":"first answer"}]},
					{"type":"reasoning","summary":[{"type":"summary_text","text":"second thought"}]},
					{"type":"message","role":"assistant","content":[{"type":"output_text","text":"second answer"}]}
				]
			}
		}`,
	}
	var completed []CanonicalWebSocketResponse
	for _, event := range events {
		got := aggregator.Observe([]byte(event))
		if len(got) > 1 {
			t.Fatalf("one protocol event emitted multiple responses: %#v", got)
		}
		completed = append(completed, got...)
	}
	if len(completed) != 1 {
		t.Fatalf("completed response = %#v", completed)
	}
	var body struct {
		Messages []struct {
			Event   string `json:"event"`
			Content string `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(completed[0].Body, &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Messages) != 4 ||
		body.Messages[0].Event != "reasoning" ||
		body.Messages[0].Content != "first thought" ||
		body.Messages[1].Content != "first answer" ||
		body.Messages[2].Event != "reasoning" ||
		body.Messages[2].Content != "second thought" ||
		body.Messages[3].Content != "second answer" {
		t.Fatalf("final snapshot collapsed or reordered items: %#v", body.Messages)
	}
	if strings.Contains(string(completed[0].Body), "partial") {
		t.Fatalf("final snapshot retained superseded delta content: %s", completed[0].Body)
	}
}

func TestWebSocketAnthropicThinkingAndGeminiThoughtArePreserved(t *testing.T) {
	anthropic := NewWebSocketResponseAggregator()
	anthropicEvents := []string{
		`{"type":"content_block_delta","message_id":"msg-anthropic","index":0,"delta":{"type":"thinking_delta","thinking":"thought "}}`,
		`{"type":"content_block_delta","message_id":"msg-anthropic","index":0,"delta":{"type":"thinking_delta","thinking":"complete"}}`,
		`{"type":"content_block_delta","message_id":"msg-anthropic","index":1,"delta":{"type":"text_delta","text":"answer"}}`,
		`{"type":"message_stop","message_id":"msg-anthropic"}`,
	}
	var anthropicBody []byte
	for _, event := range anthropicEvents {
		for _, response := range anthropic.Observe([]byte(event)) {
			anthropicBody = response.Body
		}
	}
	if !strings.Contains(string(anthropicBody), `"event":"reasoning"`) ||
		!strings.Contains(string(anthropicBody), `"content":"thought complete"`) ||
		!strings.Contains(string(anthropicBody), `"content":"answer"`) {
		t.Fatalf("Anthropic thinking missing: %s", anthropicBody)
	}

	gemini := NewWebSocketResponseAggregator()
	if got := gemini.Observe([]byte(
		`{"candidates":[{"content":{"role":"model","parts":[{"text":"internal thought","thought":true}]}}]}`,
	)); len(got) != 0 {
		t.Fatalf("partial Gemini thought emitted: %#v", got)
	}
	completed := gemini.Observe([]byte(
		`{"candidates":[{"finishReason":"STOP","content":{"role":"model","parts":[{"text":"final answer"}]}}]}`,
	))
	if len(completed) != 1 ||
		!strings.Contains(string(completed[0].Body), `"event":"reasoning"`) ||
		!strings.Contains(string(completed[0].Body), `"content":"internal thought"`) ||
		!strings.Contains(string(completed[0].Body), `"content":"final answer"`) {
		t.Fatalf("Gemini thought missing: %#v", completed)
	}
}

func TestWebSocketRequestFragmentsKeepPerMessageRoles(t *testing.T) {
	aggregator := NewWebSocketRequestAggregator()
	for _, payload := range []string{
		`{"type":"input_text.delta","request_id":"req-roles","item_id":"developer-rules","role":"developer","delta":"policy"}`,
		`{"type":"input_text.delta","request_id":"req-roles","item_id":"user-question","role":"user","delta":"question"}`,
		`{"type":"request.completed","request_id":"req-roles"}`,
	} {
		got := aggregator.Observe([]byte(payload))
		if len(got) == 0 {
			continue
		}
		var body struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.Unmarshal(got[0].Body, &body); err != nil {
			t.Fatal(err)
		}
		if len(body.Messages) != 2 ||
			body.Messages[0].Role != "developer" ||
			body.Messages[0].Content != "policy" ||
			body.Messages[1].Role != "user" ||
			body.Messages[1].Content != "question" {
			t.Fatalf("request roles = %#v", body.Messages)
		}
		return
	}
	t.Fatal("complete multi-role request was not reconstructed")
}

func TestWebSocketResponseAggregatorDoesNotEmitDeltaSnapshots(t *testing.T) {
	aggregator := NewWebSocketResponseAggregator()
	for _, payload := range []string{
		`{"role":"assistant","delta":"partial"}`,
		`{"choices":[{"delta":{"content":"partial"}}]}`,
	} {
		if got := aggregator.Observe([]byte(payload)); len(got) != 0 ||
			!aggregator.Pending() {
			t.Fatalf("partial response emitted: input=%s output=%#v", payload, got)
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
