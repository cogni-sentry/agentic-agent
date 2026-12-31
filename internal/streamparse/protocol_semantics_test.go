package streamparse

import (
	"bytes"
	"compress/flate"
	"net/http"
	"strings"
	"testing"
)

func TestInflatePayloadEnforcesDecodedFrameLimit(t *testing.T) {
	compress := func(size int) []byte {
		t.Helper()
		var encoded bytes.Buffer
		writer, err := flate.NewWriter(&encoded, flate.BestCompression)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write(bytes.Repeat([]byte{'x'}, size)); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		return encoded.Bytes()
	}
	if decoded, err := inflatePayload(compress(1024)); err != nil || len(decoded) != 1024 {
		t.Fatalf("small compressed frame decoded=%d err=%v", len(decoded), err)
	}
	if decoded, err := inflatePayload(compress(maxDecodedFrameBytes + 1)); err == nil || decoded != nil {
		t.Fatalf("oversized compressed frame decoded=%d err=%v", len(decoded), err)
	}
}

func analyzeJSONTest(t *testing.T, request, response string) Result {
	t.Helper()
	return Analyze(
		[]byte(request),
		[]byte(response),
		map[string][]string{"Content-Type": {"application/json"}},
		map[string][]string{"Content-Type": {"application/json"}},
		http.StatusOK,
	)
}

func analyzeSSETest(t *testing.T, request, response string) Result {
	t.Helper()
	return Analyze(
		[]byte(request),
		[]byte(response),
		map[string][]string{"Content-Type": {"application/json"}},
		map[string][]string{"Content-Type": {"text/event-stream"}},
		http.StatusOK,
	)
}

func findStreamMessage(
	messages []Message,
	direction, role, event, text string,
) bool {
	for _, message := range messages {
		if message.Direction == direction &&
			message.Role == role &&
			message.Event == event &&
			message.Text == text {
			return true
		}
	}
	return false
}

func findVisibleAssistantText(messages []Message, text string) bool {
	for _, message := range messages {
		if message.Direction == "response" &&
			message.Role == "assistant" &&
			message.Text == text &&
			!sseMessageIsReasoning(message) {
			return true
		}
	}
	return false
}

func TestTopLevelSystemInstructionsBecomeSystemMessages(t *testing.T) {
	tests := []struct {
		name          string
		body          string
		systemText    string
		firstUserText string
	}{
		{
			name:          "OpenAI Responses",
			body:          `{"instructions":"synthetic system policy","input":[{"role":"user","content":"synthetic question"}]}`,
			systemText:    "synthetic system policy",
			firstUserText: "synthetic question",
		},
		{
			name:          "Anthropic Messages",
			body:          `{"system":[{"type":"text","text":"synthetic system policy"}],"messages":[{"role":"user","content":"synthetic question"}]}`,
			systemText:    "synthetic system policy",
			firstUserText: "synthetic question",
		},
		{
			name:          "Gemini generateContent",
			body:          `{"systemInstruction":{"parts":[{"text":"synthetic system policy"}]},"contents":[{"role":"user","parts":[{"text":"synthetic question"}]}]}`,
			systemText:    "synthetic system policy",
			firstUserText: "synthetic question",
		},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			result := analyzeJSONTest(t, testCase.body, "")
			if len(result.Messages) < 2 ||
				result.Messages[0].Role != "system" ||
				result.Messages[0].Text != testCase.systemText ||
				result.Messages[1].Role != "user" ||
				result.Messages[1].Text != testCase.firstUserText {
				t.Fatalf("messages = %#v", result.Messages)
			}
		})
	}
}

func TestSSEReasoningStaysSeparateFromVisibleAssistantText(t *testing.T) {
	tests := []struct {
		name     string
		response string
		thinking string
		answer   string
	}{
		{
			name: "OpenAI Chat",
			response: "" +
				"data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"synthetic reasoning\"}}]}\n\n" +
				"data: {\"choices\":[{\"delta\":{\"content\":\"synthetic answer\"}}]}\n\n" +
				"data: [DONE]\n\n",
			thinking: "synthetic reasoning",
			answer:   "synthetic answer",
		},
		{
			name: "Anthropic Messages",
			response: "" +
				"event: content_block_delta\n" +
				"data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"synthetic reasoning\"}}\n\n" +
				"event: content_block_delta\n" +
				"data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"synthetic answer\"}}\n\n",
			thinking: "synthetic reasoning",
			answer:   "synthetic answer",
		},
		{
			name: "Gemini",
			response: "" +
				"data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"synthetic reasoning\",\"thought\":true}]}}]}\n\n" +
				"data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"synthetic answer\"}]}}]}\n\n",
			thinking: "synthetic reasoning",
			answer:   "synthetic answer",
		},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			result := analyzeSSETest(t, "", testCase.response)
			if !findStreamMessage(
				result.Messages, "response", "assistant", "reasoning", testCase.thinking,
			) {
				t.Fatalf("reasoning message missing: %#v", result.Messages)
			}
			if !findVisibleAssistantText(result.Messages, testCase.answer) {
				t.Fatalf("visible answer missing: %#v", result.Messages)
			}
			if strings.Contains(result.Response, testCase.thinking) ||
				!strings.Contains(result.Response, testCase.answer) {
				t.Fatalf("visible response = %q, messages = %#v", result.Response, result.Messages)
			}
			if strings.Contains(result.Response, "[DONE]") {
				t.Fatalf("completion sentinel leaked into response: %q", result.Response)
			}
		})
	}
}

func TestNonStreamingReasoningBlocksRemainDistinct(t *testing.T) {
	response := `{
		"id":"synthetic-response",
		"role":"assistant",
		"content":[
			{"type":"thinking","thinking":"synthetic reasoning"},
			{"type":"text","text":"synthetic answer"}
		]
	}`
	result := analyzeJSONTest(t, "", response)
	if !findStreamMessage(
		result.Messages, "response", "assistant", "reasoning", "synthetic reasoning",
	) || !findStreamMessage(
		result.Messages, "response", "assistant", "message", "synthetic answer",
	) {
		t.Fatalf("messages = %#v", result.Messages)
	}
	if strings.Contains(result.Response, "synthetic reasoning") ||
		!strings.Contains(result.Response, "synthetic answer") {
		t.Fatalf("visible response = %q", result.Response)
	}
}

func TestGeminiFunctionCallsAndResponsesBecomeToolMessages(t *testing.T) {
	response := `{"candidates":[{"content":{"role":"model","parts":[
		{"functionCall":{"id":"call-1","name":"read_file","args":{"path":"synthetic.txt"}}}
	]}}]}`
	result := analyzeJSONTest(t, "", response)
	var call *Message
	for index := range result.Messages {
		if result.Messages[index].Event == "tool_use" {
			call = &result.Messages[index]
		}
	}
	if call == nil || call.Role != "tool" || call.ToolName != "read_file" ||
		call.ToolUseID != "call-1" || !strings.Contains(call.Text, "synthetic.txt") {
		t.Fatalf("tool call = %#v, messages = %#v", call, result.Messages)
	}

	request := `{"contents":[
		{"role":"user","parts":[{"text":"synthetic question"}]},
		{"role":"user","parts":[{"functionResponse":{"id":"call-1","name":"read_file","response":{"content":"synthetic result"}}}]}
	]}`
	result = analyzeJSONTest(t, request, "")
	if !findStreamMessage(
		result.Messages, "request", "tool", "tool_result",
		messagesText(result.Messages, "request", "tool_result"),
	) || !strings.Contains(messagesText(result.Messages, "request", "tool_result"), "synthetic result") {
		t.Fatalf("messages = %#v", result.Messages)
	}
}

func messagesText(messages []Message, direction, event string) string {
	for _, message := range messages {
		if message.Direction == direction && message.Event == event {
			return message.Text
		}
	}
	return ""
}

func TestRepeatedNaturalLanguageMessagesAreNotDeduplicatedByValue(t *testing.T) {
	body := `{"messages":[
		{"role":"user","content":"继续"},
		{"role":"assistant","content":"已继续"},
		{"role":"user","content":"继续"},
		{"role":"assistant","content":"已继续"}
	]}`
	result := analyzeJSONTest(t, body, "")
	if len(result.Messages) != 4 ||
		result.Messages[0].Text != "继续" ||
		result.Messages[2].Text != "继续" {
		t.Fatalf("messages = %#v", result.Messages)
	}
}

func TestSyntheticLocalHistoryMessagesKeepSemanticMetadata(t *testing.T) {
	result := analyzeJSONTest(t, `{"messages":[
		{"role":"assistant","event":"reasoning","content":"synthetic reasoning","truncated":true},
		{"role":"assistant","event":"tool_use","tool_calls":[{"id":"call-1","type":"function","function":{"name":"read_file","arguments":"{\"path\":\"synthetic.txt\"}"}}]},
		{"role":"tool","event":"tool_result","content":"synthetic failure","tool_name":"read_file","tool_call_id":"call-1","is_error":true}
	]}`, "")
	if len(result.Messages) != 3 {
		t.Fatalf("messages = %#v", result.Messages)
	}
	if result.Messages[0].Role != "assistant" ||
		result.Messages[0].Event != "reasoning" ||
		result.Messages[0].Text != "synthetic reasoning" ||
		!result.Messages[0].Truncated ||
		result.Messages[1].Event != "tool_use" ||
		result.Messages[1].ToolName != "read_file" ||
		result.Messages[2].Role != "tool" ||
		result.Messages[2].Event != "tool_result" ||
		result.Messages[2].ToolName != "read_file" ||
		result.Messages[2].ToolUseID != "call-1" ||
		!result.Messages[2].IsError {
		t.Fatalf("messages = %#v", result.Messages)
	}
}

func TestEmptyExplicitToolErrorsRemainVisible(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{
			name: "OpenAI compatible message",
			body: `{"messages":[{"role":"tool","event":"tool_result",` +
				`"tool_call_id":"call-empty","tool_name":"exec_command",` +
				`"content":"","is_error":true}]}`,
		},
		{
			name: "Anthropic content block",
			body: `{"messages":[{"role":"user","content":[` +
				`{"type":"tool_result","tool_use_id":"call-empty",` +
				`"content":"","is_error":true}]}]}`,
		},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			result := analyzeJSONTest(t, testCase.body, "")
			if len(result.Messages) != 1 {
				t.Fatalf("messages = %#v", result.Messages)
			}
			message := result.Messages[0]
			if message.Role != "tool" || message.Event != "tool_result" ||
				message.ToolUseID != "call-empty" || !message.IsError {
				t.Fatalf("empty error result = %#v", message)
			}
		})
	}
}

func TestResponsesSnapshotPreservesProviderExecutedToolEvidence(t *testing.T) {
	final := `{"type":"response.completed","response":{"id":"resp-tools",` +
		`"status":"completed","output":[` +
		`{"type":"mcp_call","id":"mcp-1","server_label":"files",` +
		`"name":"read_file","arguments":{"path":"synthetic.txt"},` +
		`"output":{"content":"synthetic result"}},` +
		`{"type":"web_search_call","id":"web-1","status":"completed",` +
		`"action":{"type":"search","query":"synthetic query"}},` +
		`{"type":"computer_call","id":"computer-1","status":"completed",` +
		`"action":{"type":"click","x":1,"y":2}},` +
		`{"type":"mcp_call","id":"mcp-error","server_label":"files",` +
		`"name":"read_file","arguments":{"path":"missing.txt"},` +
		`"error":"synthetic failure"}]}}`
	result := analyzeSSETest(
		t, "",
		"data: "+final+"\n\n",
	)
	seen := make(map[string]bool)
	for _, message := range result.Messages {
		if message.Event == "tool_use" {
			seen[message.ToolUseID+":"+message.ToolName] = true
		}
		if message.ToolUseID == "mcp-error" &&
			message.Event == "tool_result" &&
			message.IsError {
			seen["mcp-error:error-result"] = true
		}
	}
	for _, key := range []string{
		"mcp-1:mcp.files.read_file",
		"web-1:web_search",
		"computer-1:computer",
		"mcp-error:mcp.files.read_file",
		"mcp-error:error-result",
	} {
		if !seen[key] {
			t.Fatalf("missing %s in messages %#v", key, result.Messages)
		}
	}

	nonStreaming := analyzeJSONTest(t, "", `{"id":"resp-json-tools",`+
		`"object":"response","output":[`+
		`{"type":"web_search_call","id":"json-web-1","status":"completed",`+
		`"action":{"type":"search","query":"synthetic query"}}]}`)
	if len(nonStreaming.Messages) != 1 ||
		nonStreaming.Messages[0].Event != "tool_use" ||
		nonStreaming.Messages[0].ToolName != "web_search" ||
		nonStreaming.Messages[0].ToolUseID != "json-web-1" {
		t.Fatalf("non-stream provider tool = %#v", nonStreaming.Messages)
	}
}

func TestResponsesFinalSnapshotPreservesEveryOrderedItemAndToolCall(t *testing.T) {
	response := "" +
		"data: {\"type\":\"response.reasoning_text.delta\",\"delta\":\"old reasoning\"}\n\n" +
		"data: {\"type\":\"response.output_text.delta\",\"delta\":\"old answer\"}\n\n" +
		"data: {\"type\":\"response.function_call_arguments.delta\",\"output_index\":2,\"item_id\":\"call-a\",\"delta\":\"{\\\"path\\\":\\\"partial\\\"}\"}\n\n" +
		"data: {\"type\":\"response.completed\",\"response\":{\"output\":[" +
		"{\"type\":\"reasoning\",\"summary\":[{\"type\":\"summary_text\",\"text\":\"first reasoning\"}]}," +
		"{\"type\":\"message\",\"content\":[{\"type\":\"output_text\",\"text\":\"first answer\"}]}," +
		"{\"type\":\"function_call\",\"call_id\":\"call-a\",\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\\\"a.txt\\\"}\"}," +
		"{\"type\":\"reasoning\",\"summary\":[{\"type\":\"summary_text\",\"text\":\"second reasoning\"}]}," +
		"{\"type\":\"message\",\"content\":[{\"type\":\"output_text\",\"text\":\"second answer\"}]}," +
		"{\"type\":\"custom_tool_call\",\"call_id\":\"call-b\",\"name\":\"apply_patch\",\"input\":\"synthetic patch\"}" +
		"]}}\n\n"
	result := Analyze(
		nil, []byte(response), nil,
		map[string][]string{"Content-Type": {"text/event-stream"}}, 200,
	)
	if len(result.Messages) != 6 {
		t.Fatalf("messages = %#v", result.Messages)
	}
	want := []struct {
		role, event, text, id string
	}{
		{"assistant", "response.reasoning_text.done", "first reasoning", ""},
		{"assistant", "response.completed", "first answer", ""},
		{"tool", "tool_use", "a.txt", "call-a"},
		{"assistant", "response.reasoning_text.done", "second reasoning", ""},
		{"assistant", "response.completed", "second answer", ""},
		{"tool", "tool_use", "synthetic patch", "call-b"},
	}
	for index, expected := range want {
		got := result.Messages[index]
		if got.Role != expected.role || got.Event != expected.event ||
			!strings.Contains(got.Text, expected.text) ||
			got.ToolUseID != expected.id {
			t.Fatalf("message[%d] = %#v, want %#v", index, got, expected)
		}
	}
	if result.Response != "first answersecond answer" {
		t.Fatalf("visible response = %q", result.Response)
	}
}

func TestSSEContentDetectionScansPastLeadingControlFields(t *testing.T) {
	response := ": synthetic keepalive\n" +
		"id: 0\n" +
		"retry: 3000\n" +
		"data: {\"choices\":[{\"delta\":{\"content\":\"synthetic answer\"}}]}\n\n"
	result := Analyze(
		nil, []byte(response), nil,
		map[string][]string{"Content-Type": {"application/octet-stream"}}, 200,
	)
	if result.StreamType != "SSE" {
		t.Fatalf("stream type = %q, messages = %#v", result.StreamType, result.Messages)
	}
	found := false
	for _, message := range result.Messages {
		if message.Direction == "response" &&
			message.Role == "assistant" &&
			message.Text == "synthetic answer" {
			found = true
		}
	}
	if !found {
		t.Fatalf("messages = %#v", result.Messages)
	}
}

func TestResponsesCompletedReplacesDeltasWithOrderedFinalSnapshot(t *testing.T) {
	tests := []struct {
		name     string
		output   string
		first    string
		second   string
		firstEvt string
	}{
		{
			name:   "reasoning then visible",
			output: `[{"type":"reasoning","summary":[{"type":"summary_text","text":"final reasoning"}]},{"type":"message","content":[{"type":"output_text","text":"final answer"}]}]`,
			first:  "final reasoning", firstEvt: "response.reasoning_text.done",
			second: "final answer",
		},
		{
			name:   "visible then reasoning",
			output: `[{"type":"message","content":[{"type":"output_text","text":"final answer"}]},{"type":"reasoning","summary":[{"type":"summary_text","text":"final reasoning"}]}]`,
			first:  "final answer",
			second: "final reasoning", firstEvt: "response.completed",
		},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			response := "" +
				"data: {\"type\":\"response.reasoning_text.delta\",\"delta\":\"partial reasoning\"}\n\n" +
				"data: {\"type\":\"response.output_text.delta\",\"delta\":\"partial answer\"}\n\n" +
				"data: {\"type\":\"response.completed\",\"response\":{\"output\":" +
				testCase.output + "}}\n\n"
			result := analyzeSSETest(t, "", response)
			var messages []Message
			for _, message := range result.Messages {
				if message.Direction == "response" && message.Role == "assistant" {
					messages = append(messages, message)
				}
			}
			if len(messages) != 2 ||
				messages[0].Text != testCase.first ||
				messages[0].Event != testCase.firstEvt ||
				messages[1].Text != testCase.second {
				t.Fatalf("final response messages = %#v", messages)
			}
		})
	}
}

func TestOpenAIChatSSESupportsBOMAndCRLineEndings(t *testing.T) {
	response := "\xef\xbb\xbfdata: {\"choices\":[{\"delta\":{\"content\":\"synthetic answer\"},\"finish_reason\":\"stop\"}]}\r\r" +
		"data: [DONE]\r\r"
	result := Analyze(
		nil, []byte(response), nil,
		map[string][]string{"Content-Type": {"application/octet-stream"}}, 200,
	)
	if result.StreamType != "SSE" || !result.Complete || len(result.Messages) != 1 ||
		result.Messages[0].Text != "synthetic answer" {
		t.Fatalf("stream=%q complete=%t messages=%#v", result.StreamType, result.Complete, result.Messages)
	}
}

func TestResponsesFinalSnapshotPreservesOmittedReasoningFamily(t *testing.T) {
	response := "" +
		"data: {\"type\":\"response.reasoning_text.delta\",\"delta\":\"streamed reasoning\"}\n\n" +
		"data: {\"type\":\"response.output_text.delta\",\"delta\":\"partial answer\"}\n\n" +
		"data: {\"type\":\"response.completed\",\"response\":{\"output\":[{\"type\":\"message\",\"content\":[{\"type\":\"output_text\",\"text\":\"final answer\"}]}]}}\n\n"
	result := analyzeSSETest(t, "", response)
	if len(result.Messages) != 2 ||
		result.Messages[0].Event != "response.reasoning_text.delta" ||
		result.Messages[0].Text != "streamed reasoning" ||
		result.Messages[1].Text != "final answer" {
		t.Fatalf("snapshot replaced an omitted family: %#v", result.Messages)
	}
}

func TestGeminiSSEFinishReasonCompletesResponse(t *testing.T) {
	response := "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"synthetic answer\"}]},\"finishReason\":\"STOP\"}]}\r\n\r\n"
	result := analyzeSSETest(t, "", response)
	if !result.Complete || result.CompletionEvent != "gemini_finish_reason:stop" {
		t.Fatalf("complete=%t event=%q messages=%#v", result.Complete, result.CompletionEvent, result.Messages)
	}
}
