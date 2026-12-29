package sessionproto

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestAnalyzeOpenAIChatRequestAndResponse(t *testing.T) {
	request := []byte(`{
		"model":"gpt-test",
		"messages":[
			{"role":"system","content":"rules"},
			{"role":"user","content":"inspect"},
			{"role":"assistant","content":"running","tool_calls":[{"id":"call-1","type":"function","function":{"name":"read_file","arguments":"{\"path\":\"a\"}"}}]},
			{"role":"tool","tool_call_id":"call-1","content":"done"}
		],
		"tools":[{"type":"function","function":{"name":"read_file","parameters":{"type":"object"}}}]
	}`)
	response := []byte(`{
		"id":"chat-1","model":"gpt-test-served",
		"choices":[{"message":{"role":"assistant","content":"finished"},"finish_reason":"stop"}]
	}`)

	analysis := Analyze(request, response, nil, map[string][]string{"Content-Type": {"application/json"}}, 200)
	if analysis.API != APIOpenAIChat || analysis.RequestAPI != APIOpenAIChat ||
		analysis.ResponseAPI != APIOpenAIChat {
		t.Fatalf("unexpected protocol: %#v", analysis)
	}
	if analysis.Model != "gpt-test-served" || analysis.ResponseID != "chat-1" ||
		analysis.StopReason != "stop" || analysis.RawStopReason != "stop" {
		t.Fatalf("unexpected metadata: %#v", analysis)
	}
	if analysis.ToolCallCount != 1 || analysis.ToolResultCount != 1 {
		t.Fatalf("tool lifecycle not normalized: %#v", analysis.Blocks)
	}
	assertBlock(t, analysis, "request", BlockToolCall, "read_file")
	assertBlock(t, analysis, "response", BlockText, "")
	if len(analysis.Tools) != 1 || analysis.Tools[0].Name != "read_file" {
		t.Fatalf("declared tools = %#v", analysis.Tools)
	}
}

func TestAnalyzeResponsesSSEPreservesToolAndEncryptedReasoning(t *testing.T) {
	request := []byte(`{
		"model":"codex-test",
		"instructions":"operate",
		"input":[
			{"type":"reasoning","id":"rs-1","summary":[{"type":"summary_text","text":"plan"}]},
			{"type":"function_call","id":"fc-1","call_id":"call-1","name":"shell","arguments":"{}"},
			{"type":"function_call_output","call_id":"call-1","output":"ok"}
		],
		"tools":[{"type":"function","name":"shell","parameters":{}},{"type":"web_search"}]
	}`)
	response := []byte("event: response.created\n" +
		"data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp-1\",\"model\":\"codex-test\"}}\n\n" +
		"event: response.output_item.added\n" +
		"data: {\"type\":\"response.output_item.added\",\"item\":{\"id\":\"rs-2\",\"type\":\"reasoning\",\"summary\":[]}}\n\n" +
		"event: response.output_item.done\n" +
		"data: {\"type\":\"response.output_item.done\",\"item\":{\"id\":\"rs-2\",\"type\":\"reasoning\",\"encrypted_content\":\"opaque\"}}\n\n" +
		"event: response.output_item.added\n" +
		"data: {\"type\":\"response.output_item.added\",\"item\":{\"id\":\"fc-2\",\"type\":\"function_call\",\"call_id\":\"call-2\",\"name\":\"shell\"}}\n\n" +
		"event: response.function_call_arguments.delta\n" +
		"data: {\"type\":\"response.function_call_arguments.delta\",\"item_id\":\"fc-2\",\"call_id\":\"call-2\",\"delta\":\"{\\\"cmd\\\":\\\"pwd\\\"}\"}\n\n" +
		"event: response.output_text.delta\n" +
		"data: {\"type\":\"response.output_text.delta\",\"item_id\":\"msg-1\",\"content_index\":0,\"delta\":\"done\"}\n\n" +
		"event: response.completed\n" +
		"data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp-1\",\"model\":\"codex-test\",\"status\":\"completed\"}}\n\n")

	analysis := Analyze(request, response, nil, map[string][]string{"Content-Type": {"text/event-stream"}}, 200)
	if analysis.API != APIOpenAIResponses || analysis.Transport != TransportSSE ||
		analysis.ResponseID != "resp-1" || analysis.StopReason != "stop" ||
		analysis.RawStopReason != "completed" {
		t.Fatalf("unexpected Responses analysis: %#v", analysis)
	}
	if !analysis.OpaqueReasoning || !hasFeature(analysis, "encrypted_reasoning") {
		t.Fatalf("encrypted reasoning was lost: %#v", analysis)
	}
	if analysis.ToolCallCount != 2 || analysis.ToolResultCount != 1 {
		t.Fatalf("tool counts = %#v", analysis.Blocks)
	}
	assertBlock(t, analysis, "response", BlockToolCall, "shell")
	assertBlock(t, analysis, "response", BlockText, "")
	if len(analysis.Tools) != 2 || analysis.Tools[0].Name != "shell" ||
		analysis.Tools[1].Kind != "server" {
		t.Fatalf("declared tools = %#v", analysis.Tools)
	}
}

func TestAnalyzeChatSSECollapsesFragmentArgumentsIntoOneToolCall(t *testing.T) {
	request := []byte(`{"model":"gpt-test","messages":[{"role":"user","content":"run"}]}`)
	response := []byte(
		"data: {\"id\":\"chat-1\",\"choices\":[{\"delta\":{\"role\":\"assistant\",\"tool_calls\":[{\"index\":0,\"id\":\"call-1\",\"type\":\"function\",\"function\":{\"name\":\"shell\",\"arguments\":\"{\\\"cmd\\\":\"}}]}}]}\n\n" +
			"data: {\"id\":\"chat-1\",\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"\\\"pwd\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n" +
			"data: [DONE]\n\n")
	analysis := Analyze(
		request, response, nil,
		map[string][]string{"Content-Type": {"text/event-stream"}}, 200,
	)
	if analysis.API != APIOpenAIChat || analysis.StopReason != "tool" ||
		analysis.ToolCallCount != 1 {
		t.Fatalf("Chat SSE analysis=%#v", analysis)
	}
	for _, block := range analysis.Blocks {
		if block.Kind == BlockToolCall &&
			(block.ID != "call-1" || block.Name != "shell" || block.Bytes != len(`{"cmd":"pwd"}`)) {
			t.Fatalf("tool block=%#v blocks=%#v", block, analysis.Blocks)
		}
	}
}

func TestAnalyzeAnthropicSSEPreservesSignedThinkingAndServerTools(t *testing.T) {
	request := []byte(`{
		"model":"claude-test",
		"max_tokens":1024,
		"system":[{"type":"text","text":"rules"}],
		"messages":[
			{"role":"user","content":[{"type":"text","text":"go"},{"type":"image","source":{"type":"base64","media_type":"image/png","data":"abc"}}]},
			{"role":"assistant","content":[{"type":"thinking","thinking":"plan","signature":"sig"},{"type":"tool_use","id":"tool-1","name":"Read","input":{"path":"x"}}]},
			{"role":"user","content":[{"type":"tool_result","tool_use_id":"tool-1","content":"file"}]}
		],
		"tools":[{"name":"Read","input_schema":{}}]
	}`)
	response := []byte("event: message_start\n" +
		"data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg-1\",\"model\":\"claude-test\",\"role\":\"assistant\"}}\n\n" +
		"event: content_block_start\n" +
		"data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"thinking\",\"thinking\":\"\"}}\n\n" +
		"event: content_block_delta\n" +
		"data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"signature_delta\",\"signature\":\"signed\"}}\n\n" +
		"event: content_block_start\n" +
		"data: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"tool-2\",\"name\":\"Bash\",\"input\":{}}}\n\n" +
		"event: content_block_delta\n" +
		"data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"command\\\":\\\"pwd\\\"}\"}}\n\n" +
		"event: message_delta\n" +
		"data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"}}\n\n" +
		"event: message_stop\n" +
		"data: {\"type\":\"message_stop\"}\n\n")

	analysis := Analyze(request, response, nil, map[string][]string{"Content-Type": {"text/event-stream"}}, 200)
	if analysis.API != APIAnthropicMessage || analysis.ResponseID != "msg-1" ||
		analysis.StopReason != "tool" || analysis.RawStopReason != "tool_use" {
		t.Fatalf("unexpected Anthropic analysis: %#v", analysis)
	}
	if !analysis.OpaqueReasoning || !hasFeature(analysis, "signed_reasoning") ||
		!hasFeature(analysis, "image_input") {
		t.Fatalf("features = %#v", analysis.Features)
	}
	if analysis.ToolCallCount != 2 || analysis.ToolResultCount != 1 {
		t.Fatalf("tool lifecycle = %#v", analysis.Blocks)
	}
	assertBlock(t, analysis, "response", BlockReasoning, "")
	assertBlock(t, analysis, "request", BlockImage, "")
}

func TestAnalyzeGeminiPartsAndThoughtSignature(t *testing.T) {
	request := []byte(`{
		"model":"gemini-test",
		"systemInstruction":{"parts":[{"text":"rules"}]},
		"contents":[{"role":"user","parts":[{"text":"look"},{"inlineData":{"mimeType":"image/png","data":"abc"}}]}],
		"tools":[{"functionDeclarations":[{"name":"search_files","parameters":{}}]}]
	}`)
	response := []byte("data: {\"responseId\":\"g-1\",\"modelVersion\":\"gemini-test\",\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"plan\",\"thought\":true,\"thoughtSignature\":\"sig\"},{\"text\":\"done\"}]},\"finishReason\":\"STOP\"}]}\n\n")

	analysis := Analyze(request, response, nil, map[string][]string{"Content-Type": {"text/event-stream"}}, 200)
	if analysis.API != APIGeminiGenerate || analysis.ResponseID != "g-1" ||
		analysis.StopReason != "stop" || !analysis.OpaqueReasoning ||
		!hasFeature(analysis, "thought_signature") {
		t.Fatalf("unexpected Gemini analysis: %#v", analysis)
	}
	assertBlock(t, analysis, "request", BlockImage, "")
	assertBlock(t, analysis, "response", BlockReasoning, "")
	assertBlock(t, analysis, "response", BlockText, "")
	if len(analysis.Tools) != 1 || analysis.Tools[0].Name != "search_files" {
		t.Fatalf("declared tools = %#v", analysis.Tools)
	}
}

func TestAnalyzeMCPAndA2AJSONRPC(t *testing.T) {
	request := []byte(`{
		"jsonrpc":"2.0","id":"rpc-1","method":"tools/call",
		"params":{"name":"read_file","arguments":{"path":"private.txt"}}
	}`)
	response := []byte(`{
		"jsonrpc":"2.0","id":"rpc-1",
		"result":{"content":[{"type":"text","text":"result"},{"type":"image","mimeType":"image/png","data":"abc"}]}
	}`)
	analysis := Analyze(request, response, nil, nil, 200)
	if analysis.API != APIMCP || analysis.RequestAPI != APIMCP ||
		analysis.ResponseAPI != APIMCP || analysis.ResponseID != "rpc-1" {
		t.Fatalf("unexpected MCP analysis: %#v", analysis)
	}
	assertBlock(t, analysis, "request", BlockToolCall, "read_file")
	assertBlock(t, analysis, "response", BlockImage, "image/png")
	if !hasFeature(analysis, "json_rpc") || !hasFeature(analysis, "mcp_method:tools/call") {
		t.Fatalf("features = %#v", analysis.Features)
	}

	a2a := AnalyzeRequest([]byte(`{"jsonrpc":"2.0","id":"1","method":"message/send","params":{"message":{"role":"user","parts":[{"text":"hello"}]}}}`))
	if a2a.API != APIA2A || !hasFeature(a2a, "a2a_method:message/send") {
		t.Fatalf("A2A analysis = %#v", a2a)
	}
}

func TestAnalyzeA2AResponseFormsProduceAssistantBlocks(t *testing.T) {
	tests := []struct {
		name, body, contentType, wantStop string
	}{
		{
			name:        "Task artifacts",
			body:        `{"jsonrpc":"2.0","id":"1","result":{"id":"task-1","status":{"state":"completed"},"artifacts":[{"parts":[{"type":"text","text":"task answer"}]}]}}`,
			contentType: "application/json",
			wantStop:    "stop",
		},
		{
			name:        "direct Message",
			body:        `{"jsonrpc":"2.0","id":"2","result":{"role":"agent","messageId":"m2","parts":[{"type":"text","text":"direct answer"}]}}`,
			contentType: "application/json",
			wantStop:    "stop",
		},
		{
			name: "SSE artifact",
			body: "event: artifact\ndata: {\"jsonrpc\":\"2.0\",\"result\":{\"artifact\":{\"parts\":[{\"type\":\"text\",\"text\":\"stream answer\"}]}}}\n\n" +
				"event: status\ndata: {\"jsonrpc\":\"2.0\",\"result\":{\"final\":true,\"status\":{\"state\":\"completed\"}}}\n\n",
			contentType: "text/event-stream",
			wantStop:    "stop",
		},
		{
			name: "SSE direct Message",
			body: "event: message\ndata: {\"jsonrpc\":\"2.0\",\"result\":{\"role\":\"agent\",\"messageId\":\"m3\",\"parts\":[{\"type\":\"text\",\"text\":\"direct stream answer\"}]}}\n\n" +
				"event: status\ndata: {\"jsonrpc\":\"2.0\",\"result\":{\"final\":true,\"status\":{\"state\":\"completed\"}}}\n\n",
			contentType: "text/event-stream",
			wantStop:    "stop",
		},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			analysis := AnalyzeResponseWithHint(
				[]byte(testCase.body), testCase.contentType, 200, APIA2A,
			)
			if analysis.API != APIA2A || analysis.ResponseAPI != APIA2A {
				t.Fatalf("A2A response analysis = %#v", analysis)
			}
			found := false
			for _, block := range analysis.Blocks {
				if block.Direction == "response" && block.Role == "assistant" &&
					block.Kind == BlockText && block.Bytes > 0 {
					found = true
				}
			}
			if !found {
				t.Fatalf("assistant text block missing: %#v", analysis.Blocks)
			}
			if analysis.StopReason != testCase.wantStop {
				t.Fatalf("stop reason = %q, want %q", analysis.StopReason, testCase.wantStop)
			}
		})
	}
}

func TestAnalyzeA2AOfficialPartKindsProduceSemanticBlocks(t *testing.T) {
	body := []byte(`{
		"jsonrpc":"2.0",
		"id":"part-kind",
		"result":{
			"role":"agent",
			"messageId":"msg-1",
			"parts":[
				{"kind":"text","text":"answer"},
				{
					"kind":"file",
					"file":{
						"name":"report.txt",
						"mimeType":"text/plain",
						"fileWithUri":"https://example.test/report.txt"
					}
				},
				{"kind":"data","data":{"status":"ok"}}
			]
		}
	}`)

	analysis := AnalyzeResponseWithHint(
		body, "application/json", 200, APIA2A,
	)
	if analysis.StopReason != "stop" {
		t.Fatalf("direct Message stop reason = %q", analysis.StopReason)
	}
	assertBlock(t, analysis, "response", BlockText, "")
	assertBlock(t, analysis, "response", BlockFile, "report.txt")
	assertBlock(t, analysis, "response", BlockUnknown, "data")
}

func TestAnalyzeA2AInfersPartsFromMemberPresence(t *testing.T) {
	body := []byte(`{
		"jsonrpc":"2.0",
		"id":"presence",
		"result":{
			"role":"agent",
			"parts":[
				{"text":"answer"},
				{"file":{"name":"report.txt"}},
				{"data":{"status":"ok"}}
			]
		}
	}`)
	analysis := AnalyzeResponseWithHint(body, "application/json", 200, APIA2A)
	assertBlock(t, analysis, "response", BlockText, "")
	assertBlock(t, analysis, "response", BlockFile, "report.txt")
	assertBlock(t, analysis, "response", BlockUnknown, "data")
}

func TestAnalyzeRecordsProtocolTranslationWithoutGuessingFromHost(t *testing.T) {
	request := []byte(`{
		"model":"claude-test","max_tokens":100,"system":"rules",
		"messages":[{"role":"user","content":[{"type":"text","text":"hello"}]}]
	}`)
	response := []byte(`{"id":"chat-1","choices":[{"message":{"role":"assistant","content":"world"},"finish_reason":"stop"}]}`)
	analysis := Analyze(request, response, nil, map[string][]string{"Content-Type": {"application/json"}}, 200)
	if analysis.API != APIAnthropicMessage ||
		analysis.RequestAPI != APIAnthropicMessage ||
		analysis.ResponseAPI != APIOpenAIChat ||
		!hasFeature(analysis, "protocol_translation") {
		t.Fatalf("translation metadata = %#v", analysis)
	}
}

func TestAnalyzeOpenAIChatAllowsSharedMaxTokensField(t *testing.T) {
	request := []byte(`{
		"model":"gpt-test","max_tokens":1024,
		"messages":[{"role":"user","content":"hello"}]
	}`)
	response := []byte(`{"id":"chat-1","choices":[{"message":{"role":"assistant","content":"world"},"finish_reason":"stop"}]}`)
	analysis := Analyze(request, response, nil, map[string][]string{"Content-Type": {"application/json"}}, 200)
	if analysis.API != APIOpenAIChat ||
		analysis.RequestAPI != APIOpenAIChat ||
		analysis.ResponseAPI != APIOpenAIChat ||
		hasFeature(analysis, "protocol_translation") {
		t.Fatalf("OpenAI Chat max_tokens metadata = %#v", analysis)
	}
}

func TestAnalyzeErrorKeepsClassificationButNotProviderMessage(t *testing.T) {
	request := []byte(`{"model":"gpt-test","messages":[{"role":"user","content":"hello"}]}`)
	response := []byte(`{"id":"chat-error","error":{"type":"rate_limit_error","code":"rate_limit","message":"private echoed prompt"}}`)
	analysis := Analyze(request, response, nil, nil, 429)
	if analysis.Error == nil || analysis.Error.Status != 429 ||
		analysis.Error.Type != "rate_limit_error" ||
		analysis.Error.MessageLength != len("private echoed prompt") {
		t.Fatalf("error metadata = %#v", analysis.Error)
	}
	encoded, err := json.Marshal(analysis)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "private echoed prompt") {
		t.Fatalf("provider error message leaked into normalized metadata: %s", encoded)
	}
}

func TestAnalyzeBoundsSemanticBlocks(t *testing.T) {
	messages := make([]map[string]any, 300)
	for index := range messages {
		messages[index] = map[string]any{"role": "user", "content": "x"}
	}
	request, err := json.Marshal(map[string]any{
		"model": "gpt-test", "messages": messages,
	})
	if err != nil {
		t.Fatal(err)
	}
	analysis := AnalyzeRequest(request)
	if len(analysis.Blocks) != maxBlocks || !analysis.Truncated {
		t.Fatalf("bounded blocks=%d truncated=%v", len(analysis.Blocks), analysis.Truncated)
	}
}

func TestAnalyzeNonStreamingResponsesAndAnthropicResponses(t *testing.T) {
	responses := Analyze(
		[]byte(`{
			"model":"resp-test","input":"hello",
			"tools":[{"type":"function","name":"lookup"},{"type":"web_search"}]
		}`),
		[]byte(`{
			"id":"resp-2","object":"response","status":"completed","model":"resp-served",
			"output":[
				{"type":"reasoning","id":"rs","encrypted_content":"encrypted"},
				{"type":"message","role":"assistant","content":[{"type":"output_text","text":"answer"}]},
				{"type":"web_search_call","id":"ws","arguments":{}},
				{"type":"function_call","id":"fc","call_id":"call-2","name":"lookup","arguments":"{}"}
			]
		}`),
		nil, map[string][]string{"content-type": {"application/json"}}, 200,
	)
	if responses.API != APIOpenAIResponses || responses.ResponseID != "resp-2" ||
		responses.Model != "resp-served" || responses.StopReason != "stop" ||
		!responses.OpaqueReasoning || responses.ServerToolCount != 1 ||
		responses.ToolCallCount != 1 || len(responses.Tools) != 2 ||
		responses.Tools[1].Kind != "server" {
		t.Fatalf("non-stream Responses analysis=%#v", responses)
	}
	assertBlock(t, responses, "response", BlockServerToolCall, "web_search_call")
	assertBlock(t, responses, "response", BlockText, "")

	anthropic := Analyze(
		[]byte(`{
			"model":"claude-test","max_tokens":512,"system":"rules",
			"messages":[{"role":"user","content":[{"type":"document","title":"spec","source":{"type":"text","text":"x"}}]}],
			"tools":[{"type":"web_search_20250305","name":"web_search"},{"name":"Read","input_schema":{}}]
		}`),
		[]byte(`{
			"id":"msg-2","type":"message","role":"assistant","model":"claude-served",
			"stop_reason":"refusal",
			"content":[
				{"type":"redacted_thinking","data":"opaque"},
				{"type":"server_tool_use","id":"srv","name":"web_search","input":{}},
				{"type":"web_search_tool_result","tool_use_id":"srv","content":[]},
				{"type":"tool_use","id":"tool-2","name":"Read","input":{}},
				{"type":"text","text":"done"}
			]
		}`),
		nil, nil, 200,
	)
	if anthropic.API != APIAnthropicMessage || anthropic.ResponseID != "msg-2" ||
		anthropic.StopReason != "filter" || !anthropic.OpaqueReasoning ||
		anthropic.ServerToolCount != 2 || anthropic.ToolCallCount != 1 ||
		len(anthropic.Tools) != 2 || anthropic.Tools[0].Kind != "web_search_20250305" {
		t.Fatalf("non-stream Anthropic analysis=%#v", anthropic)
	}
	assertBlock(t, anthropic, "request", BlockFile, "spec")
	assertBlock(t, anthropic, "response", BlockServerToolCall, "web_search")
	assertBlock(t, anthropic, "response", BlockServerToolResult, "web_search_tool_result")
}

func TestAnalyzeChunkedAndWebSocketTransportMetadata(t *testing.T) {
	request := []byte(`{"model":"gpt-test","messages":[{"role":"user","content":"hello"}]}`)
	chunked := []byte(
		"{\"id\":\"chat-chunks\",\"choices\":[{\"message\":{\"role\":\"assistant\",\"content\":\"first\"}}]}\n" +
			"{\"id\":\"chat-chunks\",\"choices\":[{\"message\":{\"role\":\"assistant\",\"content\":\"second\"},\"finish_reason\":\"length\"}]}\n",
	)
	analysis := Analyze(request, chunked, nil, nil, 200)
	if analysis.API != APIOpenAIChat || analysis.Transport != TransportHTTPJSON ||
		!hasFeature(analysis, "chunked_json") || analysis.ResponseID != "chat-chunks" ||
		analysis.StopReason != "length" || analysis.RawStopReason != "length" {
		t.Fatalf("chunked analysis=%#v", analysis)
	}
	if analysis.Blocks[len(analysis.Blocks)-1].Kind != BlockText {
		t.Fatalf("chunked blocks=%#v", analysis.Blocks)
	}

	websocket := Analyze(
		request,
		[]byte(`{"id":"ws-1","choices":[{"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}`),
		nil,
		map[string][]string{"Content-Type": {"application/json"}, "Upgrade": {"websocket"}},
		101,
	)
	if websocket.Transport != TransportWebSocket || !hasFeature(websocket, "streaming") ||
		websocket.API != APIOpenAIChat {
		t.Fatalf("websocket transport=%#v", websocket)
	}
}

func TestAnalyzeAdditionalContentAndToolFamilies(t *testing.T) {
	chat := AnalyzeRequest([]byte(`{
		"model":"gpt-test",
		"messages":[{"role":"assistant","content":[
			{"type":"image_url","image_url":{"url":"data:image/png;base64,abc"}},
			{"type":"input_audio","input_audio":{"data":"abc","format":"wav"}},
			{"type":"file","filename":"report.pdf","file_data":"abc"},
			{"type":"tool_use","id":"tu","name":"read","input":{"path":"x"}},
			{"type":"tool_result","tool_use_id":"tu","content":"ok"},
			{"type":"future_block","payload":"x"}
		]}]
	}`))
	if !hasFeature(chat, "image_input") || !hasFeature(chat, "audio_input") {
		t.Fatalf("chat analysis=%#v", chat)
	}
	assertBlock(t, chat, "request", BlockImage, "")
	assertBlock(t, chat, "request", BlockAudio, "")
	assertBlock(t, chat, "request", BlockFile, "report.pdf")
	assertBlock(t, chat, "request", BlockToolCall, "read")
	assertBlock(t, chat, "request", BlockToolResult, "")
	assertBlock(t, chat, "request", BlockUnknown, "future_block")

	responses := AnalyzeRequest([]byte(`{
		"model":"gpt-test","input":[
			{"type":"custom_tool_call","id":"c1","call_id":"call-c","name":"apply_patch","input":"patch"},
			{"type":"custom_tool_call_output","call_id":"call-c","output":"done"},
			{"type":"computer_call","id":"comp","arguments":{}},
			{"type":"local_shell_call_output","call_id":"comp","output":"ok"},
			{"type":"item_reference","id":"ref"}
		]
	}`))
	if responses.ToolCallCount != 1 || responses.ServerToolCount != 2 ||
		responses.ToolResultCount != 1 {
		t.Fatalf("responses blocks=%#v", responses.Blocks)
	}
	assertBlock(t, responses, "request", BlockServerToolCall, "computer_call")
	assertBlock(t, responses, "request", BlockUnknown, "item_reference")

	gemini := AnalyzeRequest([]byte(`{
		"model":"gemini-test",
		"contents":[{"role":"user","parts":[
			{"functionCall":{"name":"lookup","args":{"q":"x"}}},
			{"functionResponse":{"name":"lookup","response":{"ok":true}}},
			{"fileData":{"mimeType":"audio/mpeg","fileUri":"file:///a"}},
			{"executableCode":{"language":"python","code":"print(1)"}}
		]}]
	}`))
	assertBlock(t, gemini, "request", BlockToolCall, "lookup")
	assertBlock(t, gemini, "request", BlockToolResult, "lookup")
	assertBlock(t, gemini, "request", BlockAudio, "audio/mpeg")
	assertBlock(t, gemini, "request", BlockCode, "")
}

func TestAnalyzeStopReasonMatrix(t *testing.T) {
	tests := []struct {
		api  API
		raw  string
		want string
	}{
		{APIOpenAIChat, "length", "length"},
		{APIOpenAIChat, "content_filter", "filter"},
		{APIOpenAIChat, "tool_calls", "tool"},
		{APIOpenAIChat, "unexpected", "other"},
		{APIOpenAIResponses, "completed", "stop"},
		{APIOpenAIResponses, "max_output_tokens", "length"},
		{APIOpenAIResponses, "content_filter", "filter"},
		{APIOpenAIResponses, "failed", "error"},
		{APIAnthropicMessage, "stop_sequence", "stop"},
		{APIAnthropicMessage, "max_tokens", "length"},
		{APIAnthropicMessage, "refusal", "filter"},
		{APIAnthropicMessage, "unexpected", "other"},
		{APIGeminiGenerate, "MAX_TOKENS", "length"},
		{APIGeminiGenerate, "SAFETY", "filter"},
		{APIGeminiGenerate, "RECITATION", "filter"},
		{APIGeminiGenerate, "MALFORMED_FUNCTION_CALL", "other"},
	}
	for _, test := range tests {
		var analysis Analysis
		applyStop(&analysis, test.api, test.raw)
		if analysis.StopReason != test.want || analysis.RawStopReason == "" {
			t.Errorf("applyStop(%s, %s) = %#v, want %s", test.api, test.raw, analysis, test.want)
		}
	}
}

func TestAnalyzeMCPResponseFamiliesAndErrors(t *testing.T) {
	request := []byte(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"media","arguments":{}}}`)
	response := []byte(`{
		"jsonrpc":"2.0","id":7,"result":{"content":[
			{"type":"audio","mimeType":"audio/wav","data":"abc"},
			{"type":"resource","resource":{"uri":"file:///x","text":"private"}},
			{"type":"future"}
		]}
	}`)
	analysis := Analyze(request, response, nil, nil, 200)
	if analysis.API != APIMCP || analysis.ResponseID != "7" {
		t.Fatalf("MCP response=%#v", analysis)
	}
	assertBlock(t, analysis, "response", BlockAudio, "audio/wav")
	assertBlock(t, analysis, "response", BlockFile, "")
	assertBlock(t, analysis, "response", BlockUnknown, "")

	failed := Analyze(request, []byte(`{"jsonrpc":"2.0","id":7,"error":{"code":-32000,"message":"private failure"}}`), nil, nil, 200)
	if failed.Error == nil || failed.Error.Type != "-32000" ||
		failed.Error.MessageLength != len("private failure") {
		t.Fatalf("MCP error=%#v", failed.Error)
	}
}

func TestAnalysisSerializationNeverCopiesContentBodies(t *testing.T) {
	analysis := Analyze(
		[]byte(`{
			"model":"gpt-test",
			"messages":[{"role":"assistant","tool_calls":[{"id":"call","type":"function","function":{"name":"secret_tool","arguments":"{\"token\":\"TOOL_ARGUMENT_SECRET\"}"}}]},
				{"role":"tool","tool_call_id":"call","content":"TOOL_RESULT_SECRET"}]
		}`),
		[]byte(`{
			"id":"chat-1",
			"choices":[{"message":{"role":"assistant","reasoning_content":"REASONING_SECRET","content":"ANSWER_SECRET"},
			"finish_reason":"stop"}],
			"error":{"type":"provider_error","message":"ERROR_BODY_SECRET"}
		}`),
		nil, nil, 400,
	)
	encoded, err := json.Marshal(analysis)
	if err != nil {
		t.Fatal(err)
	}
	serialized := string(encoded)
	for _, forbidden := range []string{
		"TOOL_ARGUMENT_SECRET", "TOOL_RESULT_SECRET", "REASONING_SECRET",
		"ANSWER_SECRET", "ERROR_BODY_SECRET",
	} {
		if strings.Contains(serialized, forbidden) {
			t.Fatalf("analysis retained content %q: %s", forbidden, serialized)
		}
	}
	clone := analysis.Clone()
	clone.Blocks[0].Direction = "changed"
	if analysis.Blocks[0].Direction == "changed" {
		t.Fatal("Clone shares block storage")
	}
}

func TestSingleDirectionAndExchangeHelpers(t *testing.T) {
	response := AnalyzeResponse(
		[]byte(`{"responseId":"g-json","candidates":[{"content":{"role":"model","parts":[{"text":"ok"}]},"finishReason":"STOP"}]}`),
		"application/json", 200,
	)
	if response.API != APIGeminiGenerate || response.ResponseID != "g-json" ||
		response.StopReason != "stop" || response.ToolCallCount != 0 {
		t.Fatalf("AnalyzeResponse=%#v", response)
	}
	errorResponse := AnalyzeResponse([]byte(`{"error":{"message":"private"}}`), "application/json", 429)
	if errorResponse.API != APIUnknown || errorResponse.Error == nil ||
		errorResponse.Error.Status != 429 || errorResponse.Error.MessageLength != len("private") {
		t.Fatalf("error AnalyzeResponse=%#v", errorResponse)
	}
	request := []byte(`{"model":"gpt","messages":[{"role":"user","content":"hello"}]}`)
	reply := []byte(`{"id":"chat","choices":[{"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}`)
	exchange := AnalyzeExchange(request, reply, nil, nil, 200)
	direct := Analyze(request, reply, nil, nil, 200)
	exchangeJSON, _ := json.Marshal(exchange)
	directJSON, _ := json.Marshal(direct)
	if string(exchangeJSON) != string(directJSON) {
		t.Fatalf("AnalyzeExchange differs from Analyze: %s / %s", exchangeJSON, directJSON)
	}
}

func FuzzAnalyzeNeverPanicsOrEscapesBounds(f *testing.F) {
	f.Add(
		[]byte(`{"model":"gpt","messages":[{"role":"user","content":"hello"}]}`),
		[]byte("data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\n"),
	)
	f.Add(
		[]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{}}}`),
		[]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`),
	)
	f.Fuzz(func(t *testing.T, requestBody, responseBody []byte) {
		analysis := Analyze(
			requestBody, responseBody,
			map[string][]string{"Content-Type": {"text/event-stream"}},
			nil, 200,
		)
		if len(analysis.Blocks) > maxBlocks || len(analysis.Tools) > maxTools ||
			len(analysis.Evidence) > maxEvidence {
			t.Fatalf("analysis bounds escaped: blocks=%d tools=%d evidence=%d",
				len(analysis.Blocks), len(analysis.Tools), len(analysis.Evidence))
		}
		if _, err := json.Marshal(analysis); err != nil {
			t.Fatalf("analysis is not serializable: %v", err)
		}
	})
}

func assertBlock(t *testing.T, analysis Analysis, direction string, kind BlockKind, name string) {
	t.Helper()
	for _, block := range analysis.Blocks {
		if block.Direction == direction && block.Kind == kind &&
			(name == "" || block.Name == name) {
			return
		}
	}
	t.Fatalf("missing block direction=%s kind=%s name=%s in %#v", direction, kind, name, analysis.Blocks)
}

func hasFeature(analysis Analysis, feature string) bool {
	for _, candidate := range analysis.Features {
		if candidate == feature {
			return true
		}
	}
	return false
}
