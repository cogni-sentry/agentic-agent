package streamparse

import (
	"compress/flate"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"agentic-agent/internal/sessionproto"
)

func TestAnalyzePreservesCompleteLongMessagePair(t *testing.T) {
	userText := strings.Repeat("用户上下文", 6000) + "USER_TAIL"
	assistantText := strings.Repeat("模型回复", 6000) + "ASSISTANT_TAIL"
	body, err := json.Marshal(map[string]any{"messages": []map[string]string{
		{"role": "user", "content": userText},
		{"role": "assistant", "content": assistantText},
	}})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(body, nil, nil, nil, http.StatusOK)
	if len(result.Messages) != 2 ||
		result.Messages[0].Text != userText ||
		result.Messages[1].Text != assistantText ||
		!strings.HasSuffix(result.Messages[0].Text, "USER_TAIL") ||
		!strings.HasSuffix(result.Messages[1].Text, "ASSISTANT_TAIL") {
		t.Fatalf("complete long message pair was truncated: runes=%d/%d", len([]rune(result.Messages[0].Text)), len([]rune(result.Messages[1].Text)))
	}
}

func TestAnalyzeOpenAIRequestPairsToolCallAndToolResult(t *testing.T) {
	body := []byte(`{
		"messages":[
			{"role":"assistant","content":null,"tool_calls":[{"id":"call-1","type":"function","function":{"name":"exec_command","arguments":"{\"cmd\":\"pwd\"}"}}]},
			{"role":"tool","tool_call_id":"call-1","content":"/workspace"}
		]
	}`)
	result := Analyze(body, nil, nil, nil, http.StatusOK)
	if len(result.Messages) != 2 {
		t.Fatalf("messages = %#v", result.Messages)
	}
	call, output := result.Messages[0], result.Messages[1]
	if call.Event != "tool_use" || call.ToolUseID != "call-1" ||
		call.ToolName != "exec_command" {
		t.Fatalf("tool call = %#v", call)
	}
	if output.Event != "tool_result" || output.ToolUseID != "call-1" ||
		output.Text != "/workspace" {
		t.Fatalf("tool result = %#v", output)
	}
}

func TestAnalyzeOpenAIMessageOrdersAssistantTextBeforeToolCalls(t *testing.T) {
	body := []byte(`{
		"id":"resp-1","object":"chat.completion","model":"deepseek-chat",
		"choices":[{"index":0,"finish_reason":"tool_calls","message":{
			"role":"assistant","content":"我将执行只读检查。",
			"tool_calls":[
				{"id":"call-a","type":"function","function":{"name":"exec_command","arguments":"{\"cmd\":\"pwd\"}"}},
				{"id":"call-b","type":"function","function":{"name":"exec_command","arguments":"{\"cmd\":\"ls -la\"}"}}
			]
		}}]
	}`)
	result := Analyze(nil, body, nil,
		map[string][]string{"Content-Type": {"application/json"}}, http.StatusOK)
	if len(result.Messages) != 3 ||
		result.Messages[0].Role != "assistant" ||
		result.Messages[0].Event != "message" ||
		result.Messages[0].Text != "我将执行只读检查。" ||
		result.Messages[1].Event != "tool_use" ||
		result.Messages[1].ToolUseID != "call-a" ||
		result.Messages[2].ToolUseID != "call-b" {
		t.Fatalf("assistant text/tool-call order = %#v", result.Messages)
	}
}

func TestAnalyzeSSE(t *testing.T) {
	requestBody := []byte(`{"messages":[{"role":"user","content":[{"type":"text","text":"你好，你是谁"}]}]}`)
	responseBody := []byte("event: message_start\ndata: {\"type\":\"message_start\"}\n\n" +
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"我是豆包\"}}\n\n" +
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
	result := Analyze(
		requestBody,
		responseBody,
		map[string][]string{"Content-Type": {"application/json"}},
		map[string][]string{"Content-Type": {"text/event-stream"}},
		http.StatusOK,
	)
	if result.StreamType != "SSE" || result.Prompt != "你好，你是谁" || result.Response != "我是豆包" {
		t.Fatalf("result = %#v", result)
	}
	if len(result.Messages) != 2 ||
		result.Messages[0].Role != "user" ||
		result.Messages[1].Role != "assistant" ||
		result.Messages[1].Event != "content_block_delta" {
		t.Fatalf("messages = %#v", result.Messages)
	}
}

func TestAnalyzeOpenAISSEDoesNotTurnDoneSentinelIntoAssistantText(t *testing.T) {
	responseBody := []byte(
		"data: {\"model\":\"gpt-test\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"answer\"}}]}\n\n" +
			"data: [DONE]\n\n",
	)
	result := Analyze(
		[]byte(`{"model":"gpt-test","messages":[{"role":"user","content":"question"}]}`),
		responseBody,
		nil,
		map[string][]string{"Content-Type": {"text/event-stream"}},
		http.StatusOK,
	)
	if result.Response != "answer" || !result.Complete ||
		result.CompletionEvent != "[DONE]" {
		t.Fatalf("OpenAI SSE result = %#v", result)
	}
	for _, message := range result.Messages {
		if message.Direction == "response" &&
			strings.Contains(message.Text, "[DONE]") {
			t.Fatalf("completion sentinel became a message: %#v", result.Messages)
		}
	}
}

func TestAnalyzeExtractsBusinessModelUsage(t *testing.T) {
	requestBody := []byte(`{"model":"gpt-4.1-mini","messages":[{"role":"user","content":"hello"}]}`)
	responseBody := []byte(`{
		"model":"gpt-4.1-mini-2026-01-01",
		"choices":[{"message":{"role":"assistant","content":"hi"}}],
		"usage":{"prompt_tokens":12,"completion_tokens":7,"total_tokens":19,"prompt_tokens_details":{"cached_tokens":4},"completion_tokens_details":{"reasoning_tokens":2}}
	}`)
	result := Analyze(requestBody, responseBody, nil, map[string][]string{"Content-Type": {"application/json"}}, http.StatusOK)
	if !result.Usage.Reported || result.Usage.Model != "gpt-4.1-mini-2026-01-01" ||
		result.Usage.PromptTokens != 12 || result.Usage.CompletionTokens != 7 ||
		result.Usage.CachedTokens != 4 || result.Usage.ReasoningTokens != 2 ||
		result.Usage.TotalTokens != 19 {
		t.Fatalf("openai usage = %#v", result.Usage)
	}

	anthropic := Analyze(
		[]byte(`{"model":"claude-sonnet","messages":[{"role":"user","content":"hello"}]}`),
		[]byte(`{"model":"claude-sonnet-4","usage":{"input_tokens":20,"output_tokens":8,"cache_read_input_tokens":6}}`),
		nil,
		map[string][]string{"Content-Type": {"application/json"}},
		http.StatusOK,
	)
	if !anthropic.Usage.Reported || anthropic.Usage.PromptTokens != 20 ||
		anthropic.Usage.CompletionTokens != 8 || anthropic.Usage.CachedTokens != 6 ||
		anthropic.Usage.TotalTokens != 28 {
		t.Fatalf("anthropic usage = %#v", anthropic.Usage)
	}

	sse := Analyze(
		[]byte(`{"model":"gpt-test"}`),
		[]byte("data: {\"type\":\"response.completed\",\"response\":{\"model\":\"gpt-test\",\"usage\":{\"input_tokens\":9,\"output_tokens\":3,\"total_tokens\":12}}}\n\n"),
		nil,
		map[string][]string{"Content-Type": {"text/event-stream"}},
		http.StatusOK,
	)
	if !sse.Usage.Reported || sse.Usage.TotalTokens != 12 || sse.Usage.Model != "gpt-test" {
		t.Fatalf("sse usage = %#v", sse.Usage)
	}
}

func TestAnalyzeExtractsEstimatedBusinessModelUsage(t *testing.T) {
	requestBody := []byte(`{"model":"deepseek-test","messages":[{"role":"user","content":"hello"}]}`)
	responseBody := []byte(`{
		"model":"deepseek-test",
		"choices":[{"message":{"role":"assistant","content":""}}],
		"usage":{"prompt_tokens":42,"completion_tokens":0,"total_tokens":42,"estimated":true}
	}`)
	result := Analyze(requestBody, responseBody, nil, map[string][]string{"Content-Type": {"application/json"}}, http.StatusOK)
	if !result.Usage.Reported || !result.Usage.Estimated ||
		result.Usage.PromptTokens != 42 || result.Usage.TotalTokens != 42 {
		t.Fatalf("estimated usage = %#v", result.Usage)
	}
}

func TestAnalyzeEstimatesMissingResponseUsage(t *testing.T) {
	requestBody := []byte(`{"model":"deepseek-test","messages":[{"role":"user","content":"Explain the deployment status in detail."}]}`)
	responseBody := []byte(`{
		"model":"deepseek-test",
		"choices":[{"message":{"role":"assistant","content":"Deployment is healthy and all checks passed."}}]
	}`)
	result := Analyze(requestBody, responseBody, nil,
		map[string][]string{"Content-Type": {"application/json"}}, http.StatusOK)
	if !result.Usage.Reported || !result.Usage.Estimated ||
		result.Usage.PromptTokens <= 0 || result.Usage.CompletionTokens <= 0 ||
		result.Usage.TotalTokens != result.Usage.PromptTokens+result.Usage.CompletionTokens {
		t.Fatalf("estimated missing usage = %#v", result.Usage)
	}
}

func TestAnalyzeDoesNotEstimateReportedUsage(t *testing.T) {
	requestBody := []byte(`{"model":"deepseek-test","messages":[{"role":"user","content":"hello"}]}`)
	responseBody := []byte(`{
		"model":"deepseek-test",
		"choices":[{"message":{"role":"assistant","content":"world"}}],
		"usage":{"prompt_tokens":11,"completion_tokens":7,"total_tokens":18}
	}`)
	result := Analyze(requestBody, responseBody, nil,
		map[string][]string{"Content-Type": {"application/json"}}, http.StatusOK)
	if !result.Usage.Reported || result.Usage.Estimated ||
		result.Usage.PromptTokens != 11 || result.Usage.CompletionTokens != 7 ||
		result.Usage.TotalTokens != 18 {
		t.Fatalf("reported usage was overridden = %#v", result.Usage)
	}
}

func TestAnalyzeCodexResponsesSSE(t *testing.T) {
	requestBody := []byte(`{
		"input":[
			{"role":"user","content":[{"type":"input_text","text":"Reply with exactly: OK"}]},
			{"type":"reasoning","summary":[{"type":"summary_text","text":"need to call a tool"}],"content":[]},
			{"type":"function_call","name":"node_repl","call_id":"call-1","arguments":"{\"javascript\":\"1+1\"}"},
			{"type":"function_call_output","call_id":"call-1","output":"2"}
		],
		"tools":[{
			"type":"function",
			"name":"node_repl",
			"description":"node_repl JavaScript execution",
			"parameters":{"properties":{
				"prompt":{"type":"string","description":"internal JavaScript prompt"},
				"query":{"type":"string","description":"internal JavaScript query"},
				"messages":{"type":"array","items":{"description":"internal tool schema messages"}}
			}}
		}]
	}`)
	responseBody := []byte(
		"event: response.output_text.delta\n" +
			"data: {\"type\":\"response.output_text.delta\",\"delta\":\"O\"}\n\n" +
			"event: response.output_text.delta\n" +
			"data: {\"type\":\"response.output_text.delta\",\"delta\":\"K\"}\n\n" +
			"event: response.completed\n" +
			"data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp-test\"}}\n\n",
	)
	result := Analyze(
		requestBody,
		responseBody,
		map[string][]string{"Content-Type": {"application/json"}},
		map[string][]string{"Content-Type": {"text/event-stream"}},
		http.StatusOK,
	)
	if result.StreamType != "SSE" || result.Prompt != "Reply with exactly: OK" ||
		result.Response != "OK" {
		t.Fatalf("result = %#v", result)
	}
	for _, message := range result.Messages {
		if strings.Contains(message.Text, "internal JavaScript") ||
			strings.Contains(message.Text, "internal tool schema") {
			t.Fatalf("tool schema leaked into conversation: %#v", message)
		}
	}
	if len(result.Messages) < 3 ||
		result.Messages[1].Event != "reasoning" ||
		result.Messages[2].ToolName != "node_repl" ||
		result.Messages[2].Event != "tool_use" ||
		result.Messages[3].Event != "tool_result" {
		t.Fatalf("actual tool conversation was lost: %#v", result.Messages)
	}
}

func TestAnalyzeResponsesSSEPreservesResponseFunctionCalls(t *testing.T) {
	requestBody := []byte(`{"input":[{"role":"user","content":[{"type":"input_text","text":"检查服务状态"}]}]}`)
	responseBody := []byte(
		"event: response.output_item.added\n" +
			"data: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"id\":\"rs-1\",\"type\":\"reasoning\"}}\n\n" +
			"event: response.reasoning_text.delta\n" +
			"data: {\"type\":\"response.reasoning_text.delta\",\"delta\":\"需要检查服务\"}\n\n" +
			"event: response.output_item.added\n" +
			"data: {\"type\":\"response.output_item.added\",\"output_index\":1,\"item\":{\"id\":\"fc-1\",\"type\":\"function_call\",\"name\":\"exec_command\",\"call_id\":\"call-1\",\"arguments\":\"\"}}\n\n" +
			"event: response.function_call_arguments.delta\n" +
			"data: {\"type\":\"response.function_call_arguments.delta\",\"output_index\":1,\"item_id\":\"fc-1\",\"delta\":\"{\\\"cmd\\\":\\\"\"}\n\n" +
			"event: response.function_call_arguments.delta\n" +
			"data: {\"type\":\"response.function_call_arguments.delta\",\"output_index\":1,\"item_id\":\"fc-1\",\"delta\":\"pwd\\\"}\"}\n\n" +
			"event: response.function_call_arguments.done\n" +
			"data: {\"type\":\"response.function_call_arguments.done\",\"output_index\":1,\"item_id\":\"fc-1\",\"arguments\":\"{\\\"cmd\\\":\\\"pwd\\\"}\"}\n\n" +
			"event: response.output_item.done\n" +
			"data: {\"type\":\"response.output_item.done\",\"output_index\":1,\"item\":{\"id\":\"fc-1\",\"type\":\"function_call\",\"name\":\"exec_command\",\"call_id\":\"call-1\",\"arguments\":\"{\\\"cmd\\\":\\\"pwd\\\"}\"}}\n\n" +
			"event: response.completed\n" +
			"data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp-1\"}}\n\n",
	)
	result := Analyze(
		requestBody,
		responseBody,
		map[string][]string{"Content-Type": {"application/json"}},
		map[string][]string{"Content-Type": {"text/event-stream"}},
		http.StatusOK,
	)
	var call *Message
	for index := range result.Messages {
		message := &result.Messages[index]
		if message.Direction == "response" && message.Event == "tool_use" {
			call = message
		}
	}
	if call == nil || call.ToolName != "exec_command" || call.ToolUseID != "call-1" {
		t.Fatalf("response function call was not preserved: %#v", result.Messages)
	}
	if !strings.Contains(call.Text, `"cmd": "pwd"`) {
		t.Fatalf("response function arguments = %q", call.Text)
	}
	foundReasoning := false
	for _, message := range result.Messages {
		if message.Role == "assistant" &&
			strings.Contains(strings.ToLower(message.Event), "reasoning") &&
			message.Text == "需要检查服务" {
			foundReasoning = true
			break
		}
	}
	if !foundReasoning || strings.Contains(result.Response, "需要检查服务") {
		t.Fatalf("reasoning was not kept separate: response=%q messages=%#v",
			result.Response, result.Messages)
	}
}

func TestAnalyzeQwenDashScopeNativeToolCall(t *testing.T) {
	requestBody := []byte(`{
		"input":{"messages":[{"role":"user","content":"查询天气"}]},
		"parameters":{"tools":[{"type":"function","function":{"name":"weather"}}]}
	}`)
	responseBody := []byte(`{
		"output":{"choices":[{"message":{
			"role":"assistant",
			"content":"",
			"tool_calls":[{"id":"call-qwen-1","type":"function",
				"function":{"name":"weather","arguments":"{\"city\":\"上海\"}"}}]
		}}]},
		"usage":{"total_tokens":20}
	}`)
	result := Analyze(
		requestBody,
		responseBody,
		map[string][]string{"Content-Type": {"application/json"}},
		map[string][]string{"Content-Type": {"application/json"}},
		http.StatusOK,
	)
	if result.Prompt != "查询天气" {
		t.Fatalf("prompt = %q", result.Prompt)
	}
	found := false
	for _, message := range result.Messages {
		if message.Event == "tool_use" && message.ToolName == "weather" &&
			message.ToolUseID == "call-qwen-1" {
			found = true
		}
	}
	if !found {
		t.Fatalf("Qwen tool call was not parsed: %#v", result.Messages)
	}
}

func TestPrettyToolInputUnwrapsDoubleEncodedJSON(t *testing.T) {
	encoded, err := json.Marshal(`{"cmd":"pwd","workdir":"/tmp"}`)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{
		"input":[
			{"type":"function_call","name":"shell","call_id":"call-1","arguments":` + string(encoded) + `}
		]
	}`)
	result := Analyze(body, nil, map[string][]string{"Content-Type": {"application/json"}}, nil, http.StatusOK)
	if len(result.Messages) != 1 || result.Messages[0].Event != "tool_use" {
		t.Fatalf("messages = %#v", result.Messages)
	}
	text := result.Messages[0].Text
	if !strings.Contains(text, `"cmd": "pwd"`) || strings.Contains(text, `\"cmd\"`) {
		t.Fatalf("tool arguments were not unwrapped: %q", text)
	}
}

func TestAnalyzeQwenCompatibleStreamingToolCall(t *testing.T) {
	requestBody := []byte(`{"messages":[{"role":"user","content":"查询天气"}]}`)
	responseBody := []byte(
		"data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"需要调用工具\"}}]}\n\n" +
			"data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call-qwen-2\",\"function\":{\"name\":\"weather\",\"arguments\":\"{\\\"city\\\":\"}}]}}]}\n\n" +
			"data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"\\\"杭州\\\"}\"}}]}}]}\n\n",
	)
	result := Analyze(
		requestBody,
		responseBody,
		map[string][]string{"Content-Type": {"application/json"}},
		map[string][]string{"Content-Type": {"text/event-stream"}},
		http.StatusOK,
	)
	if result.Prompt != "查询天气" {
		t.Fatalf("prompt = %q", result.Prompt)
	}
	var tool *Message
	for index := range result.Messages {
		if result.Messages[index].Event == "tool_use" {
			tool = &result.Messages[index]
			break
		}
	}
	if tool == nil || tool.ToolName != "weather" || tool.ToolUseID != "call-qwen-2" ||
		!strings.Contains(tool.Text, "杭州") {
		t.Fatalf("streamed Qwen tool call = %#v, messages = %#v", tool, result.Messages)
	}
}

func TestAnalyzeDeepSeekWebSSE(t *testing.T) {
	requestBody := []byte(`{"chat_session_id":"6b8b8fdd-b9ce-42c8-bac9-5dde2d080352","prompt":"你是xxx，你可以调用工具吗"}`)
	responseBody := []byte(
		"event: ready\n" +
			"data: {\"request_message_id\":1,\"response_message_id\":2,\"model_type\":\"default\"}\n\n" +
			"data: {\"v\":{\"response\":{\"role\":\"ASSISTANT\",\"fragments\":[{\"type\":\"RESPONSE\",\"content\":\"你好\"}]}}}\n\n" +
			"data: {\"p\":\"response/fragments/-1/content\",\"o\":\"APPEND\",\"v\":\"！\"}\n\n" +
			"data: {\"v\":\"我是\"}\n\n" +
			"data: {\"v\":\" DeepSeek\"}\n\n" +
			"data: {\"p\":\"response\",\"o\":\"BATCH\",\"v\":[{\"p\":\"accumulated_token_usage\",\"v\":2}]}\n\n" +
			"data: {\"p\":\"response/status\",\"o\":\"SET\",\"v\":\"FINISHED\"}\n\n" +
			"event: title\n" +
			"data: {\"content\":\"工具调用能力介绍\"}\n\n",
	)
	result := Analyze(
		requestBody,
		responseBody,
		map[string][]string{"Content-Type": {"application/json"}},
		map[string][]string{"Content-Type": {"text/event-stream"}},
		http.StatusOK,
	)
	if result.StreamType != "SSE" ||
		result.Prompt != "你是xxx，你可以调用工具吗" ||
		result.Response != "你好！我是 DeepSeek" {
		t.Fatalf("result = %#v", result)
	}
	if len(result.Messages) != 5 {
		t.Fatalf("messages = %#v", result.Messages)
	}
	for _, message := range result.Messages[1:] {
		if message.Role != "assistant" || message.Direction != "response" {
			t.Fatalf("assistant message = %#v", message)
		}
	}
}

func TestAnalyzeQianwenCumulativeSSE(t *testing.T) {
	requestBody := []byte(`{
		"req_id":"5fee51aca1b24b74ba71ead3c6464115",
		"parent_req_id":"18d7a6d5d6224d94ae47dbb42a4c2c7b",
		"messages":[{
			"mime_type":"text/plain",
			"content":"请只回复：千问解析测试",
			"meta_data":{"ori_query":"请只回复：千问解析测试"},
			"status":"complete"
		}],
		"scene":"chat",
		"session_id":"bdc237cf43dc41b1943a6640e9e624d0",
		"biz_id":"ai_qwen",
		"model":"Qwen",
		"protocol_version":"v2"
	}`)
	responseBody := []byte(
		"data:{\"error_msg\":\"\",\"data\":{\"messages\":[{\"mime_type\":\"signal/post\",\"content\":\"\",\"status\":\"complete\"}]},\"error_code\":0}\n\n" +
			"data:{\"error_msg\":\"\",\"data\":{\"messages\":[{\"mime_type\":\"multi_load/iframe\",\"content\":\"千\",\"status\":\"processing\"}]},\"error_code\":0}\n\n" +
			"data:{\"error_msg\":\"\",\"data\":{\"messages\":[{\"mime_type\":\"multi_load/iframe\",\"content\":\"千问解析测试\",\"status\":\"complete\"}]},\"error_code\":0}\n\n" +
			"event:complete\n" +
			"data:{\"error_msg\":\"\",\"data\":{\"messages\":[{\"mime_type\":\"survey/card\",\"content\":\"\",\"status\":\"complete\"}]},\"error_code\":0}\n\n",
	)
	result := Analyze(
		requestBody,
		responseBody,
		map[string][]string{"Content-Type": {"application/json"}},
		map[string][]string{"Content-Type": {"text/event-stream"}},
		http.StatusOK,
	)
	if result.StreamType != "SSE" ||
		result.Prompt != "请只回复：千问解析测试" ||
		result.Response != "千问解析测试" ||
		!result.Complete {
		t.Fatalf("result = %#v", result)
	}
	if len(result.Messages) != 2 ||
		result.Messages[0].Role != "user" ||
		result.Messages[1].Role != "assistant" ||
		result.Messages[1].Text != "千问解析测试" {
		t.Fatalf("messages = %#v", result.Messages)
	}
}

func TestAnalyzeAnthropicToolCallAndResult(t *testing.T) {
	requestBody := []byte(`{
		"messages":[
			{"role":"assistant","content":[
				{"type":"tool_use","id":"call_previous","name":"bash","input":{"command":"uname -a"}}
			]},
			{"role":"user","content":[
				{"type":"tool_result","tool_use_id":"call_previous","is_error":false,"content":[
					{"type":"text","text":"Darwin arm64"}
				]}
			]}
		]
	}`)
	responseBody := []byte(
		"event: content_block_start\n" +
			"data: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"call_current\",\"name\":\"read\",\"input\":{}}}\n\n" +
			"event: content_block_delta\n" +
			"data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"path\\\"\"}}\n\n" +
			"event: content_block_delta\n" +
			"data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\": \\\"/tmp/a b\\\"}\"}}\n\n" +
			"event: content_block_stop\n" +
			"data: {\"type\":\"content_block_stop\",\"index\":1}\n\n" +
			"event: message_stop\n" +
			"data: {\"type\":\"message_stop\"}\n\n",
	)
	result := Analyze(
		requestBody,
		responseBody,
		map[string][]string{"Content-Type": {"application/json"}},
		map[string][]string{"Content-Type": {"text/event-stream"}},
		http.StatusOK,
	)
	if len(result.Messages) != 3 {
		t.Fatalf("messages = %#v", result.Messages)
	}
	previous := result.Messages[0]
	if previous.Role != "tool" || previous.Event != "tool_use" ||
		previous.ToolName != "bash" || previous.ToolUseID != "call_previous" ||
		!strings.Contains(previous.Text, `"command": "uname -a"`) {
		t.Fatalf("previous tool call = %#v", previous)
	}
	toolResult := result.Messages[1]
	if toolResult.Role != "tool" || toolResult.Event != "tool_result" ||
		toolResult.ToolUseID != "call_previous" || toolResult.Text != "Darwin arm64" {
		t.Fatalf("tool result = %#v", toolResult)
	}
	current := result.Messages[2]
	if current.Role != "tool" || current.Event != "tool_use" ||
		current.ToolName != "read" || current.ToolUseID != "call_current" ||
		!strings.Contains(current.Text, `"path": "/tmp/a b"`) {
		t.Fatalf("current tool call = %#v", current)
	}
	if !strings.Contains(result.Response, `"path": "/tmp/a b"`) {
		t.Fatalf("response = %q", result.Response)
	}
}

func TestAnalyzeDoubaoSSE(t *testing.T) {
	requestBody := []byte(`{"client_meta":{"conversation_id":"38449934504210178"},"messages":[{"content_block":[{"block_type":10000,"content":{"text_block":{"text":"你好，你是谁"}}}]}]}`)
	responseBody := []byte("id: 1\nevent: FULL_MSG_NOTIFY\ndata: {\"message\":{\"content\":\"你好，你是谁\"}}\n\n" +
		"id: 4\nevent: STREAM_MSG_NOTIFY\ndata: {\"content\":{\"content_block\":[{\"content\":{\"text_block\":{\"text\":\"我是\"}}}]}}\n\n" +
		"id: 6\nevent: STREAM_CHUNK\ndata: {\"patch_op\":[{\"patch_value\":{\"content_block\":[{\"content\":{\"text_block\":{\"text\":\"豆包\"}}}]}}]}\n\n" +
		"id: 7\nevent: CHUNK_DELTA\ndata: {\"text\":\"。\"}\n\n" +
		"id: 8\nevent: SSE_REPLY_END\ndata: {}\n\n")
	result := Analyze(
		requestBody,
		responseBody,
		map[string][]string{"Content-Type": {"application/json"}},
		map[string][]string{"Content-Type": {"text/event-stream"}},
		http.StatusOK,
	)
	if result.StreamType != "SSE" || result.Prompt != "你好，你是谁" ||
		result.Response != "我是豆包。" || !result.Complete ||
		result.CompletionEvent != "sse_reply_end" {
		t.Fatalf("result = %#v", result)
	}
	if len(result.Messages) != 4 {
		t.Fatalf("messages = %#v", result.Messages)
	}
}

func TestAnalyzeDoubaoSSEPrefersCompleteFullMessageSnapshot(t *testing.T) {
	requestBody := []byte(`{"messages":[{"role":"user","content":"只输出验收标记"}]}`)
	responseBody := []byte(
		"event: STREAM_MSG_NOTIFY\ndata: {\"text\":\"VERIFY-DOUBAO-20261123-1555\"}\n\n" +
			"event: STREAM_MSG_NOTIFY\ndata: {\"text\":\"VERIFY-DOUBAO-20261123-1555\"}\n\n" +
			"event: FULL_MSG_NOTIFY\ndata: {\"message\":{\"content\":\"AG-VERIFY-DOUBAO-20261123-1555\"}}\n\n" +
			"event: SSE_REPLY_END\ndata: {}\n\n",
	)
	result := Analyze(
		requestBody,
		responseBody,
		map[string][]string{"Content-Type": {"application/json"}},
		map[string][]string{"Content-Type": {"text/event-stream"}},
		http.StatusOK,
	)
	if result.Response != "AG-VERIFY-DOUBAO-20261123-1555" {
		t.Fatalf("response = %q", result.Response)
	}
}

func TestAnalyzeResponsesSSECompletedSnapshot(t *testing.T) {
	responseBody := []byte(
		`data: {"type":"response.completed","response":{"id":"resp-final",` +
			`"output":[{"type":"message","content":[{"type":"output_text",` +
			`"text":"complete response from the final snapshot"}]}]}}` + "\n\n",
	)
	result := Analyze(
		nil,
		responseBody,
		nil,
		map[string][]string{"Content-Type": {"text/event-stream"}},
		http.StatusOK,
	)
	if !result.Complete || result.CompletionEvent != "response.completed" ||
		result.Response != "complete response from the final snapshot" {
		t.Fatalf("result=%#v", result)
	}
	if len(result.Messages) != 1 ||
		result.Messages[0].Text != "complete response from the final snapshot" {
		t.Fatalf("messages=%#v", result.Messages)
	}
}

func TestMergeAssistantStreamTextHandlesSplitPrefixesAndDuplicates(t *testing.T) {
	current := ""
	for _, fragment := range []string{"A", "G", "AG", "-VERIFY", "-VERIFY"} {
		current = mergeAssistantStreamText(current, fragment, false)
	}
	if current != "AG-VERIFY" {
		t.Fatalf("merged split stream = %q", current)
	}
	if got := mergeAssistantStreamText(current, "AG-VERIFY-DOUBAO-20261123", true); got != "AG-VERIFY-DOUBAO-20261123" {
		t.Fatalf("full snapshot = %q", got)
	}
}

func TestAnalyzeWebSocketPBBP2(t *testing.T) {
	requestFrame := webSocketBinaryFrame(protobufString(1, "你好，你是谁"))
	responseFrame := webSocketBinaryFrame(protobufString(1, "我是豆包"))
	result := Analyze(
		requestFrame,
		responseFrame,
		map[string][]string{"Sec-WebSocket-Protocol": {"pbbp2"}},
		map[string][]string{"Upgrade": {"websocket"}},
		http.StatusSwitchingProtocols,
	)
	if result.StreamType != "WebSocket" || result.Prompt != "你好，你是谁" || result.Response != "我是豆包" {
		t.Fatalf("result = %#v", result)
	}
	if len(result.Messages) != 2 ||
		result.Messages[0].Direction != "request" ||
		result.Messages[1].Direction != "response" {
		t.Fatalf("messages = %#v", result.Messages)
	}
}

func TestParseWebSocketPayloadDecodesReconstructedPBBP2Message(t *testing.T) {
	payload := protobufString(1, "重组后的二进制消息")
	messages := ParseWebSocketPayload(payload, 0x2, "response")
	if len(messages) != 1 ||
		messages[0].Direction != "response" ||
		!strings.Contains(messages[0].Text, "重组后的二进制消息") {
		t.Fatalf("reconstructed payload messages = %#v", messages)
	}
}

func TestParseMaskedCompressedWebSocketFrame(t *testing.T) {
	payload := protobufString(1, "压缩的中文消息内容")
	compressed := deflatePayload(t, payload)
	frame := webSocketBinaryFrame(compressed)
	frame[1] |= 0x80
	frame[1] &^= 0x7f
	frame[1] |= byte(len(compressed))
	frame[0] |= 0x40
	mask := []byte{0x11, 0x22, 0x33, 0x44}
	frame = append(frame[:2], append(mask, frame[2:]...)...)
	for index := 2 + 4; index < len(frame); index++ {
		frame[index] ^= mask[(index-6)%4]
	}
	messages := ParseWebSocketFrames(frame, "request")
	if len(messages) != 1 || !strings.Contains(messages[0].Text, "压缩的中文消息内容") {
		t.Fatalf("messages = %#v", messages)
	}
}

func TestWebSocketSessionSummaryIgnoresNotificationMetadata(t *testing.T) {
	notification := protobufString(
		1,
		`{"cmd":50030,"downlink_body":{"mark_read_notify":{"conversation_id":"38449934504210178"}}}`,
	)
	chunk := protobufString(
		1,
		`{"cmd":100012,"content":"流式回复内容"}`,
	)
	result := Analyze(
		nil,
		append(webSocketBinaryFrame(notification), webSocketBinaryFrame(chunk)...),
		nil,
		map[string][]string{"Upgrade": {"websocket"}},
		http.StatusSwitchingProtocols,
	)
	if result.Response != "流式回复内容" {
		t.Fatalf("response = %q, messages = %#v", result.Response, result.Messages)
	}
}

func TestConversationRoleNormalization(t *testing.T) {
	body := []byte(`{
		"system":"system rules",
		"developer":"developer rules",
		"messages":[
			{"role":"user","content":"hello"},
			{"role":"assistant","content":"hi"},
			{"role":"tool","content":"tool result"},
			{"role":"function","content":"legacy result"}
		]
	}`)
	result := Analyze(body, nil, nil, nil, http.StatusOK)
	got := make(map[string]string)
	for _, message := range result.Messages {
		got[message.Role] = message.Text
	}
	for _, role := range []string{"system", "developer", "user", "assistant", "tool", "function"} {
		if got[role] == "" {
			t.Fatalf("missing role %q in %#v", role, result.Messages)
		}
	}
}

func TestAnalyzeAnthropicMessagesJSONAndSSE(t *testing.T) {
	requestBody := []byte(`{
		"system":"follow policy",
		"messages":[{"role":"user","content":[{"type":"text","text":"Anthropic 问题"}]}]
	}`)
	jsonResponse := []byte(`{
		"id":"msg-1",
		"type":"message",
		"role":"assistant",
		"content":[{"type":"text","text":"Anthropic JSON 回复"}]
	}`)
	jsonResult := Analyze(
		requestBody,
		jsonResponse,
		map[string][]string{"Content-Type": {"application/json"}},
		map[string][]string{"Content-Type": {"application/json"}},
		http.StatusOK,
	)
	if jsonResult.Prompt != "Anthropic 问题" || jsonResult.Response != "Anthropic JSON 回复" {
		t.Fatalf("Anthropic JSON result = %#v", jsonResult)
	}

	sseResponse := []byte(
		"event: content_block_delta\n" +
			"data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"Anthropic\"}}\n\n" +
			"event: content_block_delta\n" +
			"data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\" SSE 回复\"}}\n\n" +
			"event: message_stop\n" +
			"data: {\"type\":\"message_stop\"}\n\n",
	)
	sseResult := Analyze(
		requestBody,
		sseResponse,
		map[string][]string{"Content-Type": {"application/json"}},
		map[string][]string{"Content-Type": {"text/event-stream"}},
		http.StatusOK,
	)
	if sseResult.Prompt != "Anthropic 问题" || sseResult.Response != "Anthropic SSE 回复" {
		t.Fatalf("Anthropic SSE result = %#v", sseResult)
	}
}

func TestAnalyzeGeminiGenerateContentJSONAndSSE(t *testing.T) {
	requestBody := []byte(`{
		"systemInstruction":{"parts":[{"text":"follow policy"}]},
		"contents":[{"role":"user","parts":[{"text":"Gemini 问题"}]}]
	}`)
	jsonResponse := []byte(`{
		"candidates":[{
			"content":{"role":"model","parts":[{"text":"Gemini JSON 回复"}]},
			"finishReason":"STOP"
		}]
	}`)
	jsonResult := Analyze(
		requestBody,
		jsonResponse,
		map[string][]string{"Content-Type": {"application/json"}},
		map[string][]string{"Content-Type": {"application/json"}},
		http.StatusOK,
	)
	if jsonResult.Prompt != "Gemini 问题" || jsonResult.Response != "Gemini JSON 回复" {
		t.Fatalf("Gemini JSON result = %#v", jsonResult)
	}

	sseResponse := []byte(
		"data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"Gemini\"}]}}]}\n\n" +
			"data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\" SSE 回复\"}]},\"finishReason\":\"STOP\"}]}\n\n",
	)
	sseResult := Analyze(
		requestBody,
		sseResponse,
		map[string][]string{"Content-Type": {"application/json"}},
		map[string][]string{"Content-Type": {"text/event-stream"}},
		http.StatusOK,
	)
	if sseResult.Prompt != "Gemini 问题" || sseResult.Response != "Gemini SSE 回复" ||
		!sseResult.Complete || sseResult.CompletionEvent != "gemini_finish_reason:stop" {
		t.Fatalf("Gemini SSE result = %#v", sseResult)
	}
}

func TestAnalyzeWebSocketProtocolJSONFrames(t *testing.T) {
	tests := []struct {
		name     string
		request  string
		response string
		prompt   string
		reply    string
		api      sessionproto.API
	}{
		{
			name:     "OpenAI chat",
			request:  `{"messages":[{"role":"user","content":"OpenAI WS"}]}`,
			response: `{"choices":[{"message":{"role":"assistant","content":"OpenAI WS reply"}}]}`,
			prompt:   "OpenAI WS", reply: "OpenAI WS reply", api: sessionproto.APIOpenAIChat,
		},
		{
			name:     "Anthropic messages",
			request:  `{"max_tokens":64,"messages":[{"role":"user","content":[{"type":"text","text":"Anthropic WS"}]}]}`,
			response: `{"role":"assistant","content":[{"type":"text","text":"Anthropic WS reply"}]}`,
			prompt:   "Anthropic WS", reply: "Anthropic WS reply", api: sessionproto.APIAnthropicMessage,
		},
		{
			name:     "Gemini generateContent",
			request:  `{"contents":[{"role":"user","parts":[{"text":"Gemini WS"}]}]}`,
			response: `{"candidates":[{"content":{"role":"model","parts":[{"text":"Gemini WS reply"}]}}]}`,
			prompt:   "Gemini WS", reply: "Gemini WS reply", api: sessionproto.APIGeminiGenerate,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := Analyze(
				webSocketTextFrame([]byte(test.request)),
				webSocketTextFrame([]byte(test.response)),
				nil,
				map[string][]string{"Upgrade": {"websocket"}},
				http.StatusSwitchingProtocols,
			)
			if result.StreamType != "WebSocket" ||
				result.Prompt != test.prompt || result.Response != test.reply {
				t.Fatalf("result = %#v", result)
			}
			if result.ProtocolAnalysis == nil ||
				result.ProtocolAnalysis.API != test.api ||
				result.ProtocolAnalysis.Transport != sessionproto.TransportWebSocket {
				t.Fatalf("protocol analysis = %#v", result.ProtocolAnalysis)
			}
		})
	}
}

func webSocketTextFrame(payload []byte) []byte {
	frame := []byte{0x81}
	switch {
	case len(payload) < 126:
		frame = append(frame, byte(len(payload)))
	case len(payload) <= 0xffff:
		frame = append(frame, 126, byte(len(payload)>>8), byte(len(payload)))
	default:
		frame = append(frame, 127, 0, 0, 0, 0, byte(len(payload)>>24), byte(len(payload)>>16), byte(len(payload)>>8), byte(len(payload)))
	}
	return append(frame, payload...)
}

func webSocketBinaryFrame(payload []byte) []byte {
	frame := []byte{0x82}
	switch {
	case len(payload) < 126:
		frame = append(frame, byte(len(payload)))
	case len(payload) <= 0xffff:
		frame = append(frame, 126, byte(len(payload)>>8), byte(len(payload)))
	default:
		frame = append(frame, 127, 0, 0, 0, 0, byte(len(payload)>>24), byte(len(payload)>>16), byte(len(payload)>>8), byte(len(payload)))
	}
	return append(frame, payload...)
}

func protobufString(field int, value string) []byte {
	data := []byte{byte(field<<3 | 2), byte(len(value))}
	return append(data, value...)
}

func deflatePayload(t *testing.T, payload []byte) []byte {
	t.Helper()
	var output strings.Builder
	writer, err := flate.NewWriter(&stringWriter{builder: &output}, flate.DefaultCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return []byte(output.String())
}

type stringWriter struct {
	builder *strings.Builder
}

func (w *stringWriter) Write(data []byte) (int, error) {
	return w.builder.Write(data)
}
