package telemetry

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestRequestStructureRepairsBoundedPartialResponsesPayload(t *testing.T) {
	body := []byte(
		`{"model":"deepseek-flash","stream":true,"input":[` +
			`{"type":"message","id":"msg-1","role":"developer",` +
			`"content":[{"type":"input_text","text":"You are Codex and the rest is cut` +
			` inside the bounded 32 KiB request sample`,
	)
	model, preview, _ := RequestContentPreview(body)
	if model != "deepseek-flash" || !strings.Contains(preview, "developer: You are Codex") {
		t.Fatalf("model=%q preview=%q", model, preview)
	}
	structure := RequestStructure(body)
	if structure == nil || structure.Format != "responses" || !structure.Stream {
		t.Fatalf("structure = %#v", structure)
	}
	if len(structure.Messages) != 1 ||
		structure.Messages[0].Role != "developer" ||
		!strings.Contains(structure.Messages[0].Content, "You are Codex") {
		t.Fatalf("messages = %#v", structure.Messages)
	}
}

func TestAIUpstreamErrorRecognizesStructuredProviderFailures(t *testing.T) {
	tests := []struct {
		name string
		body string
		want string
	}{
		{
			name: "doubao rate limit in SSE",
			body: "id: 0\nevent: SSE_HEARTBEAT\ndata: {}\n\n" +
				"id: 0\nevent: STREAM_ERROR\ndata: {\"error_code\":710022002,\"error_msg\":\"当前服务访问频繁，请稍后重试\"}\n\n" +
				"id: 1\nevent: SSE_REPLY_END\ndata: {\"end_type\":3}\n\n",
			want: "当前服务访问频繁，请稍后重试 (code 710022002)",
		},
		{
			name: "nested OpenAI error",
			body: `{"error":{"message":"Rate limit exceeded","type":"rate_limit_error","code":429}}`,
			want: "Rate limit exceeded (code 429)",
		},
		{
			name: "Anthropic error event",
			body: "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"Overloaded\"}}\n\n",
			want: "Overloaded",
		},
		{
			name: "successful message mentioning an error",
			body: "event: message\ndata: {\"role\":\"assistant\",\"content\":\"The provider returned STREAM_ERROR\"}\n\n",
			want: "",
		},
		{
			name: "doubao timeout without an accepted conversation",
			body: "event: SSE_HEARTBEAT\ndata: {}\n\n" +
				"event: STREAM_TIMEOUT_CONTROL\ndata: {\"next_chunk_pending\":120000}\n\n",
			want: "timed out before generating a response",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := AIUpstreamError([]byte(test.body))
			if test.want == "" {
				if got != "" {
					t.Fatalf("AIUpstreamError() = %q, want empty", got)
				}
				return
			}
			if !strings.Contains(got, test.want) {
				t.Fatalf("AIUpstreamError() = %q, want it to contain %q", got, test.want)
			}
		})
	}
}

func TestDoubaoResponseStructureExtractsRoleAwareContentBlocks(t *testing.T) {
	body := []byte(
		"id: 0\nevent: SSE_HEARTBEAT\ndata: {}\n\n" +
			"id: 0\nevent: SSE_ACK\ndata: {\"ack_client_meta\":{\"image\":{\"url\":\"https://private.example/avatar\"}}}\n\n" +
			"id: 0\nevent: FULL_MSG_NOTIFY\ndata: {\"message\":{\"message_id\":\"user-1\",\"user_type\":1,\"content_block\":[{\"content\":{\"text_block\":{\"text\":\"人生有多少天？\"}}}]}}\n\n" +
			"id: 1\nevent: STREAM_MSG_CHUNK\ndata: {\"downlinkBody\":{\"message_body\":{\"message_id\":\"assistant-1\",\"sender_id\":\"42\",\"content_block\":[{\"content\":{\"text_block\":{\"text\":\"人生有\"}}}]}}}\n\n" +
			"id: 1\nevent: STREAM_MSG_END\ndata: {\"downlinkBody\":{\"message_body\":{\"message_id\":\"assistant-1\",\"sender_id\":\"42\",\"content_block\":[{\"content\":{\"text_block\":{\"text\":\"人生有不到三万天。\"}}}]}}}\n\n",
	)
	preview, _ := ResponseContentPreview(body)
	if strings.Contains(preview, "private.example") || strings.Contains(preview, "SSE_ACK") {
		t.Fatalf("response preview retained Doubao metadata: %q", preview)
	}
	structure := ResponseStructure(body, preview)
	if structure == nil || structure.Format != "sse" || !structure.Stream {
		t.Fatalf("structure = %#v", structure)
	}
	if len(structure.Messages) != 1 ||
		structure.Messages[0].Role != "assistant" ||
		structure.Messages[0].Content != "人生有不到三万天。" {
		t.Fatalf("messages = %#v", structure.Messages)
	}
}

func TestDoubaoRequestStructureExtractsModelAndUnlabelledUserBlocks(t *testing.T) {
	body := []byte(`{
		"client_meta":{"conversation_id":"38449934504210178"},
		"messages":[{"content_block":[{
			"block_type":10000,
			"content":{"text_block":{"text":"你好，你是谁"}}
		}]}],
		"option":{
			"model_config":{"model_item_key":"doubao-pro-32k"},
			"aggregate_params":{"model_item_key":"doubao-pro-32k"}
		}
	}`)
	analysis := AnalyzeRequestContent(body)
	if analysis.Model != "doubao-pro-32k" ||
		analysis.SessionID != "38449934504210178" {
		t.Fatalf("analysis identity = %#v", analysis)
	}
	if analysis.Structure == nil || len(analysis.Structure.Messages) != 1 ||
		analysis.Structure.Messages[0].Role != "user" ||
		analysis.Structure.Messages[0].Content != "你好，你是谁" ||
		!strings.Contains(analysis.Preview, "你好，你是谁") {
		t.Fatalf("request structure = %#v preview=%q", analysis.Structure, analysis.Preview)
	}
}

func TestDoubaoResponseStructureMergesNotifyAndPatchChunks(t *testing.T) {
	body := []byte(
		"id: 1\nevent: SSE_ACK\ndata: {\"ack_client_meta\":{\"conversation_id\":\"38449934504210178\"}}\n\n" +
			"id: 4\nevent: STREAM_MSG_NOTIFY\ndata: {\"content\":{\"content_block\":[{\"content\":{\"text_block\":{\"text\":\"我是\"}}}]}}\n\n" +
			"id: 6\nevent: STREAM_CHUNK\ndata: {\"patch_op\":[{\"patch_value\":{\"content_block\":[{\"content\":{\"text_block\":{\"text\":\"豆包\"}}}]}}]}\n\n" +
			"id: 7\nevent: CHUNK_DELTA\ndata: {\"text\":\"。\"}\n\n" +
			"id: 8\nevent: SSE_REPLY_END\ndata: {\"model\":\"doubao-pro-32k\"}\n\n",
	)
	preview, _ := ResponseContentPreview(body)
	structure := ResponseStructure(body, preview)
	if structure == nil || len(structure.Messages) != 1 ||
		structure.Messages[0].Role != "assistant" ||
		structure.Messages[0].Content != "我是豆包。" {
		t.Fatalf("structure = %#v preview=%q", structure, preview)
	}
	if got := DoubaoResponseSessionID(body); got != "38449934504210178" {
		t.Fatalf("conversation ID = %q", got)
	}
	if got := ResponseModel(body); got != "doubao-pro-32k" {
		t.Fatalf("response model = %q", got)
	}
}

func TestResponseModelReadsGeminiModelVersionFromSSE(t *testing.T) {
	body := []byte(
		"data: {\"responseId\":\"g-1\",\"modelVersion\":\"gemini-test\"," +
			"\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"answer\"}]}}]}\n\n",
	)
	if got := ResponseModel(body); got != "gemini-test" {
		t.Fatalf("response model = %q", got)
	}
}

func TestResponseStructureMergesStreamingDeltasIntoFinalMessages(t *testing.T) {
	body := []byte(
		"event: response.reasoning_text.delta\n" +
			"data: {\"type\":\"response.reasoning_text.delta\",\"delta\":\"分析\"}\n\n" +
			"event: response.reasoning_text.delta\n" +
			"data: {\"type\":\"response.reasoning_text.delta\",\"delta\":\"问题\"}\n\n" +
			"event: response.output_text.delta\n" +
			"data: {\"type\":\"response.output_text.delta\",\"delta\":\"完整\"}\n\n" +
			"event: response.output_text.delta\n" +
			"data: {\"type\":\"response.output_text.delta\",\"delta\":\"回答\"}\n\n" +
			"event: response.output_text.done\n" +
			"data: {\"type\":\"response.output_text.done\",\"text\":\"完整回答\"}\n\n" +
			"event: response.completed\n" +
			"data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp-1\"}}\n\n",
	)
	structure := ResponseStructure(body, "")
	if structure == nil {
		t.Fatal("response structure is nil")
	}
	if len(structure.Messages) != 2 ||
		structure.Messages[0].Content != "分析问题" ||
		structure.Messages[1].Content != "完整回答" {
		t.Fatalf("streaming messages = %#v", structure.Messages)
	}
}

func TestQianwenPreviewAndStructureIgnoreWorkflowFrames(t *testing.T) {
	body := []byte(
		"data:{\"error_code\":0,\"data\":{\"messages\":[" +
			"{\"mime_type\":\"signal/post\",\"content\":\"signal/post\",\"status\":\"complete\"}," +
			"{\"mime_type\":\"bar/workflowprocessing\",\"content\":\"workflowprocessing\",\"status\":\"processing\"}]}}\n\n" +
			"data:{\"error_code\":0,\"data\":{\"messages\":[{\"mime_type\":\"multi_load/iframe\",\"content\":\"第一段\",\"status\":\"processing\"}]}}\n\n" +
			"data:{\"error_code\":0,\"data\":{\"messages\":[{\"mime_type\":\"multi_load/iframe\",\"content\":\"第一段完整回答\",\"status\":\"complete\"}]}}\n\n" +
			"event:complete\n" +
			"data:{\"error_code\":0,\"data\":{\"messages\":[{\"mime_type\":\"paa/iframe\",\"content\":\"paa/iframe\",\"status\":\"complete\"}]}}\n\n",
	)
	preview, format, stream := decodeResponseContent(body)
	if preview != "第一段完整回答" || format != "sse" || !stream {
		t.Fatalf("preview=%q format=%q stream=%t", preview, format, stream)
	}
	structure := ResponseStructure(body, "")
	if structure == nil || len(structure.Messages) != 1 ||
		structure.Messages[0].Content != preview {
		t.Fatalf("structure=%#v preview=%q", structure, preview)
	}
}

func TestNormalizeLegacyQianwenPreviewUsesCleanResponseStructure(t *testing.T) {
	session := &Session{
		Host: "chat2.qianwen.com",
		Path: "/api/v2/chat",
		AIContent: &AIContent{
			ResponsePreview: "signal/postworkflowprocessing第一段第一段完整回答paa/iframe",
			ResponseStructure: &AIContentStructure{
				Format: "sse",
				Stream: true,
				Messages: []AIMessagePreview{{
					Role: "assistant", Content: "第一段完整回答",
				}},
			},
		},
	}
	normalizeLegacyAIContent(session)
	if session.AIContent.ResponsePreview != "第一段完整回答" {
		t.Fatalf("normalized preview=%q", session.AIContent.ResponsePreview)
	}
}

func TestRequestStructureExtractsNestedQianwenInputMessages(t *testing.T) {
	body := []byte(`{
		"input":{"messages":[{"role":"user","content":"千问问题"}]},
		"model":"Qwen"
	}`)
	structure := RequestStructure(body)
	if structure == nil || len(structure.Messages) != 1 ||
		structure.Messages[0].Role != "user" ||
		structure.Messages[0].Content != "千问问题" {
		t.Fatalf("nested input structure = %#v", structure)
	}
}

func TestStoreRetainsCapturedLongAIMessageWithoutSixteenKiBTruncation(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	store.BeginWithOptions("flow-long-message", BeginOptions{})
	store.SetClassification("flow-long-message", "ai", "confirmed", "Responses schema", nil, "local_ai_gateway")
	content := strings.Repeat("长回答内容", 6000)
	store.SetAIContent("flow-long-message", AIContent{
		ResponseStructure: &AIContentStructure{
			Format: "sse", Stream: true,
			Messages: []AIMessagePreview{{Role: "assistant", Content: content}},
		},
	})
	session := store.QuerySessions(SessionQuery{PageSize: 1}).Items[0]
	message := session.AIContent.ResponseStructure.Messages[0]
	if message.Content != content || message.Truncated {
		t.Fatalf("long captured message was truncated: len=%d truncated=%t", len(message.Content), message.Truncated)
	}
}

func TestRequestStructureExtractsChatRolesToolsAndNoRawJSON(t *testing.T) {
	body := []byte(`{
		"model":"claude-sonnet",
		"stream":false,
		"tools":[{"type":"function","function":{"name":"search_docs"}}],
		"messages":[
			{"role":"system","content":"follow policy"},
			{"role":"user","content":[{"type":"text","text":"find the release notes"}]},
			{"role":"assistant","tool_calls":[{"id":"call-1","type":"function","function":{"name":"search_docs"}}]}
		]
	}`)
	structure := RequestStructure(body)
	if structure == nil || structure.Format != "messages" {
		t.Fatalf("structure = %#v", structure)
	}
	if len(structure.Messages) != 3 ||
		structure.Messages[1].Role != "user" ||
		structure.Messages[1].Content != "find the release notes" ||
		len(structure.Messages[2].ToolCalls) != 1 ||
		structure.Messages[2].ToolCalls[0] != "search_docs" {
		t.Fatalf("messages = %#v", structure.Messages)
	}
	if len(structure.Tools) != 1 || structure.Tools[0] != "search_docs" {
		t.Fatalf("tools = %#v", structure.Tools)
	}
	if strings.HasPrefix(structure.Messages[0].Content, "{") {
		t.Fatal("structured message unexpectedly retained raw JSON")
	}
}

func TestStorePersistsStructuredAIContent(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	store.BeginWithOptions("flow-ai", BeginOptions{})
	store.SetClassification("flow-ai", "ai", "confirmed", "Responses schema", nil, "local_ai_gateway")
	body := []byte(`{"model":"deepseek-flash","stream":true,"input":[{"role":"user","content":[{"type":"input_text","text":"检查网络"}]}]}`)
	model, preview, truncated := RequestContentPreview(body)
	store.SetAIContent("flow-ai", AIContent{
		Model: model, RequestPreview: preview, Truncated: truncated,
		RequestStructure: RequestStructure(body),
	})
	sessions := store.QuerySessions(SessionQuery{PageSize: 10}).Items
	if len(sessions) != 1 || sessions[0].AIContent == nil ||
		sessions[0].AIContent.RequestStructure == nil ||
		len(sessions[0].AIContent.RequestStructure.Messages) != 1 ||
		sessions[0].AIContent.RequestStructure.Messages[0].Content != "检查网络" {
		t.Fatalf("on-demand structured content = %#v", sessions)
	}
	snapshot := store.Snapshot(ResourceSnapshot{}).Sessions
	if len(snapshot) != 1 || snapshot[0].AIContent == nil ||
		snapshot[0].AIContent.RequestPreview == "" ||
		snapshot[0].AIContent.RequestStructure != nil {
		t.Fatalf("snapshot plaintext content = %#v", snapshot)
	}
}

func TestRequestStructureKeepsNewestUserTurnAfterLargeContext(t *testing.T) {
	body := []byte(`{"model":"deepseek-flash","messages":[` +
		`{"role":"developer","content":"context 1"},` +
		`{"role":"developer","content":"context 2"},` +
		`{"role":"developer","content":"context 3"},` +
		`{"role":"developer","content":"context 4"},` +
		`{"role":"developer","content":"context 5"},` +
		`{"role":"developer","content":"context 6"},` +
		`{"role":"assistant","content":"previous answer"},` +
		`{"role":"user","content":"当前问题必须保留"}]}`)
	structure := RequestStructure(body)
	if structure == nil || len(structure.Messages) != 8 {
		t.Fatalf("structure = %#v", structure)
	}
	last := structure.Messages[len(structure.Messages)-1]
	if last.Role != "user" || last.Content != "当前问题必须保留" {
		t.Fatalf("newest turn = %#v", last)
	}
}

func TestRequestStructureDoesNotTruncateLongToolMessage(t *testing.T) {
	longContent := "Chunk ID: test\nOutput:\n" + strings.Repeat("完整工具输出", 800) + "\nEND-OF-TOOL-OUTPUT"
	body, err := json.Marshal(map[string]any{
		"model": "deepseek-flash",
		"messages": []any{
			map[string]any{"role": "developer", "content": strings.Repeat("上下文", 1200)},
			map[string]any{"role": "user", "content": "分析工具输出"},
			map[string]any{"role": "tool", "content": longContent},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	structure := RequestStructure(body)
	if structure == nil || len(structure.Messages) != 3 {
		t.Fatalf("structure = %#v", structure)
	}
	tool := structure.Messages[2]
	if tool.Content != longContent || tool.Truncated || !strings.HasSuffix(tool.Content, "END-OF-TOOL-OUTPUT") {
		t.Fatalf("tool content length=%d truncated=%v suffix=%q", len(tool.Content), tool.Truncated, tool.Content[max(0, len(tool.Content)-30):])
	}
	if structure.Messages[0].Truncated || len(structure.Messages[0].Content) <= 2048 {
		t.Fatalf("developer message was truncated: %#v", structure.Messages[0])
	}
}

func TestAnalyzeRequestContentExtractsAllFieldsFromOneDecode(t *testing.T) {
	body := []byte(`{
		"model":"deepseek-flash",
		"prompt_cache_key":"codex-thread-1",
		"input":[
			{"role":"user","content":[{"type":"input_text","text":"检查网络"}]},
			{"role":"assistant","content":"已完成"}
		]
	}`)
	analysis := AnalyzeRequestContent(body)
	if analysis.Model != "deepseek-flash" ||
		analysis.SessionID != "codex-thread-1" ||
		!strings.Contains(analysis.Preview, "user: 检查网络") ||
		analysis.Structure == nil ||
		len(analysis.Structure.Messages) != 2 ||
		analysis.Structure.Messages[0].Content != "检查网络" ||
		analysis.Structure.Messages[1].Content != "已完成" {
		t.Fatalf("analysis = %#v", analysis)
	}
}

func TestAnalyzeRequestContentPreservesSanitizedMatcherStructure(t *testing.T) {
	body := []byte(`{
		"model":"deepseek-flash",
		"messages":[{"role":"user","content":"token=secret-token-123"}]
	}`)
	analysis := AnalyzeRequestContent(body)
	structure := RequestStructure(body)
	if analysis.Structure == nil || structure == nil ||
		len(analysis.Structure.Messages) != 1 ||
		analysis.Structure.Messages[0].Content != structure.Messages[0].Content {
		t.Fatalf("analysis structure = %#v, request structure = %#v",
			analysis.Structure, structure)
	}
	content := analysis.Structure.Messages[0].Content
	if strings.Contains(content, "secret-token-123") ||
		!strings.Contains(content, "token=[REDACTED]") {
		t.Fatalf("matcher structure was not sanitized identically: %q", content)
	}
}

func TestStoreBoundsLargeAIContentStructure(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	store.BeginWithOptions("flow-large", BeginOptions{})
	store.SetClassification("flow-large", "ai", "confirmed", "Responses schema", nil, "local_ai_gateway")

	messages := make([]AIMessagePreview, 0, 400)
	for index := 0; index < 400; index++ {
		messages = append(messages, AIMessagePreview{
			Role:    "user",
			Content: strings.Repeat("历史内容", 4096),
		})
	}
	messages = append(messages, AIMessagePreview{
		Role: "user", Content: "最新问题必须保留",
	})
	store.SetAIContent("flow-large", AIContent{
		RequestStructure: &AIContentStructure{
			Format: "responses", Messages: messages,
		},
	})
	session := store.QuerySessions(SessionQuery{PageSize: 1}).Items[0]
	structure := session.AIContent.RequestStructure
	if session.AIContent.Truncated != true {
		t.Fatal("dropping older messages did not mark the stored content as truncated")
	}
	if structure == nil || len(structure.Messages) == 0 ||
		len(structure.Messages) > maxStoredAIContentMessages {
		t.Fatalf("stored messages = %d, want 1..%d", len(structure.Messages), maxStoredAIContentMessages)
	}
	last := structure.Messages[len(structure.Messages)-1]
	if last.Content != "最新问题必须保留" {
		t.Fatalf("newest message was lost: %#v", last)
	}
	encoded, err := json.Marshal(structure)
	if err != nil {
		t.Fatal(err)
	}
	if len(encoded) > maxStoredAIContentBytes*2 {
		t.Fatalf("stored structure is still oversized: %d bytes", len(encoded))
	}
	for _, message := range structure.Messages {
		if len(message.Content) > maxStoredAIContentMessageSize {
			t.Fatalf("message length = %d, want <= %d", len(message.Content), maxStoredAIContentMessageSize)
		}
	}
}

func benchmarkLargeRequestHistory() []byte {
	var body strings.Builder
	body.WriteString(`{"model":"deepseek-flash","input":[`)
	for index := 0; index < 1800; index++ {
		if index > 0 {
			body.WriteByte(',')
		}
		body.WriteString(`{"role":"user","content":"`)
		body.WriteString(strings.Repeat("history-", 240))
		body.WriteString(`"}`)
	}
	body.WriteString(`]}`)
	return []byte(body.String())
}

func BenchmarkAnalyzeRequestContentLargeHistory(b *testing.B) {
	body := benchmarkLargeRequestHistory()
	b.SetBytes(int64(len(body)))
	b.ReportAllocs()
	b.ResetTimer()
	for index := 0; index < b.N; index++ {
		analysis := AnalyzeRequestContent(body)
		_ = BoundAIContentStructureForStorage(analysis.Structure)
	}
}
