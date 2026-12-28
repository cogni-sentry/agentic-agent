package aitraffic

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestClassifyAIModelSchema(t *testing.T) {
	result := Classify(Request{
		Method: "POST", Host: "gateway.internal.example",
		Path: "/custom/chat", ContentType: "application/json",
		Body: []byte(`{"model":"local-model","messages":[{"role":"user","content":"hello"}]}`),
	})
	if result.Class != ClassAI || result.Confidence != ConfidenceConfirmed {
		t.Fatalf("classification = %#v", result)
	}
}

func TestClassifyMCP(t *testing.T) {
	result := Classify(Request{
		Method: "POST", Host: "tools.example", Path: "/mcp",
		ContentType: "application/json",
		Body:        []byte(`{"jsonrpc":"2.0","id":"1","method":"tools/call","params":{"name":"search"}}`),
	})
	if result.Class != ClassAI {
		t.Fatalf("classification = %#v", result)
	}
	if result.Protocol != "mcp" {
		t.Fatalf("protocol = %q, want mcp", result.Protocol)
	}
}

func TestClassifyMCPControlMessageAtMCPEndpoint(t *testing.T) {
	result := Classify(Request{
		Method: "POST", Host: "tools.example", Path: "/mcp/rpc",
		ContentType: "application/json",
		Body:        []byte(`{"jsonrpc":"2.0","id":"1","method":"tools/list"}`),
	})
	if result.Class != ClassAI || result.Protocol != "mcp" {
		t.Fatalf("classification = %#v", result)
	}
}

func TestClassifyGenericJSONRPCControlIsNotAI(t *testing.T) {
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":"1","method":"ping"}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}`,
		`{"jsonrpc":"2.0","id":"2","method":"tasks/list"}`,
		`{"jsonrpc":"2.0","id":"3","method":"message/archive","params":{}}`,
	} {
		result := Classify(Request{
			Method: "POST", Host: "jobs.example", Path: "/rpc",
			ContentType: "application/json", Body: []byte(body),
		})
		if result.Class == ClassAI || result.Protocol != "" {
			t.Fatalf("generic JSON-RPC control classified as AI: %#v", result)
		}
	}
}

func TestClassifyUnknownA2ANamespaceIsNotAIAtEndpoint(t *testing.T) {
	result := Classify(Request{
		Method: "POST", Host: "a2a.example", Path: "/a2a/rpc",
		ContentType: "application/json",
		Body:        []byte(`{"jsonrpc":"2.0","id":"1","method":"message/archive","params":{}}`),
	})
	if result.Class == ClassAI || result.Protocol != "" {
		t.Fatalf("unknown method at an A2A endpoint was classified as AI: %#v", result)
	}
}

func TestClassifyStrongMCPA2ACallsRemainAI(t *testing.T) {
	for _, test := range []struct {
		body, path, protocol string
	}{
		{
			`{"jsonrpc":"2.0","id":"1","method":"tools/call","params":{"name":"search"}}`,
			"/rpc", "mcp",
		},
		{
			`{"jsonrpc":"2.0","id":"2","method":"message/send","params":{"message":{"parts":[]}}}`,
			"/rpc", "a2a",
		},
	} {
		result := Classify(Request{
			Method: "POST", Host: "api.example", Path: test.path,
			ContentType: "application/json", Body: []byte(test.body),
		})
		if result.Class != ClassAI || result.Protocol != test.protocol {
			t.Fatalf("%s strong call classification = %#v", test.protocol, result)
		}
	}
}

func TestClassifyStaticAssetDirect(t *testing.T) {
	result := Classify(Request{
		Method: "GET", Host: "cdn.example", Path: "/static/app.4f2.js",
		Accept: "*/*",
	})
	if result.Class != ClassNonAI {
		t.Fatalf("classification = %#v", result)
	}
}

func TestClassifyUnknownPOSTNonAI(t *testing.T) {
	result := Classify(Request{
		Method: "POST", Host: "api.example", Path: "/settings",
		ContentType: "application/json", Body: []byte(`{"theme":"dark"}`),
	})
	if result.Class != ClassNonAI || result.Confidence != ConfidenceConfirmed {
		t.Fatalf("classification = %#v", result)
	}
}

func TestClassifyTruncatedNonAI(t *testing.T) {
	result := Classify(Request{
		Method: "POST", Host: "api.example", Path: "/submit",
		BodyTruncated: true,
	})
	if result.Class != ClassNonAI || result.Confidence != ConfidenceConfirmed {
		t.Fatalf("classification = %#v", result)
	}
}

func TestClassifyEventStreamHandshakeNonAI(t *testing.T) {
	result := Classify(Request{
		Method: "GET", Host: "events.example", Path: "/events",
		Accept: "text/event-stream",
	})
	if result.Class != ClassNonAI || result.Confidence != ConfidenceConfirmed {
		t.Fatalf("classification = %#v", result)
	}
}

func TestClassifyProviderInfrastructureIsNotAIEvidence(t *testing.T) {
	for _, request := range []Request{{
		Method: "POST", Host: "api.openai.com", Path: "/v1/files",
		ContentType: "application/json",
		Body:        []byte(`{"theme":"dark"}`),
	}, {
		Method: "GET", Host: "fe-static.deepseek.com", Path: "/assets/app.js",
	}, {
		Method: "POST", Host: "www.deepseek.com", Path: "/api/v0/client/settings",
		ContentType: "application/json",
		Body:        []byte(`{"conversation_title":"ordinary web request"}`),
	}} {
		result := Classify(request)
		if result.Class == ClassAI || result.Protocol != "" || result.Provider != "" {
			t.Fatalf("provider infrastructure classification = %#v", result)
		}
	}
}

func TestClassifyProviderDomainOnlySuppliesAttributionAfterContentMatch(t *testing.T) {
	result := Classify(Request{
		Method: "POST", Host: "api.deepseek.com", Path: "/v1/chat/completions",
		ContentType: "application/json",
		Body:        []byte(`{"model":"deepseek-chat","messages":[{"role":"user","content":"hello"}]}`),
	})
	if result.Class != ClassAI || result.Provider != "api.deepseek.com" {
		t.Fatalf("classification = %#v", result)
	}
}

func TestClassifySemanticAgentPathRequiresProtocolConfirmation(t *testing.T) {
	result := Classify(Request{
		Method: "POST", Host: "hyperdeskmgr.tcent.cn",
		Path:        "/api/v1/agent/delivery/pull",
		ContentType: "application/json",
		Body:        []byte(`{"command":"pull","device_id":"test"}`),
	})
	if result.Class != ClassNonAI || result.Confidence != ConfidenceConfirmed {
		t.Fatalf("classification = %#v, want deterministic non-AI", result)
	}
	if result.Protocol != "" || result.Provider != "" {
		t.Fatalf("semantic-only classification produced protocol/provider: %#v", result)
	}
	if len(result.Evidence) != 0 {
		t.Fatalf("path produced classification evidence: %#v", result.Evidence)
	}
}

func TestClassifyGenericMessagesAndGenerationPathsAreNotAI(t *testing.T) {
	for _, request := range []Request{
		{
			Method: "POST", Host: "messaging.example", Path: "/v1/messages",
			ContentType: "application/json",
			Body:        []byte(`{"recipient":"user-1","text":"hello"}`),
		},
		{
			Method: "POST", Host: "workflow.example", Path: "/api/generate",
			ContentType: "application/json",
			Body:        []byte(`{"template":"invoice","record_id":"42"}`),
		},
		{
			Method: "GET", Host: "models.example", Path: "/v1/models",
		},
	} {
		result := Classify(request)
		if result.Class == ClassAI {
			t.Fatalf("classification for %s%s = %#v, want direct", request.Host, request.Path, result)
		}
	}
}

func TestClassifyStrongEvidenceContainsOnlyContentSignals(t *testing.T) {
	result := Classify(Request{
		Method: "POST", Host: "api.deepseek.com",
		Path: "/responses", ContentType: "application/json",
		Body: []byte(`{"model":"deepseek-chat","messages":[{"role":"user","content":"hello"}]}`),
	})
	if result.Class != ClassAI || result.Protocol != "llm_http" {
		t.Fatalf("classification = %#v", result)
	}
	if len(result.Evidence) != 1 || result.Evidence[0] != "messages+role" {
		t.Fatalf("classification used non-content evidence: %#v", result.Evidence)
	}
}

func TestClassifyStandardLLMRolesAndFormats(t *testing.T) {
	for _, body := range []string{
		`{"messages":[{"role":"system","content":"rules"}]}`,
		`{"messages":[{"role":"developer","content":"rules"},{"role":"user","content":"hello"}]}`,
		`{"messages":[{"role":"assistant","content":[{"type":"text","text":"answer"}]}]}`,
		`{"messages":[{"role":"tool","content":"result","tool_call_id":"call-1"}]}`,
		`{"messages":[{"role":"assistant","tool_calls":[{"id":"call-1","type":"function"}]}]}`,
		`{"contents":[{"role":"user","parts":[{"text":"hello"}]}]}`,
		`{"model":"local-model","prompt":"complete this"}`,
		`{"model":"local-model","input":[{"role":"user","content":"hello"}]}`,
	} {
		result := Classify(Request{
			Method: "POST", Host: "ordinary.example", Path: "/rpc",
			ContentType: "application/json", Body: []byte(body),
		})
		if result.Class != ClassAI || result.Confidence != ConfidenceConfirmed {
			t.Fatalf("body %s classified as %#v", body, result)
		}
	}
}

func TestClassifyKnownProviderMessageForms(t *testing.T) {
	for name, body := range map[string]string{
		"anthropic tool result without repeated role": `{"messages":[{"type":"tool_result","tool_use_id":"toolu_1","content":[{"type":"text","text":"sunny"}]}]}`,
		"anthropic tool use content block":            `{"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"toolu_1","name":"weather","input":{"city":"Shanghai"}}]}]}`,
		"anthropic stream content delta":              `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hello"}}`,
		"gemini function response":                    `{"contents":[{"parts":[{"functionResponse":{"name":"weather","response":{"temperature":22}}}]}]}`,
		"gemini function call":                        `{"contents":[{"role":"model","parts":[{"functionCall":{"name":"weather","args":{"city":"Shanghai"}}}]}]}`,
		"gemini stream candidate":                     `{"candidates":[{"content":{"parts":[{"text":"hello"}]}}]}`,
		"openai structured function output":           `{"model":"gpt","input":[{"type":"function_call_output","call_id":"call_1","output":"42"}]}`,
		"openai streaming chat delta":                 `{"choices":[{"index":0,"delta":{"content":"hello"}}]}`,
		"openai embedding batch":                      `{"model":"embedding-model","input":["first document","second document"]}`,
		"cohere chat message":                         `{"model":"command","message":"hello","chat_history":[{"role":"CHATBOT","message":"welcome"}]}`,
	} {
		result := Classify(Request{
			Method: "POST", Host: "ordinary.example", Path: "/custom",
			ContentType: "application/json", Body: []byte(body),
		})
		if result.Class != ClassAI || result.Confidence != ConfidenceConfirmed {
			t.Fatalf("%s classified as %#v", name, result)
		}
	}
}

func TestClassifyRejectsGenericMessageAndModelLookalikes(t *testing.T) {
	for _, body := range []string{
		`{"messages":[{"role":"recipient","content":"hello"}]}`,
		`{"messages":[{"role":"user","status":"active"}]}`,
		`{"model":"invoice-v2","settings":{"theme":"dark"}}`,
		`{"model":"invoice-v2","message":"ordinary notification"}`,
		`{"model":"invoice-v2","messages":[]}`,
		`{"model":"invoice-v2","input":[{"row":1,"amount":42}]}`,
		`{"contents":[{"role":"user"}]}`,
		`{"contents":[{"role":"user","parts":[{"ordinary":"document"}]}]}`,
		`{"content":{"parts":["ordinary document"]}}`,
		`{"id":"job-1","method":"tools/call","params":{"name":"invoice"}}`,
		`{"type":"tool_result","name":"invoice"}`,
		`{"type":"function_call","status":"queued"}`,
		`{"editor":{"blocks":[{"type":"input_text","text":"ordinary"}]}}`,
	} {
		result := Classify(Request{
			Method: "POST", Host: "api.deepseek.com", Path: "/v1/chat/completions",
			ContentType: "application/json", Body: []byte(body),
		})
		if result.Class == ClassAI {
			t.Fatalf("lookalike body %s classified as AI: %#v", body, result)
		}
	}
}

func TestClassifyNeverEmitsAnAmbiguousClass(t *testing.T) {
	for _, body := range []string{
		`{}`,
		`{"messages":[]}`,
		`{"model":"ordinary-product"}`,
		`{"content":"plain document"}`,
		`{"choices":[{"index":0}]}`,
	} {
		result := Classify(Request{
			Method: "POST", Host: "api.example", Path: "/v1/chat/completions",
			ContentType: "application/json", Body: []byte(body),
		})
		if result.Class != ClassNonAI || result.Confidence != ConfidenceConfirmed {
			t.Fatalf("body %s classified as %#v", body, result)
		}
	}
}

func TestClassifyRejectsTelemetryEnvelopeContainingMessageLikeLogs(t *testing.T) {
	for _, body := range []string{
		`{"resourceMetrics":[{"scopeMetrics":[{"metrics":[{"body":{"role":"user","content":"metric"}}]}]}]}`,
		`{"events":[{"role":"assistant","content":"analytics event"}]}`,
	} {
		result := Classify(Request{
			Method: "POST", Host: "ab.chatgpt.com", Path: "/otlp/v1/metrics",
			ContentType: "application/json", Body: []byte(body),
		})
		if result.Class == ClassAI {
			t.Fatalf("telemetry body %s classified as AI: %#v", body, result)
		}
	}
}

func TestClassifyResponsesStructuredInputItem(t *testing.T) {
	result := Classify(Request{
		Method: "POST", Host: "models.example", Path: "/items",
		ContentType: "application/json",
		Body: []byte(
			`{"model":"reasoner","input":[{"type":"function_call_output","call_id":"1","output":"42"}]}`,
		),
	})
	if result.Class != ClassAI || result.Protocol != "llm_http" {
		t.Fatalf("classification = %#v", result)
	}
}

func TestClassifyReconstructsSSEBeforeMatching(t *testing.T) {
	result := Classify(Request{
		Method: "POST", Host: "stream.example", Path: "/events",
		ContentType: "text/event-stream",
		Body: []byte(
			": keepalive\n\n" +
				"event: message\n" +
				"data: {\"model\":\"local-model\",\n" +
				"data: \"messages\":[{\"role\":\"user\",\"content\":\"hello\"}]}\n\n",
		),
	})
	if result.Class != ClassAI || result.Protocol != "llm_http" {
		t.Fatalf("classification = %#v", result)
	}
	if len(result.Evidence) != 1 || result.Evidence[0] != "SSE messages+role" {
		t.Fatalf("evidence = %#v", result.Evidence)
	}
}

func TestClassifyBoundedJSONPrefixWithStandardMessage(t *testing.T) {
	prefix := []byte(
		`{"model":"local-model","messages":[{"role":"user","content":"` +
			string(bytes.Repeat([]byte("x"), MaxSessionBytes)),
	)
	result := Classify(Request{
		Method: "POST", Host: "www.deepseek.com",
		Path: "/v1/chat/completions", ContentType: "application/json",
		Body: prefix[:MaxSessionBytes], BodyTruncated: true,
	})
	if result.Class != ClassAI || result.Protocol != "llm_http" {
		t.Fatalf("bounded prefix classification = %#v", result)
	}
}

func TestClassifyBoundedJSONPrefixAfterCompleteMessage(t *testing.T) {
	for _, suffix := range []string{
		`,"metadata":{"source":"late`, `,"optional_label":"cut`,
	} {
		prefix := []byte(
			`{"messages":[{"role":"user","content":"already complete"}]` + suffix,
		)
		result := Classify(Request{
			Method: "POST", Host: "www.deepseek.com",
			Path: "/v1/chat/completions", ContentType: "application/json",
			Body: prefix, BodyTruncated: true,
		})
		if result.Class != ClassAI || result.Protocol != "llm_http" {
			t.Fatalf("suffix %q classification = %#v", suffix, result)
		}
	}
}

func TestDecodeSSEPreservesPayloadWhitespaceAndLineEndings(t *testing.T) {
	payloads := DecodeSSEPayloads([]byte(
		"data: {\"messages\":[\r" +
			"data:  {\"role\":\"assistant\",\"content\":\"line one\\nline two\"}]}\r\r",
	))
	if len(payloads) != 1 {
		t.Fatalf("payloads = %#v", payloads)
	}
	want := "{\"messages\":[\n {\"role\":\"assistant\",\"content\":\"line one\\nline two\"}]}"
	if string(payloads[0]) != want {
		t.Fatalf("payload = %q, want %q", payloads[0], want)
	}
	result := Classify(Request{
		ContentType: "application/json",
		Body:        payloads[0],
	})
	if result.Class != ClassAI {
		t.Fatalf("classification = %#v", result)
	}
}

func TestReadWebSocketFrameAndReconstructFragmentedMessage(t *testing.T) {
	payload := []byte(`{"model":"local-model","messages":[{"role":"user","content":"hello"}]}`)
	middle := len(payload) / 2
	raw := append(websocketTestFrame(0x1, false, payload[:middle], true),
		websocketTestFrame(0x0, true, payload[middle:], true)...)
	reader := bytes.NewReader(raw)
	reconstructor := &WebSocketMessageReconstructor{}
	var message []byte
	for {
		frame, err := ReadWebSocketFrame(reader, MaxSessionBytes)
		if err != nil {
			t.Fatal(err)
		}
		complete, done, err := reconstructor.Add(frame, MaxSessionBytes)
		if err != nil {
			t.Fatal(err)
		}
		if done {
			message = complete
			break
		}
	}
	result := Classify(Request{
		Method: "POST", Host: "ws.example", ContentType: "application/json",
		WebSocket: true, Body: message,
	})
	if result.Class != ClassAI {
		t.Fatalf("reconstructed WebSocket classification = %#v message=%s", result, message)
	}
}

func TestWebSocketRecognitionContextIsOneMiB(t *testing.T) {
	const want = 1 << 20
	if maxWebSocketFrameBytes != want {
		t.Fatalf("maxWebSocketFrameBytes = %d, want %d", maxWebSocketFrameBytes, want)
	}
}

func TestWebSocketFrameRejectsOversizedPayloadBeforeAllocation(t *testing.T) {
	var header [10]byte
	header[0] = 0x82
	header[1] = 127
	binary.BigEndian.PutUint64(header[2:], maxWebSocketFrameBytes+1)
	if _, err := ReadWebSocketFrame(bytes.NewReader(header[:]), 0); err == nil {
		t.Fatal("oversized WebSocket frame was accepted")
	}
}

func TestWebSocketReconstructionCapsRecognitionAtOneMiB(t *testing.T) {
	payload := append(
		[]byte(`{"model":"local-model","messages":[{"role":"user","content":"`),
		bytes.Repeat([]byte("x"), MaxSessionBytes+4096)...,
	)
	payload = append(payload, []byte(`"}]}`)...)
	frame := WebSocketFrame{Opcode: 0x1, Fin: true, Payload: payload}
	reconstructor := &WebSocketMessageReconstructor{}
	message, complete, err := reconstructor.Add(frame, MaxSessionBytes)
	if err != nil || !complete {
		t.Fatalf("complete=%v err=%v", complete, err)
	}
	if len(message) != MaxSessionBytes {
		t.Fatalf("message inspection length=%d, want %d", len(message), MaxSessionBytes)
	}
	result := Classify(Request{
		Method: "POST", Host: "ws.example", ContentType: "application/json",
		WebSocket: true, Body: message, BodyTruncated: true,
	})
	if result.Class != ClassAI {
		t.Fatalf("bounded WebSocket classification = %#v", result)
	}
}

func TestWebSocketReconstructionStopsAtBoundedPrefix(t *testing.T) {
	reconstructor := &WebSocketMessageReconstructor{}
	first := websocketTestFrame(0x1, false, bytes.Repeat([]byte("a"), MaxSessionBytes/2+1), true)
	second := websocketTestFrame(0x0, false, bytes.Repeat([]byte("b"), MaxSessionBytes/2+1), true)
	for index, raw := range [][]byte{first, second} {
		frame, err := ReadWebSocketFrame(bytes.NewReader(raw), 0)
		if err != nil {
			t.Fatal(err)
		}
		message, complete, err := reconstructor.Add(frame, MaxSessionBytes)
		if err != nil || complete || message != nil {
			t.Fatalf("frame %d message=%d complete=%v err=%v", index, len(message), complete, err)
		}
	}
	if !reconstructor.InspectionBudgetExhausted() {
		t.Fatal("message exceeding 1 MiB did not exhaust the recognition prefix")
	}
	if prefix := reconstructor.InspectionPrefix(); len(prefix) != MaxSessionBytes {
		t.Fatalf("prefix length = %d, want %d", len(prefix), MaxSessionBytes)
	}
}

func websocketTestFrame(opcode byte, final bool, payload []byte, masked bool) []byte {
	first := opcode
	if final {
		first |= 0x80
	}
	maskBit := byte(0)
	if masked {
		maskBit = 0x80
	}
	header := []byte{first}
	switch {
	case len(payload) < 126:
		header = append(header, maskBit|byte(len(payload)))
	case len(payload) <= 0xffff:
		header = append(header, maskBit|126, byte(len(payload)>>8), byte(len(payload)))
	default:
		header = append(header,
			maskBit|127, 0, 0, 0, 0,
			byte(len(payload)>>24), byte(len(payload)>>16),
			byte(len(payload)>>8), byte(len(payload)),
		)
	}
	if !masked {
		return append(header, payload...)
	}
	mask := [4]byte{0x12, 0x34, 0x56, 0x78}
	header = append(header, mask[:]...)
	for index, value := range payload {
		header = append(header, value^mask[index%len(mask)])
	}
	return header
}
