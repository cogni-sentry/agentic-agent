package streamparse

import "testing"

func TestJSONRPCResponseMessagesKeepOneProtocolInterpretation(t *testing.T) {
	tests := []struct {
		name, request, response, wantText string
	}{
		{
			name:     "A2A direct Message",
			request:  `{"jsonrpc":"2.0","id":"a2a-1","method":"message/send","params":{"message":{"role":"user","messageId":"u1","parts":[{"kind":"text","text":"a2a prompt"}]}}}`,
			response: `{"jsonrpc":"2.0","id":"a2a-1","result":{"role":"agent","messageId":"m1","parts":[{"kind":"text","text":"a2a answer"}]}}`,
			wantText: "a2a answer",
		},
		{
			name:     "MCP tool result",
			request:  `{"jsonrpc":"2.0","id":"mcp-1","method":"tools/call","params":{"name":"read","arguments":{"path":"placeholder.txt"}}}`,
			response: `{"jsonrpc":"2.0","id":"mcp-1","result":{"content":[{"type":"text","text":"mcp result"}]}}`,
			wantText: "mcp result",
		},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			result := Analyze(
				[]byte(testCase.request), []byte(testCase.response), nil,
				map[string][]string{"Content-Type": {"application/json"}}, 200,
			)
			count := 0
			for _, message := range result.Messages {
				if message.Text == testCase.wantText {
					count++
				}
			}
			if count != 1 {
				t.Fatalf("response %q appears %d times, want once: %#v",
					testCase.wantText, count, result.Messages)
			}
		})
	}
}

func TestMultilineSSEJSONRPCResponseIsParsed(t *testing.T) {
	request := []byte(`{"jsonrpc":"2.0","id":"a2a-sse","method":"message/stream","params":{"message":{"role":"user","messageId":"u1","parts":[{"kind":"text","text":"stream prompt"}]}}}`)
	response := []byte(
		"event: message\n" +
			"data: {\"jsonrpc\":\"2.0\",\"id\":\"a2a-sse\",\"result\":{\"role\":\"agent\",\"messageId\":\"m1\",\"parts\":[\n" +
			"data: {\"kind\":\"text\",\"text\":\"multi-line SSE answer\"}\n" +
			"data: ]}}\n\n",
	)
	result := Analyze(
		request, response, nil,
		map[string][]string{"Content-Type": {"text/event-stream"}}, 200,
	)
	for _, message := range result.Messages {
		if message.Direction == "response" &&
			message.Role == "assistant" &&
			message.Text == "multi-line SSE answer" {
			return
		}
	}
	t.Fatalf("multi-line SSE response was dropped: %#v", result.Messages)
}

func TestMCPSamplingMessagesAreCaptured(t *testing.T) {
	request := []byte(`{
		"jsonrpc":"2.0","id":"sampling-1","method":"sampling/createMessage",
		"params":{
			"systemPrompt":"synthetic sampling system",
			"messages":[{"role":"user","content":{"type":"text","text":"synthetic sampling prompt"}}],
			"maxTokens":64
		}
	}`)
	response := []byte(`{
		"jsonrpc":"2.0","id":"sampling-1",
		"result":{
			"role":"assistant",
			"content":{"type":"text","text":"synthetic sampling answer"},
			"model":"example-model","stopReason":"endTurn"
		}
	}`)
	result := Analyze(
		request, response, nil,
		map[string][]string{"Content-Type": {"application/json"}}, 200,
	)
	foundSystem, foundPrompt, foundAnswer := false, false, false
	for _, message := range result.Messages {
		switch {
		case message.Direction == "request" && message.Role == "system" &&
			message.Text == "synthetic sampling system":
			foundSystem = true
		case message.Direction == "request" && message.Role == "user" &&
			message.Text == "synthetic sampling prompt":
			foundPrompt = true
		case message.Direction == "response" && message.Role == "assistant" &&
			message.Text == "synthetic sampling answer":
			foundAnswer = true
		}
	}
	if !foundSystem || !foundPrompt || !foundAnswer {
		t.Fatalf("sampling system=%v prompt=%v answer=%v messages=%#v",
			foundSystem, foundPrompt, foundAnswer, result.Messages)
	}
}

func TestMCPCompletionMessagesAreCaptured(t *testing.T) {
	request := []byte(`{
		"jsonrpc":"2.0","id":"completion-1","method":"completion/complete",
		"params":{"ref":{"type":"ref/prompt","name":"deploy"},"argument":{"name":"region","value":"eu-west"}}
	}`)
	response := []byte(`{
		"jsonrpc":"2.0","id":"completion-1",
		"result":{"completion":{"values":["eu-west-1","eu-west-2"],"hasMore":false}}
	}`)
	result := Analyze(
		request, response, nil,
		map[string][]string{"Content-Type": {"application/json"}}, 200,
	)
	foundPrompt, foundFirst, foundSecond := false, false, false
	for _, message := range result.Messages {
		switch message.Text {
		case "eu-west":
			foundPrompt = foundPrompt || message.Direction == "request"
		case "eu-west-1":
			foundFirst = foundFirst || message.Direction == "response"
		case "eu-west-2":
			foundSecond = foundSecond || message.Direction == "response"
		}
	}
	if !foundPrompt || !foundFirst || !foundSecond {
		t.Fatalf("MCP completion prompt=%v values=(%v,%v): %#v",
			foundPrompt, foundFirst, foundSecond, result.Messages)
	}
}

func TestSSEJSONRPCAcceptsBOMAndCRLineEndings(t *testing.T) {
	request := []byte(`{"jsonrpc":"2.0","id":"sse-lines","method":"message/stream","params":{"message":{"role":"user","messageId":"u1","parts":[{"kind":"text","text":"synthetic prompt"}]}}}`)
	payload := `{"jsonrpc":"2.0","id":"sse-lines","result":{"role":"agent","messageId":"m1","parts":[{"kind":"text","text":"synthetic answer"}]}}`
	cases := map[string]string{
		"BOM and LF": "\xef\xbb\xbf" + "data: " + payload + "\n\n",
		"CR only":    "event: message\rdata: " + payload + "\r\r",
	}
	for name, response := range cases {
		t.Run(name, func(t *testing.T) {
			result := Analyze(
				request, []byte(response), nil,
				map[string][]string{"Content-Type": {"text/event-stream"}}, 200,
			)
			for _, message := range result.Messages {
				if message.Direction == "response" &&
					message.Role == "assistant" &&
					message.Text == "synthetic answer" {
					return
				}
			}
			t.Fatalf("valid SSE response was dropped: %#v", result.Messages)
		})
	}
}
