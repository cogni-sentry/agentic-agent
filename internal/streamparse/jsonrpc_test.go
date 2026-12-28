package streamparse

import "testing"

func TestJSONRPCConversationExtractsMCPAndA2AContent(t *testing.T) {
	for _, testCase := range []struct {
		name, request, response, want string
	}{
		{
			name:     "MCP",
			request:  `{"jsonrpc":"2.0","id":"1","method":"tools/call","params":{"name":"read","arguments":{"token":"synthetic-value"}}}`,
			response: `{"jsonrpc":"2.0","id":"1","result":{"content":[{"type":"text","text":"mcp result"}]}}`,
			want:     "mcp result",
		},
		{
			name:     "A2A",
			request:  `{"jsonrpc":"2.0","id":"2","method":"message/send","params":{"message":{"parts":[{"kind":"text","text":"a2a prompt"}]}}}`,
			response: `{"jsonrpc":"2.0","id":"2","result":{"artifacts":[{"parts":[{"kind":"text","text":"a2a result"}]}]}}`,
			want:     "a2a result",
		},
		{
			name:     "A2A direct Message",
			request:  `{"jsonrpc":"2.0","id":"4","method":"message/send","params":{"message":{"role":"user","messageId":"m1","parts":[{"kind":"text","text":"a2a direct prompt"}]}}}`,
			response: `{"jsonrpc":"2.0","id":"4","result":{"role":"agent","messageId":"m2","parts":[{"kind":"text","text":"a2a direct result"}]}}`,
			want:     "a2a direct result",
		},
	} {
		result := Analyze(
			[]byte(testCase.request), []byte(testCase.response),
			nil, map[string][]string{"Content-Type": {"application/json"}}, 200,
		)
		found := false
		for _, message := range result.Messages {
			if message.Direction == "response" && message.Text == testCase.want {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s messages = %#v", testCase.name, result.Messages)
		}
	}
	stream := Analyze(
		[]byte(`{"jsonrpc":"2.0","id":"3","method":"message/stream","params":{"message":{"parts":[{"kind":"text","text":"a2a stream prompt"}]}}}`),
		[]byte("event: artifact\ndata: {\"jsonrpc\":\"2.0\",\"result\":{\"artifact\":{\"parts\":[{\"kind\":\"text\",\"text\":\"a2a stream result\"}]}}}\n\n"),
		nil, map[string][]string{"Content-Type": {"text/event-stream"}}, 200,
	)
	foundStream := false
	for _, message := range stream.Messages {
		if message.Direction == "response" && message.Text == "a2a stream result" {
			foundStream = true
		}
	}
	if !foundStream {
		t.Fatalf("A2A SSE messages = %#v", stream.Messages)
	}
	directStream := Analyze(
		[]byte(`{"jsonrpc":"2.0","id":"5","method":"message/stream","params":{"message":{"parts":[{"kind":"text","text":"direct stream prompt"}]}}}`),
		[]byte("event: message\ndata: {\"jsonrpc\":\"2.0\",\"result\":{\"role\":\"agent\",\"messageId\":\"m3\",\"parts\":[{\"kind\":\"text\",\"text\":\"direct stream result\"}]}}\n\n"+
			"event: status\ndata: {\"jsonrpc\":\"2.0\",\"result\":{\"final\":true,\"status\":{\"state\":\"completed\"}}}\n\n"),
		nil, map[string][]string{"Content-Type": {"text/event-stream"}}, 200,
	)
	foundDirectStream := false
	for _, message := range directStream.Messages {
		if message.Direction == "response" && message.Text == "direct stream result" {
			foundDirectStream = true
		}
	}
	if !foundDirectStream {
		t.Fatalf("A2A direct Message SSE messages = %#v", directStream.Messages)
	}
}

func TestJSONRPCConversationIgnoresUnknownMessageNamespace(t *testing.T) {
	result := Analyze(
		[]byte(`{"jsonrpc":"2.0","id":"archive","method":"message/archive","params":{"message":{"parts":[{"kind":"text","text":"ordinary archive input"}]}}}`),
		[]byte(`{"jsonrpc":"2.0","id":"archive","result":{"parts":[{"kind":"text","text":"ordinary archive output"}]}}`),
		nil, map[string][]string{"Content-Type": {"application/json"}}, 200,
	)
	if len(result.Messages) != 0 {
		t.Fatalf("unknown message namespace produced AI messages: %#v", result.Messages)
	}
}
