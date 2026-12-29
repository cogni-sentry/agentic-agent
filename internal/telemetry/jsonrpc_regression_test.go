package telemetry

import (
	"testing"

	"agentic-agent/internal/sessionproto"
)

func TestJSONRPCResponseTextContainingDataTokenKeepsProtocolParsing(t *testing.T) {
	tests := []struct {
		name string
		api  sessionproto.API
		body string
		want string
	}{
		{
			name: "A2A direct message",
			api:  sessionproto.APIA2A,
			body: `{"jsonrpc":"2.0","id":"a2a-1","result":{"role":"agent","messageId":"m-1","parts":[{"kind":"text","text":"metadata: complete answer"}]}}`,
			want: "metadata: complete answer",
		},
		{
			name: "MCP tool result",
			api:  sessionproto.APIMCP,
			body: `{"jsonrpc":"2.0","id":"mcp-1","result":{"content":[{"type":"text","text":"metadata: complete tool result"}]}}`,
			want: "metadata: complete tool result",
		},
		{
			name: "MCP sampling response",
			api:  sessionproto.APIMCP,
			body: `{"jsonrpc":"2.0","id":"sampling-1","result":{"role":"assistant","content":{"type":"text","text":"metadata: sampling answer"}}}`,
			want: "metadata: sampling answer",
		},
		{
			name: "MCP completion response",
			api:  sessionproto.APIMCP,
			body: `{"jsonrpc":"2.0","id":"completion-1","result":{"completion":{"values":["metadata: completion answer"]}}}`,
			want: "metadata: completion answer",
		},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			structure := ResponseStructureWithProtocol([]byte(testCase.body), "", testCase.api)
			if structure == nil || structure.Protocol == nil {
				t.Fatalf("missing protocol analysis: %#v", structure)
			}
			found := false
			for _, message := range structure.Messages {
				if message.Content == testCase.want {
					found = true
				}
			}
			if !found {
				t.Fatalf("response message missing: %#v", structure.Messages)
			}
			if testCase.api == sessionproto.APIA2A &&
				structure.Protocol.StopReason != "stop" {
				t.Fatalf("direct A2A stop reason = %q", structure.Protocol.StopReason)
			}
		})
	}
}

func TestMultilineSSEJSONRPCResponseMessagesAreCaptured(t *testing.T) {
	body := []byte(
		"event: message\n" +
			"data: {\"jsonrpc\":\"2.0\",\"id\":\"a2a-sse\",\"result\":{\"role\":\"agent\",\"messageId\":\"m1\",\"parts\":[\n" +
			"data: {\"kind\":\"text\",\"text\":\"multi-line SSE answer\"}\n" +
			"data: ]}}\n\n",
	)
	structure := ResponseStructureWithProtocol(body, "", sessionproto.APIA2A)
	if structure == nil {
		t.Fatal("missing response structure")
	}
	for _, message := range structure.Messages {
		if message.Role == "assistant" && message.Content == "multi-line SSE answer" {
			return
		}
	}
	t.Fatalf("multi-line SSE messages were dropped: %#v", structure.Messages)
}
