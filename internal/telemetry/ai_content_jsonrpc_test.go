package telemetry

import (
	"testing"

	"agentic-agent/internal/sessionproto"
)

func TestResponseStructureWithProtocolCapturesA2AResponseForms(t *testing.T) {
	tests := []struct {
		name, body, want string
	}{
		{
			name: "Task artifacts",
			body: `{"jsonrpc":"2.0","id":"1","result":{"id":"task-1","status":{"state":"completed"},"artifacts":[{"parts":[{"kind":"text","text":"task answer"}]}]}}`,
			want: "task answer",
		},
		{
			name: "direct Message",
			body: `{"jsonrpc":"2.0","id":"2","result":{"role":"agent","messageId":"m2","parts":[{"kind":"text","text":"direct answer"}]}}`,
			want: "direct answer",
		},
		{
			name: "SSE artifact",
			body: "event: artifact\ndata: {\"jsonrpc\":\"2.0\",\"result\":{\"artifact\":{\"parts\":[{\"kind\":\"text\",\"text\":\"stream artifact answer\"}]}}}\n\n",
			want: "stream artifact answer",
		},
		{
			name: "SSE direct Message",
			body: "event: message\ndata: {\"jsonrpc\":\"2.0\",\"result\":{\"role\":\"agent\",\"messageId\":\"m3\",\"parts\":[{\"kind\":\"text\",\"text\":\"stream direct answer\"}]}}\n\n",
			want: "stream direct answer",
		},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			structure := ResponseStructureWithProtocol(
				[]byte(testCase.body), "", sessionproto.APIA2A,
			)
			if structure == nil {
				t.Fatal("missing protocol structure")
			}
			for _, message := range structure.Messages {
				if message.Role == "assistant" && message.Content == testCase.want {
					return
				}
			}
			t.Fatalf("A2A response was not captured: %#v", structure.Messages)
		})
	}
}
