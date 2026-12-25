package streamparse

import (
	"testing"

	"agentic-agent/internal/sessionproto"
)

func TestAnalyzeAttachesNormalizedProtocolAnalysis(t *testing.T) {
	request := []byte(`{
		"model":"claude-test","max_tokens":128,
		"messages":[{"role":"user","content":[{"type":"text","text":"hello"}]}]
	}`)
	response := []byte("event: message_start\n" +
		`data: {"type":"message_start","message":{"id":"msg-1","model":"claude-test"}}` + "\n\n" +
		"event: content_block_start\n" +
		`data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}` + "\n\n" +
		"event: content_block_delta\n" +
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"world"}}` + "\n\n" +
		"event: message_delta\n" +
		`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"}}` + "\n\n" +
		"event: message_stop\n" +
		`data: {"type":"message_stop"}` + "\n\n")
	result := Analyze(
		request, response, nil,
		map[string][]string{"Content-Type": {"text/event-stream"}}, 200,
	)
	if result.Prompt != "hello" || result.Response != "world" {
		t.Fatalf("text parsing changed: prompt=%q response=%q", result.Prompt, result.Response)
	}
	if result.ProtocolAnalysis == nil ||
		result.ProtocolAnalysis.API != sessionproto.APIAnthropicMessage ||
		result.ProtocolAnalysis.Transport != sessionproto.TransportSSE ||
		result.ProtocolAnalysis.ResponseID != "msg-1" ||
		result.ProtocolAnalysis.StopReason != "stop" {
		t.Fatalf("protocol analysis=%#v", result.ProtocolAnalysis)
	}
}

func TestAnalyzeDoesNotClaimProtocolForOpaqueBody(t *testing.T) {
	result := Analyze(
		[]byte("not-json"), []byte("still-not-json"), nil, nil, 200,
	)
	if result.ProtocolAnalysis != nil {
		t.Fatalf("opaque content received protocol analysis: %#v", result.ProtocolAnalysis)
	}
}
