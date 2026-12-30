package telemetry

import (
	"encoding/json"
	"testing"
	"time"

	"agentic-agent/internal/sessionproto"
)

func TestContentStructuresCarrySessionProtocolAnalysis(t *testing.T) {
	requestBody := []byte(`{
		"model":"gpt-test","instructions":"rules",
		"input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"hello"}]}],
		"tools":[{"type":"function","name":"shell","parameters":{}}]
	}`)
	analysis := AnalyzeRequestContent(requestBody)
	structure := RequestStructure(requestBody)
	for name, candidate := range map[string]*AIContentStructure{
		"analysis": analysis.Structure, "request": structure,
	} {
		if candidate == nil || candidate.Protocol == nil ||
			candidate.Protocol.API != sessionproto.APIOpenAIResponses ||
			candidate.Protocol.RequestAPI != sessionproto.APIOpenAIResponses ||
			len(candidate.Protocol.Tools) != 1 ||
			candidate.Protocol.Tools[0].Name != "shell" {
			t.Fatalf("%s protocol=%#v structure=%#v", name, candidate, structure)
		}
	}

	responseBody := []byte(`{
		"id":"chat-1","model":"gpt-test",
		"choices":[{"message":{"role":"assistant","content":"done"},"finish_reason":"stop"}]
	}`)
	response := ResponseStructure(responseBody, "done")
	if response == nil || response.Protocol == nil ||
		response.Protocol.API != sessionproto.APIOpenAIChat ||
		response.Protocol.ResponseID != "chat-1" ||
		response.Protocol.StopReason != "stop" {
		t.Fatalf("response protocol=%#v structure=%#v", response.Protocol, response)
	}
}

func TestOpenAIChatResponsePreviewExcludesFinishReason(t *testing.T) {
	responseBody := []byte(`{
		"id":"chat-1","object":"chat.completion","model":"gpt-test",
		"choices":[{
			"index":0,
			"message":{"role":"assistant","content":"benign-response"},
			"finish_reason":"stop"
		}]
	}`)
	preview, truncated := ResponseContentPreview(responseBody)
	if truncated || preview != "benign-response" {
		t.Fatalf("response preview = %q truncated=%t", preview, truncated)
	}
	structure := ResponseStructure(responseBody, preview)
	if structure == nil || len(structure.Messages) != 1 ||
		structure.Messages[0].Role != "assistant" ||
		structure.Messages[0].Content != "benign-response" {
		t.Fatalf("response structure = %#v", structure)
	}
	if structure.Protocol == nil ||
		structure.Protocol.API != sessionproto.APIOpenAIChat ||
		structure.Protocol.StopReason != "stop" {
		t.Fatalf("response protocol = %#v", structure.Protocol)
	}
}

func TestBoundAIStructureDeepCopiesProtocolAnalysis(t *testing.T) {
	source := &AIContentStructure{
		Format: "json",
		Protocol: &sessionproto.Analysis{
			API:      sessionproto.APIOpenAIResponses,
			Evidence: []string{"response schema"},
			Tools:    []sessionproto.Tool{{Name: "shell"}},
			Blocks: []sessionproto.Block{{
				Direction: "response", Kind: sessionproto.BlockText,
			}},
		},
	}
	bounded, truncated := BoundAIContentStructureForStorageWithStatus(source)
	if truncated || bounded.Protocol == nil ||
		bounded.Protocol.API != source.Protocol.API {
		t.Fatalf("bounded=%#v truncated=%v", bounded, truncated)
	}
	bounded.Protocol.Evidence[0] = "changed"
	bounded.Protocol.Tools[0].Name = "changed"
	bounded.Protocol.Blocks[0].Direction = "changed"
	if source.Protocol.Evidence[0] != "response schema" ||
		source.Protocol.Tools[0].Name != "shell" ||
		source.Protocol.Blocks[0].Direction != "response" {
		t.Fatalf("bounded protocol aliases source: %#v", source.Protocol)
	}
}

func TestProtocolAnalysisSurvivesSessionJSONPersistence(t *testing.T) {
	source := ResponseStructure([]byte(`{
		"type":"message","id":"msg-1","model":"claude-test","stop_reason":"end_turn",
		"content":[{"type":"thinking","thinking":"plan","signature":"signed"},{"type":"text","text":"done"}]
	}`), "done")
	if source == nil || source.Protocol == nil || !source.Protocol.OpaqueReasoning {
		t.Fatalf("source=%#v", source)
	}
	encoded, err := json.Marshal(source)
	if err != nil {
		t.Fatal(err)
	}
	var decoded AIContentStructure
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Protocol == nil ||
		decoded.Protocol.API != sessionproto.APIAnthropicMessage ||
		!decoded.Protocol.OpaqueReasoning ||
		decoded.Protocol.StopReason != "stop" ||
		decoded.Protocol.ResponseID != "msg-1" {
		t.Fatalf("decoded protocol=%#v", decoded.Protocol)
	}
}

func TestStoreReturnsProtocolAnalysisWithAIContentDetail(t *testing.T) {
	store := NewStore(1, time.Now().UTC(), "", "", "", "", nil)
	store.BeginWithOptions("protocol-flow", BeginOptions{})
	store.SetClassification("protocol-flow", "ai", "confirmed", "model schema", nil, "local_mitm")
	request := RequestStructure([]byte(`{
		"jsonrpc":"2.0","id":"1","method":"tools/call","params":{"name":"read","arguments":{}}
	}`))
	response := ResponseStructure([]byte(`{
		"id":"chat-1","choices":[{"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]
	}`), "ok")
	store.SetAIContent("protocol-flow", AIContent{
		RequestStructure: request, ResponseStructure: response,
	})
	page := store.QuerySessions(SessionQuery{PageSize: 1})
	if len(page.Items) != 1 || page.Items[0].AIContent == nil {
		t.Fatalf("stored sessions=%d", len(page.Items))
	}
	content := page.Items[0].AIContent
	if content.RequestStructure == nil || content.ResponseStructure == nil {
		t.Fatalf("stored content=%#v", *content)
	}
	if content.RequestStructure.Protocol == nil ||
		content.RequestStructure.Protocol.API != sessionproto.APIMCP ||
		content.ResponseStructure.Protocol == nil ||
		content.ResponseStructure.Protocol.API != sessionproto.APIOpenAIChat ||
		content.ResponseStructure.Protocol.StopReason != "stop" {
		t.Fatalf("request protocol=%#v response protocol=%#v",
			content.RequestStructure.Protocol, content.ResponseStructure.Protocol)
	}
}
