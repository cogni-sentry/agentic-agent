package ui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"agentic-agent/internal/sessionproto"
	"agentic-agent/internal/telemetry"
)

func TestSessionAIContentPreservesRequestResponseAndTimelineProtocols(t *testing.T) {
	store := telemetry.NewStore(1, time.Now().UTC(), "", "", "", "", nil)
	store.Begin(telemetry.BeginOptions{
		ID: "session-protocol", Mode: "local_mitm", Protocol: "https",
		Host: "mcp.example.test", Destination: "mcp.example.test:443",
		Path: "/mcp", Method: http.MethodPost,
	})
	store.SetClassification("session-protocol", "ai", "confirmed", "protocol fixture", nil, "local_mitm")
	requestProtocol := &sessionproto.Analysis{
		API: sessionproto.APIMCP, RequestAPI: sessionproto.APIMCP,
		Transport: sessionproto.TransportHTTPJSON, Confidence: sessionproto.ConfidenceCertain,
		Model: "mcp-client", Blocks: []sessionproto.Block{{
			Direction: "request", Role: "client", Kind: sessionproto.BlockToolCall,
			Name: "read_file",
		}}, ToolCallCount: 1,
	}
	responseProtocol := &sessionproto.Analysis{
		API: sessionproto.APIOpenAIChat, ResponseAPI: sessionproto.APIOpenAIChat,
		Transport: sessionproto.TransportSSE, Confidence: sessionproto.ConfidenceCertain,
		StopReason: "stop", RawStopReason: "stop", ResponseID: "chat-response",
	}
	store.SetAIContent("session-protocol", telemetry.AIContent{
		RequestStructure: &telemetry.AIContentStructure{
			Format: "json", Protocol: requestProtocol,
			Messages: []telemetry.AIMessagePreview{{Role: "user", Content: "read"}},
		},
		ResponseStructure: &telemetry.AIContentStructure{
			Format: "sse", Stream: true, Protocol: responseProtocol,
			Messages: []telemetry.AIMessagePreview{{Role: "assistant", Content: "done"}},
		},
	})
	handler := NewServer(store, 1, nil).Handler()
	request := func(direction string) sessionAIContentPage {
		t.Helper()
		recorder := httptest.NewRecorder()
		path := "/api/sessions/session-protocol/ai-content?direction=" + direction
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
		if recorder.Code != http.StatusOK {
			t.Fatalf("%s status=%d body=%s", direction, recorder.Code, recorder.Body.String())
		}
		var page sessionAIContentPage
		if err := json.Unmarshal(recorder.Body.Bytes(), &page); err != nil {
			t.Fatal(err)
		}
		return page
	}

	requestPage := request("request")
	if requestPage.Protocol == nil || requestPage.Protocol.API != sessionproto.APIMCP ||
		requestPage.Protocol.ToolCallCount != 1 ||
		len(requestPage.Protocol.Blocks) != 1 ||
		requestPage.Protocol.Blocks[0].Name != "read_file" {
		t.Fatalf("request protocol=%#v", requestPage.Protocol)
	}
	responsePage := request("response")
	if responsePage.Protocol == nil || responsePage.Protocol.API != sessionproto.APIOpenAIChat ||
		responsePage.Protocol.StopReason != "stop" ||
		responsePage.Protocol.Transport != sessionproto.TransportSSE {
		t.Fatalf("response protocol=%#v", responsePage.Protocol)
	}
	timeline := request("timeline")
	if timeline.RequestProtocol == nil || timeline.RequestProtocol.API != sessionproto.APIMCP ||
		timeline.ResponseProtocol == nil || timeline.ResponseProtocol.API != sessionproto.APIOpenAIChat ||
		timeline.RequestProtocol == requestProtocol || timeline.ResponseProtocol == responseProtocol {
		t.Fatalf("timeline protocols request=%#v response=%#v",
			timeline.RequestProtocol, timeline.ResponseProtocol)
	}
}
