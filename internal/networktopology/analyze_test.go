package networktopology

import (
	"strings"
	"testing"
	"time"
)

func TestAnalyzeA2AJSONRPC(t *testing.T) {
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	analysis := Analyze(Exchange{
		ExchangeID: "exchange-a2a", FlowID: "flow-a", NetworkSessionID: "net-a",
		TerminalID: "T-A", AppID: "agent-a", ProcessPath: "/usr/bin/agent-a",
		ChatSessionID: "S-A1", Method: "POST", Host: "agent-b.example", Path: "/a2a",
		StatusCode: 200, ObservedAt: now,
		RequestHeaders:  map[string][]string{"Content-Type": {"application/json"}},
		ResponseHeaders: map[string][]string{"Content-Type": {"application/json"}},
		RequestBody: []byte(`{
			"jsonrpc":"2.0","id":"rpc-a2a-1","method":"message/send",
			"params":{"message":{"messageId":"AM-1","contextId":"AC-1","taskId":"AT-1"}}
		}`),
		ResponseBody: []byte(`{
			"jsonrpc":"2.0","id":"rpc-a2a-1",
			"result":{"id":"AT-1","contextId":"AC-1","status":{"state":"completed"}}
		}`),
	})
	if len(analysis.Calls) != 1 || len(analysis.Gaps) != 0 {
		t.Fatalf("analysis = %#v", analysis)
	}
	call := analysis.Calls[0]
	if call.Protocol != ProtocolA2A || call.Operation != "message/send" ||
		call.ContextID != "AC-1" || call.TaskID != "AT-1" ||
		call.MessageID != "AM-1" || call.JSONRPCID != "rpc-a2a-1" ||
		call.Confidence != ConfidenceConfirmed || !call.ActualCall ||
		call.Status != "completed" {
		t.Fatalf("call = %#v", call)
	}
}

func TestAnalyzeA2ASSEAggregatesTaskIdentity(t *testing.T) {
	analysis := Analyze(Exchange{
		ExchangeID: "exchange-a2a-sse", FlowID: "flow-a", ChatSessionID: "S-A1",
		Method: "POST", Host: "agent-b.example", Path: "/a2a",
		StatusCode: 200, ObservedAt: time.Now().UTC(),
		RequestHeaders:  map[string][]string{"Content-Type": {"application/json"}},
		ResponseHeaders: map[string][]string{"Content-Type": {"text/event-stream"}},
		RequestBody:     []byte(`{"jsonrpc":"2.0","id":"rpc-1","method":"message/stream","params":{"message":{"messageId":"AM-1","contextId":"AC-1"}}}`),
		ResponseBody: []byte(
			"data: {\"jsonrpc\":\"2.0\",\"id\":\"rpc-1\",\"result\":{\"id\":\"AT-1\",\"contextId\":\"AC-1\",\"status\":{\"state\":\"working\"}}}\n\n" +
				"data: {\"jsonrpc\":\"2.0\",\"id\":\"rpc-1\",\"result\":{\"id\":\"AT-1\",\"contextId\":\"AC-1\",\"status\":{\"state\":\"completed\"},\"final\":true}}\n\n",
		),
	})
	if len(analysis.Calls) != 1 {
		t.Fatalf("analysis = %#v", analysis)
	}
	call := analysis.Calls[0]
	if call.Operation != "message/stream" || call.ContextID != "AC-1" ||
		call.TaskID != "AT-1" || call.MessageID != "AM-1" ||
		call.Status != "completed" || call.Confidence != ConfidenceConfirmed {
		t.Fatalf("call = %#v", call)
	}
}

func TestAnalyzeMCPToolCall(t *testing.T) {
	analysis := Analyze(Exchange{
		ExchangeID: "exchange-mcp", FlowID: "flow-b", NetworkSessionID: "net-b",
		TerminalID: "T-B", ChatSessionID: "S-B1",
		Method: "POST", Host: "mcp.example", Path: "/mcp",
		StatusCode: 200, ObservedAt: time.Now().UTC(),
		RequestHeaders: map[string][]string{
			"Content-Type":   {"application/json"},
			"Mcp-Session-Id": {"MCP-SESSION-1"},
		},
		ResponseHeaders: map[string][]string{"Content-Type": {"application/json"}},
		RequestBody:     []byte(`{"jsonrpc":"2.0","id":"RPC-1","method":"tools/call","params":{"name":"search_issues","arguments":{"q":"topology"}}}`),
		ResponseBody:    []byte(`{"jsonrpc":"2.0","id":"RPC-1","result":{"content":[{"type":"text","text":"ok"}]}}`),
	})
	if len(analysis.Calls) != 1 || len(analysis.Gaps) != 0 {
		t.Fatalf("analysis = %#v", analysis)
	}
	call := analysis.Calls[0]
	if call.Protocol != ProtocolMCP || call.Operation != "tools/call" ||
		call.JSONRPCID != "RPC-1" || call.MCPSessionID != "MCP-SESSION-1" ||
		call.ToolName != "search_issues" || !call.ActualCall ||
		call.Confidence != ConfidenceConfirmed || call.Status != "completed" {
		t.Fatalf("call = %#v", call)
	}
}

func TestAnalyzeMCPInitializeServerName(t *testing.T) {
	analysis := Analyze(Exchange{
		ExchangeID: "exchange-init", FlowID: "flow-b", ChatSessionID: "S-B1",
		Method: "POST", Host: "mcp.example", Path: "/mcp", StatusCode: 200,
		ObservedAt: time.Now().UTC(),
		RequestHeaders: map[string][]string{
			"Content-Type":   {"application/json"},
			"Mcp-Session-Id": {"MCP-SESSION-1"},
		},
		ResponseHeaders: map[string][]string{"Content-Type": {"application/json"}},
		RequestBody:     []byte(`{"jsonrpc":"2.0","id":"init-1","method":"initialize","params":{"protocolVersion":"2025-06-18"}}`),
		ResponseBody:    []byte(`{"jsonrpc":"2.0","id":"init-1","result":{"serverInfo":{"name":"GitHub MCP","version":"1.0.0"}}}`),
	})
	if len(analysis.Calls) != 1 {
		t.Fatalf("analysis = %#v", analysis)
	}
	call := analysis.Calls[0]
	if call.Operation != "initialize" || call.ServerName != "GitHub MCP" ||
		call.MCPSessionID != "MCP-SESSION-1" || call.ActualCall {
		t.Fatalf("call = %#v", call)
	}
}

func TestAnalyzeMCPParallelRequestIDsRemainIndependent(t *testing.T) {
	base := Exchange{
		FlowID: "flow-parallel", Method: "POST", Host: "mcp.example", Path: "/mcp",
		StatusCode: 200, ObservedAt: time.Now().UTC(),
		RequestHeaders: map[string][]string{
			"Content-Type":   {"application/json"},
			"Mcp-Session-Id": {"MCP-PARALLEL"},
		},
		ResponseHeaders: map[string][]string{"Content-Type": {"application/json"}},
	}
	first := base
	first.ExchangeID = "exchange-rpc-1"
	first.RequestBody = []byte(`{"jsonrpc":"2.0","id":"RPC-1","method":"tools/call","params":{"name":"search"}}`)
	first.ResponseBody = []byte(`{"jsonrpc":"2.0","id":"RPC-1","result":{"content":[]}}`)
	second := base
	second.ExchangeID = "exchange-rpc-2"
	second.RequestBody = []byte(`{"jsonrpc":"2.0","id":"RPC-2","method":"tools/call","params":{"name":"read"}}`)
	second.ResponseBody = []byte(`{"jsonrpc":"2.0","id":"RPC-2","error":{"message":"denied"}}`)
	firstAnalysis := Analyze(first)
	secondAnalysis := Analyze(second)
	if len(firstAnalysis.Calls) != 1 || len(secondAnalysis.Calls) != 1 {
		t.Fatalf("parallel analyses = %#v %#v", firstAnalysis, secondAnalysis)
	}
	if firstAnalysis.Calls[0].ID == secondAnalysis.Calls[0].ID ||
		firstAnalysis.Calls[0].JSONRPCID != "RPC-1" ||
		secondAnalysis.Calls[0].JSONRPCID != "RPC-2" ||
		firstAnalysis.Calls[0].ToolName != "search" ||
		secondAnalysis.Calls[0].ToolName != "read" ||
		secondAnalysis.Calls[0].Status != "error" {
		t.Fatalf("parallel calls = %#v %#v", firstAnalysis.Calls, secondAnalysis.Calls)
	}
}

func TestAnalyzeMismatchedJSONRPCResponseIDDoesNotMarkCallCompleted(t *testing.T) {
	for _, test := range []struct {
		name        string
		host        string
		path        string
		request     string
		response    string
		protocol    Protocol
		requestID   string
		responseID  string
		expectedGap string
	}{
		{
			name: "A2A", host: "agent-b.example", path: "/a2a", protocol: ProtocolA2A,
			request:    `{"jsonrpc":"2.0","id":"rpc-a2a-1","method":"message/send","params":{"message":{"contextId":"AC-1","taskId":"AT-1"}}}`,
			response:   `{"jsonrpc":"2.0","id":"rpc-a2a-2","result":{"id":"AT-1","contextId":"AC-1","status":{"state":"completed"}}}`,
			requestID:  "rpc-a2a-1",
			responseID: "rpc-a2a-2",
		},
		{
			name: "MCP", host: "mcp.example", path: "/mcp", protocol: ProtocolMCP,
			request:    `{"jsonrpc":"2.0","id":"RPC-1","method":"tools/call","params":{"name":"search"}}`,
			response:   `{"jsonrpc":"2.0","id":"RPC-2","result":{"content":[]}}`,
			requestID:  "RPC-1",
			responseID: "RPC-2",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			analysis := Analyze(Exchange{
				ExchangeID: "exchange-mismatch", FlowID: "flow-mismatch",
				TerminalID: "T-A", ChatSessionID: "S-A1",
				Method: "POST", Host: test.host, Path: test.path, StatusCode: 200,
				ObservedAt:       time.Now().UTC(),
				RequestHeaders:   map[string][]string{"Content-Type": {"application/json"}},
				ResponseHeaders:  map[string][]string{"Content-Type": {"application/json"}},
				RequestBody:      []byte(test.request),
				ResponseBody:     []byte(test.response),
				NetworkSessionID: "net-mismatch",
			})
			if len(analysis.Calls) != 1 || len(analysis.Gaps) != 1 {
				t.Fatalf("analysis = %#v", analysis)
			}
			call := analysis.Calls[0]
			if call.Protocol != test.protocol || call.JSONRPCID != test.requestID ||
				call.Status != "pending" || call.ResponseObserved {
				t.Fatalf("call = %#v", call)
			}
			if analysis.Gaps[0].Code != "response_id_mismatch" ||
				!strings.Contains(analysis.Gaps[0].Reason, test.responseID) {
				t.Fatalf("gap = %#v", analysis.Gaps[0])
			}
		})
	}
}

func TestAnalyzeMalformedProtocolBodyRecordsCoverageGap(t *testing.T) {
	analysis := Analyze(Exchange{
		ExchangeID: "exchange-bad", FlowID: "flow-bad", Method: "POST",
		Host: "agent.example", Path: "/a2a", StatusCode: 400,
		ObservedAt:     time.Now().UTC(),
		RequestHeaders: map[string][]string{"Content-Type": {"application/json"}},
		RequestBody:    []byte(`{"jsonrpc":"2.0","method":"message/send"`),
	})
	if len(analysis.Calls) != 0 || len(analysis.Gaps) != 1 {
		t.Fatalf("analysis = %#v", analysis)
	}
	if analysis.Gaps[0].Code != "request_parse_error" ||
		analysis.Gaps[0].Protocol != ProtocolA2A {
		t.Fatalf("gap = %#v", analysis.Gaps[0])
	}
}

func TestAnalyzeIgnoresUnrelatedJSON(t *testing.T) {
	analysis := Analyze(Exchange{
		ExchangeID: "exchange-other", Method: "POST",
		Host: "example.com", Path: "/settings", StatusCode: 200,
		ObservedAt:      time.Now().UTC(),
		RequestHeaders:  map[string][]string{"Content-Type": {"application/json"}},
		RequestBody:     []byte(`{"theme":"dark"}`),
		ResponseHeaders: map[string][]string{"Content-Type": {"application/json"}},
		ResponseBody:    []byte(`{"saved":true}`),
	})
	if !analysis.Empty() {
		t.Fatalf("unrelated JSON produced %#v", analysis)
	}
}

func TestAnalyzeDoesNotClassifyAnthropicMessagesAsMCP(t *testing.T) {
	analysis := Analyze(Exchange{
		ExchangeID: "exchange-anthropic", Method: "POST",
		Host: "api.anthropic.com", Path: "/v1/messages", StatusCode: 200,
		ObservedAt:      time.Now().UTC(),
		RequestHeaders:  map[string][]string{"Content-Type": {"application/json"}},
		RequestBody:     []byte(`{"model":"claude-sonnet","messages":[{"role":"user","content":"hello"}]}`),
		ResponseHeaders: map[string][]string{"Content-Type": {"application/json"}},
		ResponseBody:    []byte(`{"content":[{"type":"text","text":"hello"}]}`),
	})
	if !analysis.Empty() {
		t.Fatalf("Anthropic messages were classified as MCP: %#v", analysis)
	}
}
