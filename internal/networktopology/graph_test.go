package networktopology

import (
	"strings"
	"testing"
	"time"
)

func TestBuildBatchA2A(t *testing.T) {
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	call := ProtocolCall{
		ID: "a2a-call-1", Protocol: ProtocolA2A, Operation: "message/send",
		ActualCall: true, ExchangeID: "exchange-1", FlowID: "flow-a",
		NetworkSessionID: "net-a", TerminalID: "T-A", AppID: "com.example.agent",
		ProcessPath: "/usr/bin/agent-a", ChatSessionID: "S-A1",
		Host: "agent-b.example", Path: "/a2a", JSONRPCID: "rpc-1",
		ContextID: "AC-1", TaskID: "AT-1", MessageID: "AM-1",
		Status: "completed", RequestObserved: true, ResponseObserved: true,
		StartedAt: now, FinishedAt: now, Confidence: ConfidenceConfirmed,
		Evidence: []string{"method=message/send"},
	}
	target := TargetResolution{
		Resolved: true, Confidence: ConfidenceConfirmed, Reason: "agent card matched",
		Node: Node{
			ID: "asset-agent-b", Type: NodeA2AAgent, Label: "Agent B",
			Host: "agent-b.example", Path: "/a2a", FirstSeen: now, LastSeen: now,
		},
	}
	batch := BuildBatch(call, target)
	if len(batch.Nodes) != 6 || len(batch.Relations) < 5 {
		t.Fatalf("batch nodes=%d relations=%d %#v", len(batch.Nodes), len(batch.Relations), batch)
	}
	if !hasRelation(batch.Relations, RelationA2ACall, "asset-agent-b") {
		t.Fatalf("missing resolved A2A relation: %#v", batch.Relations)
	}
	if !hasRelation(batch.Relations, RelationNetworkAccess, "") {
		t.Fatalf("missing network session relation: %#v", batch.Relations)
	}
	var ambiguousNetwork bool
	for _, relation := range batch.Relations {
		if relation.Kind == RelationNetworkAccess &&
			relation.Confidence == ConfidenceAmbiguous {
			ambiguousNetwork = true
		}
		if relation.SourceNodeID == "" || relation.TargetNodeID == "" ||
			relation.SourceNodeID == relation.TargetNodeID {
			t.Fatalf("invalid relation: %#v", relation)
		}
	}
	if !ambiguousNetwork {
		t.Fatalf("shared flow attribution must be ambiguous: %#v", batch.Relations)
	}
}

func TestBuildBatchMCP(t *testing.T) {
	now := time.Now().UTC()
	call := ProtocolCall{
		ID: "mcp-call-1", Protocol: ProtocolMCP, Operation: "tools/call",
		ActualCall: true, ExchangeID: "exchange-mcp", FlowID: "flow-b",
		TerminalID: "T-B", ChatSessionID: "S-B1", Host: "mcp.example", Path: "/mcp",
		JSONRPCID: "RPC-1", MCPSessionID: "session-1", ToolName: "search_issues",
		Status: "completed", StartedAt: now, FinishedAt: now,
		Confidence: ConfidenceConfirmed,
	}
	target := TargetResolution{
		Resolved: true, Confidence: ConfidenceConfirmed,
		Node: Node{
			ID: "asset-mcp", Type: NodeMCPServer, Label: "GitHub MCP",
			Host: "mcp.example", Path: "/mcp", FirstSeen: now, LastSeen: now,
		},
	}
	batch := BuildBatch(call, target)
	if !hasRelation(batch.Relations, RelationMCPCall, "asset-mcp") {
		t.Fatalf("missing MCP server relation: %#v", batch.Relations)
	}
	if !hasRelation(batch.Relations, RelationMCPCall, "") {
		t.Fatalf("missing MCP tool relation: %#v", batch.Relations)
	}
	var foundTool bool
	for _, node := range batch.Nodes {
		if node.Type == NodeMCPTool && node.Label == "search_issues" {
			foundTool = true
		}
	}
	if !foundTool {
		t.Fatalf("missing tool node: %#v", batch.Nodes)
	}
}

func TestA2AContextAndTaskIsolation(t *testing.T) {
	now := time.Now().UTC()
	first := ProtocolCall{
		ID: "call-1", Protocol: ProtocolA2A, Operation: "message/send",
		ActualCall: true, ExchangeID: "exchange-1", FlowID: "flow-1",
		TerminalID: "T-A", ChatSessionID: "S-A", Host: "agent-b.example", Path: "/a2a",
		ContextID: "AC-1", TaskID: "AT-1", MessageID: "AM-1",
		Confidence: ConfidenceConfirmed, StartedAt: now, FinishedAt: now,
	}
	second := first
	second.ID = "call-2"
	second.ExchangeID = "exchange-2"
	second.ContextID = "AC-2"
	second.TaskID = "AT-2"
	second.MessageID = "AM-2"
	firstBatch := BuildBatch(first, TargetResolution{})
	secondBatch := BuildBatch(second, TargetResolution{})
	var firstTaskID, secondTaskID string
	for _, node := range firstBatch.Nodes {
		if node.Type == NodeA2ATask {
			firstTaskID = node.ID
		}
	}
	for _, node := range secondBatch.Nodes {
		if node.Type == NodeA2ATask {
			secondTaskID = node.ID
		}
	}
	if firstTaskID == "" || secondTaskID == "" || firstTaskID == secondTaskID {
		t.Fatalf("task IDs not isolated: first=%q second=%q", firstTaskID, secondTaskID)
	}
	if firstBatch.Relations[0].ID == secondBatch.Relations[0].ID {
		t.Fatal("different call relations shared one ID")
	}
}

func hasRelation(relations []Relation, kind RelationKind, targetID string) bool {
	for _, relation := range relations {
		if relation.Kind != kind {
			continue
		}
		if targetID == "" || strings.EqualFold(relation.TargetNodeID, targetID) {
			return true
		}
	}
	return false
}
