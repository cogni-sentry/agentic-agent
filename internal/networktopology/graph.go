package networktopology

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type TargetResolution struct {
	Node       Node
	Resolved   bool
	Confidence Confidence
	Reason     string
}

type Batch struct {
	Nodes     []Node
	Relations []Relation
	Calls     []ProtocolCall
	Gaps      []CoverageGap
}

func BuildBatch(call ProtocolCall, target TargetResolution) Batch {
	return BuildBatchWithSource(call, TargetResolution{}, target)
}

func BuildBatchWithSource(
	call ProtocolCall,
	source TargetResolution,
	target TargetResolution,
) Batch {
	result := Batch{Calls: []ProtocolCall{call}}
	if strings.TrimSpace(call.ID) == "" {
		return result
	}
	now := call.FinishedAt
	if now.IsZero() {
		now = call.StartedAt
	}

	terminal := Node{
		ID:         terminalNodeID(call.TerminalID),
		Type:       NodeTerminal,
		Label:      firstNonEmpty(call.TerminalID, "Unknown terminal"),
		TerminalID: call.TerminalID,
		Status:     "observed",
		FirstSeen:  now,
		LastSeen:   now,
	}
	executionLabel := firstNonEmpty(
		strings.TrimSpace(filepath.Base(call.ProcessPath)),
		call.AppID,
		"AI Agent",
	)
	execution := Node{
		ID:               executionNodeID(call),
		Type:             NodeAgentExecution,
		Label:            executionLabel,
		SubLabel:         call.ProcessPath,
		TerminalID:       call.TerminalID,
		AgentExecutionID: executionNodeID(call),
		Status:           "observed",
		FirstSeen:        now,
		LastSeen:         now,
		Attributes: map[string]string{
			"app_id":          call.AppID,
			"process_path":    call.ProcessPath,
			"chat_session_id": call.ChatSessionID,
			"flow_id":         call.FlowID,
		},
	}
	session := Node{
		ID:               sessionNodeID(call),
		Type:             NodeSession,
		Label:            firstNonEmpty(call.ChatSessionID, "Unattributed session"),
		TerminalID:       call.TerminalID,
		AgentExecutionID: execution.ID,
		SessionID:        call.ChatSessionID,
		Status:           "observed",
		FirstSeen:        now,
		LastSeen:         now,
	}
	result.Nodes = append(result.Nodes, terminal, execution, session)
	if source.Resolved && source.Node.ID != "" {
		sourceNode := source.Node
		result.Nodes = append(result.Nodes, sourceNode)
		result.Relations = append(result.Relations,
			newRelation(terminal.ID, sourceNode.ID, RelationContains, "", "",
				ConfidenceConfirmed, call, now, []string{source.Reason}),
			newRelation(sourceNode.ID, execution.ID, RelationStarts, "", "",
				ConfidenceConfirmed, call, now, []string{"registered asset identity matched execution identity"}),
		)
	} else {
		result.Relations = append(result.Relations,
			newRelation(terminal.ID, execution.ID, RelationContains, "", "",
				ConfidenceConfirmed, call, now, nil),
		)
	}
	sessionConfidence := ConfidenceConfirmed
	if call.ChatSessionID == "" || call.SessionInferred {
		sessionConfidence = ConfidenceInferred
	}
	result.Relations = append(result.Relations,
		newRelation(execution.ID, session.ID, RelationStarts, "", "",
			sessionConfidence, call, now, nil),
	)

	if call.NetworkSessionID != "" {
		network := Node{
			ID:               networkSessionNodeID(call.NetworkSessionID),
			Type:             NodeNetworkSession,
			Label:            call.NetworkSessionID,
			TerminalID:       call.TerminalID,
			AgentExecutionID: execution.ID,
			SessionID:        call.ChatSessionID,
			Host:             call.Host,
			Path:             call.Path,
			Status:           call.Status,
			FirstSeen:        now,
			LastSeen:         now,
		}
		result.Nodes = append(result.Nodes, network)
		result.Relations = append(result.Relations,
			newRelation(session.ID, network.ID, RelationNetworkAccess, "", "",
				ConfidenceAmbiguous, call, now, []string{
					"network session is transport evidence; shared HTTP/2 flows may contain multiple sessions",
				}))
	}

	endpointNode := target.Node
	if endpointNode.ID == "" {
		endpointNode = endpointTargetNode(call)
	}
	targetConfidence := target.Confidence
	if targetConfidence == "" {
		if target.Resolved {
			targetConfidence = ConfidenceConfirmed
		} else {
			targetConfidence = ConfidenceInferred
		}
	}
	if !target.Resolved {
		result.Gaps = append(result.Gaps, CoverageGap{
			ID: coverageGapID(call, "unresolved_target"), Protocol: call.Protocol,
			Code: "unresolved_target", Reason: firstNonEmpty(target.Reason, "target asset was not resolved"),
			ExchangeID: call.ExchangeID, FlowID: call.FlowID,
			TerminalID: call.TerminalID, ObservedAt: now,
		})
	}

	switch call.Protocol {
	case ProtocolA2A:
		if call.ActualCall {
			task := Node{
				ID:         a2aTaskNodeID(call),
				Type:       NodeA2ATask,
				Label:      firstNonEmpty(call.TaskID, call.ContextID, call.MessageID, call.Operation),
				SubLabel:   call.Operation,
				TerminalID: call.TerminalID,
				SessionID:  call.ChatSessionID,
				Host:       call.Host,
				Path:       call.Path,
				Status:     call.Status,
				FirstSeen:  now,
				LastSeen:   now,
				Attributes: map[string]string{
					"context_id": call.ContextID,
					"task_id":    call.TaskID,
					"message_id": call.MessageID,
				},
			}
			result.Nodes = append(result.Nodes, task)
			result.Relations = append(result.Relations,
				newRelation(session.ID, task.ID, RelationA2ACall, call.Protocol, call.Operation,
					call.Confidence, call, now, call.Evidence))
			if endpointNode.Type == NodeA2AAgent && target.Resolved {
				result.Nodes = append(result.Nodes, endpointNode)
				result.Relations = append(result.Relations,
					newRelation(task.ID, endpointNode.ID, RelationA2ACall, call.Protocol, call.Operation,
						targetConfidence, call, now, []string{target.Reason, "endpoint matched agent card"}))
			} else {
				result.Nodes = append(result.Nodes, endpointNode)
				result.Relations = append(result.Relations,
					newRelation(task.ID, endpointNode.ID, RelationA2ACall, call.Protocol, call.Operation,
						targetConfidence, call, now, []string{target.Reason, "target agent unresolved"}))
			}
		} else {
			result.Nodes = append(result.Nodes, endpointNode)
			result.Relations = append(result.Relations,
				newRelation(session.ID, endpointNode.ID, RelationNetworkAccess, call.Protocol, call.Operation,
					targetConfidence, call, now, call.Evidence))
		}
	case ProtocolMCP:
		server := endpointNode
		result.Nodes = append(result.Nodes, server)
		result.Relations = append(result.Relations,
			newRelation(session.ID, server.ID, RelationMCPCall, call.Protocol, call.Operation,
				targetConfidence, call, now, call.Evidence))
		if call.ToolName != "" {
			tool := Node{
				ID:         mcpToolNodeID(server.ID, call.ToolName),
				Type:       NodeMCPTool,
				Label:      call.ToolName,
				SubLabel:   call.Operation,
				TerminalID: call.TerminalID,
				Host:       call.Host,
				Path:       call.Path,
				Status:     call.Status,
				FirstSeen:  now,
				LastSeen:   now,
				Attributes: map[string]string{"request_id": call.JSONRPCID},
			}
			result.Nodes = append(result.Nodes, tool)
			result.Relations = append(result.Relations,
				newRelation(server.ID, tool.ID, RelationMCPCall, call.Protocol, call.Operation,
					targetConfidence, call, now, call.Evidence))
		}
	}
	result.Nodes = dedupeNodes(result.Nodes)
	result.Relations = dedupeRelations(result.Relations)
	return result
}

func endpointTargetNode(call ProtocolCall) Node {
	return Node{
		ID:         endpointNodeID(call.Host, call.Path),
		Type:       NodeEndpoint,
		Label:      firstNonEmpty(call.Host, "Unknown endpoint"),
		SubLabel:   call.Path,
		TerminalID: call.TerminalID,
		Host:       call.Host,
		Path:       call.Path,
		Status:     call.Status,
		FirstSeen:  call.StartedAt,
		LastSeen:   call.FinishedAt,
		Attributes: map[string]string{
			"protocol":  string(call.Protocol),
			"operation": call.Operation,
		},
	}
}

func newRelation(
	source, target string,
	kind RelationKind,
	protocol Protocol,
	operation string,
	confidence Confidence,
	call ProtocolCall,
	at time.Time,
	evidence []string,
) Relation {
	if confidence == "" {
		confidence = ConfidenceInferred
	}
	relation := Relation{
		SourceNodeID: source, TargetNodeID: target, Kind: kind,
		Protocol: protocol, Operation: operation, Direction: "outbound",
		Confidence: confidence, FlowID: call.FlowID,
		NetworkSessionID: call.NetworkSessionID,
		AgentExecutionID: executionNodeID(call),
		SourceSessionID:  call.ChatSessionID,
		A2AContextID:     call.ContextID, A2ATaskID: call.TaskID,
		MCPSessionID: call.MCPSessionID, MCPRequestID: call.JSONRPCID,
		Status: call.Status, FirstSeen: at, LastSeen: at, CallCount: 1,
		Evidence: sortedUniqueStrings(append(append([]string(nil), evidence...), call.Evidence...)),
	}
	relation.ID = relationID(relation)
	return relation
}

func relationID(relation Relation) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{
		relation.SourceNodeID, relation.TargetNodeID, string(relation.Kind),
		string(relation.Protocol), relation.Operation, relation.FlowID,
		relation.SourceSessionID, relation.A2AContextID, relation.A2ATaskID,
		relation.MCPSessionID, relation.MCPRequestID,
	}, "\x00")))
	return "relation-" + hex.EncodeToString(sum[:12])
}

func terminalNodeID(terminalID string) string {
	return "terminal-" + stableHash("terminal", terminalID)
}

func executionNodeID(call ProtocolCall) string {
	return "execution-" + stableHash(
		"execution", call.TerminalID, call.AppID, call.ProcessPath, call.ChatSessionID,
	)
}

func sessionNodeID(call ProtocolCall) string {
	return "session-" + stableHash("session", call.TerminalID, call.ChatSessionID, call.FlowID)
}

func networkSessionNodeID(id string) string {
	return "network-session-" + stableHash("network-session", id)
}

func a2aTaskNodeID(call ProtocolCall) string {
	return "a2a-task-" + stableHash(
		"a2a-task", call.Host, call.ContextID, call.TaskID, call.MessageID, call.ExchangeID,
	)
}

func endpointNodeID(host, path string) string {
	return "endpoint-" + stableHash("endpoint", host, normalizePath(path))
}

func mcpToolNodeID(serverID, tool string) string {
	return "mcp-tool-" + stableHash("mcp-tool", serverID, tool)
}

func coverageGapID(call ProtocolCall, code string) string {
	return "coverage-" + stableHash("coverage", call.ExchangeID, call.FlowID, code)
}

func stableHash(prefix string, values ...string) string {
	parts := make([]string, 0, len(values)+1)
	parts = append(parts, prefix)
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			parts = append(parts, strings.ToLower(value))
		}
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:12])
}

func dedupeNodes(nodes []Node) []Node {
	byID := make(map[string]Node, len(nodes))
	for _, node := range nodes {
		if node.ID == "" {
			continue
		}
		if existing, ok := byID[node.ID]; ok {
			if existing.FirstSeen.IsZero() || (!node.FirstSeen.IsZero() && node.FirstSeen.Before(existing.FirstSeen)) {
				existing.FirstSeen = node.FirstSeen
			}
			if node.LastSeen.After(existing.LastSeen) {
				existing.LastSeen = node.LastSeen
			}
			byID[node.ID] = existing
			continue
		}
		byID[node.ID] = node
	}
	ids := make([]string, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	result := make([]Node, 0, len(ids))
	for _, id := range ids {
		result = append(result, byID[id])
	}
	return result
}

func dedupeRelations(relations []Relation) []Relation {
	byID := make(map[string]Relation, len(relations))
	for _, relation := range relations {
		if relation.ID == "" {
			continue
		}
		if existing, ok := byID[relation.ID]; ok {
			existing.CallCount += relation.CallCount
			if relation.FirstSeen.Before(existing.FirstSeen) || existing.FirstSeen.IsZero() {
				existing.FirstSeen = relation.FirstSeen
			}
			if relation.LastSeen.After(existing.LastSeen) {
				existing.LastSeen = relation.LastSeen
			}
			existing.Evidence = sortedUniqueStrings(append(existing.Evidence, relation.Evidence...))
			byID[relation.ID] = existing
			continue
		}
		byID[relation.ID] = relation
	}
	ids := make([]string, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	result := make([]Relation, 0, len(ids))
	for _, id := range ids {
		result = append(result, byID[id])
	}
	return result
}
