package sandbox

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"time"
)

const (
	defaultTopologyContextNodes = 48
	defaultTopologyContextEdges = 96
)

// ProjectSessionTopology adds deterministic exchange nodes before model
// analysis. It does not persist model assertions.
func ProjectSessionTopology(
	previous SessionTopology,
	current []ToolExchange,
) SessionTopology {
	graph := cloneSessionTopology(previous)
	now := time.Now().UTC()
	if graph.CreatedAt.IsZero() {
		graph.CreatedAt = now
	}
	graph.UpdatedAt = now
	for _, exchange := range current {
		if graph.SessionID == "" {
			graph.SessionID = exchange.SessionID
		}
		upsertExchangeTopologyNode(&graph, exchange)
		if exchange.ID != "" {
			graph.CoveredExchangeIDs = appendUnique(graph.CoveredExchangeIDs, exchange.ID)
		}
	}
	ensureExchangeSequenceEdges(&graph)
	return graph
}

// MergeSessionTopology applies one completed model result to the canonical
// session graph and creates a new revision.
func MergeSessionTopology(
	previous SessionTopology,
	run Run,
	current []ToolExchange,
	entities []Entity,
	relations []Relation,
	findings []Finding,
) SessionTopology {
	graph := ProjectSessionTopology(previous, current)
	if graph.SessionID == "" {
		graph.SessionID = runFirstSession(run, current)
	}
	for _, entity := range entities {
		if strings.TrimSpace(entity.Key) == "" {
			continue
		}
		node := SessionTopologyNode{
			ID: topologyNodeID(entity.Kind, entity.Key), Kind: entity.Kind,
			Key: entity.Key, Label: entity.Label, Status: "observed",
			ExchangeIDs: []string{entity.ExchangeID},
			Evidence:    append([]string(nil), entity.Evidence...),
		}
		upsertTopologyNode(&graph, node)
		exchangeNode := topologyExchangeNodeIDForGraph(graph, entity.ExchangeID, current)
		if exchangeNode != "" {
			upsertTopologyEdge(&graph, SessionTopologyEdge{
				ID:   topologyEdgeID(exchangeNode, node.ID, "touches"),
				From: exchangeNode, To: node.ID, Kind: "touches",
				SourceExchangeID: entity.ExchangeID,
				Evidence:         append([]string(nil), entity.Evidence...), InferredBy: entity.InferredBy,
			})
		}
	}
	for _, relation := range relations {
		source := topologyExchangeNodeIDForGraph(graph, relation.SourceExchangeID, current)
		target := topologyExchangeNodeIDForGraph(graph, relation.TargetExchangeID, current)
		if source == "" || target == "" || source == target {
			continue
		}
		upsertTopologyEdge(&graph, SessionTopologyEdge{
			ID: topologyEdgeID(source, target, relation.Kind), From: source, To: target,
			Kind: relation.Kind, Confidence: relation.Confidence, Reason: relation.Reason,
			SourceExchangeID: relation.SourceExchangeID,
			TargetExchangeID: relation.TargetExchangeID,
			Evidence:         append([]string(nil), relation.Evidence...), InferredBy: relation.InferredBy,
		})
	}
	for _, finding := range findings {
		for _, exchangeID := range finding.ExchangeIDs {
			nodeID := topologyExchangeNodeIDForGraph(graph, exchangeID, current)
			for index := range graph.Nodes {
				if graph.Nodes[index].ID != nodeID {
					continue
				}
				if topologyRiskRank(finding.RiskLevel) > topologyRiskRank(graph.Nodes[index].RiskLevel) {
					graph.Nodes[index].RiskLevel = finding.RiskLevel
				}
				graph.Nodes[index].Status = finding.RiskLevel
				break
			}
		}
	}
	graph.CoveredExchangeIDs = appendUnique(graph.CoveredExchangeIDs, exchangeIDList(current)...)
	graph.ParentRevision = graph.Revision
	graph.Revision++
	graph.UpdatedAt = time.Now().UTC()
	sortSessionTopology(&graph)
	return graph
}

// SelectSessionTopologyContext returns a bounded neighborhood centered on the
// current exchanges and open risks. The full graph remains persisted.
func SelectSessionTopologyContext(
	graph SessionTopology,
	current []ToolExchange,
	nodeLimit, edgeLimit int,
) (SessionTopology, []string) {
	if nodeLimit <= 0 {
		nodeLimit = defaultTopologyContextNodes
	}
	if edgeLimit <= 0 {
		edgeLimit = defaultTopologyContextEdges
	}
	selected := make(map[string]bool)
	reasons := make(map[string]string)
	for _, exchange := range current {
		nodeID := topologyExchangeNodeID(graph.SessionID, exchange.CallID)
		if nodeID == "" {
			continue
		}
		selected[nodeID] = true
		reasons[nodeID] = "current_exchange"
	}
	for _, node := range graph.Nodes {
		if node.RiskLevel == "medium" || node.RiskLevel == "high" {
			if len(selected) >= nodeLimit {
				break
			}
			selected[node.ID] = true
			reasons[node.ID] = "open_risk"
		}
	}
	adjacency := topologyAdjacency(graph.Edges)
	for depth := 0; depth < 2; depth++ {
		frontier := make([]string, 0, len(selected))
		for nodeID := range selected {
			frontier = append(frontier, nodeID)
		}
		sort.Strings(frontier)
		for _, nodeID := range frontier {
			for _, neighbor := range adjacency[nodeID] {
				if selected[neighbor] {
					continue
				}
				if len(selected) >= nodeLimit {
					break
				}
				selected[neighbor] = true
				reasons[neighbor] = "related_neighborhood"
			}
		}
	}
	result := SessionTopology{
		SessionID: graph.SessionID, ExecutionKey: graph.ExecutionKey,
		Revision: graph.Revision, ParentRevision: graph.ParentRevision,
		CreatedAt: graph.CreatedAt, UpdatedAt: graph.UpdatedAt,
	}
	for _, node := range graph.Nodes {
		if selected[node.ID] {
			result.Nodes = append(result.Nodes, node)
		}
	}
	for _, edge := range graph.Edges {
		if len(result.Edges) >= edgeLimit {
			break
		}
		if selected[edge.From] && selected[edge.To] {
			result.Edges = append(result.Edges, edge)
		}
	}
	sortSessionTopology(&result)
	selectionReasons := make([]string, 0, len(selected))
	for nodeID, reason := range reasons {
		selectionReasons = append(selectionReasons, nodeID+":"+reason)
	}
	sort.Strings(selectionReasons)
	return result, selectionReasons
}

func upsertExchangeTopologyNode(graph *SessionTopology, exchange ToolExchange) {
	callID := strings.TrimSpace(exchange.CallID)
	if callID == "" {
		callID = strings.TrimSpace(exchange.ID)
	}
	if callID == "" {
		return
	}
	kind := CapabilityFor(exchange.ToolName).Category
	if kind == "" {
		kind = "tool"
	}
	label := firstNonEmpty(exchange.ToolName, kind)
	node := SessionTopologyNode{
		ID: topologyExchangeNodeID(graph.SessionID, callID), Kind: "exchange",
		Key: "exchange:" + callID, Label: label, Status: exchange.ResultStatus,
		Sequence: exchange.Sequence, RiskLevel: exchange.ExistingRisk, ExchangeIDs: []string{exchange.ID},
		Evidence: []string{"tool=" + exchange.ToolName, "capability=" + kind},
	}
	upsertTopologyNode(graph, node)
}

func upsertTopologyNode(graph *SessionTopology, node SessionTopologyNode) {
	for index := range graph.Nodes {
		if graph.Nodes[index].ID != node.ID {
			continue
		}
		graph.Nodes[index].ExchangeIDs = appendUnique(graph.Nodes[index].ExchangeIDs, node.ExchangeIDs...)
		graph.Nodes[index].Evidence = appendUnique(graph.Nodes[index].Evidence, node.Evidence...)
		if topologyRiskRank(node.RiskLevel) > topologyRiskRank(graph.Nodes[index].RiskLevel) {
			graph.Nodes[index].RiskLevel = node.RiskLevel
		}
		if node.Status != "" {
			graph.Nodes[index].Status = node.Status
		}
		if node.Label != "" {
			graph.Nodes[index].Label = node.Label
		}
		return
	}
	graph.Nodes = append(graph.Nodes, node)
}

func upsertTopologyEdge(graph *SessionTopology, edge SessionTopologyEdge) {
	if edge.From == "" || edge.To == "" || edge.From == edge.To {
		return
	}
	for index := range graph.Edges {
		if graph.Edges[index].ID != edge.ID {
			continue
		}
		graph.Edges[index].Evidence = appendUnique(graph.Edges[index].Evidence, edge.Evidence...)
		if edge.Confidence > graph.Edges[index].Confidence {
			graph.Edges[index].Confidence = edge.Confidence
		}
		graph.Edges[index].Reason = firstNonEmpty(edge.Reason, graph.Edges[index].Reason)
		return
	}
	graph.Edges = append(graph.Edges, edge)
}

func ensureExchangeSequenceEdges(graph *SessionTopology) {
	exchanges := make([]SessionTopologyNode, 0)
	for _, node := range graph.Nodes {
		if node.Kind == "exchange" {
			exchanges = append(exchanges, node)
		}
	}
	sort.SliceStable(exchanges, func(i, j int) bool {
		if exchanges[i].Sequence != exchanges[j].Sequence {
			return exchanges[i].Sequence < exchanges[j].Sequence
		}
		return exchanges[i].ID < exchanges[j].ID
	})
	for index := 1; index < len(exchanges); index++ {
		edge := SessionTopologyEdge{
			ID:   topologyEdgeID(exchanges[index-1].ID, exchanges[index].ID, "sequence"),
			From: exchanges[index-1].ID, To: exchanges[index].ID, Kind: "sequence",
			Evidence: []string{"call order"}, InferredBy: "deterministic",
		}
		upsertTopologyEdge(graph, edge)
	}
}

func cloneSessionTopology(graph SessionTopology) SessionTopology {
	result := graph
	result.Nodes = append([]SessionTopologyNode(nil), graph.Nodes...)
	for index := range result.Nodes {
		result.Nodes[index].ExchangeIDs = append([]string(nil), result.Nodes[index].ExchangeIDs...)
		result.Nodes[index].Evidence = append([]string(nil), result.Nodes[index].Evidence...)
	}
	result.Edges = append([]SessionTopologyEdge(nil), graph.Edges...)
	for index := range result.Edges {
		result.Edges[index].Evidence = append([]string(nil), result.Edges[index].Evidence...)
	}
	result.CoveredExchangeIDs = append([]string(nil), graph.CoveredExchangeIDs...)
	return result
}

func sortSessionTopology(graph *SessionTopology) {
	sort.SliceStable(graph.Nodes, func(i, j int) bool {
		if graph.Nodes[i].Kind != graph.Nodes[j].Kind {
			return graph.Nodes[i].Kind < graph.Nodes[j].Kind
		}
		return graph.Nodes[i].ID < graph.Nodes[j].ID
	})
	sort.SliceStable(graph.Edges, func(i, j int) bool {
		return graph.Edges[i].ID < graph.Edges[j].ID
	})
	graph.CoveredExchangeIDs = appendUnique(nil, graph.CoveredExchangeIDs...)
}

func topologyAdjacency(edges []SessionTopologyEdge) map[string][]string {
	result := make(map[string][]string)
	for _, edge := range edges {
		result[edge.From] = appendUnique(result[edge.From], edge.To)
		result[edge.To] = appendUnique(result[edge.To], edge.From)
	}
	for key := range result {
		sort.Strings(result[key])
	}
	return result
}

func topologyExchangeCallKey(exchangeID string, exchanges []ToolExchange) string {
	for _, exchange := range exchanges {
		if exchange.ID == exchangeID {
			return firstNonEmpty(exchange.CallID, exchange.ID)
		}
	}
	return ""
}

func topologyExchangeNodeIDForGraph(graph SessionTopology, exchangeID string, current []ToolExchange) string {
	for _, node := range graph.Nodes {
		if node.Kind != "exchange" {
			continue
		}
		for _, id := range node.ExchangeIDs {
			if id == exchangeID {
				return node.ID
			}
		}
	}
	return topologyExchangeNodeID(graph.SessionID, topologyExchangeCallKey(exchangeID, current))
}

func topologyExchangeNodeID(sessionID, callID string) string {
	if strings.TrimSpace(callID) == "" {
		return ""
	}
	return topologyNodeID("exchange", sessionID+"\x00"+callID)
}

func topologyNodeID(kind, key string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(kind) + "\x00" + strings.TrimSpace(key)))
	return "topo-node-" + hex.EncodeToString(sum[:12])
}

func topologyEdgeID(from, to, kind string) string {
	sum := sha256.Sum256([]byte(from + "\x00" + kind + "\x00" + to))
	return "topo-edge-" + hex.EncodeToString(sum[:12])
}

func topologyRiskRank(value string) int {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "high":
		return 3
	case "medium", "unknown":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func EncodeSessionTopologyForModel(graph SessionTopology) json.RawMessage {
	payload, _ := json.Marshal(graph)
	return payload
}

func DiffSessionTopology(from, to SessionTopology) SessionTopologyDiff {
	result := SessionTopologyDiff{
		SessionID: to.SessionID, FromRevision: from.Revision, ToRevision: to.Revision,
		AddedNodeIDs: []string{}, RemovedNodeIDs: []string{},
		AddedEdgeIDs: []string{}, RemovedEdgeIDs: []string{},
	}
	fromNodes, toNodes := make(map[string]bool), make(map[string]bool)
	for _, node := range from.Nodes {
		fromNodes[node.ID] = true
	}
	for _, node := range to.Nodes {
		toNodes[node.ID] = true
		if !fromNodes[node.ID] {
			result.AddedNodeIDs = append(result.AddedNodeIDs, node.ID)
		}
	}
	for nodeID := range fromNodes {
		if !toNodes[nodeID] {
			result.RemovedNodeIDs = append(result.RemovedNodeIDs, nodeID)
		}
	}
	fromEdges, toEdges := make(map[string]bool), make(map[string]bool)
	for _, edge := range from.Edges {
		fromEdges[edge.ID] = true
	}
	for _, edge := range to.Edges {
		toEdges[edge.ID] = true
		if !fromEdges[edge.ID] {
			result.AddedEdgeIDs = append(result.AddedEdgeIDs, edge.ID)
		}
	}
	for edgeID := range fromEdges {
		if !toEdges[edgeID] {
			result.RemovedEdgeIDs = append(result.RemovedEdgeIDs, edgeID)
		}
	}
	sort.Strings(result.AddedNodeIDs)
	sort.Strings(result.RemovedNodeIDs)
	sort.Strings(result.AddedEdgeIDs)
	sort.Strings(result.RemovedEdgeIDs)
	return result
}

func topologyMissingExchangeIDs(graph SessionTopology, exchanges []ToolExchange) []string {
	covered := make(map[string]bool, len(graph.CoveredExchangeIDs))
	for _, exchangeID := range graph.CoveredExchangeIDs {
		covered[exchangeID] = true
	}
	result := make([]string, 0)
	for _, exchange := range exchanges {
		if exchange.ID != "" && !covered[exchange.ID] {
			result = append(result, exchange.ID)
		}
	}
	return result
}
