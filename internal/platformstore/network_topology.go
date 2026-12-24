package platformstore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"agentic-agent/internal/networktopology"
)

func (s *Store) SaveNetworkTopologyBatch(
	ctx context.Context,
	batch networktopology.Batch,
) error {
	if s == nil || s.db == nil {
		return errors.New("platform store is closed")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := time.Now().UTC()
	for _, node := range batch.Nodes {
		if strings.TrimSpace(node.ID) == "" || node.Type == "" {
			continue
		}
		if node.FirstSeen.IsZero() {
			node.FirstSeen = now
		}
		if node.LastSeen.IsZero() {
			node.LastSeen = node.FirstSeen
		}
		payload, err := json.Marshal(node)
		if err != nil {
			return fmt.Errorf("encode topology node %s: %w", node.ID, err)
		}
		searchText := topologyNodeSearchText(node)
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO gateway_network_topology_nodes(
				node_id, node_type, label, search_text, terminal_id, first_seen, last_seen, payload
			) VALUES(?,?,?,?,?,?,?,?)
			ON CONFLICT(node_id) DO UPDATE SET
				node_type=excluded.node_type,
				label=CASE WHEN excluded.label='' THEN gateway_network_topology_nodes.label ELSE excluded.label END,
				search_text=excluded.search_text,
				terminal_id=CASE WHEN excluded.terminal_id='' THEN gateway_network_topology_nodes.terminal_id ELSE excluded.terminal_id END,
				first_seen=LEAST(gateway_network_topology_nodes.first_seen, excluded.first_seen),
				last_seen=GREATEST(gateway_network_topology_nodes.last_seen, excluded.last_seen),
				payload=excluded.payload`,
			node.ID, string(node.Type), node.Label, searchText, node.TerminalID,
			node.FirstSeen.UTC(), node.LastSeen.UTC(), payload,
		); err != nil {
			return fmt.Errorf("save topology node %s: %w", node.ID, err)
		}
	}
	for _, relation := range batch.Relations {
		if relation.ID == "" || relation.SourceNodeID == "" || relation.TargetNodeID == "" {
			continue
		}
		if relation.FirstSeen.IsZero() {
			relation.FirstSeen = now
		}
		if relation.LastSeen.IsZero() {
			relation.LastSeen = relation.FirstSeen
		}
		if relation.CallCount <= 0 {
			relation.CallCount = 1
		}
		payload, err := json.Marshal(relation)
		if err != nil {
			return fmt.Errorf("encode topology relation %s: %w", relation.ID, err)
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO gateway_network_topology_relations(
				relation_id, source_node_id, target_node_id, relation_kind, protocol,
				confidence, flow_id, source_session_id, a2a_task_id, mcp_request_id,
				first_seen, last_seen, call_count, payload
			) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT(relation_id) DO UPDATE SET
				source_node_id=excluded.source_node_id,
				target_node_id=excluded.target_node_id,
				relation_kind=excluded.relation_kind,
				protocol=excluded.protocol,
				confidence=excluded.confidence,
				flow_id=excluded.flow_id,
				source_session_id=excluded.source_session_id,
				a2a_task_id=excluded.a2a_task_id,
				mcp_request_id=excluded.mcp_request_id,
				first_seen=LEAST(gateway_network_topology_relations.first_seen, excluded.first_seen),
				last_seen=GREATEST(gateway_network_topology_relations.last_seen, excluded.last_seen),
				call_count=GREATEST(gateway_network_topology_relations.call_count, excluded.call_count),
				payload=excluded.payload`,
			relation.ID, relation.SourceNodeID, relation.TargetNodeID,
			string(relation.Kind), string(relation.Protocol), string(relation.Confidence),
			relation.FlowID, relation.SourceSessionID, relation.A2ATaskID, relation.MCPRequestID,
			relation.FirstSeen.UTC(), relation.LastSeen.UTC(), relation.CallCount, payload,
		); err != nil {
			return fmt.Errorf("save topology relation %s: %w", relation.ID, err)
		}
	}
	for _, call := range batch.Calls {
		if call.ID == "" {
			continue
		}
		observedAt := call.FinishedAt
		if observedAt.IsZero() {
			observedAt = call.StartedAt
		}
		if observedAt.IsZero() {
			observedAt = now
		}
		payload, err := json.Marshal(call)
		if err != nil {
			return fmt.Errorf("encode topology call %s: %w", call.ID, err)
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO gateway_network_topology_calls(
				call_id, exchange_id, flow_id, terminal_id, chat_session_id,
				protocol, operation, status, confidence, observed_at, payload
			) VALUES(?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT(call_id) DO UPDATE SET
				exchange_id=excluded.exchange_id,
				flow_id=excluded.flow_id,
				terminal_id=excluded.terminal_id,
				chat_session_id=excluded.chat_session_id,
				protocol=excluded.protocol,
				operation=excluded.operation,
				status=excluded.status,
				confidence=excluded.confidence,
				observed_at=excluded.observed_at,
				payload=excluded.payload`,
			call.ID, call.ExchangeID, call.FlowID, call.TerminalID, call.ChatSessionID,
			string(call.Protocol), call.Operation, call.Status, string(call.Confidence),
			observedAt.UTC(), payload,
		); err != nil {
			return fmt.Errorf("save topology call %s: %w", call.ID, err)
		}
	}
	for _, gap := range batch.Gaps {
		if gap.ID == "" {
			continue
		}
		payload, err := json.Marshal(gap)
		if err != nil {
			return fmt.Errorf("encode topology coverage gap %s: %w", gap.ID, err)
		}
		observedAt := gap.ObservedAt
		if observedAt.IsZero() {
			observedAt = now
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO gateway_network_topology_gaps(
				gap_id, exchange_id, flow_id, terminal_id, protocol, code, observed_at, payload
			) VALUES(?,?,?,?,?,?,?,?)
			ON CONFLICT(gap_id) DO UPDATE SET
				exchange_id=excluded.exchange_id,
				flow_id=excluded.flow_id,
				terminal_id=excluded.terminal_id,
				protocol=excluded.protocol,
				code=excluded.code,
				observed_at=excluded.observed_at,
				payload=excluded.payload`,
			gap.ID, gap.ExchangeID, gap.FlowID, gap.TerminalID, string(gap.Protocol),
			gap.Code, observedAt.UTC(), payload,
		); err != nil {
			return fmt.Errorf("save topology coverage gap %s: %w", gap.ID, err)
		}
	}
	return tx.Commit()
}

func (s *Store) LoadNetworkTopologySubgraph(
	ctx context.Context,
	rootID string,
	depth int,
	from, to time.Time,
	maxNodes, maxEdges int,
) (networktopology.Subgraph, bool, error) {
	if s == nil || s.db == nil {
		return networktopology.Subgraph{}, false, errors.New("platform store is closed")
	}
	rootID = strings.TrimSpace(rootID)
	if rootID == "" {
		return networktopology.Subgraph{}, false, nil
	}
	if depth <= 0 {
		depth = 1
	}
	if depth > 8 {
		depth = 8
	}
	if maxNodes <= 0 || maxNodes > 1000 {
		maxNodes = 200
	}
	if maxEdges <= 0 || maxEdges > 5000 {
		maxEdges = 1000
	}

	nodeRows, err := s.loadNetworkTopologyNodesByIDs(ctx, []string{rootID})
	if err != nil {
		return networktopology.Subgraph{}, false, err
	}
	if len(nodeRows) == 0 {
		return networktopology.Subgraph{}, false, nil
	}
	nodes := make(map[string]networktopology.Node, maxNodes)
	relations := make(map[string]networktopology.Relation, maxEdges)
	frontier := map[string]bool{rootID: true}
	visitedRelations := make(map[string]bool)
	truncated := false
	for _, node := range nodeRows {
		nodes[node.ID] = node
	}
	for level := 0; level < depth; level++ {
		if len(frontier) == 0 {
			break
		}
		ids := sortedStringSet(frontier)
		levelRelations, err := s.loadNetworkTopologyRelationsForNodes(ctx, ids, from, to, maxEdges-len(relations))
		if err != nil {
			return networktopology.Subgraph{}, false, err
		}
		if len(levelRelations) >= maxEdges-len(relations) {
			truncated = true
		}
		next := make(map[string]bool)
		for _, relation := range levelRelations {
			if visitedRelations[relation.ID] {
				continue
			}
			if len(relations) >= maxEdges {
				truncated = true
				break
			}
			visitedRelations[relation.ID] = true
			relations[relation.ID] = relation
			for _, id := range []string{relation.SourceNodeID, relation.TargetNodeID} {
				if _, exists := nodes[id]; !exists {
					next[id] = true
				}
			}
		}
		if len(next) > 0 {
			nextIDs := sortedStringSet(next)
			loaded, err := s.loadNetworkTopologyNodesByIDs(ctx, nextIDs)
			if err != nil {
				return networktopology.Subgraph{}, false, err
			}
			for _, node := range loaded {
				if len(nodes) >= maxNodes {
					truncated = true
					continue
				}
				nodes[node.ID] = node
			}
		}
		frontier = next
	}

	nodeList := make([]networktopology.Node, 0, len(nodes))
	for _, node := range nodes {
		nodeList = append(nodeList, node)
	}
	sort.Slice(nodeList, func(i, j int) bool { return nodeList[i].ID < nodeList[j].ID })
	relationList := make([]networktopology.Relation, 0, len(relations))
	for _, relation := range relations {
		relationList = append(relationList, relation)
	}
	sort.Slice(relationList, func(i, j int) bool {
		if relationList[i].LastSeen.Equal(relationList[j].LastSeen) {
			return relationList[i].ID < relationList[j].ID
		}
		return relationList[i].LastSeen.After(relationList[j].LastSeen)
	})
	groups := neighborGroups(rootID, relationList, nodes)
	encoded, _ := json.Marshal(struct {
		Nodes     []networktopology.Node
		Relations []networktopology.Relation
	}{nodeList, relationList})
	sum := sha256.Sum256(encoded)
	return networktopology.Subgraph{
		RootID: rootID, Revision: hex.EncodeToString(sum[:12]), Depth: depth,
		Nodes: nodeList, Relations: relationList, Groups: groups, Truncated: truncated,
	}, true, nil
}

func (s *Store) SearchNetworkTopologyNodes(
	ctx context.Context,
	query string,
	types []networktopology.NodeType,
	limit int,
) ([]networktopology.Node, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("platform store is closed")
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	query = strings.ToLower(strings.TrimSpace(query))
	var builder strings.Builder
	builder.WriteString(`SELECT payload FROM gateway_network_topology_nodes WHERE 1=1`)
	args := make([]any, 0, len(types)+2)
	if query != "" {
		builder.WriteString(` AND search_text LIKE ?`)
		args = append(args, "%"+query+"%")
	}
	if len(types) > 0 {
		builder.WriteString(` AND node_type IN (`)
		for index, nodeType := range types {
			if index > 0 {
				builder.WriteByte(',')
			}
			builder.WriteByte('?')
			args = append(args, string(nodeType))
		}
		builder.WriteByte(')')
	}
	builder.WriteString(` ORDER BY last_seen DESC LIMIT ?`)
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, builder.String(), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]networktopology.Node, 0, limit)
	for rows.Next() {
		var payload []byte
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		var node networktopology.Node
		if err := json.Unmarshal(payload, &node); err != nil {
			return nil, err
		}
		result = append(result, node)
	}
	return result, rows.Err()
}

func (s *Store) LoadNetworkTopologyCoverage(
	ctx context.Context,
	from, to time.Time,
) (networktopology.CoverageSummary, error) {
	if s == nil || s.db == nil {
		return networktopology.CoverageSummary{}, errors.New("platform store is closed")
	}
	timeWhere, args := topologyTimeWhere("observed_at", from, to)
	var summary networktopology.CoverageSummary
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*),
			COALESCE(SUM(CASE WHEN confidence='confirmed' THEN 1 ELSE 0 END),0),
			COALESCE(SUM(CASE WHEN status NOT IN ('completed','error') THEN 1 ELSE 0 END),0)
		 FROM gateway_network_topology_calls WHERE 1=1`+timeWhere,
		args...,
	).Scan(&summary.ProtocolCalls, &summary.ConfirmedCalls, &summary.UnpairedCalls); err != nil {
		return summary, err
	}
	relationWhere, relationArgs := topologyTimeWhere("last_seen", from, to)
	if err := s.db.QueryRowContext(ctx,
		`SELECT
			COALESCE(SUM(CASE WHEN confidence='ambiguous' THEN 1 ELSE 0 END),0),
			COALESCE(SUM(CASE WHEN confidence='unsupported' THEN 1 ELSE 0 END),0)
		 FROM gateway_network_topology_relations WHERE 1=1`+relationWhere,
		relationArgs...,
	).Scan(&summary.AmbiguousRelations, &summary.UnsupportedRelations); err != nil {
		return summary, err
	}
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM gateway_network_topology_gaps WHERE code='unresolved_target'`+
			mustTopologyTimeWhere("observed_at", from, to),
		args...,
	).Scan(&summary.UnresolvedTargets); err != nil {
		return summary, err
	}
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM gateway_network_topology_gaps WHERE 1=1`+timeWhere,
		args...,
	).Scan(&summary.CoverageGaps); err != nil {
		return summary, err
	}
	if summary.ProtocolCalls > 0 {
		summary.CoverageRate = float64(summary.ConfirmedCalls) / float64(summary.ProtocolCalls)
	}
	return summary, nil
}

func (s *Store) LoadNetworkTopologyRelationsForRisk(
	ctx context.Context,
	flowID, chatSessionID string,
	limit int,
) ([]networktopology.Relation, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("platform store is closed")
	}
	if limit <= 0 || limit > 5000 {
		limit = 1000
	}
	flowID = strings.TrimSpace(flowID)
	chatSessionID = strings.TrimSpace(chatSessionID)
	rows, err := s.db.QueryContext(ctx, `
		SELECT payload FROM gateway_network_topology_relations
		WHERE flow_id=? OR source_session_id=?
		ORDER BY last_seen DESC LIMIT ?`,
		flowID, chatSessionID, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]networktopology.Relation, 0)
	for rows.Next() {
		var payload []byte
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		var relation networktopology.Relation
		if err := json.Unmarshal(payload, &relation); err != nil {
			return nil, err
		}
		result = append(result, relation)
	}
	return result, rows.Err()
}

func (s *Store) loadNetworkTopologyNodesByIDs(
	ctx context.Context,
	ids []string,
) ([]networktopology.Node, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	placeholders, args := topologyPlaceholders(ids)
	rows, err := s.db.QueryContext(ctx,
		`SELECT payload FROM gateway_network_topology_nodes WHERE node_id IN (`+placeholders+`)`,
		args...,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]networktopology.Node, 0, len(ids))
	for rows.Next() {
		var payload []byte
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		var node networktopology.Node
		if err := json.Unmarshal(payload, &node); err != nil {
			return nil, err
		}
		result = append(result, node)
	}
	return result, rows.Err()
}

func (s *Store) loadNetworkTopologyRelationsForNodes(
	ctx context.Context,
	ids []string,
	from, to time.Time,
	limit int,
) ([]networktopology.Relation, error) {
	if len(ids) == 0 || limit <= 0 {
		return nil, nil
	}
	placeholders, args := topologyPlaceholders(ids)
	args = append(args, args...)
	query := `SELECT payload FROM gateway_network_topology_relations
		WHERE (source_node_id IN (` + placeholders + `) OR target_node_id IN (` + placeholders + `))`
	if !from.IsZero() {
		query += ` AND last_seen>=?`
		args = append(args, from.UTC())
	}
	if !to.IsZero() {
		query += ` AND first_seen<=?`
		args = append(args, to.UTC())
	}
	query += ` ORDER BY last_seen DESC, relation_id LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]networktopology.Relation, 0, limit)
	for rows.Next() {
		var payload []byte
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		var relation networktopology.Relation
		if err := json.Unmarshal(payload, &relation); err != nil {
			return nil, err
		}
		result = append(result, relation)
	}
	return result, rows.Err()
}

func neighborGroups(
	rootID string,
	relations []networktopology.Relation,
	nodes map[string]networktopology.Node,
) []networktopology.NeighborGroup {
	type key struct {
		direction string
		nodeType  networktopology.NodeType
		kind      networktopology.RelationKind
	}
	grouped := make(map[key]map[string]bool)
	for _, relation := range relations {
		var direction, neighborID string
		switch rootID {
		case relation.SourceNodeID:
			direction, neighborID = "outbound", relation.TargetNodeID
		case relation.TargetNodeID:
			direction, neighborID = "inbound", relation.SourceNodeID
		default:
			continue
		}
		nodeType := networktopology.NodeEndpoint
		if node, ok := nodes[neighborID]; ok && node.Type != "" {
			nodeType = node.Type
		}
		itemKey := key{direction: direction, nodeType: nodeType, kind: relation.Kind}
		if grouped[itemKey] == nil {
			grouped[itemKey] = make(map[string]bool)
		}
		grouped[itemKey][neighborID] = true
	}
	result := make([]networktopology.NeighborGroup, 0, len(grouped))
	for itemKey, ids := range grouped {
		result = append(result, networktopology.NeighborGroup{
			Direction: itemKey.direction, NodeType: itemKey.nodeType,
			RelationKind: itemKey.kind, Count: len(ids),
		})
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Direction != result[j].Direction {
			return result[i].Direction < result[j].Direction
		}
		if result[i].NodeType != result[j].NodeType {
			return result[i].NodeType < result[j].NodeType
		}
		return result[i].RelationKind < result[j].RelationKind
	})
	return result
}

func topologyPlaceholders(values []string) (string, []any) {
	placeholders := make([]string, len(values))
	args := make([]any, len(values))
	for index, value := range values {
		placeholders[index] = "?"
		args[index] = value
	}
	return strings.Join(placeholders, ","), args
}

func sortedStringSet(values map[string]bool) []string {
	result := make([]string, 0, len(values))
	for value := range values {
		if strings.TrimSpace(value) != "" {
			result = append(result, value)
		}
	}
	sort.Strings(result)
	return result
}

func topologyNodeSearchText(node networktopology.Node) string {
	values := []string{
		node.ID, node.Label, node.SubLabel, node.TerminalID, node.AssetID,
		node.AgentExecutionID, node.SessionID, node.Host, node.Path,
	}
	for key, value := range node.Attributes {
		values = append(values, key, value)
	}
	sort.Strings(values)
	return strings.ToLower(strings.Join(values, " "))
}

func topologyTimeWhere(column string, from, to time.Time) (string, []any) {
	var builder strings.Builder
	args := make([]any, 0, 2)
	if !from.IsZero() {
		builder.WriteString(" AND " + column + ">=?")
		args = append(args, from.UTC())
	}
	if !to.IsZero() {
		builder.WriteString(" AND " + column + "<=?")
		args = append(args, to.UTC())
	}
	return builder.String(), args
}

func mustTopologyTimeWhere(column string, from, to time.Time) string {
	where, _ := topologyTimeWhere(column, from, to)
	return where
}

func (s *Store) SumNetworkTopologyGaps(ctx context.Context) (int64, error) {
	if s == nil || s.db == nil {
		return 0, errors.New("platform store is closed")
	}
	var count int64
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM gateway_network_topology_gaps`,
	).Scan(&count)
	return count, err
}

func (s *Store) DeleteNetworkTopologyFactsBefore(before time.Time, limit int) (int64, error) {
	if s == nil || s.db == nil {
		return 0, errors.New("platform store is closed")
	}
	if limit <= 0 {
		limit = 5000
	}
	if limit > 50000 {
		limit = 50000
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var deleted int64
	for _, statement := range []string{
		`DELETE FROM gateway_network_topology_relations
			WHERE relation_id IN (
				SELECT relation_id FROM gateway_network_topology_relations
				WHERE last_seen<? ORDER BY last_seen ASC LIMIT ?
			)`,
		`DELETE FROM gateway_network_topology_calls
			WHERE call_id IN (
				SELECT call_id FROM gateway_network_topology_calls
				WHERE observed_at<? ORDER BY observed_at ASC LIMIT ?
			)`,
		`DELETE FROM gateway_network_topology_gaps
			WHERE gap_id IN (
				SELECT gap_id FROM gateway_network_topology_gaps
				WHERE observed_at<? ORDER BY observed_at ASC LIMIT ?
			)`,
	} {
		result, err := tx.Exec(statement, before.UTC(), limit)
		if err != nil {
			return 0, err
		}
		count, _ := result.RowsAffected()
		deleted += count
	}
	return deleted, tx.Commit()
}
