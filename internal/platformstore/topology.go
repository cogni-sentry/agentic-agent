package platformstore

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"agentic-agent/internal/topology"
)

func (s *Store) SaveSessionTopology(graph topology.SessionTopology) error {
	if s == nil || s.db == nil {
		return errors.New("platform store is closed")
	}
	if graph.TopologyID == "" || graph.SessionID == "" {
		return errors.New("topology ID and chat session are required")
	}
	payload, err := json.Marshal(graph)
	if err != nil {
		return fmt.Errorf("encode session topology: %w", err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	transaction, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer transaction.Rollback()
	flowIDs, err := json.Marshal(graph.FlowIDs)
	if err != nil {
		return err
	}
	if _, err := transaction.Exec(
		`DELETE FROM gateway_topology_tool_calls WHERE chat_session_id=? AND scope_key=? AND topology_id<>?`,
		graph.SessionID, graph.ExecutionKey, graph.TopologyID,
	); err != nil {
		return err
	}
	if _, err := transaction.Exec(
		`DELETE FROM gateway_session_topologies WHERE chat_session_id=? AND scope_key=? AND topology_id<>?`,
		graph.SessionID, graph.ExecutionKey, graph.TopologyID,
	); err != nil {
		return err
	}
	if _, err := transaction.Exec(
		`INSERT INTO gateway_session_topologies(
			topology_id, chat_session_id, scope_key, payload, flow_ids, node_count,
			edge_count, tool_count, risk_level, status, created_at, updated_at
		) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(topology_id) DO UPDATE SET
			chat_session_id=excluded.chat_session_id,
			scope_key=excluded.scope_key,
			payload=excluded.payload,
			flow_ids=excluded.flow_ids,
			node_count=excluded.node_count,
			edge_count=excluded.edge_count,
			tool_count=excluded.tool_count,
			risk_level=excluded.risk_level,
			status=excluded.status,
			updated_at=excluded.updated_at`,
		graph.TopologyID, graph.SessionID, graph.ExecutionKey, payload, string(flowIDs), graph.NodeCount,
		graph.EdgeCount, graph.ToolCount, graph.RiskLevel, graph.Status,
		graph.CreatedAt.UTC().Format(time.RFC3339Nano), now,
	); err != nil {
		return fmt.Errorf("save session topology: %w", err)
	}
	if _, err := transaction.Exec(
		`DELETE FROM gateway_topology_tool_calls WHERE topology_id=?`,
		graph.TopologyID,
	); err != nil {
		return err
	}
	details := make([]topology.TopologyNode, 0, len(graph.Nodes))
	for _, node := range graph.Nodes {
		if node.Kind == topology.AssetKindAgent {
			continue
		}
		detail := node
		if node.ArgumentsFull != "" {
			detail.Arguments = node.ArgumentsFull
		}
		if node.ResultFull != "" {
			detail.Result = node.ResultFull
		}
		detail.ArgumentsFull = ""
		detail.ResultFull = ""
		details = append(details, detail)
	}
	// Topologies can contain hundreds of calls. One INSERT per call made the
	// background rebuild latency dominated by round trips, so write the whole
	// searchable index in bounded multi-row statements inside the same
	// transaction as the graph snapshot.
	const batchSize = 100
	for start := 0; start < len(details); start += batchSize {
		end := min(start+batchSize, len(details))
		var builder strings.Builder
		builder.WriteString(`INSERT INTO gateway_topology_tool_calls(
			node_id, topology_id, chat_session_id, flow_id, call_id, pair_id, pair_status, kind,
			scope_key, tool_name, label, status, risk_level, risk_count, sequence, payload, updated_at
		) VALUES `)
		args := make([]any, 0, (end-start)*17)
		for index, node := range details[start:end] {
			if index > 0 {
				builder.WriteByte(',')
			}
			builder.WriteString(`(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
			nodePayload, err := json.Marshal(node)
			if err != nil {
				return fmt.Errorf("encode topology tool call %s: %w", node.ID, err)
			}
			args = append(args,
				node.ID, graph.TopologyID, graph.SessionID, node.FlowID, node.CallID,
				node.PairID, node.PairStatus,
				node.Kind, graph.ExecutionKey, node.ToolName, node.Label, node.Status, node.RiskLevel,
				len(node.RiskAuditIDs), node.Sequence, nodePayload, now,
			)
		}
		builder.WriteString(` ON CONFLICT(node_id) DO UPDATE SET
			topology_id=excluded.topology_id,
			chat_session_id=excluded.chat_session_id,
			flow_id=excluded.flow_id,
			call_id=excluded.call_id,
			pair_id=excluded.pair_id,
			pair_status=excluded.pair_status,
			kind=excluded.kind,
			scope_key=excluded.scope_key,
			tool_name=excluded.tool_name,
			label=excluded.label,
			status=excluded.status,
			risk_level=excluded.risk_level,
			risk_count=excluded.risk_count,
			sequence=excluded.sequence,
			payload=excluded.payload,
			updated_at=excluded.updated_at`)
		if _, err := transaction.Exec(builder.String(), args...); err != nil {
			return fmt.Errorf("save topology tool calls: %w", err)
		}
	}
	return transaction.Commit()
}

func (s *Store) LoadSessionTopology(sessionID string) (topology.SessionTopology, bool, error) {
	return s.LoadExecutionTopology(sessionID, "")
}

func (s *Store) LoadExecutionTopology(sessionID, executionKey string) (topology.SessionTopology, bool, error) {
	if s == nil || s.db == nil {
		return topology.SessionTopology{}, false, errors.New("platform store is closed")
	}
	return s.loadSessionTopologyArgs(
		`SELECT payload FROM gateway_session_topologies WHERE chat_session_id=? AND scope_key=?`,
		strings.TrimSpace(sessionID), strings.TrimSpace(executionKey),
	)
}

func (s *Store) LoadSessionTopologyByID(topologyID string) (topology.SessionTopology, bool, error) {
	if s == nil || s.db == nil {
		return topology.SessionTopology{}, false, errors.New("platform store is closed")
	}
	return s.loadSessionTopology(
		`SELECT payload FROM gateway_session_topologies WHERE topology_id=?`,
		strings.TrimSpace(topologyID),
	)
}

func (s *Store) loadSessionTopology(query string, argument string) (topology.SessionTopology, bool, error) {
	return s.loadSessionTopologyArgs(query, argument)
}

func (s *Store) loadSessionTopologyArgs(query string, args ...any) (topology.SessionTopology, bool, error) {
	var payload []byte
	err := s.db.QueryRow(query, args...).Scan(&payload)
	if errors.Is(err, sql.ErrNoRows) {
		return topology.SessionTopology{}, false, nil
	}
	if err != nil {
		return topology.SessionTopology{}, false, err
	}
	var graph topology.SessionTopology
	if err := json.Unmarshal(payload, &graph); err != nil {
		return topology.SessionTopology{}, false, fmt.Errorf("decode session topology: %w", err)
	}
	return graph, true, nil
}

func (s *Store) SearchTopologyCalls(query, kind, riskLevel string, limit, offset int) ([]topology.ToolCallSearchItem, error) {
	items, _, err := s.SearchTopologyCallsPage(query, kind, riskLevel, limit, offset)
	return items, err
}

// SearchTopologyCallsPage returns one page and the total match count in a
// single round trip. The management UI always needs both values for paging;
// issuing a separate COUNT query doubled latency on the search endpoint.
func (s *Store) SearchTopologyCallsPage(query, kind, riskLevel string, limit, offset int) ([]topology.ToolCallSearchItem, int, error) {
	if s == nil || s.db == nil {
		return nil, 0, errors.New("platform store is closed")
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	source, args, err := s.toolCallSearchSource(query, kind, riskLevel)
	if err != nil {
		return nil, 0, err
	}
	sqlQuery := source + ` SELECT node_id, topology_id, chat_session_id, flow_id, call_id, pair_id, pair_status,
		kind, tool_name, label, status, risk_level, risk_count, sequence, updated_at,
		COUNT(*) OVER() AS total
		FROM deduped ORDER BY updated_at DESC, node_id ASC LIMIT ? OFFSET ?`
	args = append(args, limit, offset)
	rows, err := s.db.Query(sqlQuery, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	result := make([]topology.ToolCallSearchItem, 0, limit)
	total := 0
	for rows.Next() {
		var item topology.ToolCallSearchItem
		var updatedAt time.Time
		if err := rows.Scan(
			&item.ID, &item.TopologyID, &item.SessionID, &item.FlowID,
			&item.CallID, &item.PairID, &item.PairStatus, &item.Kind, &item.ToolName, &item.Label, &item.Status,
			&item.RiskLevel, &item.RiskCount, &item.Sequence, &updatedAt, &total,
		); err != nil {
			return nil, 0, err
		}
		item.UpdatedAt = updatedAt
		result = append(result, item)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	if len(result) == 0 {
		count, err := s.CountTopologyCalls(query, kind, riskLevel)
		if err != nil {
			return nil, 0, err
		}
		total = count
	}
	return result, total, nil
}

// CountTopologyCalls returns the number of matching global tool calls without
// materializing the result page. Search API clients need this for stable
// pagination while the detail rows stay bounded.
func (s *Store) CountTopologyCalls(query, kind, riskLevel string) (int, error) {
	if s == nil || s.db == nil {
		return 0, errors.New("platform store is closed")
	}
	source, args, err := s.toolCallSearchSource(query, kind, riskLevel)
	if err != nil {
		return 0, err
	}
	var total int
	if err := s.db.QueryRow(source+` SELECT COUNT(*) FROM deduped`, args...).Scan(&total); err != nil {
		return 0, err
	}
	return total, nil
}

func (s *Store) SummarizeTopologyCalls(query, kind, riskLevel string) (topology.ToolCallSearchSummary, error) {
	if s == nil || s.db == nil {
		return topology.ToolCallSearchSummary{}, errors.New("platform store is closed")
	}
	source, args, err := s.toolCallSearchSource(query, kind, riskLevel)
	if err != nil {
		return topology.ToolCallSearchSummary{}, err
	}
	var summary topology.ToolCallSearchSummary
	rows, err := s.db.Query(source+` SELECT
		GROUPING(kind),
		COALESCE(MIN(kind), ''),
		COUNT(*),
		COALESCE(SUM(CASE WHEN pair_status='paired' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN risk_level IN ('high', 'medium') THEN 1 ELSE 0 END), 0)
		FROM deduped
		GROUP BY GROUPING SETS ((), (kind))
		ORDER BY GROUPING(kind), COUNT(*) DESC, kind ASC`, args...)
	if err != nil {
		return topology.ToolCallSearchSummary{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var kind string
		var grouping, count, paired, risky int
		if err := rows.Scan(&grouping, &kind, &count, &paired, &risky); err != nil {
			return topology.ToolCallSearchSummary{}, err
		}
		// GROUPING(kind)=0 for the per-kind grouping set and 1 for the
		// overall set. The overall row must set totals; kind rows only populate
		// the distribution.
		if grouping == 0 {
			summary.Kinds = append(summary.Kinds, topology.ToolCallKindCount{
				Kind: topology.AssetKind(kind), Count: count,
			})
			continue
		}
		summary.Total = count
		summary.Paired = paired
		summary.Risky = risky
	}
	if err := rows.Err(); err != nil {
		return topology.ToolCallSearchSummary{}, err
	}
	summary.Unpaired = max(0, summary.Total-summary.Paired)
	return summary, nil
}

func (s *Store) toolCallSearchSource(
	query, kind, riskLevel string,
) (string, []any, error) {
	var hasSandboxFacts bool
	if err := s.db.QueryRow(
		`SELECT EXISTS(SELECT 1 FROM sandbox_active_tool_exchanges)`,
	).Scan(&hasSandboxFacts); err != nil {
		return "", nil, err
	}
	if hasSandboxFacts {
		source, args := sandboxToolCallSearchSource(query, kind, riskLevel)
		return source, args, nil
	}
	source, args := legacyTopologyCallSearchSource(query, kind, riskLevel)
	return source, args, nil
}

func sandboxToolCallSearchSource(query, kind, riskLevel string) (string, []any) {
	filter, args := topologyCallSearchFilter(query, kind, riskLevel)
	return `WITH exchange_source AS (
		SELECT
			COALESCE(indexed.node_id, e.exchange_id) AS id,
			COALESCE(indexed.topology_id, '') AS topology_id,
			e.source_session_id AS chat_session_id,
			e.flow_id,
			e.call_id,
			COALESCE(NULLIF(indexed.pair_id, ''), NULLIF(e.call_id, '')) AS pair_id,
			e.pair_status,
			CASE
				WHEN lower(e.asset_kind) IN ('agent','subagent','mcp','rag','file','network','process','tool')
				THEN lower(e.asset_kind)
				ELSE 'tool'
			END AS kind,
			COALESCE(NULLIF(e.canonical_tool_name, ''), NULLIF(e.tool_name, ''), NULLIF(e.original_tool_name, '')) AS tool_name,
			COALESCE(
				NULLIF(e.canonical_tool_name, ''),
				NULLIF(e.tool_name, ''),
				NULLIF(e.original_tool_name, ''),
				'未知工具调用'
			) AS label,
			COALESCE(NULLIF(e.result_status, ''), 'unknown') AS status,
			COALESCE(
				NULLIF(lower(findings.risk_level), ''),
				NULLIF(lower(e.existing_risk), ''),
				'low'
			) AS risk_level,
			GREATEST(COALESCE(findings.finding_count, 0), COALESCE(e.existing_findings, 0)) AS risk_count,
			e.sequence,
			e.last_seen_at AS updated_at,
			COALESCE(indexed.scope_key, '') AS scope_key
		FROM sandbox_active_tool_exchanges e
		LEFT JOIN LATERAL (
			SELECT call.node_id, call.topology_id, call.pair_id, call.scope_key
			FROM gateway_topology_tool_calls call
			WHERE call.chat_session_id=e.source_session_id
			  AND btrim(e.call_id)<>''
			  AND call.call_id=e.call_id
			ORDER BY
				CASE WHEN call.scope_key='' THEN 0 ELSE 1 END,
				call.updated_at DESC,
				call.node_id ASC
			LIMIT 1
		) indexed ON TRUE
		LEFT JOIN LATERAL (
			SELECT
				count(*) AS finding_count,
				CASE
					WHEN bool_or(finding.risk_level='high') THEN 'high'
					WHEN bool_or(finding.risk_level='medium') THEN 'medium'
					WHEN bool_or(finding.risk_level='low') THEN 'low'
					ELSE ''
				END AS risk_level
			FROM sandbox_analysis_findings finding
			WHERE finding.exchange_id=e.exchange_id
		) findings ON TRUE
	), filtered AS (
		SELECT * FROM exchange_source WHERE 1=1` + filter + `
	), candidates AS (
		SELECT id AS node_id, topology_id, chat_session_id, flow_id, call_id, pair_id, pair_status,
			kind, tool_name, label, status, risk_level, risk_count, sequence, updated_at,
			ROW_NUMBER() OVER (
				PARTITION BY chat_session_id,
					CASE WHEN btrim(call_id)<>'' THEN 'call:' || btrim(call_id) ELSE 'node:' || id END
				ORDER BY CASE WHEN scope_key='' THEN 0 ELSE 1 END, updated_at DESC, id ASC
			) AS dedupe_rank
		FROM filtered
	), deduped AS (
		SELECT node_id, topology_id, chat_session_id, flow_id, call_id, pair_id, pair_status,
			kind, tool_name, label, status, risk_level, risk_count, sequence, updated_at
		FROM candidates WHERE dedupe_rank=1
	)`, args
}

func legacyTopologyCallSearchSource(query, kind, riskLevel string) (string, []any) {
	filter, args := topologyCallSearchFilter(query, kind, riskLevel)
	return `WITH candidates AS (
		SELECT node_id, topology_id, chat_session_id, flow_id, call_id, pair_id, pair_status,
			kind, tool_name, label, status, risk_level, risk_count, sequence, updated_at,
			ROW_NUMBER() OVER (
				PARTITION BY chat_session_id,
					CASE WHEN btrim(call_id)<>'' THEN 'call:' || btrim(call_id) ELSE 'node:' || node_id END
				ORDER BY CASE WHEN scope_key='' THEN 0 ELSE 1 END, updated_at DESC, node_id ASC
			) AS dedupe_rank
		FROM gateway_topology_tool_calls WHERE 1=1` + filter + `
	), deduped AS (
		SELECT node_id, topology_id, chat_session_id, flow_id, call_id, pair_id, pair_status,
			kind, tool_name, label, status, risk_level, risk_count, sequence, updated_at
		FROM candidates WHERE dedupe_rank=1
	)`, args
}

func topologyCallSearchFilter(query, kind, riskLevel string) (string, []any) {
	query = strings.ToLower(strings.TrimSpace(query))
	kind = strings.TrimSpace(kind)
	riskLevel = strings.TrimSpace(riskLevel)
	filter := ""
	args := make([]any, 0, 3)
	if query != "" {
		filter += ` AND lower(label::text || ' ' || tool_name::text || ' ' || call_id::text || ' ' || pair_id::text || ' ' || pair_status::text || ' ' || chat_session_id::text || ' ' || topology_id::text || ' ' || kind::text || ' ' || flow_id::text) LIKE ?`
		args = append(args, "%"+query+"%")
	}
	if kind != "" {
		filter += ` AND lower(kind)=lower(?)`
		args = append(args, kind)
	}
	if riskLevel != "" {
		filter += ` AND lower(risk_level)=lower(?)`
		args = append(args, riskLevel)
	}
	return filter, args
}

func (s *Store) LoadTopologyCall(nodeID string) (topology.TopologyNode, bool, error) {
	if s == nil || s.db == nil {
		return topology.TopologyNode{}, false, errors.New("platform store is closed")
	}
	nodeID = strings.TrimSpace(nodeID)
	var payload []byte
	err := s.db.QueryRow(
		`SELECT payload FROM gateway_topology_tool_calls WHERE node_id=?`,
		nodeID,
	).Scan(&payload)
	if errors.Is(err, sql.ErrNoRows) {
		return s.loadSandboxToolCallNode(nodeID)
	}
	if err != nil {
		return topology.TopologyNode{}, false, err
	}
	var node topology.TopologyNode
	if err := json.Unmarshal(payload, &node); err != nil {
		return topology.TopologyNode{}, false, err
	}
	return node, true, nil
}

// loadSandboxToolCallNode keeps tool details available even when a historical
// conversation has no materialized topology snapshot. The sandbox exchange is
// the authoritative tool fact, while topology is only its visualization.
func (s *Store) loadSandboxToolCallNode(exchangeID string) (topology.TopologyNode, bool, error) {
	row := s.db.QueryRow(
		`SELECT `+sandboxExchangeColumns+` FROM sandbox_tool_exchanges WHERE exchange_id=?`,
		exchangeID,
	)
	exchange, err := scanSandboxExchange(row)
	if errors.Is(err, sql.ErrNoRows) {
		return topology.TopologyNode{}, false, nil
	}
	if err != nil {
		return topology.TopologyNode{}, false, err
	}
	kind := topology.AssetKind(strings.ToLower(strings.TrimSpace(exchange.AssetKind)))
	switch kind {
	case topology.AssetKindAgent, topology.AssetKindSubagent, topology.AssetKindMCP,
		topology.AssetKindRAG, topology.AssetKindFile, topology.AssetKindNetwork,
		topology.AssetKindProcess, topology.AssetKindTool:
	default:
		kind = topology.AssetKindTool
	}
	toolName := firstNonEmptyStore(exchange.ToolName, exchange.CanonicalToolName, exchange.OriginalToolName)
	status := firstNonEmptyStore(exchange.ResultStatus, exchange.ExecutionStatus, "unknown")
	isError := strings.EqualFold(status, "error") ||
		strings.EqualFold(status, "denied") ||
		strings.EqualFold(status, "timeout")
	return topology.TopologyNode{
		ID: exchange.ID, SessionID: exchange.SessionID, FlowID: exchange.FlowID,
		CallID: exchange.CallID, PairID: exchange.CallID, PairStatus: exchange.PairStatus,
		Kind: kind, ToolName: toolName, Label: firstNonEmptyStore(toolName, "未知工具调用"),
		Status: status, StartedAt: exchange.FirstSeenAt, FinishedAt: exchange.LastSeenAt,
		Sequence: exchange.Sequence, Arguments: exchange.Arguments, Result: exchange.Result,
		IsError: isError, RiskLevel: exchange.ExistingRisk,
		DetailAvailable: true,
	}, true, nil
}

// DeleteSessionTopologies removes a topology and its searchable calls.
func (s *Store) DeleteSessionTopologies(sessionIDs []string) (int64, error) {
	if s == nil || s.db == nil {
		return 0, errors.New("platform store is closed")
	}
	if len(sessionIDs) == 0 {
		return 0, nil
	}
	transaction, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer transaction.Rollback()
	var deleted int64
	for _, sessionID := range sessionIDs {
		sessionID = strings.TrimSpace(sessionID)
		if sessionID == "" {
			continue
		}
		if _, err := transaction.Exec(
			`DELETE FROM gateway_topology_tool_calls WHERE chat_session_id=?`, sessionID,
		); err != nil {
			return 0, err
		}
		result, err := transaction.Exec(
			`DELETE FROM gateway_session_topologies WHERE chat_session_id=?`, sessionID,
		)
		if err != nil {
			return 0, err
		}
		count, _ := result.RowsAffected()
		deleted += count
	}
	return deleted, transaction.Commit()
}

func (s *Store) pruneOrphanTopologies(transaction *platformTx) error {
	if _, err := transaction.Exec(
		`DELETE FROM gateway_topology_tool_calls
		 WHERE NOT EXISTS (
			SELECT 1 FROM gateway_session_topologies topology
			WHERE topology.topology_id = gateway_topology_tool_calls.topology_id
		 )`,
	); err != nil {
		return err
	}
	_, err := transaction.Exec(
		`DELETE FROM gateway_session_topologies
		 WHERE NOT EXISTS (
			SELECT 1 FROM gateway_chat_sessions session
			WHERE session.chat_session_id = gateway_session_topologies.chat_session_id
		 )`,
	)
	return err
}
