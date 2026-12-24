package platformstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"agentic-agent/internal/sandbox"
)

func (s *Store) SaveSandboxSessionTopology(
	ctx context.Context,
	graph sandbox.SessionTopology,
) error {
	if s == nil || s.db == nil {
		return errors.New("platform store is closed")
	}
	graph.SessionID = strings.TrimSpace(graph.SessionID)
	if graph.SessionID == "" {
		return errors.New("sandbox topology session is required")
	}
	now := time.Now().UTC()
	if graph.CreatedAt.IsZero() {
		graph.CreatedAt = now
	}
	graph.UpdatedAt = now
	if graph.Revision <= 0 {
		var previous int64
		_ = s.db.QueryRow(
			`SELECT COALESCE(MAX(revision), 0) FROM sandbox_session_topology_revisions WHERE session_id=?`,
			graph.SessionID,
		).Scan(&previous)
		graph.Revision = previous + 1
	}
	payload, err := json.Marshal(graph)
	if err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`
		INSERT INTO sandbox_session_topologies(
			session_id, execution_key, revision, parent_revision, payload, created_at, updated_at
		) VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(session_id) DO UPDATE SET
			execution_key=excluded.execution_key,
			revision=excluded.revision,
			parent_revision=excluded.parent_revision,
			payload=excluded.payload,
			created_at=excluded.created_at,
			updated_at=excluded.updated_at`,
		graph.SessionID, graph.ExecutionKey, graph.Revision, graph.ParentRevision,
		string(payload), graph.CreatedAt, graph.UpdatedAt,
	); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		INSERT INTO sandbox_session_topology_revisions(
			session_id, revision, parent_revision, payload, created_at
		) VALUES(?,?,?,?,?)
		ON CONFLICT(session_id, revision) DO NOTHING`,
		graph.SessionID, graph.Revision, graph.ParentRevision, string(payload), graph.UpdatedAt,
	); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) LoadSandboxSessionTopology(
	ctx context.Context,
	sessionID string,
) (sandbox.SessionTopology, bool, error) {
	if s == nil || s.db == nil {
		return sandbox.SessionTopology{}, false, errors.New("platform store is closed")
	}
	var payload []byte
	err := s.db.QueryRow(
		`SELECT payload FROM sandbox_session_topologies WHERE session_id=?`,
		strings.TrimSpace(sessionID),
	).Scan(&payload)
	if errors.Is(err, sql.ErrNoRows) {
		return sandbox.SessionTopology{}, false, nil
	}
	if err != nil {
		return sandbox.SessionTopology{}, false, err
	}
	var graph sandbox.SessionTopology
	if err := json.Unmarshal(payload, &graph); err != nil {
		return sandbox.SessionTopology{}, false, err
	}
	return graph, true, nil
}

func (s *Store) LoadSandboxSessionTopologyRevision(
	ctx context.Context,
	sessionID string,
	revision int64,
) (sandbox.SessionTopology, bool, error) {
	if s == nil || s.db == nil {
		return sandbox.SessionTopology{}, false, errors.New("platform store is closed")
	}
	var payload []byte
	err := s.db.QueryRow(`
		SELECT payload FROM sandbox_session_topology_revisions
		WHERE session_id=? AND revision=?`,
		strings.TrimSpace(sessionID), revision,
	).Scan(&payload)
	if errors.Is(err, sql.ErrNoRows) {
		return sandbox.SessionTopology{}, false, nil
	}
	if err != nil {
		return sandbox.SessionTopology{}, false, err
	}
	var graph sandbox.SessionTopology
	if err := json.Unmarshal(payload, &graph); err != nil {
		return sandbox.SessionTopology{}, false, err
	}
	return graph, true, nil
}

func (s *Store) LoadSandboxTopologyFacts(
	ctx context.Context,
	sessionID string,
) ([]sandbox.Entity, []sandbox.Relation, []sandbox.Finding, error) {
	if s == nil || s.db == nil {
		return nil, nil, nil, errors.New("platform store is closed")
	}
	sessionID = strings.TrimSpace(sessionID)
	entities := make([]sandbox.Entity, 0)
	rows, err := s.db.Query(`
		SELECT e.entity_id, e.run_id, e.exchange_id, e.entity_kind, e.entity_key,
			e.label, e.confidence, e.evidence_json, e.inferred_by, e.created_at
		FROM sandbox_analysis_entities e
		JOIN sandbox_tool_exchanges x ON x.exchange_id=e.exchange_id
		WHERE x.source_session_id=?
		ORDER BY e.created_at DESC LIMIT 5000`, sessionID)
	if err != nil {
		return nil, nil, nil, err
	}
	for rows.Next() {
		var item sandbox.Entity
		var evidence string
		if err := rows.Scan(
			&item.ID, &item.RunID, &item.ExchangeID, &item.Kind, &item.Key,
			&item.Label, &item.Confidence, &evidence, &item.InferredBy, &item.CreatedAt,
		); err != nil {
			rows.Close()
			return nil, nil, nil, err
		}
		_ = json.Unmarshal([]byte(evidence), &item.Evidence)
		entities = append(entities, item)
	}
	if err := rows.Close(); err != nil {
		return nil, nil, nil, err
	}

	relations := make([]sandbox.Relation, 0)
	rows, err = s.db.Query(`
		SELECT r.relation_id, r.run_id, r.source_exchange_id, r.target_exchange_id,
			r.source_entity_key, r.target_entity_key, r.kind, r.confidence, r.reason,
			r.evidence_json, r.inferred_by, r.created_at
		FROM sandbox_analysis_relations r
		JOIN sandbox_tool_exchanges x ON x.exchange_id=r.source_exchange_id
		WHERE x.source_session_id=?
		ORDER BY r.created_at DESC LIMIT 5000`, sessionID)
	if err != nil {
		return nil, nil, nil, err
	}
	for rows.Next() {
		var item sandbox.Relation
		var evidence string
		if err := rows.Scan(
			&item.ID, &item.RunID, &item.SourceExchangeID, &item.TargetExchangeID,
			&item.SourceEntityKey, &item.TargetEntityKey, &item.Kind,
			&item.Confidence, &item.Reason, &evidence, &item.InferredBy, &item.CreatedAt,
		); err != nil {
			rows.Close()
			return nil, nil, nil, err
		}
		_ = json.Unmarshal([]byte(evidence), &item.Evidence)
		relations = append(relations, item)
	}
	if err := rows.Close(); err != nil {
		return nil, nil, nil, err
	}

	findings := make([]sandbox.Finding, 0)
	rows, err = s.db.Query(`
		SELECT finding_id, run_id, exchange_id, source_session_id, terminal_id,
			agent_type, tool_name, exchange_ids_json, intent, capabilities_json,
			impact, harm, security_issues_json, categories_json, evidence_json,
			hypothesis, attack_entry, confidence, risk_level, action, created_at
		FROM sandbox_analysis_findings
		WHERE source_session_id=?
		ORDER BY created_at DESC LIMIT 5000`, sessionID)
	if err != nil {
		return nil, nil, nil, err
	}
	for rows.Next() {
		var item sandbox.Finding
		var exchangeIDs, capabilities, issues, categories, evidence string
		if err := rows.Scan(
			&item.ID, &item.RunID, &item.ExchangeID, &item.SessionID, &item.TerminalID,
			&item.AgentType, &item.ToolName, &exchangeIDs, &item.Intent, &capabilities,
			&item.Impact, &item.Harm, &issues, &categories, &evidence,
			&item.Hypothesis, &item.AttackEntry, &item.Confidence,
			&item.RiskLevel, &item.Action, &item.CreatedAt,
		); err != nil {
			rows.Close()
			return nil, nil, nil, err
		}
		_ = json.Unmarshal([]byte(exchangeIDs), &item.ExchangeIDs)
		_ = json.Unmarshal([]byte(capabilities), &item.Capabilities)
		_ = json.Unmarshal([]byte(issues), &item.SecurityIssues)
		_ = json.Unmarshal([]byte(categories), &item.Categories)
		_ = json.Unmarshal([]byte(evidence), &item.Evidence)
		findings = append(findings, item)
	}
	if err := rows.Close(); err != nil {
		return nil, nil, nil, err
	}
	return entities, relations, findings, nil
}
