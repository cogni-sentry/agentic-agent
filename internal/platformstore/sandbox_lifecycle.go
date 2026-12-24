package platformstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"agentic-agent/internal/sandbox"
)

var sandboxAlertStates = map[string]bool{
	"new": true, "accepted": true, "investigating": true,
	"false_positive": true, "risk_accepted": true, "resolved": true,
	"suppressed": true,
}

func marshalSandboxArray(values []string) []byte {
	if values == nil {
		values = []string{}
	}
	encoded, _ := json.Marshal(values)
	return encoded
}

func sandboxAlertIdentity(finding sandbox.Finding) (string, string) {
	return sandbox.FindingAlertIdentity(finding)
}

func upsertSandboxAlertTx(tx *platformTx, run sandbox.Run, finding sandbox.Finding) error {
	alertID, semanticKey := sandboxAlertIdentity(finding)
	categories := marshalSandboxArray(sandbox.CanonicalFindingCategories(finding.Categories))
	source := "sandbox"
	if run.Trigger == sandbox.TriggerHunt || run.Trigger == sandbox.TriggerManual {
		source = "threat_hunt"
	}
	now := time.Now().UTC()
	dueAt := DefaultAlertDueAt(finding.RiskLevel, finding.CreatedAt)
	incidentID := CanonicalIncidentID(
		finding.SessionID, finding.TerminalID, finding.Categories, finding.CreatedAt,
	)
	_, err := tx.Exec(`
		INSERT INTO sandbox_alert_events(
			alert_id, semantic_key, source, representative_finding_id,
			representative_run_id, source_session_id, terminal_id, agent_type,
			tool_name, risk_level, action, categories_json, first_seen_at,
			last_seen_at, occurrence_count, status, due_at, canonical_incident_id,
			created_at, updated_at
		) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(semantic_key) DO UPDATE SET
			representative_finding_id=CASE
				WHEN (CASE excluded.risk_level WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 0 END) >
					(CASE sandbox_alert_events.risk_level WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 0 END)
				  OR (
					(CASE excluded.risk_level WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 0 END) =
						(CASE sandbox_alert_events.risk_level WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 0 END)
					AND (CASE excluded.action WHEN 'block' THEN 2 WHEN 'review' THEN 1 ELSE 0 END) >=
						(CASE sandbox_alert_events.action WHEN 'block' THEN 2 WHEN 'review' THEN 1 ELSE 0 END)
				  )
				THEN excluded.representative_finding_id
				ELSE sandbox_alert_events.representative_finding_id END,
			representative_run_id=CASE
				WHEN (CASE excluded.risk_level WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 0 END) >
					(CASE sandbox_alert_events.risk_level WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 0 END)
				  OR (
					(CASE excluded.risk_level WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 0 END) =
						(CASE sandbox_alert_events.risk_level WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 0 END)
					AND (CASE excluded.action WHEN 'block' THEN 2 WHEN 'review' THEN 1 ELSE 0 END) >=
						(CASE sandbox_alert_events.action WHEN 'block' THEN 2 WHEN 'review' THEN 1 ELSE 0 END)
				  )
				THEN excluded.representative_run_id
				ELSE sandbox_alert_events.representative_run_id END,
			terminal_id=CASE
				WHEN (CASE excluded.risk_level WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 0 END) >
					(CASE sandbox_alert_events.risk_level WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 0 END)
				  OR (
					(CASE excluded.risk_level WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 0 END) =
						(CASE sandbox_alert_events.risk_level WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 0 END)
					AND (CASE excluded.action WHEN 'block' THEN 2 WHEN 'review' THEN 1 ELSE 0 END) >=
						(CASE sandbox_alert_events.action WHEN 'block' THEN 2 WHEN 'review' THEN 1 ELSE 0 END)
				  )
				THEN excluded.terminal_id
				ELSE sandbox_alert_events.terminal_id END,
			agent_type=CASE
				WHEN (CASE excluded.risk_level WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 0 END) >
					(CASE sandbox_alert_events.risk_level WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 0 END)
				  OR (
					(CASE excluded.risk_level WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 0 END) =
						(CASE sandbox_alert_events.risk_level WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 0 END)
					AND (CASE excluded.action WHEN 'block' THEN 2 WHEN 'review' THEN 1 ELSE 0 END) >=
						(CASE sandbox_alert_events.action WHEN 'block' THEN 2 WHEN 'review' THEN 1 ELSE 0 END)
				  )
				THEN excluded.agent_type
				ELSE sandbox_alert_events.agent_type END,
			tool_name=CASE
				WHEN (CASE excluded.risk_level WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 0 END) >
					(CASE sandbox_alert_events.risk_level WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 0 END)
				  OR (
					(CASE excluded.risk_level WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 0 END) =
						(CASE sandbox_alert_events.risk_level WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 0 END)
					AND (CASE excluded.action WHEN 'block' THEN 2 WHEN 'review' THEN 1 ELSE 0 END) >=
						(CASE sandbox_alert_events.action WHEN 'block' THEN 2 WHEN 'review' THEN 1 ELSE 0 END)
				  )
				THEN excluded.tool_name
				ELSE sandbox_alert_events.tool_name END,
			risk_level=CASE
				WHEN (CASE excluded.risk_level WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 0 END) >
					(CASE sandbox_alert_events.risk_level WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 0 END)
				  OR (
					(CASE excluded.risk_level WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 0 END) =
						(CASE sandbox_alert_events.risk_level WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 0 END)
					AND (CASE excluded.action WHEN 'block' THEN 2 WHEN 'review' THEN 1 ELSE 0 END) >=
						(CASE sandbox_alert_events.action WHEN 'block' THEN 2 WHEN 'review' THEN 1 ELSE 0 END)
				  )
				THEN excluded.risk_level
				ELSE sandbox_alert_events.risk_level END,
			action=CASE
				WHEN excluded.action='block' AND sandbox_alert_events.action<>'block' THEN 'block'
				ELSE sandbox_alert_events.action END,
			categories_json=(
				SELECT COALESCE(jsonb_agg(DISTINCT value ORDER BY value),'[]'::jsonb)::text
				FROM jsonb_array_elements_text(
					sandbox_alert_events.categories_json::jsonb || excluded.categories_json::jsonb
				)
			),
			last_seen_at=GREATEST(sandbox_alert_events.last_seen_at,excluded.last_seen_at),
			due_at=LEAST(COALESCE(sandbox_alert_events.due_at,excluded.due_at),excluded.due_at),
			status=CASE
				WHEN sandbox_alert_events.status IN ('false_positive','suppressed','resolved')
				  AND (
					(CASE excluded.risk_level WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 0 END) >
						(CASE sandbox_alert_events.risk_level WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 0 END)
					OR (excluded.action='block' AND sandbox_alert_events.action<>'block')
				  )
				THEN 'new'
				ELSE sandbox_alert_events.status END,
			canonical_incident_id=excluded.canonical_incident_id,
			updated_at=excluded.updated_at`,
		alertID, semanticKey, source, finding.ID, run.ID,
		finding.SessionID, finding.TerminalID, finding.AgentType,
		finding.ToolName, finding.RiskLevel, finding.Action,
		string(categories), finding.CreatedAt.UTC(), finding.CreatedAt.UTC(),
		1, "new", dueAt, incidentID, now, now,
	)
	if err != nil {
		return err
	}
	var actualAlertID string
	if err := tx.QueryRow(`SELECT alert_id FROM sandbox_alert_events WHERE semantic_key=?`, semanticKey).Scan(&actualAlertID); err != nil {
		return err
	}
	_, err = tx.Exec(`
		INSERT INTO sandbox_alert_occurrences(alert_id, finding_id, run_id, occurred_at)
		VALUES(?,?,?,?)
		ON CONFLICT(alert_id, finding_id) DO UPDATE SET
			run_id=excluded.run_id, occurred_at=excluded.occurred_at`,
		actualAlertID, finding.ID, run.ID, finding.CreatedAt.UTC(),
	)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`
		UPDATE sandbox_alert_events
		SET occurrence_count=(
			SELECT count(*) FROM sandbox_alert_occurrences o WHERE o.alert_id=sandbox_alert_events.alert_id
		)
		WHERE alert_id=?`, actualAlertID)
	return err
}

func (s *Store) SaveSandboxAlertState(
	ctx context.Context,
	alertID string,
	next sandbox.AlertState,
	actor string,
) (sandbox.AlertState, error) {
	alertID = strings.TrimSpace(alertID)
	next.Status = strings.ToLower(strings.TrimSpace(next.Status))
	if alertID == "" {
		return sandbox.AlertState{}, errors.New("sandbox alert ID is required")
	}
	if !sandboxAlertStates[next.Status] {
		return sandbox.AlertState{}, fmt.Errorf("invalid sandbox alert status %q", next.Status)
	}
	actor = strings.TrimSpace(actor)
	if actor == "" {
		actor = "system"
	}
	transaction, err := s.db.Begin()
	if err != nil {
		return sandbox.AlertState{}, err
	}
	defer transaction.Rollback()
	var fromStatus, canonicalIncidentID string
	var createdAt time.Time
	if err := transaction.QueryRow(`
		SELECT status, created_at, canonical_incident_id FROM sandbox_alert_events
		WHERE alert_id=? FOR UPDATE`, alertID,
	).Scan(&fromStatus, &createdAt, &canonicalIncidentID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return sandbox.AlertState{}, errors.New("sandbox alert not found")
		}
		return sandbox.AlertState{}, err
	}
	now := time.Now().UTC()
	next.AlertID = alertID
	next.CreatedAt = createdAt.UTC()
	next.UpdatedAt = now
	if _, err := transaction.Exec(`
		UPDATE sandbox_alert_events SET
			status=?, owner=?, due_at=?, note=?, updated_at=?
		WHERE alert_id=?`,
		next.Status, strings.TrimSpace(next.Owner), next.DueAt,
		strings.TrimSpace(next.Note), now, alertID,
	); err != nil {
		return sandbox.AlertState{}, err
	}
	if canonicalIncidentID != "" {
		resolution := ""
		switch next.Status {
		case "false_positive", "resolved", "risk_accepted", "suppressed":
			resolution = next.Status
		}
		if _, err := transaction.Exec(`
			UPDATE security_alert_events SET
				status=?, owner=?, sla_due_at=?, resolution=?, resolution_reason=?, updated_at=?
			WHERE canonical_incident_id=?`,
			next.Status, strings.TrimSpace(next.Owner), next.DueAt, resolution,
			strings.TrimSpace(next.Note), now, canonicalIncidentID,
		); err != nil {
			return sandbox.AlertState{}, err
		}
	}
	if _, err := transaction.Exec(`
		INSERT INTO sandbox_alert_events_history(
			alert_id, from_status, to_status, owner, due_at, note, actor, created_at
		) VALUES(?,?,?,?,?,?,?,?)`,
		alertID, fromStatus, next.Status, strings.TrimSpace(next.Owner),
		next.DueAt, strings.TrimSpace(next.Note), actor, now,
	); err != nil {
		return sandbox.AlertState{}, err
	}
	if err := transaction.Commit(); err != nil {
		return sandbox.AlertState{}, err
	}
	return next, nil
}

func (s *Store) SandboxAlertState(ctx context.Context, alertID string) (sandbox.AlertState, bool, error) {
	var state sandbox.AlertState
	var due sql.NullTime
	err := s.db.QueryRow(`
		SELECT alert_id, status, owner, due_at, note, created_at, updated_at
		FROM sandbox_alert_events WHERE alert_id=?`, alertID,
	).Scan(&state.AlertID, &state.Status, &state.Owner, &due, &state.Note,
		&state.CreatedAt, &state.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return sandbox.AlertState{}, false, nil
	}
	if err != nil {
		return sandbox.AlertState{}, false, err
	}
	if due.Valid {
		value := due.Time.UTC()
		state.DueAt = &value
	}
	return state, true, nil
}

func (s *Store) SandboxAlertHistory(
	ctx context.Context,
	alertID string,
) ([]sandbox.AlertHistoryEvent, error) {
	rows, err := s.db.Query(`
		SELECT event_id, alert_id, from_status, to_status, owner, due_at,
			note, actor, created_at
		FROM sandbox_alert_events_history
		WHERE alert_id=? ORDER BY created_at DESC, event_id DESC`, alertID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]sandbox.AlertHistoryEvent, 0)
	for rows.Next() {
		var event sandbox.AlertHistoryEvent
		var dueAt sql.NullTime
		if err := rows.Scan(
			&event.ID, &event.AlertID, &event.FromStatus, &event.ToStatus,
			&event.Owner, &dueAt, &event.Note, &event.Actor, &event.CreatedAt,
		); err != nil {
			return nil, err
		}
		if dueAt.Valid {
			value := dueAt.Time.UTC()
			event.DueAt = &value
		}
		result = append(result, event)
	}
	return result, rows.Err()
}
