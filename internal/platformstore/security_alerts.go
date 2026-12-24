package platformstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"agentic-agent/internal/securityaudit"
)

type SecurityAlertEvent struct {
	AlertID             string     `json:"alert_id"`
	CanonicalIncidentID string     `json:"canonical_incident_id,omitempty"`
	Fingerprint         string     `json:"fingerprint"`
	Source              string     `json:"source,omitempty"`
	ChatSessionID       string     `json:"chat_session_id"`
	TerminalID          string     `json:"terminal_id"`
	FirstSeenAt         time.Time  `json:"first_seen_at"`
	LastSeenAt          time.Time  `json:"last_seen_at"`
	OccurrenceCount     int64      `json:"occurrence_count"`
	RiskLevel           string     `json:"risk_level"`
	DecisionAction      string     `json:"decision_action"`
	Status              string     `json:"status"`
	Owner               string     `json:"owner,omitempty"`
	SLADueAt            *time.Time `json:"sla_due_at,omitempty"`
	Resolution          string     `json:"resolution,omitempty"`
	ResolutionReason    string     `json:"resolution_reason,omitempty"`
	LatestDecisionID    string     `json:"latest_decision_id,omitempty"`
	LatestEnforcementID string     `json:"latest_enforcement_id,omitempty"`
	Categories          []string   `json:"categories,omitempty"`
	RuleIDs             []string   `json:"rule_ids,omitempty"`
	FactIDs             []string   `json:"fact_ids,omitempty"`
	DecisionIDs         []string   `json:"decision_ids,omitempty"`
	EvidenceRefs        []string   `json:"evidence_refs,omitempty"`
	PolicyVersion       string     `json:"policy_version,omitempty"`
	CreatedAt           time.Time  `json:"created_at"`
	UpdatedAt           time.Time  `json:"updated_at"`
}

func (s *Store) SecurityAlertEvent(alertID string) (SecurityAlertEvent, bool, error) {
	if s == nil || s.db == nil {
		return SecurityAlertEvent{}, false, errors.New("platform store is closed")
	}
	alertID = strings.TrimSpace(alertID)
	if alertID == "" {
		return SecurityAlertEvent{}, false, errors.New("alert ID is required")
	}
	row := s.db.QueryRow(
		securityAlertSelect+` WHERE alert_id=? AND `+securityAlertEligiblePredicate,
		alertID,
	)
	event, err := scanSecurityAlertEvent(row)
	if errors.Is(err, sql.ErrNoRows) {
		return SecurityAlertEvent{}, false, nil
	}
	return event, err == nil, err
}

func (s *Store) SecurityAlertEvents(limit int) ([]SecurityAlertEvent, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("platform store is closed")
	}
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	rows, err := s.db.Query(securityAlertSelect+`
		WHERE `+securityAlertEligiblePredicate+`
		ORDER BY last_seen_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]SecurityAlertEvent, 0, limit)
	for rows.Next() {
		event, err := scanSecurityAlertEvent(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, event)
	}
	return result, rows.Err()
}

// BackfillSecurityAlertEvents rebuilds the stable alert ledger from persisted
// audit payloads. Existing statuses are preserved by the upsert.
func (s *Store) BackfillSecurityAlertEvents(
	ctx context.Context,
	since time.Time,
	limit int,
) (int, error) {
	if s == nil || s.db == nil {
		return 0, errors.New("platform store is closed")
	}
	if since.IsZero() {
		since = time.Now().UTC().Add(-7 * 24 * time.Hour)
	}
	if limit <= 0 || limit > 10000 {
		limit = 5000
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	rows, err := s.db.Query(
		`SELECT audit_id, job_id, flow_id, chat_session_id, terminal_id,
		        app_id, agent_type, domain, direction, risk_level, action, decision_source,
		        passed, reason, error, latency_ms, audited_at, categories_json,
		        coverage_status
		 FROM security_audit_results
		 WHERE audited_at >= ?
		   AND COALESCE(coverage_status,'') <> 'skipped'
		   AND risk_level IN ('medium','high')
		   AND action IN ('review','block')
		   AND COALESCE(decision_source,'') <> ?
		 ORDER BY audited_at ASC LIMIT ?`,
		since.UTC(), securityaudit.DecisionSourcePolicySensitiveActionFloor, limit,
	)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	results := make([]securityaudit.AuditResult, 0, limit)
	for rows.Next() {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		var result securityaudit.AuditResult
		var categories string
		if err := rows.Scan(
			&result.ID, &result.JobID, &result.FlowID, &result.ChatSessionID,
			&result.TerminalID, &result.AppID, &result.AgentType, &result.Domain,
			&result.Direction, &result.RiskLevel, &result.Action, &result.DecisionSource,
			&result.Passed,
			&result.Reason, &result.Error, &result.LatencyMS, &result.AuditedAt,
			&categories, &result.CoverageStatus,
		); err != nil {
			return 0, err
		}
		_ = json.Unmarshal([]byte(categories), &result.Categories)
		result.DecisionAction = result.Action
		if result.RiskLevel == "unknown" && result.Action == "error" {
			result.DecisionAction = "not_evaluable"
		}
		result.EnsureAlertIdentity()
		if result.AlertID != "" {
			results = append(results, result)
		}
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	transaction, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer transaction.Rollback()
	for index := range results {
		if err := saveSecurityAlertEventTx(transaction, &results[index]); err != nil {
			return 0, err
		}
	}
	if err := transaction.Commit(); err != nil {
		return 0, err
	}
	return len(results), nil
}

const securityAlertSelect = `SELECT
	alert_id, canonical_incident_id, fingerprint, source, chat_session_id, terminal_id,
	first_seen_at, last_seen_at, occurrence_count, risk_level,
	decision_action, status, owner, sla_due_at, resolution, resolution_reason,
	latest_decision_id, latest_enforcement_id, categories_json, rule_ids_json,
	fact_ids_json, decision_ids_json, evidence_refs_json, policy_version,
	created_at, updated_at
	FROM security_alert_events`

const securityAlertEligiblePredicate = `risk_level IN ('medium','high')
	AND decision_action IN ('review','block')
	AND source NOT IN ('policy_sensitive_action_floor')`

type alertScanner interface {
	Scan(...any) error
}

func scanSecurityAlertEvent(scanner alertScanner) (SecurityAlertEvent, error) {
	var event SecurityAlertEvent
	var due sql.NullTime
	var categories, rules, facts, decisions, evidence string
	if err := scanner.Scan(
		&event.AlertID, &event.CanonicalIncidentID, &event.Fingerprint, &event.Source,
		&event.ChatSessionID, &event.TerminalID, &event.FirstSeenAt,
		&event.LastSeenAt, &event.OccurrenceCount, &event.RiskLevel,
		&event.DecisionAction, &event.Status, &event.Owner, &due,
		&event.Resolution, &event.ResolutionReason, &event.LatestDecisionID,
		&event.LatestEnforcementID, &categories, &rules, &facts,
		&decisions, &evidence, &event.PolicyVersion, &event.CreatedAt,
		&event.UpdatedAt,
	); err != nil {
		return SecurityAlertEvent{}, err
	}
	if due.Valid {
		value := due.Time.UTC()
		event.SLADueAt = &value
	}
	_ = json.Unmarshal([]byte(categories), &event.Categories)
	_ = json.Unmarshal([]byte(rules), &event.RuleIDs)
	_ = json.Unmarshal([]byte(facts), &event.FactIDs)
	_ = json.Unmarshal([]byte(decisions), &event.DecisionIDs)
	_ = json.Unmarshal([]byte(evidence), &event.EvidenceRefs)
	return event, nil
}
