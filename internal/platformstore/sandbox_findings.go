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

func (s *Store) SandboxFindings(
	ctx context.Context,
	filter sandbox.FindingFilter,
) (sandbox.FindingsPage, error) {
	page, pageSize := filter.Page, filter.PageSize
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 || pageSize > 200 {
		pageSize = 50
	}
	where := []string{
		"f.created_at >= ?", "f.created_at <= ?",
		`NOT (r.trigger='hunt' AND a.alert_id<>''
			AND a.alert_id=regexp_replace(regexp_replace(r.trigger_reason,'^alert:',''),'^sandbox:',''))`,
		`NOT (
			r.trigger='hunt' AND r.trigger_reason LIKE 'alert:sandbox:sandbox:%'
			AND EXISTS (
				SELECT 1
				FROM sandbox_alert_events seed
				JOIN sandbox_analysis_findings seed_finding
				  ON seed_finding.finding_id=seed.representative_finding_id
				WHERE seed.alert_id=regexp_replace(
						regexp_replace(r.trigger_reason,'^alert:',''),'^sandbox:',''
					)
				  AND seed_finding.source_session_id=f.source_session_id
				  AND seed_finding.terminal_id=f.terminal_id
				  AND seed_finding.tool_name=f.tool_name
				  AND seed_finding.risk_level=f.risk_level
				  AND seed_finding.action=f.action
				  AND seed_finding.categories_json=f.categories_json
			)
		)`,
	}
	args := []any{filter.Start.UTC(), filter.End.UTC()}
	if value := strings.TrimSpace(filter.Trigger); value != "" {
		where = append(where, "r.trigger IN ("+stringPlaceholders(value)+")")
		args = append(args, stringsToAny(splitCSV(value))...)
	}
	if value := strings.TrimSpace(filter.Risk); value != "" {
		where = append(where, "f.risk_level IN ("+stringPlaceholders(value)+")")
		args = append(args, stringsToAny(splitCSV(value))...)
	}
	if value := strings.TrimSpace(filter.Action); value != "" {
		where = append(where, "f.action IN ("+stringPlaceholders(value)+")")
		args = append(args, stringsToAny(splitCSV(value))...)
	}
	if value := strings.TrimSpace(filter.Session); value != "" {
		where = append(where, "f.source_session_id=?")
		args = append(args, value)
	}
	if value := strings.TrimSpace(filter.Terminal); value != "" {
		where = append(where, "f.terminal_id=?")
		args = append(args, value)
	}
	if value := strings.TrimSpace(filter.Agent); value != "" {
		where = append(where, "lower(f.agent_type)=lower(?)")
		args = append(args, value)
	}
	if value := strings.TrimSpace(filter.Tool); value != "" {
		where = append(where, "lower(f.tool_name)=lower(?)")
		args = append(args, value)
	}
	if value := strings.TrimSpace(filter.Category); value != "" {
		where = append(where, `EXISTS (
			SELECT 1 FROM jsonb_array_elements_text(
				CASE WHEN jsonb_typeof(f.categories_json::jsonb)='array'
					THEN f.categories_json::jsonb ELSE '[]'::jsonb END
			) category WHERE lower(category) = lower(?)
		)`)
		args = append(args, value)
	}
	if value := strings.TrimSpace(filter.State); value != "" {
		where = append(where, "COALESCE(a.status,'new') IN ("+stringPlaceholders(value)+")")
		args = append(args, stringsToAny(splitCSV(value))...)
	}
	if value := strings.TrimSpace(filter.Query); value != "" {
		needle := "%" + strings.ToLower(value) + "%"
		where = append(where, `lower(
			f.finding_id || ' ' || f.run_id || ' ' || f.source_session_id || ' ' ||
			f.terminal_id || ' ' || f.agent_type || ' ' || f.tool_name || ' ' ||
			f.intent || ' ' || f.impact || ' ' || f.harm || ' ' ||
			f.hypothesis || ' ' || f.attack_entry || ' ' || f.evidence_json ||
			' ' || f.categories_json
		) LIKE ?`)
		args = append(args, needle)
	}
	whereSQL := strings.Join(where, " AND ")
	var total, unique int
	if err := s.db.QueryRow(`
		SELECT count(*), count(DISTINCT a.semantic_key)
		FROM sandbox_analysis_findings f
		JOIN sandbox_analysis_runs r ON r.run_id=f.run_id
		LEFT JOIN sandbox_alert_occurrences o ON o.finding_id=f.finding_id
		LEFT JOIN sandbox_alert_events a ON a.alert_id=o.alert_id
		WHERE `+whereSQL, args...,
	).Scan(&total, &unique); err != nil {
		return sandbox.FindingsPage{}, err
	}
	order := "f.created_at DESC, f.finding_id"
	switch strings.ToLower(strings.TrimSpace(filter.Sort)) {
	case "oldest":
		order = "f.created_at, f.finding_id"
	case "risk":
		order = `CASE f.risk_level WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'unknown' THEN 1 ELSE 0 END DESC,
			f.created_at DESC, f.finding_id`
	case "confidence":
		order = "f.confidence DESC, f.created_at DESC, f.finding_id"
	}
	queryArgs := append(append([]any(nil), args...), pageSize, (page-1)*pageSize)
	rows, err := s.db.Query(`
		SELECT `+sandboxFindingColumnsWithPrefix("f")+`,
			r.trigger, r.status, COALESCE(a.alert_id,''), COALESCE(a.status,'new'),
			COALESCE(a.owner,''), COALESCE(a.note,''), COALESCE(a.occurrence_count,0),
			COALESCE(a.first_seen_at,f.created_at), COALESCE(a.last_seen_at,f.created_at)
		FROM sandbox_analysis_findings f
		JOIN sandbox_analysis_runs r ON r.run_id=f.run_id
		LEFT JOIN sandbox_alert_occurrences o ON o.finding_id=f.finding_id
		LEFT JOIN sandbox_alert_events a ON a.alert_id=o.alert_id
		WHERE `+whereSQL+`
		ORDER BY `+order+`
		LIMIT ? OFFSET ?`, queryArgs...)
	if err != nil {
		return sandbox.FindingsPage{}, err
	}
	defer rows.Close()
	items := make([]sandbox.FindingItem, 0, pageSize)
	for rows.Next() {
		item, scanErr := scanSandboxFindingItem(rows)
		if scanErr != nil {
			return sandbox.FindingsPage{}, scanErr
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return sandbox.FindingsPage{}, err
	}
	return sandbox.FindingsPage{
		Items: items, Total: total, Page: page, PageSize: pageSize,
		Pages:    (total + pageSize - 1) / pageSize,
		RawCount: total, Unique: unique,
	}, nil
}

func (s *Store) SandboxFinding(
	ctx context.Context,
	id string,
) (sandbox.FindingItem, bool, error) {
	row := s.db.QueryRow(`
		SELECT `+sandboxFindingColumnsWithPrefix("f")+`,
			r.trigger, r.status, COALESCE(a.alert_id,''), COALESCE(a.status,'new'),
			COALESCE(a.owner,''), COALESCE(a.note,''), COALESCE(a.occurrence_count,0),
			COALESCE(a.first_seen_at,f.created_at), COALESCE(a.last_seen_at,f.created_at)
		FROM sandbox_analysis_findings f
		JOIN sandbox_analysis_runs r ON r.run_id=f.run_id
		LEFT JOIN sandbox_alert_occurrences o ON o.finding_id=f.finding_id
		LEFT JOIN sandbox_alert_events a ON a.alert_id=o.alert_id
		WHERE f.finding_id=?`, id)
	item, err := scanSandboxFindingItem(row)
	if errors.Is(err, sql.ErrNoRows) {
		return sandbox.FindingItem{}, false, nil
	}
	return item, err == nil, err
}

func (s *Store) SandboxRiskAlerts(
	ctx context.Context,
	start, end time.Time,
	source string,
) ([]sandbox.RiskAlert, error) {
	where := []string{
		"a.last_seen_at >= ?", "a.last_seen_at <= ?",
		"a.risk_level IN ('medium','high')",
		"a.action IN ('review','block')",
		`(
			a.risk_level='high'
			OR COALESCE(f.authorization_status,'unknown')='unauthorized'
			OR COALESCE(f.confidence,0)>=0.80
		)`,
		`NOT (
			a.source='threat_hunt'
			AND EXISTS (
				SELECT 1
				FROM sandbox_analysis_runs r
				JOIN sandbox_alert_events seed
				  ON seed.alert_id=regexp_replace(
						regexp_replace(r.trigger_reason,'^alert:',''),'^sandbox:',''
					)
				JOIN sandbox_analysis_findings seed_finding
				  ON seed_finding.finding_id=seed.representative_finding_id
				JOIN sandbox_analysis_findings hunt_finding
				  ON hunt_finding.finding_id=a.representative_finding_id
				WHERE r.run_id=a.representative_run_id
				  AND r.trigger='hunt'
				  AND r.trigger_reason LIKE 'alert:sandbox:sandbox:%'
				  AND seed_finding.source_session_id=hunt_finding.source_session_id
				  AND seed_finding.terminal_id=hunt_finding.terminal_id
				  AND seed_finding.tool_name=hunt_finding.tool_name
				  AND seed_finding.risk_level=hunt_finding.risk_level
				  AND seed_finding.action=hunt_finding.action
				  AND seed_finding.categories_json=hunt_finding.categories_json
			)
		)`,
	}
	args := []any{start.UTC(), end.UTC()}
	if value := strings.TrimSpace(source); value != "" {
		where = append(where, "a.source=?")
		args = append(args, value)
	}
	rows, err := s.db.Query(`
		SELECT a.alert_id, a.canonical_incident_id, a.source, a.representative_finding_id, a.representative_run_id,
			a.source_session_id, a.terminal_id, a.agent_type, a.tool_name, a.risk_level,
			a.action, COALESCE(f.authorization_status,'unknown'), a.categories_json, COALESCE(NULLIF(f.harm,''),
				NULLIF(f.impact,''), NULLIF(f.intent,''), NULLIF(f.hypothesis,''), ''),
			COALESCE(f.evidence_json,'[]'), a.first_seen_at, a.last_seen_at,
			a.occurrence_count, a.status, a.owner, a.due_at, a.note
		FROM sandbox_alert_events a
		LEFT JOIN sandbox_analysis_findings f ON f.finding_id=a.representative_finding_id
		WHERE `+strings.Join(where, " AND ")+`
		ORDER BY a.last_seen_at DESC, a.alert_id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]sandbox.RiskAlert, 0)
	for rows.Next() {
		var alert sandbox.RiskAlert
		var categories, evidence string
		var dueAt *time.Time
		if err := rows.Scan(
			&alert.AlertID, &alert.CanonicalIncidentID, &alert.Source,
			&alert.RepresentativeFindingID,
			&alert.RepresentativeRunID, &alert.SessionID, &alert.TerminalID,
			&alert.AgentType, &alert.ToolName, &alert.RiskLevel, &alert.Action,
			&alert.AuthorizationStatus, &categories, &alert.Description, &evidence,
			&alert.FirstSeenAt, &alert.LastSeenAt,
			&alert.OccurrenceCount, &alert.Status, &alert.Owner, &dueAt, &alert.Note,
		); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(categories), &alert.Categories)
		_ = json.Unmarshal([]byte(evidence), &alert.Evidence)
		if dueAt != nil {
			alert.DueAt = dueAt
		}
		result = append(result, alert)
	}
	return result, rows.Err()
}

func (s *Store) SandboxAlertRepresentativeFindingID(
	_ context.Context,
	alertID string,
) (string, bool, error) {
	if s == nil || s.db == nil {
		return "", false, errors.New("platform store is closed")
	}
	alertID = strings.TrimSpace(alertID)
	for strings.HasPrefix(alertID, "sandbox:sandbox:") {
		alertID = strings.TrimPrefix(alertID, "sandbox:")
	}
	var findingID string
	err := s.db.QueryRow(
		`SELECT representative_finding_id FROM sandbox_alert_events WHERE alert_id=?`,
		alertID,
	).Scan(&findingID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return findingID, err == nil, err
}

func scanSandboxFindingItem(scanner sandboxScanner) (sandbox.FindingItem, error) {
	var item sandbox.FindingItem
	var exchangeIDs, capabilities, issues, categories, evidence, authorizationEvidence string
	err := scanner.Scan(
		&item.ID, &item.RunID, &item.ExchangeID, &item.ExchangeFingerprint, &item.SessionID,
		&item.TerminalID, &item.AgentType, &item.ToolName, &exchangeIDs,
		&item.Intent, &capabilities, &item.Impact, &item.Harm, &issues,
		&categories, &evidence, &item.Hypothesis, &item.AttackEntry,
		&item.Confidence, &item.RiskLevel, &item.Action, &item.RecommendedAction,
		&item.AuthorizationStatus, &authorizationEvidence, &item.TaxonomyVersion,
		&item.EnforcementStatus, &item.CreatedAt, &item.Trigger, &item.RunStatus,
		&item.AlertID, &item.AlertStatus, &item.AlertOwner, &item.AlertNote,
		&item.OccurrenceCount, &item.FirstOccurredAt, &item.LastOccurredAt,
	)
	if err != nil {
		return sandbox.FindingItem{}, err
	}
	_ = json.Unmarshal([]byte(exchangeIDs), &item.ExchangeIDs)
	_ = json.Unmarshal([]byte(capabilities), &item.Capabilities)
	_ = json.Unmarshal([]byte(issues), &item.SecurityIssues)
	_ = json.Unmarshal([]byte(categories), &item.Categories)
	_ = json.Unmarshal([]byte(evidence), &item.Evidence)
	_ = json.Unmarshal([]byte(authorizationEvidence), &item.AuthorizationEvidence)
	item.EvidenceOrigin = item.AttackEntry
	return item, nil
}

func splitCSV(value string) []string {
	parts := strings.Split(value, ",")
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		if part = strings.TrimSpace(part); part != "" {
			result = append(result, part)
		}
	}
	return result
}

func stringsToAny(values []string) []any {
	result := make([]any, 0, len(values))
	for _, value := range values {
		result = append(result, value)
	}
	return result
}

func stringPlaceholders(value string) string {
	return strings.TrimRight(strings.Repeat("?,", len(splitCSV(value))), ",")
}
