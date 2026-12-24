package platformstore

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"agentic-agent/internal/sandbox"
)

// ReconcileSandboxData makes persisted run summaries agree with actual
// Finding, exchange-link and alert rows. It is idempotent.
func (s *Store) ReconcileSandboxData(ctx context.Context) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("platform store is closed")
	}
	if _, err := s.db.Exec(`UPDATE sandbox_analysis_findings SET
		exchange_ids_json=CASE WHEN jsonb_typeof(exchange_ids_json::jsonb)='array'
			THEN exchange_ids_json ELSE '[]' END,
		capabilities_json=CASE WHEN jsonb_typeof(capabilities_json::jsonb)='array'
			THEN capabilities_json ELSE '[]' END,
		security_issues_json=CASE WHEN jsonb_typeof(security_issues_json::jsonb)='array'
			THEN security_issues_json ELSE '[]' END,
		categories_json=CASE WHEN jsonb_typeof(categories_json::jsonb)='array'
			THEN categories_json ELSE '[]' END,
		evidence_json=CASE WHEN jsonb_typeof(evidence_json::jsonb)='array'
			THEN evidence_json ELSE '[]' END,
		authorization_evidence_json=CASE
			WHEN jsonb_typeof(authorization_evidence_json::jsonb)='array'
			THEN authorization_evidence_json ELSE '[]' END,
		risk_level=CASE WHEN lower(risk_level) IN ('low','medium','high','unknown')
			THEN lower(risk_level) ELSE 'unknown' END,
		action=CASE WHEN lower(action) IN ('allow','review','block','not_evaluable')
			THEN lower(action) ELSE 'not_evaluable' END,
		taxonomy_version=CASE WHEN taxonomy_version='' THEN ? ELSE taxonomy_version END,
		enforcement_status=CASE WHEN enforcement_status='' THEN ? ELSE enforcement_status END`,
		sandbox.TaxonomyVersion, sandbox.RecommendationOnly,
	); err != nil {
		return fmt.Errorf("normalize sandbox finding arrays: %w", err)
	}
	if _, err := s.db.Exec(`UPDATE sandbox_analysis_findings
		SET recommended_action=CASE WHEN recommended_action='' THEN action ELSE recommended_action END,
			action='review'
		WHERE risk_level IN ('medium','high') AND action='allow'`); err != nil {
		return fmt.Errorf("normalize sandbox finding verdicts: %w", err)
	}
	if _, err := s.db.Exec(`UPDATE sandbox_analysis_findings f
		SET exchange_fingerprint=e.fingerprint
		FROM sandbox_tool_exchanges e
		WHERE f.exchange_id=e.exchange_id AND f.exchange_fingerprint=''`); err != nil {
		return fmt.Errorf("backfill sandbox finding fingerprints: %w", err)
	}
	if _, err := s.db.Exec(`UPDATE sandbox_tool_exchanges SET
		original_tool_name=CASE WHEN original_tool_name='' THEN tool_name ELSE original_tool_name END,
		canonical_tool_name=CASE
			WHEN canonical_tool_name<>'' THEN canonical_tool_name
			WHEN lower(tool_name) IN ('shell','bash','terminal') THEN 'exec_command'
			ELSE lower(tool_name) END,
		call_id_source=CASE
			WHEN call_id_source<>'' THEN call_id_source
			WHEN call_id<>'' THEN 'provider' ELSE 'derived' END,
		event_type=CASE WHEN event_type='' THEN 'call' ELSE event_type END,
		source_event_type=CASE WHEN source_event_type='' THEN 'tool_use' ELSE source_event_type END,
		capability=CASE
			WHEN capability<>'' THEN capability
			WHEN lower(tool_name)='view_image' THEN 'file'
			WHEN lower(tool_name) IN ('exec_command','js','write_stdin','run','open_in_codex') THEN 'process'
			WHEN lower(tool_name) IN ('apply_patch','load_workspace_dependencies') THEN 'file'
			WHEN lower(tool_name) IN ('get_goal','update_goal','create_goal','automation_update') THEN 'process'
			ELSE 'unknown_tool' END,
		normalization_version=CASE
			WHEN normalization_version='' THEN ? ELSE normalization_version END,
		analysis_disposition=CASE
			WHEN analysis_disposition<>'' THEN analysis_disposition
			WHEN pair_status='paired' THEN 'analyze'
			WHEN pair_status='pending' THEN 'deferred'
			WHEN pair_status IN ('expired','orphan','unpaired_no_call_id','orphan_no_call_id') THEN 'analyze_incomplete'
			ELSE 'rejected' END,
		coverage_status=CASE
			WHEN coverage_status<>'' THEN coverage_status
			WHEN pair_status='paired' THEN 'raw_analyzed'
			WHEN pair_status IN ('expired','orphan','unpaired_no_call_id','orphan_no_call_id') THEN 'result_unavailable'
			ELSE '' END,
		content_type=CASE
			WHEN content_type<>'' THEN content_type
			WHEN lower(tool_name)='view_image' AND result_status='unavailable' THEN 'image'
			ELSE content_type END`,
		sandbox.NormalizationVersion,
	); err != nil {
		return fmt.Errorf("backfill sandbox exchange normalization: %w", err)
	}
	if _, err := s.db.Exec(`INSERT INTO sandbox_tool_events(
		event_id, audit_id, message_index, source_session_id, flow_id,
		terminal_id, app_id, agent_type, domain, source_event_type,
		event_type, original_tool_name, canonical_tool_name, call_id,
		call_id_source, arguments_raw_hash, result_raw_hash, content_type,
		content_size, content_ref, result_status, pair_status,
		analysis_disposition, normalization_version,
		normalization_warnings_json, observed_at, created_at
	)
	SELECT 'backfill-'||exchange_id, exchange_id, 0, source_session_id, flow_id,
		terminal_id, app_id, agent_type, domain, source_event_type,
		event_type, original_tool_name, canonical_tool_name, call_id,
		call_id_source, arguments_raw_hash, result_raw_hash, content_type,
		content_size, content_ref, result_status, pair_status,
		analysis_disposition, normalization_version,
		normalization_warnings_json, source_updated_at, now()
	FROM sandbox_tool_exchanges
	WHERE normalization_version<>''
	ON CONFLICT(event_id) DO NOTHING`); err != nil {
		return fmt.Errorf("backfill sandbox tool events: %w", err)
	}
	staleAfterSeconds := int(sandbox.DefaultStaleAfter / time.Second)
	if _, err := s.db.Exec(`UPDATE sandbox_tool_exchanges SET
		pair_status='expired',
		result_status='unavailable',
		analysis_disposition='analyze_incomplete',
		coverage_status='result_unavailable',
		pending_deadline=COALESCE(pending_deadline,first_seen_at + (? * interval '1 second')),
		normalization_warnings_json=CASE
			WHEN normalization_warnings_json LIKE '%tool_result_not_observed%'
			THEN normalization_warnings_json
			WHEN jsonb_typeof(normalization_warnings_json::jsonb)='array'
			THEN (normalization_warnings_json::jsonb ||
				'["tool_result_not_observed"]'::jsonb)::text
			ELSE '["tool_result_not_observed"]'
		END
	WHERE pair_status='pending'
	  AND COALESCE(pending_deadline,first_seen_at + (? * interval '1 second')) < now()
	  AND NOT EXISTS (
		SELECT 1 FROM security_audit_messages m
		WHERE m.tool_use_id=sandbox_tool_exchanges.call_id
		  AND lower(m.event) IN (
			'tool_result','function_result','tool_output','function_output',
			'tool_response','function_response','tool_use_result','function_call_output'
		  )
	  )`, staleAfterSeconds, staleAfterSeconds); err != nil {
		return fmt.Errorf("expire sandbox pending results: %w", err)
	}
	if _, err := s.db.Exec(`WITH counts AS (
		SELECT r.run_id,
			(SELECT count(*) FROM sandbox_analysis_findings f WHERE f.run_id=r.run_id) AS findings,
			(SELECT count(*) FROM sandbox_run_exchanges re WHERE re.run_id=r.run_id) AS analyzed
		FROM sandbox_analysis_runs r
	)
	UPDATE sandbox_analysis_runs r SET
		finding_count=counts.findings,
		analyzed_exchange_count=counts.analyzed,
		exchange_count=CASE WHEN r.exchange_count=0 THEN counts.analyzed ELSE r.exchange_count END
	FROM counts WHERE counts.run_id=r.run_id`); err != nil {
		return fmt.Errorf("reconcile sandbox run counts: %w", err)
	}
	if _, err := s.db.Exec(`WITH verdicts AS (
		SELECT r.run_id,
			COALESCE(max(CASE lower(f.risk_level)
				WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'unknown' THEN 1 ELSE 0 END),0) AS risk_rank,
			COALESCE(max(CASE lower(f.action)
				WHEN 'block' THEN 3 WHEN 'review' THEN 2 WHEN 'not_evaluable' THEN 2 ELSE 1 END),0) AS action_rank,
			count(f.finding_id) AS finding_count,
			count(*) FILTER (
				WHERE lower(f.risk_level) IN ('medium','high')
				   OR lower(f.action) IN ('review','block','not_evaluable')
			) AS actionable_count
		FROM sandbox_analysis_runs r
		LEFT JOIN sandbox_analysis_findings f ON f.run_id=r.run_id
		GROUP BY r.run_id
	)
	UPDATE sandbox_analysis_runs r SET
		detail_missing=(r.risk_level IN ('medium','high') AND verdicts.finding_count=0),
		verdict_conflict=(
			verdicts.finding_count>0 AND (
				(r.risk_level='high' AND verdicts.risk_rank<3)
				OR (r.risk_level='medium' AND verdicts.risk_rank<2)
				OR (r.action='block' AND verdicts.action_rank<3)
				OR (r.action='review' AND verdicts.action_rank<2)
				OR (r.action='allow' AND verdicts.actionable_count>0)
			)
		),
		risk_level=CASE
			WHEN verdicts.finding_count>0 AND verdicts.risk_rank>=3 THEN 'high'
			WHEN verdicts.finding_count>0 AND verdicts.risk_rank=2 THEN 'medium'
			WHEN verdicts.finding_count>0 AND verdicts.risk_rank=1 THEN 'unknown'
			WHEN verdicts.finding_count>0 THEN 'low'
			WHEN r.risk_level IN ('medium','high') THEN 'unknown'
			ELSE r.risk_level END,
		action=CASE
			WHEN verdicts.finding_count>0 AND verdicts.action_rank>=3 THEN 'block'
			WHEN verdicts.finding_count>0 AND verdicts.action_rank=2 THEN 'review'
			WHEN verdicts.finding_count>0 THEN 'allow'
			WHEN r.action IN ('review','block') THEN 'not_evaluable'
			ELSE r.action END,
		taxonomy_version=CASE WHEN taxonomy_version='' THEN ? ELSE taxonomy_version END,
		normalization_version=CASE WHEN normalization_version='' THEN ? ELSE normalization_version END,
		enforcement_status=CASE WHEN enforcement_status='' THEN ? ELSE enforcement_status END
	FROM verdicts WHERE verdicts.run_id=r.run_id`,
		sandbox.TaxonomyVersion, sandbox.NormalizationVersion, sandbox.RecommendationOnly,
	); err != nil {
		return fmt.Errorf("reconcile sandbox verdicts: %w", err)
	}
	if _, err := s.db.Exec(`INSERT INTO sandbox_turns(
		source_session_id, turn_id, status, content_version,
		exchange_count, paired_count, pending_count, orphan_count,
		unavailable_count, first_seen_at, last_seen_at, completed_at
	)
	SELECT source_session_id, turn_id,
		CASE
			WHEN count(*) FILTER (WHERE pair_status='pending')>0 THEN 'collecting'
			WHEN count(*) FILTER (WHERE pair_status<>'paired')>0 THEN 'incomplete'
			ELSE 'ready'
		END,
		1, count(*),
		count(*) FILTER (WHERE pair_status='paired'),
		count(*) FILTER (WHERE pair_status='pending'),
		count(*) FILTER (WHERE pair_status IN ('orphan','orphan_no_call_id')),
		count(*) FILTER (WHERE pair_status IN ('expired','unpaired_no_call_id','orphan','orphan_no_call_id')),
		min(first_seen_at), max(last_seen_at), max(last_seen_at)
	FROM sandbox_tool_exchanges
	GROUP BY source_session_id, turn_id
	ON CONFLICT(source_session_id, turn_id) DO UPDATE SET
		status=excluded.status,
		exchange_count=excluded.exchange_count,
		paired_count=excluded.paired_count,
		pending_count=excluded.pending_count,
		orphan_count=excluded.orphan_count,
		unavailable_count=excluded.unavailable_count,
		last_seen_at=excluded.last_seen_at,
		completed_at=excluded.completed_at
	WHERE sandbox_turns.run_id=''`); err != nil {
		return fmt.Errorf("reconcile sandbox turns: %w", err)
	}
	if _, err := s.db.Exec(`UPDATE sandbox_turns t SET run_id='', run_count=0
		WHERE t.run_id<>'' AND EXISTS (
			SELECT 1 FROM sandbox_analysis_runs r
			WHERE r.run_id=t.run_id AND r.status='error'
		)`); err != nil {
		return fmt.Errorf("clear failed sandbox turn claims: %w", err)
	}
	if _, err := s.db.Exec(`WITH existing AS (
		SELECT scope_value AS turn_id, min(run_id) AS run_id, count(*) AS run_count
		FROM sandbox_analysis_runs
		WHERE scope_kind='turn' AND status IN ('completed','partial')
		GROUP BY scope_value
	)
	UPDATE sandbox_turns t SET
		run_id=existing.run_id,
		run_count=existing.run_count
	FROM existing
	WHERE t.turn_id=existing.turn_id`); err != nil {
		return fmt.Errorf("link sandbox turns to runs: %w", err)
	}
	for _, item := range []struct {
		table      string
		constraint string
	}{
		{"sandbox_analysis_findings", "sandbox_findings_risk_check"},
		{"sandbox_analysis_findings", "sandbox_findings_action_check"},
		{"sandbox_analysis_findings", "sandbox_findings_arrays_check"},
		{"sandbox_alert_events", "sandbox_alert_status_check"},
	} {
		if _, err := s.db.Exec(
			`ALTER TABLE ` + item.table + ` VALIDATE CONSTRAINT ` + item.constraint,
		); err != nil {
			if strings.Contains(err.Error(), "does not exist") {
				continue
			}
			return fmt.Errorf("validate sandbox constraint %s: %w", item.constraint, err)
		}
	}
	if err := s.backfillSandboxAlertEvents(ctx); err != nil {
		return err
	}
	return s.BackfillMissingSandboxCheckpoints(ctx)
}

func (s *Store) backfillSandboxAlertEvents(ctx context.Context) error {
	rows, err := s.db.Query(`
		SELECT ` + sandboxFindingColumnsWithPrefix("f") + `, r.trigger
		FROM sandbox_analysis_findings f
		JOIN sandbox_analysis_runs r ON r.run_id=f.run_id
		WHERE lower(f.risk_level) IN ('medium','high')
		  AND lower(f.action) IN ('review','block')
		ORDER BY f.created_at, f.finding_id`)
	if err != nil {
		return err
	}
	type backfillFinding struct {
		finding sandbox.Finding
		trigger string
	}
	var values []backfillFinding
	for rows.Next() {
		var finding sandbox.Finding
		var exchangeIDs, capabilities, issues, categories, evidence, authorizationEvidence string
		var trigger string
		if err := rows.Scan(
			&finding.ID, &finding.RunID, &finding.ExchangeID,
			&finding.ExchangeFingerprint, &finding.SessionID,
			&finding.TerminalID, &finding.AgentType, &finding.ToolName, &exchangeIDs,
			&finding.Intent, &capabilities, &finding.Impact, &finding.Harm, &issues,
			&categories, &evidence, &finding.Hypothesis, &finding.AttackEntry,
			&finding.Confidence, &finding.RiskLevel, &finding.Action,
			&finding.RecommendedAction, &finding.AuthorizationStatus,
			&authorizationEvidence, &finding.TaxonomyVersion, &finding.EnforcementStatus,
			&finding.CreatedAt, &trigger,
		); err != nil {
			rows.Close()
			return err
		}
		_ = jsonUnmarshalCompact(exchangeIDs, &finding.ExchangeIDs)
		_ = jsonUnmarshalCompact(capabilities, &finding.Capabilities)
		_ = jsonUnmarshalCompact(issues, &finding.SecurityIssues)
		_ = jsonUnmarshalCompact(categories, &finding.Categories)
		_ = jsonUnmarshalCompact(evidence, &finding.Evidence)
		_ = jsonUnmarshalCompact(authorizationEvidence, &finding.AuthorizationEvidence)
		finding.EvidenceOrigin = finding.AttackEntry
		values = append(values, backfillFinding{finding: finding, trigger: trigger})
	}
	rows.Close()
	transaction, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer transaction.Rollback()
	for _, item := range values {
		if err := upsertSandboxAlertTx(transaction, sandbox.Run{
			ID: item.finding.RunID, Trigger: item.trigger,
		}, item.finding); err != nil {
			return err
		}
	}
	return transaction.Commit()
}

func jsonUnmarshalCompact(value string, target any) error {
	if value == "" || value == "null" {
		return nil
	}
	return json.Unmarshal([]byte(value), target)
}
