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

type SandboxBacklogDrainEvidence struct {
	DuplicateTurns  int `json:"duplicate_turns"`
	ExcessiveClaims int `json:"excessive_claims"`
}

type SandboxTriggerEvent struct {
	Type           string `json:"event_type"`
	Status         string `json:"status"`
	TurnID         string `json:"turn_id,omitempty"`
	IdempotencyKey string `json:"idempotency_key"`
}

func (s *Store) SandboxTriggerEvents(
	_ context.Context,
	sessionID string,
) ([]SandboxTriggerEvent, error) {
	rows, err := s.db.Query(`
		SELECT event_type,status,turn_id,idempotency_key
		FROM sandbox_trigger_outbox
		WHERE chat_session_id=?
		ORDER BY created_at,event_id`, strings.TrimSpace(sessionID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]SandboxTriggerEvent, 0)
	for rows.Next() {
		var event SandboxTriggerEvent
		if err := rows.Scan(
			&event.Type, &event.Status, &event.TurnID, &event.IdempotencyKey,
		); err != nil {
			return nil, err
		}
		result = append(result, event)
	}
	return result, rows.Err()
}

func (s *Store) SandboxBacklogDrainEvidence(
	_ context.Context,
) (SandboxBacklogDrainEvidence, error) {
	var result SandboxBacklogDrainEvidence
	if err := s.db.QueryRow(`
		SELECT
			(SELECT count(*) FROM (
				SELECT scope_value
				FROM sandbox_analysis_runs
				WHERE scope_kind='turn' AND status IN ('completed','partial')
				GROUP BY scope_value HAVING count(*)>1
			) duplicates),
			(SELECT count(*) FROM sandbox_turns WHERE run_count>1)`,
	).Scan(&result.DuplicateTurns, &result.ExcessiveClaims); err != nil {
		return SandboxBacklogDrainEvidence{}, err
	}
	return result, nil
}

func (s *Store) SandboxHealth(ctx context.Context) (sandbox.SandboxHealth, error) {
	result := sandbox.SandboxHealth{
		GeneratedAt:                 time.Now().UTC(),
		CurrentPromptVersion:        sandbox.SandboxPromptVersion,
		CurrentTaxonomyVersion:      sandbox.TaxonomyVersion,
		CurrentNormalizationVersion: sandbox.NormalizationVersion,
	}
	recentVersions, err := s.sandboxCountQuery(`
		SELECT COALESCE(NULLIF(prompt_version,''),'unknown'),count(*)
		FROM sandbox_analysis_runs
		WHERE started_at>=now()-interval '24 hours' AND status IN ('completed','partial')
		  AND trigger IN ('realtime','threshold','scheduled')
		GROUP BY 1 ORDER BY 2 DESC`)
	if err != nil {
		return sandbox.SandboxHealth{}, err
	}
	result.RecentPromptVersions = recentVersions
	for _, version := range result.RecentPromptVersions {
		if version.Name != result.CurrentPromptVersion {
			result.VersionMismatch = true
		}
	}
	result.RecentTaxonomyVersions, err = s.sandboxCountQuery(`
		SELECT COALESCE(NULLIF(taxonomy_version,''),'unknown'),count(*)
		FROM sandbox_analysis_runs
		WHERE started_at>=now()-interval '24 hours' AND status IN ('completed','partial')
		  AND trigger IN ('realtime','threshold','scheduled')
		GROUP BY 1 ORDER BY 2 DESC`)
	if err != nil {
		return sandbox.SandboxHealth{}, err
	}
	result.RecentNormalizationVersions, err = s.sandboxCountQuery(`
		SELECT COALESCE(NULLIF(normalization_version,''),'unknown'),count(*)
		FROM sandbox_analysis_runs
		WHERE started_at>=now()-interval '24 hours' AND status IN ('completed','partial')
		  AND trigger IN ('realtime','threshold','scheduled')
		GROUP BY 1 ORDER BY 2 DESC`)
	if err != nil {
		return sandbox.SandboxHealth{}, err
	}
	for _, version := range result.RecentTaxonomyVersions {
		if version.Name != result.CurrentTaxonomyVersion {
			result.VersionMismatch = true
		}
	}
	for _, version := range result.RecentNormalizationVersions {
		if version.Name != result.CurrentNormalizationVersion {
			result.VersionMismatch = true
		}
	}
	rows, err := s.db.Query(`
		SELECT COALESCE(NULLIF(canonical_tool_name,''),NULLIF(tool_name,''),'unknown'),
			count(*),
			count(*) FILTER (WHERE pair_status='paired'),
			count(*) FILTER (WHERE pair_status='pending'),
			count(*) FILTER (WHERE pair_status IN ('orphan','orphan_no_call_id')),
			count(*) FILTER (WHERE pair_status IN ('expired','unpaired_no_call_id','orphan','orphan_no_call_id'))
		FROM sandbox_active_tool_exchanges
		GROUP BY 1 ORDER BY 2 DESC`)
	if err != nil {
		return sandbox.SandboxHealth{}, err
	}
	for rows.Next() {
		var item sandbox.ToolCoverage
		if err := rows.Scan(
			&item.Tool, &item.Calls, &item.WithResult, &item.Pending,
			&item.Orphan, &item.Unavailable,
		); err != nil {
			rows.Close()
			return sandbox.SandboxHealth{}, err
		}
		item.CoverageRatio = ratioStore(item.WithResult, item.Calls)
		item.TerminalRatio = ratioStore(item.WithResult+item.Unavailable, item.Calls)
		result.ToolCoverage = append(result.ToolCoverage, item)
	}
	rows.Close()
	result.Dispositions, err = s.sandboxCountQuery(`
		SELECT COALESCE(NULLIF(analysis_disposition,''),'unknown'),count(*)
		FROM sandbox_active_tool_exchanges GROUP BY 1 ORDER BY 2 DESC`)
	if err != nil {
		return sandbox.SandboxHealth{}, err
	}
	result.ResultStatuses, err = s.sandboxCountQuery(`
		SELECT COALESCE(NULLIF(result_status,''),'unknown'),count(*)
		FROM sandbox_active_tool_exchanges GROUP BY 1 ORDER BY 2 DESC`)
	if err != nil {
		return sandbox.SandboxHealth{}, err
	}
	result.TransportStatuses, err = s.sandboxCountQuery(`
		SELECT CASE
			WHEN pair_status='pending' THEN 'missing'
			WHEN lower(result) LIKE '%result unavailable%' THEN 'unavailable'
			WHEN result='' AND content_ref='' THEN 'unavailable'
			WHEN content_ref<>'' AND content_size>char_length(result) THEN 'truncated'
			ELSE 'delivered'
		END,count(*)
		FROM sandbox_active_tool_exchanges GROUP BY 1 ORDER BY 2 DESC`)
	if err != nil {
		return sandbox.SandboxHealth{}, err
	}
	result.ExecutionStatuses, err = s.sandboxCountQuery(`
		SELECT CASE
			WHEN lower(result) LIKE '%process exited with code 0%' THEN 'success'
			WHEN result_status IN ('success','completed','ok') THEN 'success'
			WHEN lower(result) ~ 'process exited with code [1-9][0-9]*' THEN 'error'
			WHEN result_status IN ('error','failed','failure') THEN 'error'
			WHEN result_status IN ('timeout','timed_out','deadline_exceeded') THEN 'timeout'
			WHEN result_status IN ('denied','permission_denied','forbidden') THEN 'denied'
			ELSE 'unknown'
		END,count(*)
		FROM sandbox_active_tool_exchanges GROUP BY 1 ORDER BY 2 DESC`)
	if err != nil {
		return sandbox.SandboxHealth{}, err
	}
	result.AnalysisCoverages, err = s.sandboxCountQuery(`
		SELECT CASE
			WHEN pair_status='pending' OR lower(result) LIKE '%result unavailable%' THEN 'unavailable'
			WHEN coverage_status='raw_analyzed' THEN 'complete'
			WHEN coverage_status='retrieved_as_evidence' THEN 'partial'
			WHEN coverage_status IN ('result_unavailable','expired','orphan') THEN 'unavailable'
			WHEN result<>'' OR content_ref<>'' THEN 'complete'
			ELSE 'unavailable'
		END,count(*)
		FROM sandbox_active_tool_exchanges GROUP BY 1 ORDER BY 2 DESC`)
	if err != nil {
		return sandbox.SandboxHealth{}, err
	}
	result.AlertCounts, err = s.sandboxCountQuery(`
		SELECT status,count(*) FROM sandbox_alert_events GROUP BY 1 ORDER BY 2 DESC`)
	if err != nil {
		return sandbox.SandboxHealth{}, err
	}
	if err := s.db.QueryRow(`
		SELECT
			count(*) FILTER (WHERE pair_status='pending'),
			COALESCE(max(extract(epoch FROM (now()-last_seen_at))) FILTER (WHERE pair_status='pending'),0),
			count(*) FILTER (WHERE pair_status='unpaired_no_call_id'),
			count(*) FILTER (WHERE pair_status IN ('orphan','orphan_no_call_id')),
			count(*) FILTER (WHERE content_type LIKE 'image%' OR content_type LIKE 'audio%'
				OR content_type LIKE 'video%' OR content_type='multimodal'),
			count(*) FILTER (WHERE result_status='unavailable')
		FROM sandbox_active_tool_exchanges`,
	).Scan(
		&result.PendingExchanges, &result.OldestPendingAgeSec,
		&result.UnpairedWithoutID, &result.OrphanResults,
		&result.MultimodalResults, &result.UnavailableResults,
	); err != nil {
		return sandbox.SandboxHealth{}, err
	}
	var multimodalAvailable, multimodalReferenced int
	if err := s.db.QueryRow(`
		SELECT
			count(*) FILTER (WHERE pair_status='pending'
				AND pending_deadline IS NOT NULL AND pending_deadline<now()),
			count(*) FILTER (WHERE pair_status='paired' AND analyzed_at IS NULL),
			count(*) FILTER (WHERE (content_type LIKE 'image%'
				OR content_type LIKE 'audio%' OR content_type LIKE 'video%'
				OR content_type='multimodal')
				AND result_status NOT IN ('unavailable','empty')),
			count(*) FILTER (WHERE (content_type LIKE 'image%'
				OR content_type LIKE 'audio%' OR content_type LIKE 'video%'
				OR content_type='multimodal')
				AND result_status NOT IN ('unavailable','empty')
				AND (content_ref<>'' OR result_raw_hash<>''))
		FROM sandbox_active_tool_exchanges`,
	).Scan(
		&result.PendingOverdue, &result.PairedUnanalyzed,
		&multimodalAvailable, &multimodalReferenced,
	); err != nil {
		return sandbox.SandboxHealth{}, err
	}
	if multimodalAvailable == 0 {
		result.MultimodalReferenceCoverage = 1
	} else {
		result.MultimodalReferenceCoverage = ratioStore(multimodalReferenced, multimodalAvailable)
	}
	if err := s.db.QueryRow(`
		SELECT
			count(*) FILTER (WHERE status='collecting'),
			count(*) FILTER (WHERE status='ready'),
			count(*) FILTER (WHERE status IN ('incomplete','evidence_missing')),
			count(*) FILTER (WHERE auto_eligible AND NOT EXISTS (
				SELECT 1 FROM sandbox_analysis_runs r
				WHERE r.scope_kind='turn' AND r.scope_value=sandbox_turns.turn_id
				  AND r.status IN ('completed','partial')
			)),
			(SELECT count(*) FROM (
				SELECT scope_value
				FROM sandbox_analysis_runs
				WHERE scope_kind='turn' AND status IN ('completed','partial')
				GROUP BY scope_value HAVING count(*)>1
			) duplicate_turns)
		FROM sandbox_turns`,
	).Scan(
		&result.TurnCollecting, &result.TurnReady, &result.TurnIncomplete,
		&result.TurnsWithoutRun, &result.TurnMultipleRuns,
	); err != nil {
		return sandbox.SandboxHealth{}, err
	}
	if err := s.db.QueryRow(`
		SELECT
			(SELECT count(*) FROM security_session_state WHERE expires_at>=now()),
			COALESCE((SELECT max(extract(epoch FROM (now()-last_seen_at)))
				FROM security_session_state WHERE expires_at>=now()),0),
			(SELECT count(*) FROM security_session_pending_tool_calls),
			COALESCE((SELECT max(extract(epoch FROM (now()-first_seen_at)))
				FROM security_session_pending_tool_calls),0),
			(SELECT count(*) FROM security_session_tool_pairs
				WHERE origin='payload_repair'),
			(SELECT count(*) FROM security_session_tool_pairs
				WHERE pair_status='orphan'),
			(SELECT count(*) FROM sandbox_trigger_outbox
				WHERE event_type='tool_pair_completed'),
			(SELECT count(*) FROM sandbox_trigger_outbox
				WHERE event_type='turn_content_updated'),
			(SELECT count(*) FROM security_session_state state
				WHERE state.last_exchange_id<>''
				  AND NOT EXISTS (
					SELECT 1 FROM security_audit_results result
					WHERE result.job_id=state.last_exchange_id
				  )
				  AND NOT EXISTS (
					SELECT 1 FROM security_audit_jobs job
					WHERE job.job_id=state.last_exchange_id
					  AND job.status IN ('pending','running')
				  )),
			(SELECT count(*) FROM sandbox_trigger_outbox
				WHERE status IN ('pending','processing','deferred')),
			COALESCE((SELECT max(extract(epoch FROM (now()-created_at)))
				FROM sandbox_trigger_outbox
				WHERE status IN ('pending','processing','deferred')),0),
			(SELECT count(*) FROM sandbox_turns
				WHERE status IN ('ready','incomplete') AND run_id='' AND auto_eligible=TRUE
				  AND run_count<5
				  AND EXISTS (
					SELECT 1 FROM sandbox_active_tool_exchanges exchange
					WHERE exchange.source_session_id=sandbox_turns.source_session_id
					  AND exchange.turn_id=sandbox_turns.turn_id
					  AND NOT EXISTS (
						SELECT 1
						FROM sandbox_run_exchanges run_exchange
						JOIN sandbox_analysis_runs run ON run.run_id=run_exchange.run_id
						WHERE run_exchange.exchange_id=exchange.exchange_id
						  AND run.trigger IN ('realtime','threshold','scheduled')
					  )
				  )),
			COALESCE((SELECT max(extract(epoch FROM (now()-first_seen_at)))
				FROM sandbox_turns
				WHERE status IN ('ready','incomplete') AND run_id='' AND auto_eligible=TRUE
				  AND run_count<5
				  AND EXISTS (
					SELECT 1 FROM sandbox_active_tool_exchanges exchange
					WHERE exchange.source_session_id=sandbox_turns.source_session_id
					  AND exchange.turn_id=sandbox_turns.turn_id
					  AND NOT EXISTS (
						SELECT 1
						FROM sandbox_run_exchanges run_exchange
						JOIN sandbox_analysis_runs run ON run.run_id=run_exchange.run_id
						WHERE run_exchange.exchange_id=exchange.exchange_id
						  AND run.trigger IN ('realtime','threshold','scheduled')
					  )
				  )),0),
			(SELECT count(*) FROM sandbox_analysis_runs WHERE status='queued'),
			(SELECT count(*) FROM sandbox_analysis_runs WHERE status='analyzing'),
			COALESCE((SELECT max(extract(epoch FROM (now()-started_at)))
				FROM sandbox_analysis_runs
				WHERE status IN ('queued','analyzing')),0),
			(SELECT count(*) FROM security_session_cleanup_events
				WHERE reason='session_state_expired_with_pending_tools'
				  AND created_at>=now()-interval '30 days')`,
	).Scan(
		&result.ActiveSessionStates, &result.OldestSessionLastSeenSec,
		&result.PendingToolCallsDurable, &result.OldestPendingToolWaitSec,
		&result.ToolPairsRepaired, &result.ToolPairOrphanTotal,
		&result.ToolPairCompletedTotal,
		&result.TurnContentUpdatedTotal, &result.ModelExchangesWithoutAudit,
		&result.OutboxPending,
		&result.OldestOutboxAgeSec, &result.UnclaimedTurns,
		&result.UnclaimedTurnOldestSec,
		&result.RunQueued, &result.RunAnalyzing, &result.RunQueueOldestSec,
		&result.SessionCleanupGaps,
	); err != nil {
		return sandbox.SandboxHealth{}, err
	}
	result.ToolPairRepairedTotal = result.ToolPairsRepaired
	result.SessionStateActiveSessions = result.ActiveSessionStates
	result.SessionStateOldestLastSeen = result.OldestSessionLastSeenSec
	result.SessionStatePendingToolTotal = result.PendingToolCallsDurable
	result.PendingToolOldestWaitSec = result.OldestPendingToolWaitSec
	result.ModelExchangeWithoutAudit = result.ModelExchangesWithoutAudit
	result.OutboxPendingTotal = result.OutboxPending
	result.SandboxTurnUnclaimedTotal = result.UnclaimedTurns
	result.SandboxTurnUnclaimedOldest = result.UnclaimedTurnOldestSec
	result.SandboxRunDuplicateTurnTotal = result.TurnMultipleRuns
	result.SessionStateExpiredPending = result.SessionCleanupGaps
	if err := s.db.QueryRow(`
		WITH ready_runs AS (
			SELECT r.run_id,
				extract(epoch FROM (
					r.started_at-COALESCE(t.completed_at,t.first_seen_at)
				)) AS seconds
			FROM sandbox_analysis_runs r
			JOIN sandbox_turns t ON t.turn_id=r.scope_value
			WHERE r.scope_kind='turn'
			  AND r.started_at>=now()-interval '30 minutes'
			  AND COALESCE(t.completed_at,t.first_seen_at)<=r.started_at
			  AND EXISTS (
				SELECT 1 FROM sandbox_run_exchanges re
				JOIN sandbox_tool_exchanges e ON e.exchange_id=re.exchange_id
				WHERE re.run_id=r.run_id
				  AND e.source_session_id=t.source_session_id
				  AND e.turn_id=t.turn_id
			  )
		)
		SELECT COALESCE(percentile_cont(0.95) WITHIN GROUP (ORDER BY seconds),0)
		FROM ready_runs`, // #nosec G201: fixed query text.
	).Scan(&result.ReadyToRunP95Sec); err != nil {
		return sandbox.SandboxHealth{}, err
	}
	var completedTurns, checkpointedTurns int
	if err := s.db.QueryRow(`
		SELECT
			count(*) FILTER (WHERE status IN ('ready','incomplete')),
			count(*) FILTER (WHERE status IN ('ready','incomplete') AND EXISTS (
				SELECT 1 FROM sandbox_turn_checkpoints c
				WHERE c.source_session_id=t.source_session_id AND c.turn_id=t.turn_id
			))
		FROM sandbox_turns t`,
	).Scan(&completedTurns, &checkpointedTurns); err != nil {
		return sandbox.SandboxHealth{}, err
	}
	result.CheckpointCoverage = ratioStore(checkpointedTurns, completedTurns)
	var completedTurnExchanges, coveredTurnExchanges int
	if err := s.db.QueryRow(`
		SELECT
			count(*) FILTER (WHERE content_version>1 AND run_id<>''),
			COALESCE(percentile_cont(0.95) WITHIN GROUP (
				ORDER BY extract(epoch FROM (completed_at-first_seen_at))
			) FILTER (WHERE status IN ('ready','incomplete') AND completed_at IS NOT NULL),0),
			(SELECT count(*)
				FROM sandbox_active_tool_exchanges e
				JOIN sandbox_turns t
					ON t.source_session_id=e.source_session_id AND t.turn_id=e.turn_id
				WHERE t.status IN ('ready','incomplete')),
			(SELECT count(DISTINCT e.exchange_id)
				FROM sandbox_active_tool_exchanges e
				JOIN sandbox_turns t
					ON t.source_session_id=e.source_session_id AND t.turn_id=e.turn_id
				JOIN LATERAL (
					SELECT value AS exchange_id
					FROM sandbox_memory_segments s
					CROSS JOIN LATERAL jsonb_array_elements_text(
						CASE WHEN jsonb_typeof(s.exchange_ids_json::jsonb)='array'
							THEN s.exchange_ids_json::jsonb ELSE '[]'::jsonb END
					)
					WHERE s.source_session_id=t.source_session_id
				) segment ON segment.exchange_id=e.exchange_id
				WHERE t.status IN ('ready','incomplete'))
		FROM sandbox_turns t`,
	).Scan(
		&result.TurnsWithLateResults, &result.TurnWaitP95Seconds,
		&completedTurnExchanges, &coveredTurnExchanges,
	); err != nil {
		return sandbox.SandboxHealth{}, err
	}
	result.SegmentCoverage = ratioStore(coveredTurnExchanges, completedTurnExchanges)
	var checkpointExchanges, resolvableCheckpointExchanges int
	if err := s.db.QueryRow(`
		WITH checkpoint_exchange AS (
			SELECT c.checkpoint_id, ref.value AS exchange_id
			FROM sandbox_turn_checkpoints c
			CROSS JOIN LATERAL jsonb_array_elements_text(
				CASE WHEN jsonb_typeof(c.exchange_ids_json::jsonb)='array'
					THEN c.exchange_ids_json::jsonb ELSE '[]'::jsonb END
			) ref
		)
		SELECT count(*),
			count(*) FILTER (WHERE e.exchange_id IS NOT NULL AND r.exchange_id IS NOT NULL)
		FROM checkpoint_exchange c
		LEFT JOIN sandbox_tool_exchanges e ON e.exchange_id=c.exchange_id
		LEFT JOIN sandbox_memory_evidence_refs r
			ON r.memory_id=c.checkpoint_id AND r.memory_kind='checkpoint'
			AND r.exchange_id=c.exchange_id`,
	).Scan(&checkpointExchanges, &resolvableCheckpointExchanges); err != nil {
		return sandbox.SandboxHealth{}, err
	}
	result.EvidenceReferenceCoverage = ratioStore(resolvableCheckpointExchanges, checkpointExchanges)
	if err := s.db.QueryRow(`SELECT count(*) FROM sandbox_memory_segments`).Scan(&result.SegmentCount); err != nil {
		return sandbox.SandboxHealth{}, err
	}
	if err := s.db.QueryRow(`SELECT count(*) FROM sandbox_context_manifests`).Scan(&result.ContextManifestCount); err != nil {
		return sandbox.SandboxHealth{}, err
	}
	if err := s.db.QueryRow(`
		SELECT count(*) FROM sandbox_context_manifests WHERE input_tokens>budget_tokens`,
	).Scan(&result.ContextBudgetHits); err != nil {
		return sandbox.SandboxHealth{}, err
	}
	var recentAnalyzedRuns, runsWithManifest int
	if err := s.db.QueryRow(`
		WITH recent AS (
			SELECT run_id FROM sandbox_analysis_runs
			WHERE status IN ('completed','partial')
			  AND exchange_count>0
			  AND started_at>=now()-interval '2 hours'
		)
		SELECT count(*), count(*) FILTER (WHERE EXISTS (
			SELECT 1 FROM sandbox_context_manifests m WHERE m.run_id=recent.run_id
		))
		FROM recent`,
	).Scan(&recentAnalyzedRuns, &runsWithManifest); err != nil {
		return sandbox.SandboxHealth{}, err
	}
	result.ManifestCoverage = ratioStore(runsWithManifest, recentAnalyzedRuns)
	if err := s.db.QueryRow(`
		SELECT COALESCE(avg(
			input_tokens::double precision / NULLIF(
				CASE WHEN payload::jsonb->>'raw_input_tokens' ~ '^[0-9]+$'
					THEN (payload::jsonb->>'raw_input_tokens')::int ELSE 0 END,0
			)
		),0)
		FROM sandbox_context_manifests
		WHERE created_at>=now()-interval '24 hours'`,
	).Scan(&result.CompressionRatio); err != nil {
		return sandbox.SandboxHealth{}, err
	}
	var automaticRuns, automaticCompleted int
	if err := s.db.QueryRow(`
		SELECT
			count(*),
			count(*) FILTER (WHERE status IN ('completed','partial')),
			COALESCE(percentile_cont(0.5) WITHIN GROUP (
				ORDER BY extract(epoch FROM (completed_at-started_at))
			) FILTER (
				WHERE status IN ('completed','partial') AND completed_at IS NOT NULL
			),0),
			COALESCE(percentile_cont(0.95) WITHIN GROUP (
				ORDER BY extract(epoch FROM (completed_at-started_at))
			) FILTER (
				WHERE status IN ('completed','partial') AND completed_at IS NOT NULL
			),0)
		FROM sandbox_analysis_runs
		WHERE trigger IN ('realtime','threshold','scheduled')
		  AND started_at>=now()-interval '30 minutes'
		  AND status IN ('completed','partial','error')`,
	).Scan(
		&automaticRuns, &automaticCompleted,
		&result.AnalysisP50Seconds, &result.AnalysisP95Seconds,
	); err != nil {
		return sandbox.SandboxHealth{}, err
	}
	result.AutoAnalysisSamples = automaticRuns
	result.AutoAnalysisCompletionRate = ratioStore(automaticCompleted, automaticRuns)
	if err := s.db.QueryRow(`
		WITH durations AS (
			SELECT r.run_id,
				extract(epoch FROM (
					r.completed_at-max(e.last_seen_at)
				)) AS seconds
			FROM sandbox_analysis_runs r
			JOIN sandbox_run_exchanges re ON re.run_id=r.run_id
			JOIN sandbox_tool_exchanges e ON e.exchange_id=re.exchange_id
			WHERE r.trigger IN ('realtime','threshold','scheduled')
			  AND r.status IN ('completed','partial')
			  AND r.completed_at IS NOT NULL
			  AND r.started_at>=now()-interval '30 minutes'
			  AND e.last_seen_at>=now()-interval '30 minutes'
			GROUP BY r.run_id,r.completed_at
		)
		SELECT COALESCE(percentile_cont(0.95) WITHIN GROUP (ORDER BY seconds),0)
		FROM durations`,
	).Scan(&result.ExchangeToAnalysisP95Sec); err != nil {
		return sandbox.SandboxHealth{}, err
	}
	if err := s.db.QueryRow(`
		SELECT count(*) FROM sandbox_analysis_runs WHERE verdict_conflict=TRUE`,
	).Scan(&result.VerdictConflicts); err != nil {
		return sandbox.SandboxHealth{}, err
	}
	if err := s.db.QueryRow(`
		SELECT count(*) FROM sandbox_analysis_runs WHERE detail_missing=TRUE`,
	).Scan(&result.RiskRunsWithoutDetail); err != nil {
		return sandbox.SandboxHealth{}, err
	}
	var actionableOccurrences, uniqueAlerts int
	if err := s.db.QueryRow(`
		SELECT count(o.finding_id),count(DISTINCT o.alert_id)
		FROM sandbox_alert_occurrences o`,
	).Scan(&actionableOccurrences, &uniqueAlerts); err != nil {
		return sandbox.SandboxHealth{}, err
	}
	if actionableOccurrences > 0 {
		result.DuplicateAlertRate = 1 - ratioStore(uniqueAlerts, actionableOccurrences)
	}
	if err := s.db.QueryRow(`
		SELECT
			count(*) FILTER (WHERE confidence<0.6),
			count(*) FILTER (WHERE COALESCE(NULLIF(attack_entry,''),'unknown')='unknown')
		FROM sandbox_analysis_findings`,
	).Scan(&result.LowConfidenceFindings, &result.UnknownAttackEntries); err != nil {
		return sandbox.SandboxHealth{}, err
	}
	result.AuthorizationCounts, err = s.sandboxCountQuery(`
		SELECT COALESCE(NULLIF(authorization_status,''),'unknown'),count(*)
		FROM sandbox_analysis_findings GROUP BY 1 ORDER BY 2 DESC`)
	if err != nil {
		return sandbox.SandboxHealth{}, err
	}
	if err := s.db.QueryRow(`
		SELECT
			count(*) FILTER (WHERE status IN ('new','accepted','investigating')),
			COALESCE(avg(extract(epoch FROM (h.created_at-a.created_at)))
				FILTER (WHERE h.to_status IN (
					'false_positive','risk_accepted','resolved','suppressed'
				)),0)
		FROM sandbox_alert_events a
		LEFT JOIN LATERAL (
			SELECT to_status,created_at
			FROM sandbox_alert_events_history
			WHERE alert_id=a.alert_id
			  AND to_status IN ('false_positive','risk_accepted','resolved','suppressed')
			ORDER BY created_at DESC,event_id DESC LIMIT 1
		) h ON TRUE`,
	).Scan(&result.AlertBacklog, &result.AverageAlertResolutionSec); err != nil {
		return sandbox.SandboxHealth{}, err
	}
	result.VersionMetrics, err = s.sandboxVersionMetrics(ctx)
	if err != nil {
		return sandbox.SandboxHealth{}, err
	}
	result.Breakdowns, err = s.sandboxHealthBreakdowns(ctx)
	if err != nil {
		return sandbox.SandboxHealth{}, err
	}
	result.QualityVersions, err = s.sandboxQualityVersionMetrics(ctx)
	if err != nil {
		return sandbox.SandboxHealth{}, err
	}
	var eventCount int
	if err := s.db.QueryRow(`
		SELECT count(*) FROM sandbox_tool_events
		WHERE event_type='unknown' OR analysis_disposition='rejected'`,
	).Scan(&eventCount); err != nil {
		return sandbox.SandboxHealth{}, err
	}
	result.UnknownToolEvents = eventCount
	quality, found, err := s.LatestSandboxQualityEvaluation(ctx, "")
	if err == nil && found {
		result.Quality = &quality
	}
	return result, nil
}

func (s *Store) sandboxVersionMetrics(_ context.Context) ([]sandbox.SandboxVersionMetric, error) {
	rows, err := s.db.Query(`
		SELECT r.trigger,r.model,r.prompt_version,count(DISTINCT r.run_id),
			count(DISTINCT r.run_id) FILTER (WHERE r.status='completed'),
			count(DISTINCT r.run_id) FILTER (WHERE r.status='partial'),
			count(DISTINCT r.run_id) FILTER (WHERE r.status='error'),
			count(DISTINCT f.finding_id),count(DISTINCT o.alert_id),
			COALESCE(percentile_cont(0.5) WITHIN GROUP (
				ORDER BY extract(epoch FROM (r.completed_at-r.started_at))
			) FILTER (WHERE r.status IN ('completed','partial')
				AND r.completed_at IS NOT NULL),0),
			COALESCE(percentile_cont(0.95) WITHIN GROUP (
				ORDER BY extract(epoch FROM (r.completed_at-r.started_at))
			) FILTER (WHERE r.status IN ('completed','partial')
				AND r.completed_at IS NOT NULL),0)
		FROM sandbox_analysis_runs r
		LEFT JOIN sandbox_analysis_findings f ON f.run_id=r.run_id
		LEFT JOIN sandbox_alert_occurrences o ON o.finding_id=f.finding_id
		WHERE r.started_at>=now()-interval '7 days'
		  AND r.trigger IN ('realtime','threshold','scheduled')
		GROUP BY r.trigger,r.model,r.prompt_version
		ORDER BY max(r.started_at) DESC,r.trigger,r.model,r.prompt_version
		LIMIT 50`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]sandbox.SandboxVersionMetric, 0)
	for rows.Next() {
		var item sandbox.SandboxVersionMetric
		if err := rows.Scan(
			&item.Trigger, &item.Model, &item.PromptVersion, &item.Runs,
			&item.Completed, &item.Partial, &item.Error, &item.Findings,
			&item.Alerts, &item.P50Seconds, &item.P95Seconds,
		); err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *Store) sandboxHealthBreakdowns(_ context.Context) ([]sandbox.SandboxHealthBreakdown, error) {
	rows, err := s.db.Query(`
		WITH scoped AS (
			SELECT r.run_id,f.finding_id,o.alert_id,
				COALESCE(NULLIF(e.asset_kind,''),'unknown') AS asset_kind,
				COALESCE(NULLIF(f.terminal_id,''),'unknown') AS terminal_id,
				COALESCE(NULLIF(f.agent_type,''),'unknown') AS agent_type,
				COALESCE((
					SELECT NULLIF(g.environment,'')
					FROM sandbox_authorization_grants g
					WHERE g.enabled=TRUE
					  AND (g.terminal_id='' OR g.terminal_id=f.terminal_id)
					  AND (g.agent_type='' OR lower(g.agent_type)=lower(f.agent_type))
					ORDER BY g.updated_at DESC,g.grant_id
					LIMIT 1
				),'unassigned') AS environment,
				COALESCE(NULLIF(r.model,''),'unknown')||' / '||
					COALESCE(NULLIF(r.prompt_version,''),'unknown') AS runtime_version
			FROM sandbox_analysis_findings f
			JOIN sandbox_analysis_runs r ON r.run_id=f.run_id
			LEFT JOIN sandbox_tool_exchanges e ON e.exchange_id=f.exchange_id
			LEFT JOIN sandbox_alert_occurrences o ON o.finding_id=f.finding_id
			WHERE f.created_at>=now()-interval '30 days'
			  AND r.trigger IN ('realtime','threshold','scheduled')
		),
		grouped AS (
			SELECT 'environment' AS dimension,environment AS name,run_id,finding_id,alert_id FROM scoped
			UNION ALL
			SELECT 'asset_type',asset_kind,run_id,finding_id,alert_id FROM scoped
			UNION ALL
			SELECT 'terminal',terminal_id,run_id,finding_id,alert_id FROM scoped
			UNION ALL
			SELECT 'agent',agent_type,run_id,finding_id,alert_id FROM scoped
			UNION ALL
			SELECT 'version',runtime_version,run_id,finding_id,alert_id FROM scoped
		)
		SELECT dimension,name,count(DISTINCT run_id),count(DISTINCT finding_id),
			count(DISTINCT alert_id),
			CASE WHEN count(DISTINCT finding_id)>0
				THEN count(DISTINCT alert_id)::double precision /
					count(DISTINCT finding_id) ELSE 0 END
		FROM grouped
		GROUP BY dimension,name
		ORDER BY dimension,count(DISTINCT finding_id) DESC,name
		LIMIT 200`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]sandbox.SandboxHealthBreakdown, 0)
	for rows.Next() {
		var item sandbox.SandboxHealthBreakdown
		if err := rows.Scan(
			&item.Dimension, &item.Name, &item.Runs, &item.Findings,
			&item.Alerts, &item.Rate,
		); err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *Store) sandboxQualityVersionMetrics(_ context.Context) ([]sandbox.SandboxQualityVersionMetric, error) {
	rows, err := s.db.Query(`
		SELECT evaluation_id,dataset_version,model,prompt_version,taxonomy_version,
			accuracy,precision,recall,false_positive_rate,created_at
		FROM (
			SELECT DISTINCT ON (dataset_version,model,prompt_version,taxonomy_version)
				evaluation_id,dataset_version,model,prompt_version,taxonomy_version,
				accuracy,precision,recall,false_positive_rate,created_at
			FROM sandbox_quality_runs
			ORDER BY dataset_version,model,prompt_version,taxonomy_version,created_at DESC
		) latest
		ORDER BY created_at DESC,evaluation_id
		LIMIT 20`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]sandbox.SandboxQualityVersionMetric, 0)
	for rows.Next() {
		var item sandbox.SandboxQualityVersionMetric
		if err := rows.Scan(
			&item.EvaluationID, &item.DatasetVersion, &item.Model,
			&item.PromptVersion, &item.TaxonomyVersion, &item.Accuracy,
			&item.Precision, &item.Recall, &item.FalsePositiveRate,
			&item.CreatedAt,
		); err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *Store) sandboxCountQuery(query string) ([]sandbox.CountValue, error) {
	rows, err := s.db.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]sandbox.CountValue, 0)
	for rows.Next() {
		var item sandbox.CountValue
		if err := rows.Scan(&item.Name, &item.Count); err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func ratioStore(numerator, denominator int) float64 {
	if denominator <= 0 {
		return 0
	}
	return float64(numerator) / float64(denominator)
}

func (s *Store) SaveSandboxQualitySamples(ctx context.Context, samples []sandbox.QualitySample) error {
	transaction, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer transaction.Rollback()
	now := time.Now().UTC()
	for _, sample := range samples {
		payload, _ := json.Marshal(sample)
		categories := marshalSandboxArray(sample.ExpectedCategories)
		createdAt := sample.CreatedAt.UTC()
		if createdAt.IsZero() {
			createdAt = now
		}
		if _, err := transaction.Exec(`
			INSERT INTO sandbox_quality_samples(
				sample_id, dataset_version, label, authorization_status,
				expected_risk, expected_categories_json, expected_alert,
				review_note, payload, created_at, updated_at
			) VALUES(?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT(sample_id) DO UPDATE SET
				dataset_version=excluded.dataset_version,
				label=excluded.label,
				authorization_status=excluded.authorization_status,
				expected_risk=excluded.expected_risk,
				expected_categories_json=excluded.expected_categories_json,
				expected_alert=excluded.expected_alert,
				review_note=excluded.review_note,
				payload=excluded.payload,
				updated_at=excluded.updated_at`,
			sample.ID, sample.DatasetVersion, sample.Label, sample.AuthorizationStatus,
			sample.ExpectedRisk, string(categories), sample.ExpectedAlert,
			sample.ReviewNote, string(payload), createdAt, now,
		); err != nil {
			return err
		}
	}
	return transaction.Commit()
}

func (s *Store) SandboxQualitySamples(
	ctx context.Context,
	datasetVersion string,
) ([]sandbox.QualitySample, error) {
	rows, err := s.db.Query(`
		SELECT payload FROM sandbox_quality_samples
		WHERE dataset_version=? ORDER BY sample_id`, datasetVersion)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]sandbox.QualitySample, 0)
	for rows.Next() {
		var payload string
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		var sample sandbox.QualitySample
		if json.Unmarshal([]byte(payload), &sample) == nil {
			result = append(result, sample)
		}
	}
	return result, rows.Err()
}

func (s *Store) SaveSandboxQualityEvaluation(
	ctx context.Context,
	evaluation sandbox.QualityEvaluation,
) error {
	payload, _ := json.Marshal(evaluation)
	_, err := s.db.Exec(`
		INSERT INTO sandbox_quality_runs(
			evaluation_id, dataset_version, model, prompt_version,
			taxonomy_version, true_positive, true_negative, false_positive,
			false_negative, accuracy, precision, recall, false_positive_rate,
			payload, created_at
		) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(evaluation_id) DO UPDATE SET payload=excluded.payload`,
		evaluation.EvaluationID, evaluation.DatasetVersion, evaluation.Model,
		evaluation.PromptVersion, evaluation.TaxonomyVersion,
		evaluation.TruePositive, evaluation.TrueNegative,
		evaluation.FalsePositive, evaluation.FalseNegative,
		evaluation.Accuracy, evaluation.Precision, evaluation.Recall,
		evaluation.FalsePositiveRate, string(payload), evaluation.CreatedAt.UTC(),
	)
	return err
}

func (s *Store) LatestSandboxQualityEvaluation(
	ctx context.Context,
	datasetVersion string,
) (sandbox.QualityEvaluation, bool, error) {
	query := `SELECT payload FROM sandbox_quality_runs`
	args := []any{}
	if datasetVersion != "" {
		query += ` WHERE dataset_version=?`
		args = append(args, datasetVersion)
	}
	query += ` ORDER BY created_at DESC LIMIT 1`
	var payload string
	err := s.db.QueryRow(query, args...).Scan(&payload)
	if errors.Is(err, sql.ErrNoRows) {
		return sandbox.QualityEvaluation{}, false, nil
	}
	if err != nil {
		return sandbox.QualityEvaluation{}, false, err
	}
	var evaluation sandbox.QualityEvaluation
	if err := json.Unmarshal([]byte(payload), &evaluation); err != nil {
		return sandbox.QualityEvaluation{}, false, err
	}
	return evaluation, true, nil
}
