package platformstore

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"agentic-agent/internal/sandbox"
	"agentic-agent/internal/threathunt"
)

func (s *Store) LoadThreatHuntSettings(ctx context.Context) (threathunt.Settings, error) {
	if s == nil || s.db == nil {
		return threathunt.Settings{}, threathunt.ErrUnavailable
	}
	var payload string
	var updatedAt time.Time
	err := s.db.QueryRow(`SELECT payload, updated_at FROM threat_hunt_settings WHERE id=1`).
		Scan(&payload, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		settings := threathunt.DefaultSettings()
		return s.SaveThreatHuntSettings(ctx, settings)
	}
	if err != nil {
		return threathunt.Settings{}, fmt.Errorf("load threat hunting settings: %w", err)
	}
	settings := threathunt.DefaultSettings()
	if err := json.Unmarshal([]byte(payload), &settings); err != nil {
		return threathunt.Settings{}, fmt.Errorf("decode threat hunting settings: %w", err)
	}
	settings.UpdatedAt = updatedAt.UTC()
	return threathunt.NormalizeSettings(settings), nil
}

func (s *Store) SaveThreatHuntSettings(
	ctx context.Context,
	settings threathunt.Settings,
) (threathunt.Settings, error) {
	if s == nil || s.db == nil {
		return threathunt.Settings{}, threathunt.ErrUnavailable
	}
	settings = threathunt.NormalizeSettings(settings)
	payload, err := json.Marshal(settings)
	if err != nil {
		return threathunt.Settings{}, err
	}
	updatedAt := time.Now().UTC()
	if _, err := s.db.Exec(`
		INSERT INTO threat_hunt_settings(id, payload, updated_at)
		VALUES(1,?,?)
		ON CONFLICT(id) DO UPDATE SET payload=excluded.payload, updated_at=excluded.updated_at`,
		string(payload), updatedAt,
	); err != nil {
		return threathunt.Settings{}, fmt.Errorf("save threat hunting settings: %w", err)
	}
	settings.UpdatedAt = updatedAt
	return settings, nil
}

func (s *Store) LoadThreatHuntRuntimeState(ctx context.Context) (threathunt.RuntimeState, error) {
	if s == nil || s.db == nil {
		return threathunt.RuntimeState{}, threathunt.ErrUnavailable
	}
	var state threathunt.RuntimeState
	var alertCursor, lastScheduled, correlationCursor sql.NullTime
	err := s.db.QueryRow(`
		SELECT alert_cursor, last_scheduled_at, correlation_cursor FROM threat_hunt_runtime WHERE id=1`,
	).Scan(&alertCursor, &lastScheduled, &correlationCursor)
	if errors.Is(err, sql.ErrNoRows) {
		return state, nil
	}
	if err != nil {
		return threathunt.RuntimeState{}, fmt.Errorf("load threat hunting runtime: %w", err)
	}
	if alertCursor.Valid {
		state.AlertCursor = alertCursor.Time.UTC()
	}
	if lastScheduled.Valid {
		state.LastScheduledAt = lastScheduled.Time.UTC()
	}
	if correlationCursor.Valid {
		state.CorrelationCursor = correlationCursor.Time.UTC()
	}
	return state, nil
}

func (s *Store) SaveThreatHuntRuntimeState(
	ctx context.Context,
	state threathunt.RuntimeState,
) error {
	if s == nil || s.db == nil {
		return threathunt.ErrUnavailable
	}
	_, err := s.db.Exec(`
		INSERT INTO threat_hunt_runtime(id, alert_cursor, last_scheduled_at, correlation_cursor, updated_at)
		VALUES(1,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET
			alert_cursor=excluded.alert_cursor,
			last_scheduled_at=excluded.last_scheduled_at,
			correlation_cursor=excluded.correlation_cursor,
			updated_at=excluded.updated_at`,
		nullableTime(state.AlertCursor), nullableTime(state.LastScheduledAt),
		nullableTime(state.CorrelationCursor), time.Now().UTC(),
	)
	if err != nil {
		return fmt.Errorf("save threat hunting runtime: %w", err)
	}
	return nil
}

func (s *Store) EnqueueThreatHuntJob(
	ctx context.Context,
	job threathunt.Job,
) (threathunt.Job, bool, error) {
	if s == nil || s.db == nil {
		return threathunt.Job{}, false, threathunt.ErrUnavailable
	}
	payload, err := json.Marshal(job.Request)
	if err != nil {
		return threathunt.Job{}, false, err
	}
	now := time.Now().UTC()
	if job.ID == "" {
		job.ID = "hunt-job-" + shortStoreID(job.IdempotencyKey+now.Format(time.RFC3339Nano))
	}
	if job.CreatedAt.IsZero() {
		job.CreatedAt = now
	}
	if job.AvailableAt.IsZero() {
		job.AvailableAt = now
	}
	job.UpdatedAt = now
	result, err := s.db.Exec(`
		INSERT INTO threat_hunt_backlog(
			job_id, idempotency_key, trigger, status, priority, attempts,
			request_json, run_id, last_error, available_at, created_at, updated_at
		) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(idempotency_key) DO NOTHING`,
		job.ID, job.IdempotencyKey, job.Trigger, job.Status, job.Priority,
		job.Attempts, string(payload), job.RunID, job.LastError,
		job.AvailableAt, job.CreatedAt, job.UpdatedAt,
	)
	if err != nil {
		return threathunt.Job{}, false, fmt.Errorf("enqueue threat hunting job: %w", err)
	}
	affected, _ := result.RowsAffected()
	if affected == 1 {
		return job, true, nil
	}
	existing, found, err := s.loadThreatHuntJobByKey(ctx, job.IdempotencyKey)
	if err != nil {
		return threathunt.Job{}, false, err
	}
	if !found {
		return threathunt.Job{}, false, errors.New("deduplicated threat hunting job disappeared")
	}
	return existing, false, nil
}

func (s *Store) FindRecentThreatHuntJob(
	ctx context.Context,
	incidentKey string,
	since time.Time,
) (threathunt.Job, bool, error) {
	if s == nil || s.db == nil {
		return threathunt.Job{}, false, threathunt.ErrUnavailable
	}
	incidentKey = strings.TrimSpace(incidentKey)
	if incidentKey == "" {
		return threathunt.Job{}, false, nil
	}
	row := s.db.QueryRow(`
		SELECT job_id, idempotency_key, trigger, status, priority, attempts,
			request_json, run_id, last_error, available_at, created_at, updated_at
		FROM threat_hunt_backlog
		WHERE trigger=?
		  AND status IN (?,?,?,?)
		  AND created_at >= ?
		  AND request_json::jsonb->>'incident_key'=?
		ORDER BY created_at DESC, job_id DESC
		LIMIT 1`,
		threathunt.TriggerAlert,
		threathunt.JobStatusQueued, threathunt.JobStatusDeferred,
		threathunt.JobStatusRunning, threathunt.JobStatusDone,
		since.UTC(), incidentKey,
	)
	job, err := scanThreatHuntJob(row)
	if errors.Is(err, sql.ErrNoRows) {
		return threathunt.Job{}, false, nil
	}
	if err != nil {
		return threathunt.Job{}, false, err
	}
	return job, true, nil
}

func (s *Store) AppendThreatHuntAlertID(
	_ context.Context,
	idempotencyKey, alertID string,
) error {
	if s == nil || s.db == nil {
		return threathunt.ErrUnavailable
	}
	idempotencyKey = strings.TrimSpace(idempotencyKey)
	alertID = strings.TrimSpace(alertID)
	if idempotencyKey == "" || alertID == "" {
		return nil
	}
	transaction, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer transaction.Rollback()
	var jobID, payload string
	if err := transaction.QueryRow(`
		SELECT job_id, request_json FROM threat_hunt_backlog
		WHERE idempotency_key=? FOR UPDATE`, idempotencyKey,
	).Scan(&jobID, &payload); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	var request threathunt.Request
	if err := json.Unmarshal([]byte(payload), &request); err != nil {
		return err
	}
	request.AlertIDs = appendUniqueThreatHuntString(request.AlertIDs, alertID)
	encoded, err := json.Marshal(request)
	if err != nil {
		return err
	}
	if _, err := transaction.Exec(`
		UPDATE threat_hunt_backlog SET request_json=?, updated_at=? WHERE job_id=?`,
		string(encoded), time.Now().UTC(), jobID,
	); err != nil {
		return err
	}
	return transaction.Commit()
}

func appendUniqueThreatHuntString(values []string, value string) []string {
	value = strings.TrimSpace(value)
	if value == "" {
		return values
	}
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}

func (s *Store) ClaimThreatHuntJob(
	ctx context.Context,
	worker string,
) (threathunt.Job, bool, error) {
	if s == nil || s.db == nil {
		return threathunt.Job{}, false, threathunt.ErrUnavailable
	}
	_, _ = s.db.Exec(`
		UPDATE threat_hunt_backlog b SET
			status=CASE
				WHEN b.run_id<>'' AND EXISTS (
					SELECT 1 FROM sandbox_analysis_runs r
					WHERE r.run_id=b.run_id
					  AND r.status IN ('completed','partial','error')
				) THEN ?
				ELSE ?
			END,
			available_at=?,
			updated_at=?
		WHERE b.status=? AND b.updated_at < ?`,
		threathunt.JobStatusDone, threathunt.JobStatusQueued,
		time.Now().UTC(), time.Now().UTC(),
		threathunt.JobStatusRunning,
		time.Now().UTC().Add(-time.Duration(threathunt.DefaultJobLeaseMinutes)*time.Minute),
	)
	tx, err := s.db.Begin()
	if err != nil {
		return threathunt.Job{}, false, err
	}
	defer tx.Rollback()
	row := tx.QueryRow(`
		SELECT job_id, idempotency_key, trigger, status, priority, attempts,
			request_json, run_id, last_error, available_at, created_at, updated_at
		FROM threat_hunt_backlog
		WHERE status=? AND available_at <= ?
		ORDER BY priority DESC, created_at, job_id
		FOR UPDATE SKIP LOCKED
		LIMIT 1`,
		threathunt.JobStatusQueued, time.Now().UTC(),
	)
	job, err := scanThreatHuntJob(row)
	if errors.Is(err, sql.ErrNoRows) {
		return threathunt.Job{}, false, nil
	}
	if err != nil {
		return threathunt.Job{}, false, err
	}
	now := time.Now().UTC()
	if _, err := tx.Exec(`
		UPDATE threat_hunt_backlog
		SET status=?, attempts=attempts+1, updated_at=?, last_error=''
		WHERE job_id=?`,
		threathunt.JobStatusRunning, now, job.ID,
	); err != nil {
		return threathunt.Job{}, false, err
	}
	job.Status = threathunt.JobStatusRunning
	job.Attempts++
	job.UpdatedAt = now
	if err := tx.Commit(); err != nil {
		return threathunt.Job{}, false, err
	}
	_ = worker
	return job, true, nil
}

func (s *Store) LoadThreatHuntJob(ctx context.Context, id string) (threathunt.Job, bool, error) {
	if s == nil || s.db == nil {
		return threathunt.Job{}, false, threathunt.ErrUnavailable
	}
	row := s.db.QueryRow(`
		SELECT job_id, idempotency_key, trigger, status, priority, attempts,
			request_json, run_id, last_error, available_at, created_at, updated_at
		FROM threat_hunt_backlog WHERE job_id=?`, strings.TrimSpace(id))
	job, err := scanThreatHuntJob(row)
	if errors.Is(err, sql.ErrNoRows) {
		return threathunt.Job{}, false, nil
	}
	return job, err == nil, err
}

func (s *Store) AttachThreatHuntJobRun(ctx context.Context, jobID, runID string) error {
	if s == nil || s.db == nil {
		return threathunt.ErrUnavailable
	}
	_, err := s.db.Exec(`
		UPDATE threat_hunt_backlog SET run_id=?, updated_at=? WHERE job_id=?`,
		runID, time.Now().UTC(), jobID,
	)
	return err
}

func (s *Store) CompleteThreatHuntJob(ctx context.Context, jobID, runID string) error {
	if s == nil || s.db == nil {
		return threathunt.ErrUnavailable
	}
	_, err := s.db.Exec(`
		UPDATE threat_hunt_backlog
		SET status=?, run_id=?, last_error='', updated_at=?
		WHERE job_id=?`,
		threathunt.JobStatusDone, runID, time.Now().UTC(), jobID,
	)
	return err
}

func (s *Store) FailThreatHuntJob(
	ctx context.Context,
	jobID, reason string,
	availableAt time.Time,
) error {
	if s == nil || s.db == nil {
		return threathunt.ErrUnavailable
	}
	status := threathunt.JobStatusQueued
	var attempts int
	if err := s.db.QueryRow(`SELECT attempts FROM threat_hunt_backlog WHERE job_id=?`, jobID).
		Scan(&attempts); err == nil && attempts >= 5 {
		status = threathunt.JobStatusFailed
	}
	_, err := s.db.Exec(`
		UPDATE threat_hunt_backlog
		SET status=?, last_error=?, available_at=?, updated_at=?
		WHERE job_id=?`,
		status, compactStoreText(reason, 2000), availableAt, time.Now().UTC(), jobID,
	)
	return err
}

func (s *Store) PromoteDeferredThreatHuntJobs(ctx context.Context, limit int) (int, error) {
	if s == nil || s.db == nil {
		return 0, threathunt.ErrUnavailable
	}
	if limit <= 0 {
		limit = 50
	}
	result, err := s.db.Exec(`
		WITH candidates AS (
			SELECT job_id FROM threat_hunt_backlog
			WHERE status=? AND available_at <= ?
			ORDER BY priority DESC, created_at
			LIMIT ?
		)
		UPDATE threat_hunt_backlog b SET
			status=?, available_at=?, updated_at=?
		FROM candidates c
		WHERE b.job_id=c.job_id`,
		threathunt.JobStatusDeferred, time.Now().UTC(), limit,
		threathunt.JobStatusQueued, time.Now().UTC(), time.Now().UTC(),
	)
	if err != nil {
		return 0, err
	}
	affected, _ := result.RowsAffected()
	return int(affected), nil
}

func (s *Store) CoalesceThreatHuntBacklog(ctx context.Context) (int, error) {
	return s.coalesceThreatHuntBacklog(ctx, false)
}

func (s *Store) CoalesceThreatHuntBacklogByScope(ctx context.Context) (int, error) {
	return s.coalesceThreatHuntBacklog(ctx, true)
}

func (s *Store) coalesceThreatHuntBacklog(ctx context.Context, byScope bool) (int, error) {
	if s == nil || s.db == nil {
		return 0, threathunt.ErrUnavailable
	}
	transaction, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer transaction.Rollback()
	now := time.Now().UTC()
	if _, err := transaction.Exec(`
		UPDATE threat_hunt_backlog b SET
			status=CASE
				WHEN b.run_id<>'' AND EXISTS (
					SELECT 1 FROM sandbox_analysis_runs r
					WHERE r.run_id=b.run_id
					  AND r.status IN ('completed','partial','error')
				) THEN ?
				ELSE ?
			END,
			available_at=?,
			updated_at=?
		WHERE b.status=?`,
		threathunt.JobStatusDone, threathunt.JobStatusQueued,
		now, now, threathunt.JobStatusRunning,
	); err != nil {
		return 0, err
	}
	rows, err := transaction.Query(`
		SELECT job_id, idempotency_key, trigger, status, priority, attempts,
			request_json, run_id, last_error, available_at, created_at, updated_at
		FROM threat_hunt_backlog
		WHERE status IN (?,?) AND trigger=?
		ORDER BY priority DESC, created_at, job_id
		FOR UPDATE`,
		threathunt.JobStatusQueued, threathunt.JobStatusDeferred,
		threathunt.TriggerAlert,
	)
	if err != nil {
		return 0, err
	}
	jobs := make([]threathunt.Job, 0)
	for rows.Next() {
		job, scanErr := scanThreatHuntJob(rows)
		if scanErr != nil {
			rows.Close()
			return 0, scanErr
		}
		jobs = append(jobs, job)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()
	type coalescedGroup struct {
		representative threathunt.Job
		alertIDs       []string
		duplicates     []threathunt.Job
	}
	groups := make(map[string]*coalescedGroup)
	order := make([]string, 0)
	for _, job := range jobs {
		key := strings.TrimSpace(job.Request.IncidentKey)
		sessionID := strings.TrimSpace(job.Request.SessionID)
		terminalID := strings.TrimSpace(job.Request.TerminalID)
		if byScope && (sessionID != "" || terminalID != "") {
			key = "scope:" + sessionID + "\x00" + terminalID
		} else if key != "" {
			key = "incident:" + key
		} else {
			if sessionID == "" && terminalID == "" {
				key = "legacy-job:" + job.ID
			} else {
				key = "legacy:" + sessionID + "\x00" + terminalID
			}
		}
		group := groups[key]
		if group == nil {
			group = &coalescedGroup{representative: job}
			groups[key] = group
			order = append(order, key)
		} else {
			group.duplicates = append(group.duplicates, job)
		}
		group.alertIDs = appendUniqueThreatHuntString(group.alertIDs, job.Request.SourceAlertID)
		for _, alertID := range job.Request.AlertIDs {
			group.alertIDs = appendUniqueThreatHuntString(group.alertIDs, alertID)
		}
	}
	merged := 0
	for _, key := range order {
		group := groups[key]
		if len(group.duplicates) == 0 {
			continue
		}
		group.representative.Request.AlertIDs = group.alertIDs
		payload, err := json.Marshal(group.representative.Request)
		if err != nil {
			return 0, err
		}
		if _, err := transaction.Exec(`
			UPDATE threat_hunt_backlog SET request_json=?, updated_at=? WHERE job_id=?`,
			string(payload), now, group.representative.ID,
		); err != nil {
			return 0, err
		}
		for _, duplicate := range group.duplicates {
			result, err := transaction.Exec(`
				UPDATE threat_hunt_backlog
				SET status=?, merged_into=?, updated_at=?
				WHERE job_id=?`,
				threathunt.JobStatusMerged, group.representative.ID, now, duplicate.ID,
			)
			if err != nil {
				return 0, err
			}
			affected, _ := result.RowsAffected()
			merged += int(affected)
		}
	}
	if err := transaction.Commit(); err != nil {
		return 0, err
	}
	return merged, nil
}

func (s *Store) ThreatHuntBacklogMetrics(ctx context.Context) (threathunt.BacklogMetrics, error) {
	if s == nil || s.db == nil {
		return threathunt.BacklogMetrics{}, threathunt.ErrUnavailable
	}
	var metrics threathunt.BacklogMetrics
	var oldest sql.NullTime
	err := s.db.QueryRow(`
		SELECT
			count(*) FILTER (WHERE status=?),
			count(*) FILTER (WHERE status=?),
			count(*) FILTER (WHERE status=?),
			count(*) FILTER (WHERE status=?),
			min(created_at) FILTER (WHERE status IN (?,?)),
			count(*) FILTER (WHERE created_at >= ?),
			count(*) FILTER (WHERE status=? AND updated_at >= ?),
			count(*) FILTER (WHERE merged_into <> '' AND updated_at >= ?),
			COALESCE((
				SELECT avg(extract(epoch FROM (completed_at-started_at)))
				FROM sandbox_analysis_runs
				WHERE trigger='hunt'
				  AND completed_at IS NOT NULL
				  AND completed_at >= ?
				  AND completed_at > started_at
			), 0)
		FROM threat_hunt_backlog`,
		threathunt.JobStatusQueued, threathunt.JobStatusDeferred,
		threathunt.JobStatusRunning, threathunt.JobStatusFailed,
		threathunt.JobStatusQueued, threathunt.JobStatusDeferred,
		time.Now().UTC().Add(-time.Minute),
		threathunt.JobStatusDone, time.Now().UTC().Add(-time.Minute),
		time.Now().UTC().Add(-time.Minute),
		time.Now().UTC().Add(-24*time.Hour),
	).Scan(
		&metrics.Queued, &metrics.Deferred, &metrics.Running, &metrics.Failed,
		&oldest, &metrics.IngressLastMin, &metrics.ConsumedLastMin, &metrics.MergedLastMin,
		&metrics.AverageRunSeconds,
	)
	if err != nil {
		return threathunt.BacklogMetrics{}, err
	}
	if oldest.Valid {
		metrics.OldestAgeSec = time.Since(oldest.Time).Seconds()
		if metrics.OldestAgeSec < 0 {
			metrics.OldestAgeSec = 0
		}
	}
	return metrics, nil
}

func (s *Store) LoadThreatHuntAlerts(
	ctx context.Context,
	after time.Time,
	limit int,
) ([]threathunt.AlertCandidate, error) {
	if s == nil || s.db == nil {
		return nil, threathunt.ErrUnavailable
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.Query(`
		SELECT 'sandbox:' || a.alert_id, 'sandbox', a.semantic_key,
			a.source_session_id || ':' || a.representative_run_id,
			a.source_session_id, a.terminal_id, a.risk_level, a.action,
			COALESCE(f.authorization_status, 'unknown'),
			a.first_seen_at, a.last_seen_at, a.categories_json
		FROM sandbox_alert_events a
		LEFT JOIN sandbox_analysis_findings f ON f.finding_id=a.representative_finding_id
		WHERE a.source='sandbox'
		  AND a.status IN ('new','accepted','investigating')
		  AND a.risk_level IN ('medium','high')
		  AND a.last_seen_at > ?
		UNION ALL
		SELECT 'audit:' || audit_id, 'ai_message', audit_id,
			chat_session_id || ':' || audit_id, chat_session_id,
			terminal_id, risk_level, COALESCE(NULLIF(decision_action,''),action), 'unknown',
			audited_at, audited_at, categories_json
		FROM security_audit_results
		WHERE audited_at > ?
		  AND risk_level IN ('medium','high')
		  AND COALESCE(NULLIF(decision_action,''),action) IN ('review','block')
		  AND COALESCE(decision_source,'') NOT IN ('policy_sensitive_action_floor','coverage_gap')
		  AND COALESCE(coverage_status,'') <> 'skipped'
		  AND COALESCE(error,'') = ''
		  AND lower(COALESCE(app_id,'')) <> 'com.agenticguard.benchmark'
		  AND lower(COALESCE(terminal_id,'')) NOT LIKE '%benchmark%'
		  AND lower(COALESCE(terminal_id,'')) NOT LIKE '%llmguard-bench%'
		  AND lower(COALESCE(agent_type,'')) NOT LIKE '%benchmark%'
		ORDER BY 11, 1
		LIMIT ?`, after.UTC(), after.UTC(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]threathunt.AlertCandidate, 0, limit)
	for rows.Next() {
		var item threathunt.AlertCandidate
		var categories string
		if err := rows.Scan(
			&item.ID, &item.AlertType, &item.SemanticKey, &item.GroupKey,
			&item.SessionID, &item.TerminalID,
			&item.RiskLevel, &item.Action, &item.AuthorizationStatus,
			&item.OccurredAt, &item.UpdatedAt, &categories,
		); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(categories), &item.Categories)
		result = append(result, item)
	}
	return result, rows.Err()
}

type SandboxPressureMetrics struct {
	PendingExchanges int
	QueuedRuns       int
	RunningRuns      int
	FailedRuns       int
	OldestPendingSec float64
	OldestQueuedSec  float64
}

func (s *Store) SandboxPressureMetrics(ctx context.Context) (SandboxPressureMetrics, error) {
	if s == nil || s.db == nil {
		return SandboxPressureMetrics{}, threathunt.ErrUnavailable
	}
	var metrics SandboxPressureMetrics
	var oldest sql.NullTime
	var oldestQueued sql.NullTime
	err := s.db.QueryRow(`
		SELECT
			(SELECT count(*) FROM sandbox_tool_exchanges
			 WHERE pair_status='pending'
			    OR (analysis_version='' AND last_seen_at >= ?)),
			(SELECT count(*) FROM sandbox_analysis_runs WHERE status='queued'),
			(SELECT count(*) FROM sandbox_analysis_runs WHERE status='analyzing'),
			(SELECT count(*) FROM sandbox_analysis_runs
			 WHERE status='error' AND started_at >= ?),
			(SELECT min(first_seen_at) FROM sandbox_tool_exchanges
			 WHERE pair_status='pending'
			    OR (analysis_version='' AND last_seen_at >= ?)),
			(SELECT min(started_at) FROM sandbox_analysis_runs
			 WHERE status='queued')`,
		time.Now().UTC().Add(-time.Hour),
		time.Now().UTC().Add(-24*time.Hour),
		time.Now().UTC().Add(-time.Hour),
	).Scan(
		&metrics.PendingExchanges, &metrics.QueuedRuns,
		&metrics.RunningRuns, &metrics.FailedRuns, &oldest, &oldestQueued,
	)
	if err != nil {
		return SandboxPressureMetrics{}, err
	}
	if oldest.Valid {
		metrics.OldestPendingSec = time.Since(oldest.Time).Seconds()
		if metrics.OldestPendingSec < 0 {
			metrics.OldestPendingSec = 0
		}
	}
	if oldestQueued.Valid {
		metrics.OldestQueuedSec = time.Since(oldestQueued.Time).Seconds()
		if metrics.OldestQueuedSec < 0 {
			metrics.OldestQueuedSec = 0
		}
	}
	return metrics, nil
}

func scanThreatHuntJob(scanner interface{ Scan(...any) error }) (threathunt.Job, error) {
	var job threathunt.Job
	var payload string
	err := scanner.Scan(
		&job.ID, &job.IdempotencyKey, &job.Trigger, &job.Status, &job.Priority,
		&job.Attempts, &payload, &job.RunID, &job.LastError,
		&job.AvailableAt, &job.CreatedAt, &job.UpdatedAt,
	)
	if err != nil {
		return threathunt.Job{}, err
	}
	if err := json.Unmarshal([]byte(payload), &job.Request); err != nil {
		return threathunt.Job{}, err
	}
	return job, nil
}

func (s *Store) loadThreatHuntJobByKey(
	ctx context.Context,
	key string,
) (threathunt.Job, bool, error) {
	row := s.db.QueryRow(`
		SELECT job_id, idempotency_key, trigger, status, priority, attempts,
			request_json, run_id, last_error, available_at, created_at, updated_at
		FROM threat_hunt_backlog WHERE idempotency_key=?`, key)
	job, err := scanThreatHuntJob(row)
	if errors.Is(err, sql.ErrNoRows) {
		return threathunt.Job{}, false, nil
	}
	return job, err == nil, err
}

func (s *Store) SyncThreatHuntCorrelationIndex(
	ctx context.Context,
	start, end time.Time,
) error {
	if s == nil || s.db == nil {
		return threathunt.ErrUnavailable
	}
	for offset := 0; ; offset += 500 {
		exchanges, err := s.ToolExchanges(ctx, sandbox.ExchangeFilter{
			Start: start, End: end, Limit: 500, Offset: offset,
		})
		if err != nil {
			return err
		}
		var syncErr error
		for attempt := 0; attempt < 3; attempt++ {
			syncErr = s.syncThreatHuntEntities(ctx, exchanges)
			if syncErr == nil || !strings.Contains(strings.ToLower(syncErr.Error()), "deadlock") {
				break
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(attempt+1) * 250 * time.Millisecond):
			}
		}
		if syncErr != nil {
			return syncErr
		}
		if len(exchanges) < 500 {
			return nil
		}
	}
}

func (s *Store) SaveThreatHuntContextManifests(
	ctx context.Context,
	runID string,
	manifests []sandbox.ContextManifest,
) error {
	if s == nil || s.db == nil {
		return threathunt.ErrUnavailable
	}
	for _, manifest := range manifests {
		payload, err := json.Marshal(manifest)
		if err != nil {
			return err
		}
		if _, err := s.db.Exec(`
			INSERT INTO sandbox_context_manifests(
				manifest_id, run_id, source_session_id, turn_id, payload,
				input_tokens, budget_tokens, source_hash, created_at
			) VALUES(?,?,?,?,?,?,?,?,?)
			ON CONFLICT(manifest_id) DO UPDATE SET
				payload=excluded.payload,
				input_tokens=excluded.input_tokens,
				budget_tokens=excluded.budget_tokens,
				source_hash=excluded.source_hash`,
			safePostgresText(manifest.ManifestID), safePostgresText(runID),
			safePostgresText(manifest.SessionID), safePostgresText(manifest.TurnID),
			safePostgresText(string(payload)), manifest.EstimatedInputTokens, manifest.InputBudgetTokens,
			safePostgresText(manifest.SourceHash), manifest.CreatedAt.UTC(),
		); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) syncThreatHuntEntities(
	_ context.Context,
	exchanges []sandbox.ToolExchange,
) error {
	if len(exchanges) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Entity projection also locks sandbox exchange rows. Use the same
	// session-scoped advisory locks and canonical ordering as exchange
	// projection and analysis persistence so concurrent writers cannot form a
	// session/exchange/entity lock cycle.
	if err := lockSandboxSessionsTx(tx, exchanges); err != nil {
		return err
	}
	if err := syncThreatHuntEntitiesTx(tx, exchanges); err != nil {
		return err
	}
	return tx.Commit()
}

func syncThreatHuntEntitiesTx(
	tx *platformTx,
	exchanges []sandbox.ToolExchange,
) error {
	type entityRecord struct {
		id                  string
		kind                string
		key                 string
		label               string
		firstSeen, lastSeen time.Time
	}
	type eventRecord struct {
		exchangeID string
		entityID   string
		role       string
		evidence   string
		confidence float64
		observedAt time.Time
	}
	ordered := append([]sandbox.ToolExchange(nil), exchanges...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].ID < ordered[j].ID })
	exchangeIDs := make([]string, 0, len(ordered))
	for _, exchange := range ordered {
		exchangeIDs = append(exchangeIDs, exchange.ID)
	}
	lockedIDs, err := lockExistingSandboxExchangeIDsTx(tx, exchangeIDs)
	if err != nil {
		return err
	}
	validExchangeIDs := make(map[string]bool, len(lockedIDs))
	for _, id := range lockedIDs {
		validExchangeIDs[id] = true
	}
	entityByKey := make(map[string]entityRecord)
	eventByKey := make(map[string]eventRecord)
	for _, exchange := range ordered {
		if !validExchangeIDs[exchange.ID] {
			continue
		}
		entities := threathunt.ExtractEntities(exchange)
		sort.Slice(entities, func(i, j int) bool {
			if entities[i].Kind != entities[j].Kind {
				return entities[i].Kind < entities[j].Kind
			}
			return entities[i].Key < entities[j].Key
		})
		for _, entity := range entities {
			entityID := "hunt-entity-" + shortStoreID(entity.Kind+"\x00"+entity.Key)
			firstSeen, lastSeen := exchange.FirstSeenAt, exchange.LastSeenAt
			if firstSeen.IsZero() {
				firstSeen = exchange.SourceUpdatedAt
			}
			if lastSeen.IsZero() {
				lastSeen = exchange.SourceUpdatedAt
			}
			record, exists := entityByKey[entityID]
			if !exists {
				record = entityRecord{
					id: entityID, kind: safePostgresText(entity.Kind),
					key: safePostgresText(entity.Key), label: compactStoreText(entity.Label, 512),
					firstSeen: firstSeen.UTC(), lastSeen: lastSeen.UTC(),
				}
			} else {
				if firstSeen.UTC().Before(record.firstSeen) {
					record.firstSeen = firstSeen.UTC()
				}
				if lastSeen.UTC().After(record.lastSeen) {
					record.lastSeen = lastSeen.UTC()
					record.label = compactStoreText(entity.Label, 512)
				}
			}
			entityByKey[entityID] = record
			eventKey := exchange.ID + "\x00" + entityID
			event, exists := eventByKey[eventKey]
			if !exists || entity.Confidence > event.confidence ||
				lastSeen.UTC().After(event.observedAt) {
				eventByKey[eventKey] = eventRecord{
					exchangeID: safePostgresText(exchange.ID), entityID: entityID,
					role: safePostgresText(entity.Role), evidence: compactStoreText(entity.Evidence, 1000),
					confidence: entity.Confidence, observedAt: lastSeen.UTC(),
				}
			}
		}
	}
	entities := make([]entityRecord, 0, len(entityByKey))
	for _, entity := range entityByKey {
		entities = append(entities, entity)
	}
	sort.Slice(entities, func(i, j int) bool { return entities[i].id < entities[j].id })
	for start := 0; start < len(entities); start += 250 {
		end := minIntStore(start+250, len(entities))
		query := `INSERT INTO threat_hunt_entities(
			entity_id, entity_kind, entity_key, label, first_seen_at,
			last_seen_at, normalization_version
		) VALUES ` + storePlaceholders(end-start, 7) + `
		ON CONFLICT(entity_kind, entity_key) DO UPDATE SET
			label=excluded.label,
			first_seen_at=LEAST(threat_hunt_entities.first_seen_at, excluded.first_seen_at),
			last_seen_at=GREATEST(threat_hunt_entities.last_seen_at, excluded.last_seen_at),
			normalization_version=excluded.normalization_version`
		args := make([]any, 0, (end-start)*7)
		for _, entity := range entities[start:end] {
			args = append(args,
				entity.id, entity.kind, entity.key, entity.label,
				entity.firstSeen, entity.lastSeen, sandbox.NormalizationVersion,
			)
		}
		if _, err := tx.Exec(query, args...); err != nil {
			return err
		}
	}

	events := make([]eventRecord, 0, len(eventByKey))
	for _, event := range eventByKey {
		events = append(events, event)
	}
	sort.Slice(events, func(i, j int) bool {
		if events[i].exchangeID != events[j].exchangeID {
			return events[i].exchangeID < events[j].exchangeID
		}
		return events[i].entityID < events[j].entityID
	})
	for start := 0; start < len(events); start += 250 {
		end := minIntStore(start+250, len(events))
		query := `INSERT INTO threat_hunt_event_entities(
			exchange_id, entity_id, role, evidence, confidence, observed_at
		) VALUES ` + storePlaceholders(end-start, 6) + `
		ON CONFLICT(exchange_id, entity_id) DO UPDATE SET
			role=excluded.role,
			evidence=excluded.evidence,
			confidence=GREATEST(threat_hunt_event_entities.confidence, excluded.confidence),
			observed_at=GREATEST(threat_hunt_event_entities.observed_at, excluded.observed_at)`
		args := make([]any, 0, (end-start)*6)
		for _, event := range events[start:end] {
			args = append(args,
				event.exchangeID, event.entityID, event.role,
				event.evidence, event.confidence, event.observedAt,
			)
		}
		if _, err := tx.Exec(query, args...); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) RecallThreatHuntEvidence(
	ctx context.Context,
	request threathunt.RecallRequest,
) (threathunt.RecallResult, error) {
	if s == nil || s.db == nil {
		return threathunt.RecallResult{}, threathunt.ErrUnavailable
	}
	run := request.Request
	settings := request.Settings
	start, end := run.Start, run.End
	if start.IsZero() {
		start = time.Now().UTC().Add(-time.Duration(settings.LookbackHours) * time.Hour)
	}
	if end.IsZero() {
		end = time.Now().UTC()
	}
	filter := sandbox.ExchangeFilter{
		Start: start, End: end, SessionID: run.SessionID,
		SessionIDs: append([]string(nil), run.SessionIDs...),
		TerminalID: run.TerminalID, TerminalIDs: append([]string(nil), run.TerminalIDs...),
		AgentType: run.AgentType, ToolName: run.ToolName, Domain: run.Domain,
		Query: run.Query, Limit: 500,
	}
	var seed []sandbox.ToolExchange
	for offset := 0; ; offset += 500 {
		filter.Offset = offset
		page, err := s.ToolExchanges(ctx, filter)
		if err != nil {
			return threathunt.RecallResult{}, err
		}
		seed = append(seed, page...)
		if len(page) < 500 || len(seed) >= settings.MaxExchanges {
			break
		}
	}
	if len(seed) > settings.MaxExchanges {
		seed = seed[:settings.MaxExchanges]
	}
	if err := s.syncThreatHuntEntities(ctx, seed); err != nil {
		return threathunt.RecallResult{}, err
	}
	if run.ExpansionLevels >= 3 {
		// Entity expansion must not depend on the asynchronous startup
		// backfill having already reached every exchange in the recall window.
		// Otherwise an alert raised immediately after ingestion can miss a
		// shared file, process, or network endpoint on another terminal.
		if err := s.SyncThreatHuntCorrelationIndex(ctx, start, end); err != nil {
			return threathunt.RecallResult{}, err
		}
	}

	byID := make(map[string]sandbox.ToolExchange, len(seed))
	entities := make(map[string]threathunt.EntityRef)
	stats := threathunt.RecallStats{SeedExchanges: len(seed)}
	addExchange := func(exchange sandbox.ToolExchange, level int) {
		byID[exchange.ID] = exchange
		switch level {
		case 1:
			stats.CurrentSession++
		case 2:
			stats.CurrentTerminal++
		case 3:
			stats.CrossTerminal++
		default:
			stats.AssetContext++
		}
		for _, entity := range threathunt.ExtractEntities(exchange) {
			entities[entity.Kind+"\x00"+entity.Key] = entity
		}
	}
	for _, exchange := range seed {
		addExchange(exchange, 1)
	}

	if run.ExpansionLevels >= 2 {
		terminals := exchangeValues(seed, func(exchange sandbox.ToolExchange) string { return exchange.TerminalID })
		for _, terminal := range terminals {
			page, err := s.ToolExchanges(ctx, sandbox.ExchangeFilter{
				Start: start, End: end, TerminalID: terminal, Limit: settings.MaxExchanges,
			})
			if err != nil {
				return threathunt.RecallResult{}, err
			}
			for _, exchange := range page {
				addExchange(exchange, 2)
			}
		}
	}

	entityList := make([]threathunt.EntityRef, 0, len(entities))
	for _, entity := range entities {
		entityList = append(entityList, entity)
	}
	sort.Slice(entityList, func(i, j int) bool {
		if entityList[i].Kind != entityList[j].Kind {
			return entityList[i].Kind < entityList[j].Kind
		}
		return entityList[i].Key < entityList[j].Key
	})
	stats.EntityCount = len(entityList)

	if run.ExpansionLevels >= 3 && len(entityList) > 0 {
		entityIDs, err := s.threatHuntEntityIDs(ctx, entityList)
		if err != nil {
			return threathunt.RecallResult{}, err
		}
		if len(entityIDs) > 0 {
			rows, err := s.queryThreatHuntEntityExchanges(ctx, entityIDs, start, end, settings.MaxExchanges)
			if err != nil {
				return threathunt.RecallResult{}, err
			}
			for _, exchange := range rows {
				addExchange(exchange, 3)
			}
		}
	}

	result := make([]sandbox.ToolExchange, 0, len(byID))
	for _, exchange := range byID {
		result = append(result, exchange)
	}
	sort.SliceStable(result, func(i, j int) bool {
		if result[i].FirstSeenAt.Equal(result[j].FirstSeenAt) {
			if result[i].SessionID != result[j].SessionID {
				return result[i].SessionID < result[j].SessionID
			}
			return result[i].Sequence < result[j].Sequence
		}
		return result[i].FirstSeenAt.Before(result[j].FirstSeenAt)
	})
	stats.TotalCandidates = len(result)
	stats.Sessions = countString(exchangeValues(result, func(exchange sandbox.ToolExchange) string { return exchange.SessionID }))
	stats.Terminals = countString(exchangeValues(result, func(exchange sandbox.ToolExchange) string { return exchange.TerminalID }))
	if len(result) > settings.MaxExchanges {
		stats.OmittedExchanges = len(result) - settings.MaxExchanges
		result = result[:settings.MaxExchanges]
		stats.StopReason = "max_exchanges"
	} else {
		stats.StopReason = "recall_complete"
	}
	if stats.Sessions > settings.MaxSessions || stats.Terminals > settings.MaxTerminals {
		stats.StopReason = "scope_limit"
	}
	stats.SelectedExchanges = len(result)
	stats.StoppedAtLevel = minIntStore(run.ExpansionLevels, 3)
	for _, exchange := range result {
		stats.EstimatedTokens += (len([]rune(exchange.Arguments)) + len([]rune(exchange.Result)) + 200) / 4
	}
	return threathunt.RecallResult{Exchanges: result, Entities: entityList, Stats: stats}, nil
}

func (s *Store) threatHuntEntityIDs(
	ctx context.Context,
	entities []threathunt.EntityRef,
) ([]string, error) {
	result := make([]string, 0, len(entities))
	for _, entity := range entities {
		var id string
		err := s.db.QueryRow(`
			SELECT entity_id FROM threat_hunt_entities
			WHERE entity_kind=? AND entity_key=?`, entity.Kind, entity.Key).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, err
		}
		result = appendUniqueStoreString(result, id)
		if len(result) >= 64 {
			break
		}
	}
	return result, nil
}

func (s *Store) queryThreatHuntEntityExchanges(
	ctx context.Context,
	entityIDs []string,
	start, end time.Time,
	limit int,
) ([]sandbox.ToolExchange, error) {
	placeholders := strings.TrimRight(strings.Repeat("?,", len(entityIDs)), ",")
	args := make([]any, 0, len(entityIDs)+3)
	for _, id := range entityIDs {
		args = append(args, id)
	}
	args = append(args, start.UTC(), end.UTC(), limit)
	rows, err := s.db.Query(`
		SELECT `+sandboxExchangeColumnsWithPrefix("e")+`
		FROM sandbox_tool_exchanges e
		JOIN (
			SELECT exchange_id, count(DISTINCT entity_id) AS matches
			FROM threat_hunt_event_entities
			WHERE entity_id IN (`+placeholders+`)
			GROUP BY exchange_id
		) matched ON matched.exchange_id=e.exchange_id
		WHERE e.last_seen_at >= ? AND e.last_seen_at <= ?
		ORDER BY matched.matches DESC, e.last_seen_at DESC
		LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]sandbox.ToolExchange, 0)
	for rows.Next() {
		exchange, err := scanSandboxExchange(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, exchange)
	}
	return result, rows.Err()
}

func exchangeValues(
	exchanges []sandbox.ToolExchange,
	value func(sandbox.ToolExchange) string,
) []string {
	result := make([]string, 0)
	for _, exchange := range exchanges {
		result = appendUniqueStoreString(result, strings.TrimSpace(value(exchange)))
	}
	return result
}

func countString(values []string) int {
	count := 0
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			count++
		}
	}
	return count
}

func shortStoreID(value string) string {
	return shortHashStore(value)[:20]
}

func shortHashStore(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func compactStoreText(value string, limit int) string {
	value = safePostgresText(value)
	value = strings.Join(strings.Fields(value), " ")
	runes := []rune(value)
	if len(runes) <= limit {
		return value
	}
	if limit <= 1 {
		return string(runes[:limit])
	}
	return string(runes[:limit-1]) + "…"
}

func minIntStore(left, right int) int {
	if left < right {
		return left
	}
	return right
}

func storePlaceholders(rows, columns int) string {
	row := "(" + strings.TrimRight(strings.Repeat("?,", columns), ",") + ")"
	return strings.TrimRight(strings.Repeat(row+",", rows), ",")
}
