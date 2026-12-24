package platformstore

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"agentic-agent/internal/securityaudit"
)

func (s *Store) SaveSecurityHistorySummaryTask(
	task securityaudit.HistorySummaryTask,
) error {
	if s == nil || s.db == nil {
		return errors.New("platform store is closed")
	}
	if strings.TrimSpace(task.ID) == "" || strings.TrimSpace(task.SessionID) == "" {
		return errors.New("history summary task ID and session are required")
	}
	if task.Status == "" {
		task.Status = "pending"
	}
	if task.CreatedAt.IsZero() {
		task.CreatedAt = time.Now().UTC()
	}
	task.UpdatedAt = time.Now().UTC()
	payload, err := json.Marshal(task)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		`INSERT INTO security_history_summary_tasks(
			task_id, chat_session_id, status, attempts, next_attempt_at,
			last_error, payload, created_at, updated_at
		) VALUES(?,?,?,?,?,?,?,?,?)
		ON CONFLICT(task_id) DO NOTHING`,
		task.ID, task.SessionID, task.Status, task.Attempts, task.CreatedAt,
		safePostgresText(task.LastError), payload, task.CreatedAt, task.UpdatedAt,
	)
	return err
}

func (s *Store) LoadPendingSecurityHistorySummaryTasks(
	limit int,
) ([]securityaudit.HistorySummaryTask, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("platform store is closed")
	}
	if limit <= 0 || limit > 256 {
		limit = 32
	}
	now := time.Now().UTC()
	if _, err := s.db.Exec(
		`UPDATE security_history_summary_tasks
		 SET status='retry', next_attempt_at=?, updated_at=?
		 WHERE status='running' AND updated_at < ?`,
		now, now, now.Add(-2*time.Minute),
	); err != nil {
		return nil, err
	}
	rows, err := s.db.Query(
		`SELECT task_id, payload FROM security_history_summary_tasks
		 WHERE status IN ('pending','retry') AND next_attempt_at <= ?
		 ORDER BY next_attempt_at, created_at LIMIT ?`,
		now, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	tasks := make([]securityaudit.HistorySummaryTask, 0, limit)
	ids := make([]string, 0, limit)
	for rows.Next() {
		var id string
		var payload []byte
		if err := rows.Scan(&id, &payload); err != nil {
			return nil, err
		}
		var task securityaudit.HistorySummaryTask
		if err := json.Unmarshal(payload, &task); err != nil {
			return nil, fmt.Errorf("decode history summary task %s: %w", id, err)
		}
		task.Status = "running"
		tasks = append(tasks, task)
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, id := range ids {
		if _, err := s.db.Exec(
			`UPDATE security_history_summary_tasks
			 SET status='running', updated_at=? WHERE task_id=?`,
			now, id,
		); err != nil {
			return nil, err
		}
	}
	return tasks, nil
}

func (s *Store) LoadSecurityHistorySummaryTasks(
	sessionID string,
) ([]securityaudit.HistorySummaryTask, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("platform store is closed")
	}
	rows, err := s.db.Query(`
		SELECT payload FROM security_history_summary_tasks
		WHERE chat_session_id=? ORDER BY created_at, task_id`,
		strings.TrimSpace(sessionID),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]securityaudit.HistorySummaryTask, 0)
	for rows.Next() {
		var payload []byte
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		var task securityaudit.HistorySummaryTask
		if err := json.Unmarshal(payload, &task); err != nil {
			return nil, fmt.Errorf("decode history summary task: %w", err)
		}
		result = append(result, task)
	}
	return result, rows.Err()
}

func (s *Store) CompleteSecurityHistorySummaryTask(
	taskID string,
	summary securityaudit.PersistedHistorySummary,
) error {
	return s.completeSecurityHistorySummarySet(taskID, []securityaudit.PersistedHistorySummary{summary})
}

// CompleteSecurityHistorySummarySetTask atomically persists the active summary
// set and completes the summary task. Superseded ancestors remain in storage as
// inactive versions for provenance and replay.
func (s *Store) CompleteSecurityHistorySummarySetTask(
	taskID string,
	summaries []securityaudit.PersistedHistorySummary,
) error {
	return s.completeSecurityHistorySummarySet(taskID, summaries)
}

func (s *Store) completeSecurityHistorySummarySet(
	taskID string,
	summaries []securityaudit.PersistedHistorySummary,
) error {
	if s == nil || s.db == nil {
		return errors.New("platform store is closed")
	}
	taskID = strings.TrimSpace(taskID)
	if taskID == "" || len(summaries) == 0 {
		return errors.New("history summary completion is incomplete")
	}
	sessionID := strings.TrimSpace(summaries[0].SessionID)
	if sessionID == "" {
		return errors.New("history summary session is required")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(
		`UPDATE security_history_summary_versions SET active=FALSE WHERE chat_session_id=?`,
		sessionID,
	); err != nil {
		return err
	}
	var newest securityaudit.PersistedHistorySummary
	for index := range summaries {
		summary := &summaries[index]
		if strings.TrimSpace(summary.SessionID) == "" {
			summary.SessionID = sessionID
		}
		if summary.SessionID != sessionID {
			return errors.New("history summary set crosses chat sessions")
		}
		if strings.TrimSpace(summary.SummaryID) == "" {
			sum := sha256.Sum256([]byte(sessionID + "\x00" + taskID + "\x00" + summary.SummaryJSON))
			summary.SummaryID = fmt.Sprintf("summary-%x", sum[:8])
		}
		if summary.SummaryKind == "" {
			summary.SummaryKind = securityaudit.HistorySummaryKindDelta
		}
		if summary.Version <= 0 {
			summary.Version = index + 1
		}
		if summary.CreatedAt.IsZero() {
			summary.CreatedAt = time.Now().UTC()
		}
		if summary.SummaryHash == "" {
			sum := sha256.Sum256([]byte(summary.SummaryJSON))
			summary.SummaryHash = fmt.Sprintf("%x", sum[:])
		}
		sourceIDs, _ := json.Marshal(summary.SourceGroupIDs)
		deltaIDs, _ := json.Marshal(summary.DeltaSourceGroupIDs)
		coveredIDs, _ := json.Marshal(summary.CoveredSourceGroupIDs)
		aggregatedIDs, _ := json.Marshal(summary.AggregatedFromSummaryIDs)
		if _, err := tx.Exec(
			`INSERT INTO security_history_summary_versions(
				summary_id, chat_session_id, parent_summary_id, summary_kind,
				aggregated_from_summary_ids_json, version, active, summary_json,
				source_group_ids_json, delta_source_group_ids_json,
				covered_source_group_ids_json, delta_source_message_count,
				covered_source_message_count, source_message_count, source_tokens,
				source_turns, summary_hash, source_hash, model, prompt_version, created_at
			) VALUES(?,?,?,?,?,?,TRUE,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT(summary_id) DO UPDATE SET
				parent_summary_id=excluded.parent_summary_id,
				summary_kind=excluded.summary_kind,
				aggregated_from_summary_ids_json=excluded.aggregated_from_summary_ids_json,
				version=excluded.version,
				active=TRUE,
				summary_json=excluded.summary_json,
				source_group_ids_json=excluded.source_group_ids_json,
				delta_source_group_ids_json=excluded.delta_source_group_ids_json,
				covered_source_group_ids_json=excluded.covered_source_group_ids_json,
				delta_source_message_count=excluded.delta_source_message_count,
				covered_source_message_count=excluded.covered_source_message_count,
				source_message_count=excluded.source_message_count,
				source_tokens=excluded.source_tokens,
				source_turns=excluded.source_turns,
				summary_hash=excluded.summary_hash,
				source_hash=excluded.source_hash,
				model=excluded.model,
				prompt_version=excluded.prompt_version,
				created_at=excluded.created_at`,
			summary.SummaryID, sessionID, summary.ParentSummaryID, summary.SummaryKind,
			string(aggregatedIDs), summary.Version, safePostgresText(summary.SummaryJSON),
			string(sourceIDs), string(deltaIDs), string(coveredIDs),
			summary.DeltaSourceMessageCount, summary.CoveredSourceMessageCount,
			summary.SourceMessageCount, summary.SourceTokens, summary.SourceTurns,
			summary.SummaryHash, summary.SourceHash, safePostgresText(summary.Model),
			safePostgresText(summary.PromptVersion), summary.CreatedAt.UTC(),
		); err != nil {
			return err
		}
		if newest.CreatedAt.IsZero() || !summary.CreatedAt.Before(newest.CreatedAt) {
			newest = *summary
		}
	}
	legacySourceIDs, _ := json.Marshal(newest.SourceGroupIDs)
	if _, err := tx.Exec(
		`INSERT INTO security_history_summaries(
			chat_session_id, summary_json, source_group_ids_json,
			source_message_count, model, prompt_version, created_at
		) VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(chat_session_id) DO UPDATE SET
			summary_json=excluded.summary_json,
			source_group_ids_json=excluded.source_group_ids_json,
			source_message_count=excluded.source_message_count,
			model=excluded.model,
			prompt_version=excluded.prompt_version,
			created_at=excluded.created_at`,
		sessionID, safePostgresText(newest.SummaryJSON), string(legacySourceIDs),
		newest.SourceMessageCount, safePostgresText(newest.Model),
		safePostgresText(newest.PromptVersion), newest.CreatedAt,
	); err != nil {
		return err
	}
	if _, err := tx.Exec(
		`UPDATE security_history_summary_tasks
		 SET status='completed', last_error='', updated_at=? WHERE task_id=?`,
		time.Now().UTC(), taskID,
	); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) SaveSecurityHistorySummarySet(
	sessionID string,
	summaries []securityaudit.PersistedHistorySummary,
) error {
	return s.completeSecurityHistorySummarySet(
		"summary-set-"+strings.TrimSpace(sessionID), summaries,
	)
}

func (s *Store) LoadSecurityHistorySummaries(
	sessionID string,
) ([]securityaudit.PersistedHistorySummary, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("platform store is closed")
	}
	sessionID = strings.TrimSpace(sessionID)
	rows, err := s.db.Query(`
		SELECT summary_id, chat_session_id, parent_summary_id, summary_kind,
			aggregated_from_summary_ids_json, version, active, summary_json,
			source_group_ids_json, delta_source_group_ids_json,
			covered_source_group_ids_json, delta_source_message_count,
			covered_source_message_count, source_message_count, source_tokens,
			source_turns, summary_hash, source_hash, model, prompt_version, created_at
		FROM security_history_summary_versions
		WHERE chat_session_id=? AND active=TRUE
		ORDER BY created_at, version, summary_id`, sessionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]securityaudit.PersistedHistorySummary, 0, 8)
	for rows.Next() {
		var item securityaudit.PersistedHistorySummary
		var aggregatedIDs, sourceIDs, deltaIDs, coveredIDs string
		if err := rows.Scan(
			&item.SummaryID, &item.SessionID, &item.ParentSummaryID,
			&item.SummaryKind, &aggregatedIDs, &item.Version, &item.Active,
			&item.SummaryJSON, &sourceIDs, &deltaIDs, &coveredIDs,
			&item.DeltaSourceMessageCount, &item.CoveredSourceMessageCount,
			&item.SourceMessageCount, &item.SourceTokens, &item.SourceTurns,
			&item.SummaryHash, &item.SourceHash, &item.Model, &item.PromptVersion, &item.CreatedAt,
		); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(aggregatedIDs), &item.AggregatedFromSummaryIDs)
		_ = json.Unmarshal([]byte(sourceIDs), &item.SourceGroupIDs)
		_ = json.Unmarshal([]byte(deltaIDs), &item.DeltaSourceGroupIDs)
		_ = json.Unmarshal([]byte(coveredIDs), &item.CoveredSourceGroupIDs)
		result = append(result, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(result) > 0 {
		return result, nil
	}
	legacy, found, err := s.LoadSecurityHistorySummary(sessionID)
	if err != nil || !found {
		return result, err
	}
	var parsed securityaudit.HistorySummary
	_ = json.Unmarshal([]byte(legacy.SummaryJSON), &parsed)
	summaryID := parsed.ID
	if strings.TrimSpace(summaryID) == "" {
		sum := sha256.Sum256([]byte(sessionID + "\x00" + legacy.SummaryJSON))
		summaryID = fmt.Sprintf("summary-legacy-%x", sum[:8])
	}
	return []securityaudit.PersistedHistorySummary{{
		SessionID: sessionID, SummaryID: summaryID,
		SummaryKind: securityaudit.HistorySummaryKindDelta,
		Active:      true, Version: 1, SummaryJSON: legacy.SummaryJSON,
		SourceGroupIDs:            legacy.SourceGroupIDs,
		DeltaSourceGroupIDs:       legacy.SourceGroupIDs,
		CoveredSourceGroupIDs:     legacy.SourceGroupIDs,
		SourceMessageCount:        legacy.SourceMessageCount,
		CoveredSourceMessageCount: legacy.SourceMessageCount,
		DeltaSourceMessageCount:   legacy.SourceMessageCount,
		Model:                     legacy.Model, PromptVersion: legacy.PromptVersion,
		CreatedAt: legacy.CreatedAt,
	}}, nil
}

func (s *Store) FailSecurityHistorySummaryTask(
	taskID, reason string,
	attempts int,
) error {
	if s == nil || s.db == nil {
		return errors.New("platform store is closed")
	}
	status := "retry"
	next := time.Now().UTC().Add(time.Duration(max(attempts, 1)) * time.Minute)
	if attempts >= 3 {
		status = "failed"
		next = time.Now().UTC()
	}
	_, err := s.db.Exec(
		`UPDATE security_history_summary_tasks
		 SET status=?, attempts=?, last_error=?, next_attempt_at=?, updated_at=?
		 WHERE task_id=?`,
		status, attempts, safePostgresText(reason), next, time.Now().UTC(), taskID,
	)
	return err
}

func (s *Store) LoadSecurityHistorySummary(
	sessionID string,
) (securityaudit.PersistedHistorySummary, bool, error) {
	if s == nil || s.db == nil {
		return securityaudit.PersistedHistorySummary{}, false, errors.New("platform store is closed")
	}
	var result securityaudit.PersistedHistorySummary
	var sourceIDs string
	err := s.db.QueryRow(
		`SELECT chat_session_id, summary_json, source_group_ids_json,
			source_message_count, model, prompt_version, created_at
		 FROM security_history_summaries WHERE chat_session_id=?`,
		strings.TrimSpace(sessionID),
	).Scan(
		&result.SessionID, &result.SummaryJSON, &sourceIDs,
		&result.SourceMessageCount, &result.Model, &result.PromptVersion,
		&result.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return securityaudit.PersistedHistorySummary{}, false, nil
	}
	if err != nil {
		return securityaudit.PersistedHistorySummary{}, false, err
	}
	_ = json.Unmarshal([]byte(sourceIDs), &result.SourceGroupIDs)
	return result, true, nil
}
