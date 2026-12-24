package platformstore

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"agentic-agent/internal/securityaudit"
)

func (s *Store) SaveSecurityAuditJob(job securityaudit.PersistedJob) error {
	if s == nil || s.db == nil {
		return errors.New("platform store is closed")
	}
	if strings.TrimSpace(job.ID) == "" {
		return errors.New("security audit job ID is required")
	}
	now := time.Now().UTC()
	if job.CreatedAt.IsZero() {
		job.CreatedAt = now
	}
	job.UpdatedAt = now
	if job.Status == "" {
		job.Status = securityaudit.JobStatusPending
	}
	payload, err := json.Marshal(job)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		`INSERT INTO security_audit_jobs(
			job_id, flow_id, chat_session_id, status, attempts, last_error,
			payload, created_at, updated_at, started_at, finished_at
		) VALUES(?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(job_id) DO UPDATE SET
			flow_id=excluded.flow_id,
			chat_session_id=excluded.chat_session_id,
			status=excluded.status,
			attempts=excluded.attempts,
			last_error=excluded.last_error,
			payload=excluded.payload,
			updated_at=excluded.updated_at,
			started_at=excluded.started_at,
			finished_at=excluded.finished_at`,
		job.ID, job.FlowID, job.ChatSessionID, job.Status, job.Attempts,
		job.LastError, payload, job.CreatedAt, job.UpdatedAt,
		nullableTime(job.StartedAt), nullableTime(job.FinishedAt),
	)
	return err
}

func (s *Store) UpdateSecurityAuditJob(
	jobID string,
	status string,
	lastError string,
) error {
	if s == nil || s.db == nil {
		return errors.New("platform store is closed")
	}
	if strings.TrimSpace(jobID) == "" {
		return errors.New("security audit job ID is required")
	}
	now := time.Now().UTC()
	var (
		result sql.Result
		err    error
	)
	switch status {
	case securityaudit.JobStatusRunning:
		result, err = s.db.Exec(
			`UPDATE security_audit_jobs SET
				status=?,
				attempts=attempts + 1,
				last_error=?,
				updated_at=?,
				started_at=COALESCE(started_at, ?),
				finished_at=NULL
			 WHERE job_id=?`,
			status, lastError, now, now, jobID,
		)
	case securityaudit.JobStatusPending:
		result, err = s.db.Exec(
			`UPDATE security_audit_jobs SET
				status=?,
				last_error=?,
				updated_at=?,
				finished_at=NULL
			 WHERE job_id=?`,
			status, lastError, now, jobID,
		)
	case securityaudit.JobStatusCompleted, securityaudit.JobStatusFailed:
		result, err = s.db.Exec(
			`UPDATE security_audit_jobs SET
				status=?,
				last_error=?,
				updated_at=?,
				finished_at=?
			 WHERE job_id=?`,
			status, lastError, now, now, jobID,
		)
	default:
		return fmt.Errorf("unsupported security audit job status %q", status)
	}
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err == nil && affected == 0 {
		return sql.ErrNoRows
	}
	return err
}

// SecurityAuditJobState returns the durable state for one exact audit job.
// It is used by targeted re-audits to keep repeated operator clicks idempotent.
func (s *Store) SecurityAuditJobState(jobID string) (string, bool, error) {
	if s == nil || s.db == nil {
		return "", false, errors.New("platform store is closed")
	}
	jobID = strings.TrimSpace(jobID)
	if jobID == "" {
		return "", false, errors.New("security audit job ID is required")
	}
	var status string
	err := s.db.QueryRow(
		`SELECT status FROM security_audit_jobs WHERE job_id=?`, jobID,
	).Scan(&status)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return status, err == nil, err
}

func (s *Store) LoadRecoverableSecurityAuditJobs(limit int) ([]securityaudit.PersistedJob, error) {
	return s.LoadSecurityAuditJobs([]string{
		securityaudit.JobStatusPending,
		securityaudit.JobStatusRunning,
		securityaudit.JobStatusFailed,
	}, limit)
}

func (s *Store) LoadSecurityAuditJobs(
	statuses []string,
	limit int,
) ([]securityaudit.PersistedJob, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("platform store is closed")
	}
	if limit <= 0 || limit > 10000 {
		limit = 1000
	}
	where := ""
	args := make([]any, 0, len(statuses)+1)
	normalized := make([]string, 0, len(statuses))
	seen := make(map[string]bool, len(statuses))
	for _, status := range statuses {
		status = strings.TrimSpace(status)
		if status == "" || seen[status] {
			continue
		}
		seen[status] = true
		normalized = append(normalized, "?")
		args = append(args, status)
	}
	if len(normalized) > 0 {
		where = " WHERE status IN (" + strings.Join(normalized, ",") + ")"
	}
	args = append(args, limit)
	rows, err := s.db.Query(
		`SELECT payload, status, attempts, last_error, created_at, updated_at,
			started_at, finished_at
		 FROM security_audit_jobs`+where+`
		 ORDER BY updated_at ASC, job_id ASC LIMIT ?`,
		args...,
	)
	if err != nil {
		return nil, fmt.Errorf("load security audit jobs: %w", err)
	}
	defer rows.Close()
	jobs := make([]securityaudit.PersistedJob, 0, min(limit, 128))
	for rows.Next() {
		var payload []byte
		var job securityaudit.PersistedJob
		var status string
		var attempts int
		var lastError string
		var createdAt time.Time
		var updatedAt time.Time
		var startedAt sql.NullTime
		var finishedAt sql.NullTime
		if err := rows.Scan(
			&payload,
			&status,
			&attempts,
			&lastError,
			&createdAt,
			&updatedAt,
			&startedAt,
			&finishedAt,
		); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(payload, &job); err != nil {
			return nil, fmt.Errorf("decode security audit job: %w", err)
		}
		// Indexed columns are authoritative. The payload is written once when
		// the job is created and may contain stale mutable fields.
		job.Status = status
		job.Attempts = attempts
		job.LastError = lastError
		job.CreatedAt = createdAt
		job.UpdatedAt = updatedAt
		if startedAt.Valid {
			job.StartedAt = startedAt.Time
		} else {
			job.StartedAt = time.Time{}
		}
		if finishedAt.Valid {
			job.FinishedAt = finishedAt.Time
		} else {
			job.FinishedAt = time.Time{}
		}
		jobs = append(jobs, job)
	}
	return jobs, rows.Err()
}

// LoadSecurityAuditJobSessions returns one backend-aggregated row per actual
// chat session for the requested active statuses. The payload comes from the
// most recently updated job to preserve its terminal/domain metadata, while
// counts cover every matching job in that session rather than only the first
// page of raw records.
func (s *Store) LoadSecurityAuditJobSessions(
	statuses []string,
) ([]securityaudit.AuditJobSessionView, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("platform store is closed")
	}
	normalized := make([]string, 0, len(statuses))
	seen := make(map[string]bool, len(statuses))
	for _, status := range statuses {
		status = strings.TrimSpace(status)
		if status == "" || seen[status] {
			continue
		}
		seen[status] = true
		normalized = append(normalized, status)
	}
	if len(normalized) == 0 {
		return []securityaudit.AuditJobSessionView{}, nil
	}
	args := make([]any, 0, len(normalized)+2)
	placeholders := make([]string, len(normalized))
	for index, status := range normalized {
		placeholders[index] = "?"
		args = append(args, status)
	}
	args = append(
		args,
		securityaudit.JobStatusPending,
		securityaudit.JobStatusRunning,
	)
	statusList := strings.Join(placeholders, ",")
	rows, err := s.db.Query(`
		WITH active AS (
			SELECT job_id, flow_id, chat_session_id, status, attempts,
				last_error, payload, created_at, updated_at
			FROM security_audit_jobs
			WHERE status IN (`+statusList+`)
		),
		counts AS (
			SELECT chat_session_id,
				COUNT(*)::INT AS total,
				COUNT(*) FILTER (WHERE status=?)::INT AS pending,
				COUNT(*) FILTER (WHERE status=?)::INT AS running,
				MAX(attempts)::INT AS attempts,
				MIN(created_at) AS created_at,
				MAX(updated_at) AS updated_at
			FROM active
			GROUP BY chat_session_id
		),
		latest AS (
			SELECT DISTINCT ON (chat_session_id)
				chat_session_id, flow_id, status, payload
			FROM active
			ORDER BY chat_session_id, updated_at DESC, job_id DESC
		)
		SELECT c.chat_session_id, l.flow_id, l.status, l.payload,
			c.pending, c.running, c.total, c.attempts,
			COALESCE((
				SELECT NULLIF(a.last_error, '')
				FROM active a
				WHERE a.chat_session_id=c.chat_session_id
					AND NULLIF(a.last_error, '') IS NOT NULL
				ORDER BY a.updated_at DESC, a.job_id DESC
				LIMIT 1
			), '') AS last_error,
			c.created_at, c.updated_at
		FROM counts c
		JOIN latest l ON l.chat_session_id=c.chat_session_id
		ORDER BY c.updated_at DESC, c.chat_session_id ASC`,
		args...,
	)
	if err != nil {
		return nil, fmt.Errorf("load security audit job sessions: %w", err)
	}
	defer rows.Close()
	sessions := make([]securityaudit.AuditJobSessionView, 0)
	for rows.Next() {
		var (
			item    securityaudit.AuditJobSessionView
			payload []byte
		)
		if err := rows.Scan(
			&item.ChatSessionID,
			&item.FlowID,
			&item.Status,
			&payload,
			&item.Pending,
			&item.Running,
			&item.Total,
			&item.Attempts,
			&item.LastError,
			&item.CreatedAt,
			&item.UpdatedAt,
		); err != nil {
			return nil, err
		}
		var job securityaudit.PersistedJob
		if err := json.Unmarshal(payload, &job); err != nil {
			return nil, fmt.Errorf("decode security audit job session: %w", err)
		}
		item.TerminalID = job.TerminalID
		item.AppID = job.AppID
		item.AgentType = job.AgentType
		item.Domain = job.Domain
		sessions = append(sessions, item)
	}
	return sessions, rows.Err()
}

func (s *Store) CountSecurityAuditJobs(statuses []string) (map[string]int, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("platform store is closed")
	}
	where := ""
	args := make([]any, 0, len(statuses))
	normalized := make([]string, 0, len(statuses))
	seen := make(map[string]bool, len(statuses))
	for _, status := range statuses {
		status = strings.TrimSpace(status)
		if status == "" || seen[status] {
			continue
		}
		seen[status] = true
		normalized = append(normalized, "?")
		args = append(args, status)
	}
	if len(normalized) > 0 {
		where = " WHERE status IN (" + strings.Join(normalized, ",") + ")"
	}
	rows, err := s.db.Query(
		`SELECT status, COUNT(*) FROM security_audit_jobs`+where+` GROUP BY status`,
		args...,
	)
	if err != nil {
		return nil, fmt.Errorf("count security audit jobs: %w", err)
	}
	defer rows.Close()
	counts := make(map[string]int, len(statuses))
	for rows.Next() {
		var status string
		var count int
		if err := rows.Scan(&status, &count); err != nil {
			return nil, err
		}
		counts[status] = count
	}
	return counts, rows.Err()
}

func (s *Store) DeleteSecurityAuditJob(jobID string) error {
	if s == nil || s.db == nil {
		return errors.New("platform store is closed")
	}
	_, err := s.db.Exec(`DELETE FROM security_audit_jobs WHERE job_id=?`, jobID)
	return err
}

func (s *Store) DeleteFinishedSecurityAuditJobsBefore(before time.Time) error {
	if s == nil || s.db == nil {
		return errors.New("platform store is closed")
	}
	_, err := s.db.Exec(
		`DELETE FROM security_audit_jobs
		 WHERE status IN (?,?) AND updated_at < ?`,
		securityaudit.JobStatusCompleted,
		securityaudit.JobStatusFailed,
		before.UTC(),
	)
	return err
}
