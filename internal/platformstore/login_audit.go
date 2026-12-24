package platformstore

import (
	"database/sql"
	"fmt"
	"strings"
	"time"
)

type LoginAudit struct {
	ID            int64     `json:"id"`
	OccurredAt    time.Time `json:"occurred_at"`
	Username      string    `json:"username"`
	Outcome       string    `json:"outcome"`
	RemoteAddress string    `json:"remote_address,omitempty"`
	UserAgent     string    `json:"user_agent,omitempty"`
	Reason        string    `json:"reason,omitempty"`
	SessionHash   string    `json:"session_hash,omitempty"`
}

type LoginAuditSummary struct {
	Total          int `json:"total"`
	Success        int `json:"success"`
	Failed         int `json:"failed"`
	Blocked        int `json:"blocked"`
	Errors         int `json:"errors"`
	Logouts        int `json:"logouts"`
	UniqueSources  int `json:"unique_sources"`
	FailuresLast24 int `json:"failures_last_24h"`
}

type LoginAuditPage struct {
	Items    []LoginAudit      `json:"items"`
	Total    int               `json:"total"`
	Page     int               `json:"page"`
	PageSize int               `json:"page_size"`
	Pages    int               `json:"pages"`
	Summary  LoginAuditSummary `json:"summary"`
}

func (s *Store) SaveLoginAudit(audit LoginAudit) error {
	if audit.OccurredAt.IsZero() {
		audit.OccurredAt = time.Now().UTC()
	}
	audit.Username = truncateAuditText(audit.Username, 128)
	audit.Outcome = truncateAuditText(strings.ToLower(audit.Outcome), 32)
	audit.RemoteAddress = truncateAuditText(audit.RemoteAddress, 256)
	audit.UserAgent = truncateAuditText(audit.UserAgent, 1024)
	audit.Reason = truncateAuditText(audit.Reason, 1024)
	audit.SessionHash = truncateAuditText(audit.SessionHash, 64)
	_, err := s.db.Exec(
		`INSERT INTO gateway_login_audits(
			occurred_at, username, outcome, remote_address, user_agent, reason, session_hash
		) VALUES(?, ?, ?, ?, ?, ?, ?)`,
		audit.OccurredAt.UTC().Format(time.RFC3339Nano),
		audit.Username, audit.Outcome, audit.RemoteAddress,
		audit.UserAgent, audit.Reason, audit.SessionHash,
	)
	return err
}

func (s *Store) QueryLoginAudits(query, outcome string, page, pageSize int) (LoginAuditPage, error) {
	query = strings.ToLower(strings.TrimSpace(query))
	outcome = strings.ToLower(strings.TrimSpace(outcome))
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 20
	}
	if pageSize > 100 {
		pageSize = 100
	}
	where := []string{"1=1"}
	args := []any{}
	if outcome != "" {
		where = append(where, "outcome = ?")
		args = append(args, outcome)
	}
	if query != "" {
		where = append(where, `LOWER(username::text || ' ' || outcome::text || ' ' || remote_address::text || ' ' || user_agent::text || ' ' || reason::text) LIKE ?`)
		args = append(args, "%"+query+"%")
	}
	whereSQL := strings.Join(where, " AND ")
	pageResult := LoginAuditPage{Page: page, PageSize: pageSize, Items: []LoginAudit{}}
	if err := s.db.QueryRow(
		`SELECT COUNT(*) FROM gateway_login_audits WHERE `+whereSQL,
		args...,
	).Scan(&pageResult.Total); err != nil {
		return LoginAuditPage{}, fmt.Errorf("count login audits: %w", err)
	}
	pageResult.Pages = (pageResult.Total + pageSize - 1) / pageSize
	if pageResult.Pages > 0 && page > pageResult.Pages {
		page = pageResult.Pages
		pageResult.Page = page
	}
	offset := (page - 1) * pageSize
	rows, err := s.db.Query(`
		SELECT id, occurred_at, username, outcome, remote_address, user_agent, reason, session_hash
		FROM gateway_login_audits
		WHERE `+whereSQL+`
		ORDER BY occurred_at DESC, id DESC
		LIMIT ? OFFSET ?`,
		append(args, pageSize, offset)...,
	)
	if err != nil {
		return LoginAuditPage{}, fmt.Errorf("query login audits: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var item LoginAudit
		var occurredAt time.Time
		if err := rows.Scan(
			&item.ID, &occurredAt, &item.Username, &item.Outcome,
			&item.RemoteAddress, &item.UserAgent, &item.Reason, &item.SessionHash,
		); err != nil {
			return LoginAuditPage{}, err
		}
		item.OccurredAt = occurredAt
		pageResult.Items = append(pageResult.Items, item)
	}
	if err := rows.Err(); err != nil {
		return LoginAuditPage{}, err
	}
	pageResult.Summary, err = s.loginAuditSummary(whereSQL, args)
	return pageResult, err
}

func (s *Store) loginAuditSummary(whereSQL string, args []any) (LoginAuditSummary, error) {
	var summary LoginAuditSummary
	if err := s.db.QueryRow(`
		SELECT COUNT(*),
			COALESCE(SUM(CASE WHEN outcome='success' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN outcome='failed' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN outcome='blocked' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN outcome='error' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN outcome='logout' THEN 1 ELSE 0 END), 0),
			COUNT(DISTINCT CASE WHEN remote_address != '' THEN remote_address END)
		FROM gateway_login_audits WHERE `+whereSQL,
		args...,
	).Scan(
		&summary.Total, &summary.Success, &summary.Failed, &summary.Blocked,
		&summary.Errors, &summary.Logouts, &summary.UniqueSources,
	); err != nil {
		return summary, err
	}
	cutoff := time.Now().UTC().Add(-24 * time.Hour)
	if err := s.db.QueryRow(`
		SELECT COUNT(*) FROM gateway_login_audits
		WHERE occurred_at >= ? AND outcome IN ('failed','blocked','error')`,
		cutoff,
	).Scan(&summary.FailuresLast24); err != nil {
		return summary, err
	}
	return summary, nil
}

func (s *Store) DeleteLoginAudits(ids []int64) (int64, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var deleted int64
	for _, id := range ids {
		result, err := tx.Exec(`DELETE FROM gateway_login_audits WHERE id=?`, id)
		if err != nil {
			return 0, err
		}
		count, _ := result.RowsAffected()
		deleted += count
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return deleted, nil
}

func (s *Store) LoginAudit(id int64) (LoginAudit, bool, error) {
	var item LoginAudit
	var occurredAt time.Time
	err := s.db.QueryRow(`
		SELECT id, occurred_at, username, outcome, remote_address, user_agent, reason, session_hash
		FROM gateway_login_audits WHERE id=?`,
		id,
	).Scan(
		&item.ID, &occurredAt, &item.Username, &item.Outcome,
		&item.RemoteAddress, &item.UserAgent, &item.Reason, &item.SessionHash,
	)
	if err == sql.ErrNoRows {
		return LoginAudit{}, false, nil
	}
	if err != nil {
		return LoginAudit{}, false, err
	}
	item.OccurredAt = occurredAt
	return item, err == nil, err
}

func truncateAuditText(value string, max int) string {
	value = strings.TrimSpace(value)
	if len(value) <= max {
		return value
	}
	return value[:max]
}
