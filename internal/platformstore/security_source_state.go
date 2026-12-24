package platformstore

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

func (s *Store) LoadSecurityAuditSourceFingerprints(
	sessionID string,
) ([]string, bool, error) {
	if s == nil || s.db == nil {
		return nil, false, errors.New("platform store is closed")
	}
	var payload string
	var count int
	err := s.db.QueryRow(
		`SELECT fingerprints_json, message_count
		 FROM security_audit_source_state WHERE chat_session_id=?`,
		strings.TrimSpace(sessionID),
	).Scan(&payload, &count)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var fingerprints []string
	if err := json.Unmarshal([]byte(payload), &fingerprints); err != nil {
		return nil, false, err
	}
	if count >= 0 && len(fingerprints) > count {
		fingerprints = fingerprints[:count]
	}
	return fingerprints, true, nil
}

func (s *Store) SaveSecurityAuditSourceFingerprints(
	sessionID string,
	fingerprints []string,
) error {
	if s == nil || s.db == nil {
		return errors.New("platform store is closed")
	}
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return errors.New("source state session ID is required")
	}
	payload, err := json.Marshal(fingerprints)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		`INSERT INTO security_audit_source_state(
			chat_session_id, message_count, fingerprints_json, updated_at
		) VALUES(?,?,?,?)
		ON CONFLICT(chat_session_id) DO UPDATE SET
			message_count=excluded.message_count,
			fingerprints_json=excluded.fingerprints_json,
			updated_at=excluded.updated_at`,
		sessionID, len(fingerprints), string(payload), time.Now().UTC(),
	)
	return err
}
