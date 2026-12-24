package platformstore

import (
	"errors"
	"time"
)

type LegacyAuditFailure struct {
	EventID       int64
	EventTime     time.Time
	ChatSessionID string
	FlowID        string
	Error         string
}

func (s *Store) LoadUnrepresentedAuditFailures() ([]LegacyAuditFailure, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("platform store is closed")
	}
	rows, err := s.db.Query(`
		SELECT e.event_id, e.event_time,
			replace(e.session_id, 'client-', ''),
			coalesce((
				SELECT cs.flow_id FROM gateway_chat_sessions cs
				WHERE cs.chat_session_id=replace(e.session_id, 'client-', '')
				ORDER BY cs.updated_at DESC LIMIT 1
			), ''),
			coalesce(convert_from(e.payload, 'UTF8')::jsonb->>'error', '')
		FROM audit_events e
		WHERE e.kind='audit_failure'
		  AND NOT EXISTS (
			SELECT 1 FROM security_audit_results r
			WHERE r.chat_session_id=replace(e.session_id, 'client-', '')
			  AND r.error<>''
			  AND r.audited_at BETWEEN e.event_time-interval '60 seconds'
				AND e.event_time+interval '60 seconds'
		  )
		ORDER BY e.event_time`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]LegacyAuditFailure, 0)
	for rows.Next() {
		var item LegacyAuditFailure
		if err := rows.Scan(
			&item.EventID, &item.EventTime, &item.ChatSessionID,
			&item.FlowID, &item.Error,
		); err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}
