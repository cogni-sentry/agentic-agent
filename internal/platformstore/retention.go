package platformstore

import (
	"fmt"
	"time"
)

type HistoryCounts struct {
	Flows           int64 `json:"flows"`
	Sessions        int64 `json:"sessions"`
	NetworkSessions int64 `json:"network_sessions"`
	Topologies      int64 `json:"topologies"`
	TotalRecords    int64 `json:"total_records"`
	EligibleRecords int64 `json:"eligible_records"`
}

type HistoryCandidate struct {
	Kind      string
	ID        string
	Records   int64
	UpdatedAt time.Time
}

const deletableFlowSQL = `
	COALESCE(f.state, '') = 'completed'
	AND COALESCE(f.active_requests, 1) = 0
	AND COALESCE(f.open_network_sessions, 1) = 0
	AND NOT EXISTS (
		SELECT 1 FROM gateway_chat_sessions active_session
		WHERE active_session.flow_id = f.flow_id
		  AND (
			COALESCE(active_session.state, '') != 'completed'
			OR COALESCE(active_session.active_requests, 1) > 0
		  )
	)`

func (s *Store) HistoryCounts() (HistoryCounts, error) {
	var counts HistoryCounts
	if err := s.db.QueryRow(`
		SELECT
			(SELECT COUNT(*) FROM gateway_flows),
			(SELECT COUNT(*) FROM gateway_chat_sessions),
			(SELECT COUNT(*) FROM gateway_network_sessions),
			(SELECT COUNT(*) FROM gateway_session_topologies),
			(SELECT COUNT(*) FROM gateway_flows f WHERE `+deletableFlowSQL+`) +
			(SELECT COUNT(*) FROM gateway_chat_sessions session
			 JOIN gateway_flows f ON f.flow_id = session.flow_id
			 WHERE `+deletableFlowSQL+`) +
			(SELECT COUNT(*) FROM gateway_network_sessions
			 WHERE COALESCE(state, '') = 'closed')
	`).Scan(
		&counts.Flows, &counts.Sessions, &counts.NetworkSessions, &counts.Topologies,
		&counts.EligibleRecords,
	); err != nil {
		return HistoryCounts{}, fmt.Errorf("count historical records: %w", err)
	}
	counts.TotalRecords = counts.Flows + counts.Sessions + counts.NetworkSessions + counts.Topologies
	return counts, nil
}

func (s *Store) HistoryCandidates(before time.Time, limit int) ([]HistoryCandidate, error) {
	if limit <= 0 {
		limit = 5000
	}
	if limit > 50000 {
		limit = 50000
	}
	cutoff := before.UTC()
	rows, err := s.db.Query(`
		SELECT 'flow', f.flow_id, f.updated_at,
		       1 + (SELECT COUNT(*) FROM gateway_chat_sessions session WHERE session.flow_id = f.flow_id)
		FROM gateway_flows f
		WHERE `+deletableFlowSQL+`
		  AND f.updated_at < ?
		UNION ALL
		SELECT 'network', network_session_id, updated_at, 1
		FROM gateway_network_sessions
		WHERE COALESCE(state, '') = 'closed'
		  AND updated_at < ?
		ORDER BY updated_at ASC
		LIMIT ?`, cutoff, cutoff, limit)
	if err != nil {
		return nil, fmt.Errorf("select historical cleanup candidates: %w", err)
	}
	defer rows.Close()
	result := make([]HistoryCandidate, 0, limit)
	for rows.Next() {
		var item HistoryCandidate
		var updatedAt time.Time
		if err := rows.Scan(&item.Kind, &item.ID, &updatedAt, &item.Records); err != nil {
			return nil, err
		}
		item.UpdatedAt = updatedAt
		result = append(result, item)
	}
	return result, rows.Err()
}
