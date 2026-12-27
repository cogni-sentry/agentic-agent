package telemetry

import "fmt"

// LoadRecentAISessions returns a small, bounded page for the frequently polled
// dashboard snapshot. It deliberately avoids the grouping/window pipeline used
// for paginated session lists: the snapshot only needs recent substantive rows,
// and the presentation layer already groups them locally.
func (store *SQLiteDB) LoadRecentAISessions(limit int) ([]Session, error) {
	if store == nil || limit <= 0 {
		return nil, nil
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	rows, err := store.db.Query(
		`SELECT id, mode, route, protocol, state, source, destination,
		        guard_endpoint, process_json, method, host, path, status_code,
		        request_bytes, response_bytes, classification_json,
		        CASE
		            WHEN json_valid(ai_content_json) AND
		                 TRIM(ai_content_json) NOT IN ('', '{}')
		            THEN json_object(
		                'model', json_extract(ai_content_json, '$.model'),
		                'request_preview', substr(
		                    json_extract(ai_content_json, '$.request_preview'), 1, 4096
		                ),
		                'response_preview', substr(
		                    json_extract(ai_content_json, '$.response_preview'), 1, 4096
		                ),
		                'request_match', json_extract(ai_content_json, '$.request_match'),
		                'response_match', json_extract(ai_content_json, '$.response_match'),
		                'truncated', CASE
		                    WHEN COALESCE(json_extract(ai_content_json, '$.truncated'), 0)
		                    THEN json('true')
		                    ELSE json('false')
		                END,
		                'captured_at', json_extract(ai_content_json, '$.captured_at')
		            )
		            ELSE '{}'
		        END AS ai_content_json,
		        latency_ms,
		        started_at, updated_at, ended_at, duration_ms, error
		 FROM sessions
		 WHERE `+classifiedTrafficClassSQL+`='ai'
		   AND `+substantiveAISessionFilterSQL+`
		 ORDER BY started_at DESC, id DESC LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, fmt.Errorf("load recent AI sessions: %w", err)
	}
	defer rows.Close()
	result := make([]Session, 0, limit)
	for rows.Next() {
		session, scanErr := scanSessionRow(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		if !sessionHasSubstantiveAIContent(session) {
			continue
		}
		result = append(result, *session)
		if len(result) >= limit {
			break
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return result, nil
}
