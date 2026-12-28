package telemetry

import "fmt"

const sessionSnapshotSelectColumns = `id, mode, route, protocol, state, source, destination,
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
		        started_at, updated_at, ended_at, duration_ms, error`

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
		`SELECT `+sessionSnapshotSelectColumns+`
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

// LoadRecentSecuritySessions returns representative persisted sessions for
// distinct terminal-side matches, newest first. The query de-duplicates by
// rule and evidence before applying the limit, so repeated traffic from one
// app cannot evict every unrelated finding from the compact dashboard.
func (store *SQLiteDB) LoadRecentSecuritySessions(limit int) ([]Session, error) {
	if store == nil || limit <= 0 {
		return nil, nil
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	rows, err := store.db.Query(
		`WITH match_rows AS (
		     SELECT s.id, s.updated_at, 'request' AS direction,
		            COALESCE(json_extract(m.value, '$.rule_id'), '') AS rule_id,
		            COALESCE(json_extract(m.value, '$.rule_version'), 0) AS rule_version,
		            COALESCE(json_extract(m.value, '$.category'), '') AS category,
		            COALESCE(json_extract(m.value, '$.evidence_class'), '') AS evidence_class,
		            COALESCE(json_extract(m.value, '$.severity'), '') AS severity,
		            COALESCE(json_extract(m.value, '$.unit_kind'), '') AS unit_kind,
		            LOWER(COALESCE(NULLIF(TRIM(json_extract(m.value, '$.matched_text')), ''),
		                 'record:' || COALESCE(json_extract(m.value, '$.unit_id'), '') || ':' ||
		                 COALESCE(json_extract(m.value, '$.start_byte'), 0), '')) AS evidence
		     FROM sessions AS s, json_each(
		         CASE WHEN json_valid(s.ai_content_json) AND
		                   json_type(s.ai_content_json, '$.request_match.matches') = 'array'
		              THEN json_extract(s.ai_content_json, '$.request_match.matches')
		              ELSE json('[]') END
		     ) AS m
		     WHERE `+classifiedTrafficClassSQL+` = 'ai'
		     UNION ALL
		     SELECT s.id, s.updated_at, 'response' AS direction,
		            COALESCE(json_extract(m.value, '$.rule_id'), '') AS rule_id,
		            COALESCE(json_extract(m.value, '$.rule_version'), 0) AS rule_version,
		            COALESCE(json_extract(m.value, '$.category'), '') AS category,
		            COALESCE(json_extract(m.value, '$.evidence_class'), '') AS evidence_class,
		            COALESCE(json_extract(m.value, '$.severity'), '') AS severity,
		            COALESCE(json_extract(m.value, '$.unit_kind'), '') AS unit_kind,
		            LOWER(COALESCE(NULLIF(TRIM(json_extract(m.value, '$.matched_text')), ''),
		                 'record:' || COALESCE(json_extract(m.value, '$.unit_id'), '') || ':' ||
		                 COALESCE(json_extract(m.value, '$.start_byte'), 0), '')) AS evidence
		     FROM sessions AS s, json_each(
		         CASE WHEN json_valid(s.ai_content_json) AND
		                   json_type(s.ai_content_json, '$.response_match.matches') = 'array'
		              THEN json_extract(s.ai_content_json, '$.response_match.matches')
		              ELSE json('[]') END
		     ) AS m
		     WHERE `+classifiedTrafficClassSQL+` = 'ai'
		 ),
		 ranked AS (
		     SELECT id,
		            ROW_NUMBER() OVER (
		                PARTITION BY direction, rule_id, rule_version, category,
		                             evidence_class, severity, unit_kind, evidence
		                ORDER BY updated_at DESC, id DESC
		            ) AS rank
		     FROM match_rows
		 ),
		 incomplete AS (
		     SELECT id,
		            ROW_NUMBER() OVER (
		                PARTITION BY
		                    CASE WHEN COALESCE(json_extract(ai_content_json, '$.request_match.status'), '') NOT IN ('', 'complete')
		                         THEN 'request-incomplete' ELSE 'none' END,
		                    COALESCE(json_extract(process_json, '$.app_id'), json_extract(process_json, '$.name'), '')
		                ORDER BY updated_at DESC, id DESC
		            ) AS rank
		     FROM sessions
		     WHERE `+classifiedTrafficClassSQL+` = 'ai'
		       AND json_valid(ai_content_json)
		       AND (
		           COALESCE(json_extract(ai_content_json, '$.request_match.status'), '') NOT IN ('', 'complete')
		           OR COALESCE(json_extract(ai_content_json, '$.response_match.status'), '') NOT IN ('', 'complete')
		       )
		 ),
		 selected AS (
		     SELECT id, updated_at FROM sessions WHERE id IN (
		         SELECT id FROM ranked WHERE rank = 1
		         UNION
		         SELECT id FROM incomplete WHERE rank = 1
		     )
		     ORDER BY updated_at DESC, id DESC
		     LIMIT ?
		 )
		 SELECT `+sessionSnapshotSelectColumns+`
		 FROM sessions
		 WHERE id IN (SELECT id FROM selected)
		 ORDER BY updated_at DESC, id DESC`,
		limit*2,
	)
	if err != nil {
		return nil, fmt.Errorf("load recent security sessions: %w", err)
	}
	defer rows.Close()
	result := make([]Session, 0, limit)
	for rows.Next() {
		session, scanErr := scanSessionRow(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		if !sessionHasSecurityEvidence(session) {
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
