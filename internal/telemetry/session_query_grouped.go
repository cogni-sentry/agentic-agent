package telemetry

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
)

const groupedSessionAIContentColumn = `CASE
	WHEN json_valid(content.ai_content_json) AND TRIM(content.ai_content_json)<>''
	THEN json_object(
		'model', json_extract(content.ai_content_json, '$.model'),
		'request_preview', substr(json_extract(content.ai_content_json, '$.request_preview'), 1, 240),
		'truncated', CASE
			WHEN COALESCE(json_extract(content.ai_content_json, '$.truncated'), 0)
			THEN json('true')
			ELSE json('false')
		END,
		'captured_at', json_extract(content.ai_content_json, '$.captured_at')
	)
	ELSE ''
END`

// queryGroupedSessions groups confirmed AI connections before pagination so
// one logical conversation cannot be split across pages. Non-AI rows remain
// independent and every response stays bounded by the requested page size.
func (store *SQLiteDB) queryGroupedSessions(
	query SessionQuery,
	where string,
	arguments []any,
) (SessionPage, error) {
	db := store.readDatabase()
	contentEvidence := strings.ToLower(strings.TrimSpace(query.ContentEvidence))
	sortKey := strings.ToLower(strings.TrimSpace(query.Sort))
	if strings.TrimSpace(query.Search) == "" &&
		strings.TrimSpace(query.State) == "" &&
		strings.TrimSpace(query.Route) == "" &&
		strings.TrimSpace(query.Class) == "" &&
		len(query.AppIDs) == 0 &&
		len(query.BrowserFamilies) == 0 &&
		len(query.ProcessNames) == 0 &&
		len(query.ProcessExecutables) == 0 &&
		(contentEvidence == "" || contentEvidence == "all") &&
		(sortKey == "" || sortKey == "started") {
		return store.queryGroupedSessionsByStarted(query)
	}
	cte := groupedSessionCTE(where)
	var total int
	if err := db.QueryRow(
		cte+` SELECT
			COUNT(*) -
			COUNT(CASE WHEN computed_class='ai' THEN 1 END) +
			COUNT(DISTINCT CASE WHEN computed_class='ai' THEN group_key END)
		FROM keyed`,
		arguments...,
	).Scan(&total); err != nil {
		return SessionPage{}, fmt.Errorf("count grouped session page: %w", err)
	}
	pages := (total + query.PageSize - 1) / query.PageSize
	if pages > 0 && query.Page > pages {
		query.Page = pages
	}
	order := "DESC"
	if strings.EqualFold(strings.TrimSpace(query.Order), "asc") {
		order = "ASC"
	}
	orderExpression := groupedSessionOrderExpression(query.Sort, "")
	pageArguments := append(
		append([]any{}, arguments...),
		query.PageSize,
		(query.Page-1)*query.PageSize,
	)
	statement := cte + `,
		ai_grouped AS (
			SELECT *,
				COUNT(*) OVER group_window AS group_count,
				SUM(request_bytes) OVER group_window AS group_request_bytes,
				SUM(response_bytes) OVER group_window AS group_response_bytes,
				MIN(started_at) OVER group_window AS group_started_at,
				MAX(updated_at) OVER group_window AS group_updated_at,
				MAX(duration_ms) OVER group_window AS group_duration_ms,
				CASE
					WHEN MAX(CASE WHEN LOWER(state)='active' THEN 1 ELSE 0 END) OVER group_window=1 THEN 'active'
					WHEN MAX(CASE WHEN LOWER(state)='closed' THEN 1 ELSE 0 END) OVER group_window=1 THEN 'closed'
					ELSE 'error'
				END AS group_state,
				SUM(CASE WHEN LOWER(state)='error' THEN 1 ELSE 0 END) OVER group_window AS group_error_count,
				FIRST_VALUE(process_json) OVER (
					PARTITION BY group_key
					ORDER BY CASE
						WHEN COALESCE(
							NULLIF(json_extract(process_json, '$.app_id'), ''),
							NULLIF(json_extract(process_json, '$.executable'), ''),
							NULLIF(json_extract(process_json, '$.name'), '')
						) IS NOT NULL THEN 0
						ELSE 1
					END, started_at DESC, id DESC
					ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING
				) AS group_process_json
			FROM keyed
			WHERE computed_class='ai'
			WINDOW group_window AS (PARTITION BY group_key)
		),
		ai_ranked AS (
			SELECT *,
				ROW_NUMBER() OVER (
					PARTITION BY group_key
					ORDER BY started_at DESC, id DESC
				) AS group_rank
			FROM ai_grouped
		),
		ai_selected AS (
			SELECT *
			FROM ai_ranked
			WHERE group_rank=1
		),
		non_ai_selected AS (
			SELECT *,
				1 AS group_count,
				request_bytes AS group_request_bytes,
				response_bytes AS group_response_bytes,
				started_at AS group_started_at,
				updated_at AS group_updated_at,
				duration_ms AS group_duration_ms,
				state AS group_state,
				CASE WHEN LOWER(state)='error' THEN 1 ELSE 0 END AS group_error_count,
				process_json AS group_process_json
			FROM keyed
			WHERE computed_class='non_ai'
		),
		combined AS (
			SELECT selected.id, selected.mode, selected.route, selected.protocol,
			       selected.state, selected.source, selected.destination,
			       selected.guard_endpoint, selected.group_process_json AS process_json,
			       selected.method, selected.host, selected.path, selected.status_code,
			       selected.request_bytes, selected.response_bytes,
			       selected.classification_json, ` + groupedSessionAIContentColumn + ` AS ai_content_json, selected.latency_ms,
			       selected.started_at, selected.updated_at, selected.ended_at,
			       selected.duration_ms, selected.error,
			       selected.group_key, selected.group_count,
			       selected.group_request_bytes, selected.group_response_bytes,
			       selected.group_started_at, selected.group_updated_at,
			       selected.group_duration_ms, selected.group_state, selected.group_error_count,
			       selected.computed_class
			FROM ai_selected selected
			JOIN sessions content ON content.id=selected.id
			UNION ALL
			SELECT selected.id, selected.mode, selected.route, selected.protocol,
			       selected.state, selected.source, selected.destination,
			       selected.guard_endpoint, selected.process_json,
			       selected.method, selected.host, selected.path, selected.status_code,
			       selected.request_bytes, selected.response_bytes,
			       selected.classification_json, '' AS ai_content_json, selected.latency_ms,
			       selected.started_at, selected.updated_at, selected.ended_at,
			       selected.duration_ms, selected.error,
			       selected.group_key, selected.group_count,
			       selected.group_request_bytes, selected.group_response_bytes,
			       selected.group_started_at, selected.group_updated_at,
			       selected.group_duration_ms, selected.group_state, selected.group_error_count,
			       selected.computed_class
			FROM non_ai_selected selected
		)
		SELECT id, mode, route, protocol, state, source, destination,
		       guard_endpoint, process_json, method, host, path, status_code,
		       request_bytes, response_bytes, classification_json, ai_content_json,
		       latency_ms, started_at, updated_at, ended_at, duration_ms, error,
		       CASE WHEN computed_class='ai' THEN json_object(
		           'key', group_key,
		           'count', group_count,
		           'request_bytes', group_request_bytes,
		           'response_bytes', group_response_bytes,
		           'started_at', group_started_at,
		           'updated_at', group_updated_at,
		           'duration_ms', group_duration_ms,
		           'state', group_state,
		           'error_count', group_error_count
		       ) ELSE NULL END AS group_json
		FROM combined
		ORDER BY ` + orderExpression + ` ` + order + `, id ` + order + `
		LIMIT ? OFFSET ?`
	rows, err := db.Query(
		statement,
		pageArguments...,
	)
	if err != nil {
		return SessionPage{}, fmt.Errorf("query grouped session page: %w", err)
	}
	defer rows.Close()
	items := make([]Session, 0, min(query.PageSize, total))
	for rows.Next() {
		var groupJSON sql.NullString
		session, scanErr := scanSessionRow(rows, &groupJSON)
		if scanErr != nil {
			return SessionPage{}, scanErr
		}
		if groupJSON.Valid && strings.TrimSpace(groupJSON.String) != "" {
			var group SessionGroupSummary
			if err := json.Unmarshal([]byte(groupJSON.String), &group); err != nil {
				return SessionPage{}, fmt.Errorf("decode grouped session summary: %w", err)
			}
			session.Group = &group
		}
		items = append(items, *session)
	}
	if err := rows.Err(); err != nil {
		return SessionPage{}, err
	}
	return SessionPage{
		Items: items, Total: total, Page: query.Page,
		PageSize: query.PageSize, Pages: pages,
	}, nil
}

// queryGroupedSessionsByStarted is the unfiltered default list path. Non-AI
// sessions are already independent, so only the bounded AI population enters
// window functions. Each side takes at most the requested prefix before the
// final merge; large non-AI histories therefore stay on the started_at index
// instead of being copied and sorted through several CTEs.
func (store *SQLiteDB) queryGroupedSessionsByStarted(
	query SessionQuery,
) (SessionPage, error) {
	db := store.readDatabase()
	var totalRows, aiRows, aiGroups int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sessions`).Scan(&totalRows); err != nil {
		return SessionPage{}, fmt.Errorf("count sessions: %w", err)
	}
	if err := db.QueryRow(
		`SELECT COUNT(*),
		        COUNT(DISTINCT json_array('ai', `+aiAgentKeySQL("")+`))
		 FROM sessions
		 WHERE `+classifiedTrafficClassSQL+`='ai'`,
	).Scan(&aiRows, &aiGroups); err != nil {
		return SessionPage{}, fmt.Errorf("count grouped AI sessions: %w", err)
	}
	total := totalRows - aiRows + aiGroups
	pages := (total + query.PageSize - 1) / query.PageSize
	if pages > 0 && query.Page > pages {
		query.Page = pages
	}
	order := "DESC"
	if strings.EqualFold(strings.TrimSpace(query.Order), "asc") {
		order = "ASC"
	}
	branchLimit := query.Page * query.PageSize
	pageArguments := []any{
		branchLimit,
		branchLimit,
		query.PageSize,
		(query.Page - 1) * query.PageSize,
	}
	statement := `WITH ai_keyed AS MATERIALIZED (
			SELECT id, mode, route, protocol, state, source, destination,
			       guard_endpoint, process_json, method, host, path, status_code,
			       request_bytes, response_bytes, classification_json,
			       latency_ms, started_at, updated_at, ended_at, duration_ms, error,
			       ` + classifiedTrafficClassSQL + ` AS computed_class,
			       json_array('ai', ` + aiAgentKeySQL("") + `) AS group_key
			FROM sessions
			WHERE ` + classifiedTrafficClassSQL + `='ai'
		),
		ai_grouped AS (
			SELECT *,
				COUNT(*) OVER group_window AS group_count,
				SUM(request_bytes) OVER group_window AS group_request_bytes,
				SUM(response_bytes) OVER group_window AS group_response_bytes,
				MIN(started_at) OVER group_window AS group_started_at,
				MAX(updated_at) OVER group_window AS group_updated_at,
				MAX(duration_ms) OVER group_window AS group_duration_ms,
				CASE
					WHEN MAX(CASE WHEN LOWER(state)='active' THEN 1 ELSE 0 END) OVER group_window=1 THEN 'active'
					WHEN MAX(CASE WHEN LOWER(state)='closed' THEN 1 ELSE 0 END) OVER group_window=1 THEN 'closed'
					ELSE 'error'
				END AS group_state,
				SUM(CASE WHEN LOWER(state)='error' THEN 1 ELSE 0 END) OVER group_window AS group_error_count,
				FIRST_VALUE(process_json) OVER (
					PARTITION BY group_key
					ORDER BY CASE
						WHEN COALESCE(
							NULLIF(json_extract(process_json, '$.app_id'), ''),
							NULLIF(json_extract(process_json, '$.executable'), ''),
							NULLIF(json_extract(process_json, '$.name'), '')
						) IS NOT NULL THEN 0
						ELSE 1
					END, started_at DESC, id DESC
					ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING
				) AS group_process_json
			FROM ai_keyed
			WINDOW group_window AS (PARTITION BY group_key)
		),
		ai_ranked AS (
			SELECT *,
				ROW_NUMBER() OVER (
					PARTITION BY group_key
					ORDER BY started_at DESC, id DESC
				) AS group_rank
			FROM ai_grouped
		),
		ai_selected AS (
			SELECT *
			FROM ai_ranked
			WHERE group_rank=1
		),
		ai_page AS (
			SELECT selected.id, selected.mode, selected.route, selected.protocol,
			       selected.state, selected.source, selected.destination,
			       selected.guard_endpoint, selected.group_process_json AS process_json,
			       selected.method, selected.host, selected.path, selected.status_code,
			       selected.request_bytes, selected.response_bytes,
			       selected.classification_json, ` + groupedSessionAIContentColumn + ` AS ai_content_json,
			       selected.latency_ms, selected.started_at, selected.updated_at,
			       selected.ended_at, selected.duration_ms, selected.error,
			       json_object(
			           'key', selected.group_key,
			           'count', selected.group_count,
			           'request_bytes', selected.group_request_bytes,
			           'response_bytes', selected.group_response_bytes,
			           'started_at', selected.group_started_at,
			           'updated_at', selected.group_updated_at,
			           'duration_ms', selected.group_duration_ms,
			           'state', selected.group_state,
			           'error_count', selected.group_error_count
		        ) AS group_json
			FROM ai_selected selected
			JOIN sessions content ON content.id=selected.id
			ORDER BY selected.started_at ` + order + `, selected.id ` + order + `
			LIMIT ?
		),
		non_ai_page AS (
			SELECT id, mode, route, protocol, state, source, destination,
			       guard_endpoint, process_json, method, host, path, status_code,
			       request_bytes, response_bytes, classification_json,
			       '' AS ai_content_json, latency_ms, started_at, updated_at,
			       ended_at, duration_ms, error, NULL AS group_json
			FROM sessions
			WHERE ` + classifiedTrafficClassSQL + `!='ai'
			ORDER BY started_at ` + order + `, id ` + order + `
			LIMIT ?
		)
		SELECT * FROM (
			SELECT * FROM ai_page
			UNION ALL
			SELECT * FROM non_ai_page
		)
		ORDER BY started_at ` + order + `, id ` + order + `
		LIMIT ? OFFSET ?`
	rows, err := db.Query(statement, pageArguments...)
	if err != nil {
		return SessionPage{}, fmt.Errorf("query grouped session page by start: %w", err)
	}
	defer rows.Close()
	items := make([]Session, 0, min(query.PageSize, total))
	for rows.Next() {
		var groupJSON sql.NullString
		session, scanErr := scanSessionRow(rows, &groupJSON)
		if scanErr != nil {
			return SessionPage{}, scanErr
		}
		if groupJSON.Valid && strings.TrimSpace(groupJSON.String) != "" {
			var group SessionGroupSummary
			if err := json.Unmarshal([]byte(groupJSON.String), &group); err != nil {
				return SessionPage{}, fmt.Errorf("decode grouped session summary: %w", err)
			}
			session.Group = &group
		}
		items = append(items, *session)
	}
	if err := rows.Err(); err != nil {
		return SessionPage{}, err
	}
	return SessionPage{
		Items: items, Total: total, Page: query.Page,
		PageSize: query.PageSize, Pages: pages,
	}, nil
}

func groupedSessionCTE(where string) string {
	return `WITH filtered AS (
			SELECT id, mode, route, protocol, state, source, destination,
			       guard_endpoint, process_json, method, host, path, status_code,
			       request_bytes, response_bytes, classification_json,
			       latency_ms, started_at, updated_at, ended_at, duration_ms, error,
		       CASE
		           WHEN ` + classifiedTrafficClassSQL + `='ai' THEN 'ai'
		           ELSE 'non_ai'
		       END AS computed_class
		FROM sessions
		WHERE ` + where + `
	),
	keyed AS (
		SELECT *,
		       CASE
		           WHEN computed_class='ai' THEN json_array('ai', ` + aiAgentKeySQL("") + `)
		           ELSE json_array('session', id)
		       END AS group_key
		FROM filtered
	)`
}

func groupedSessionOrderExpression(sort, prefix string) string {
	switch strings.ToLower(strings.TrimSpace(sort)) {
	case "process":
		return `LOWER(COALESCE(
			NULLIF(json_extract(` + prefix + `process_json, '$.name'), ''),
			json_extract(` + prefix + `process_json, '$.executable'),
			''
		))`
	case "mode":
		return `LOWER(` + prefix + `mode)`
	case "target":
		return `LOWER(CASE WHEN ` + prefix + `host!='' THEN ` + prefix + `host ELSE ` + prefix + `destination END)`
	case "request":
		return `LOWER(TRIM(COALESCE(` + prefix + `method, '') || ' ' || COALESCE(` + prefix + `path, '')))`
	case "route":
		return `LOWER(` + prefix + `route)`
	case "state":
		return prefix + `group_state`
	case "duration":
		return prefix + `group_duration_ms`
	case "bytes":
		return `(` + prefix + `group_request_bytes + ` + prefix + `group_response_bytes)`
	case "started", "":
		// AI rows represent a group but display the most recent connection.
		// Sort by that same representative timestamp so a long-lived group
		// cannot be pushed behind older conversations merely because its first
		// connection happened days ago.
		return prefix + `started_at`
	default:
		return prefix + `started_at`
	}
}
