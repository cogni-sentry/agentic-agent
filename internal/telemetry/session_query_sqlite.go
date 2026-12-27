package telemetry

import (
	"fmt"
	"strings"
)

const classifiedTrafficClassSQL = `LOWER(COALESCE(
	CASE WHEN json_valid(classification_json)
	     THEN json_extract(classification_json, '$.traffic_class')
	END, ''))`

const substantiveAIContentSQL = `CASE WHEN json_valid(ai_content_json) THEN (
	COALESCE(json_extract(ai_content_json, '$.model'), '')<>'' OR
	COALESCE(json_extract(ai_content_json, '$.response_preview'), '')<>'' OR
	COALESCE(json_array_length(json_extract(ai_content_json, '$.request_structure.messages')), 0)>0 OR
	COALESCE(json_array_length(json_extract(ai_content_json, '$.response_structure.messages')), 0)>0 OR
	COALESCE(json_array_length(json_extract(ai_content_json, '$.request_structure.tools')), 0)>0 OR
	COALESCE(json_array_length(json_extract(ai_content_json, '$.response_structure.tools')), 0)>0 OR
	(
		COALESCE(json_extract(ai_content_json, '$.request_preview'), '')<>'' AND
		LOWER(COALESCE(json_extract(classification_json, '$.reason'), ''))
			<>'registered ai provider browser conversation endpoint'
	)
) ELSE 0 END`

const substantiveAISessionFilterSQL = substantiveAIContentSQL + ` AND NOT (
	COALESCE(json_extract(classification_json, '$.reason'), '')='JSON-RPC MCP method' AND (
		classification_json LIKE '%"method=initialize"%' OR
		classification_json LIKE '%"method=notifications/initialized"%' OR
		classification_json LIKE '%"method=tools/list"%' OR
		classification_json LIKE '%"method=resources/list"%' OR
		classification_json LIKE '%"method=resources/templates/list"%' OR
		classification_json LIKE '%"method=prompts/list"%' OR
		classification_json LIKE '%"method=ping"%' OR
		classification_json LIKE '%"method=logging/setLevel"%'
	)
)`

// SessionCounts returns the rows that the session tabs can actually open.
// Analytics rollups use their own retention and capacity accounting, so using
// those totals as filter counts can advertise sessions already absent from the
// primary list.
func (store *SQLiteDB) SessionCounts() (total, ai, nonAI int64, err error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	err = store.db.QueryRow(`
		SELECT COUNT(*),
		       COALESCE(SUM(CASE
		         WHEN LOWER(COALESCE(
		           CASE WHEN json_valid(classification_json)
		                THEN json_extract(classification_json, '$.traffic_class')
		           END, ''))='ai' THEN 1 ELSE 0 END), 0)
		FROM sessions
	`).Scan(&total, &ai)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("count sessions by classification: %w", err)
	}
	return total, ai, total - ai, nil
}

// QuerySessions reads only the requested page from the primary SQLite
// database. Analytics stays on the dedicated rollup database; this path is
// detail navigation and must not be limited by Guard's bounded memory cache.
func (store *SQLiteDB) QuerySessions(query SessionQuery) (SessionPage, error) {
	if query.Page <= 0 {
		query.Page = 1
	}
	if query.PageSize <= 0 {
		query.PageSize = 25
	}
	if query.PageSize > 100 {
		query.PageSize = 100
	}
	search := strings.ToLower(strings.TrimSpace(query.Search))
	state := strings.ToLower(strings.TrimSpace(query.State))
	route := strings.ToLower(strings.TrimSpace(query.Route))
	class := strings.ToLower(strings.TrimSpace(query.Class))
	contentEvidence := strings.ToLower(strings.TrimSpace(query.ContentEvidence))

	store.mu.Lock()
	defer store.mu.Unlock()
	clauses := []string{"1=1"}
	arguments := make([]any, 0, 5)
	if state != "" {
		clauses = append(clauses, "LOWER(state)=?")
		arguments = append(arguments, state)
	}
	if route != "" {
		clauses = append(clauses, "LOWER(route)=?")
		arguments = append(arguments, route)
	}
	if class != "" {
		if class == "ai" || class == "non_ai" {
			clauses = append(clauses, classifiedTrafficClassSQL+"=?")
			arguments = append(arguments, class)
		} else {
			clauses = append(clauses, "0=1")
		}
	}
	if clause, values, ok := applicationFilterSQL("process_json", query); ok {
		clauses = append(clauses, clause)
		arguments = append(arguments, values...)
	}
	switch contentEvidence {
	case "", "all":
	case "substantive":
		clauses = append(clauses, substantiveAISessionFilterSQL)
	default:
		clauses = append(clauses, "0=1")
	}
	if search != "" {
		if match, ok := sessionSearchMatchQuery(search); ok {
			clauses = append(clauses,
				`rowid IN (SELECT rowid FROM session_search_fts WHERE session_search_fts MATCH ?)`,
			)
			arguments = append(arguments, match)
		} else {
			clauses = append(clauses, `INSTR(LOWER(
				id || ' ' || mode || ' ' || route || ' ' || protocol || ' ' || state || ' ' ||
				source || ' ' || destination || ' ' || guard_endpoint || ' ' || method || ' ' ||
				host || ' ' || path || ' ' || classification_json || ' ' || error || ' ' || process_json
			), ?) > 0`)
			arguments = append(arguments, search)
		}
	}
	where := strings.Join(clauses, " AND ")
	if query.Summary {
		return store.queryGroupedSessions(query, where, arguments)
	}
	var total int
	if err := store.db.QueryRow(
		"SELECT COUNT(*) FROM sessions WHERE "+where,
		arguments...,
	).Scan(&total); err != nil {
		return SessionPage{}, fmt.Errorf("count session page: %w", err)
	}
	pages := (total + query.PageSize - 1) / query.PageSize
	if pages > 0 && query.Page > pages {
		query.Page = pages
	}
	order := "DESC"
	if strings.EqualFold(strings.TrimSpace(query.Order), "asc") {
		order = "ASC"
	}
	orderExpression := "started_at"
	switch strings.ToLower(strings.TrimSpace(query.Sort)) {
	case "process":
		orderExpression = `LOWER(COALESCE(
			NULLIF(json_extract(process_json, '$.name'), ''),
			json_extract(process_json, '$.executable'),
			''
		))`
	case "mode":
		orderExpression = "LOWER(mode)"
	case "target":
		orderExpression = "LOWER(CASE WHEN host!='' THEN host ELSE destination END)"
	case "request":
		orderExpression = "LOWER(TRIM(COALESCE(method, '') || ' ' || COALESCE(path, '')))"
	case "route":
		orderExpression = "LOWER(route)"
	case "state":
		orderExpression = "LOWER(state)"
	case "duration":
		orderExpression = "duration_ms"
	case "bytes":
		orderExpression = "(request_bytes + response_bytes)"
	case "started", "":
		orderExpression = "started_at"
	}
	pageArguments := append(append([]any{}, arguments...), query.PageSize, (query.Page-1)*query.PageSize)
	rows, err := store.db.Query(
		`SELECT id, mode, route, protocol, state, source, destination,
		        guard_endpoint, process_json, method, host, path, status_code,
		        request_bytes, response_bytes, classification_json, ai_content_json, latency_ms,
		        started_at, updated_at, ended_at, duration_ms, error
		 FROM sessions WHERE `+where+`
		 ORDER BY `+orderExpression+` `+order+`, id `+order+`
		 LIMIT ? OFFSET ?`,
		pageArguments...,
	)
	if err != nil {
		return SessionPage{}, fmt.Errorf("query session page: %w", err)
	}
	defer rows.Close()
	items := make([]Session, 0, min(query.PageSize, total))
	for rows.Next() {
		session, scanErr := scanSessionRow(rows)
		if scanErr != nil {
			return SessionPage{}, scanErr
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

func applicationFilterSQL(processExpression string, query SessionQuery) (string, []any, bool) {
	appIDs := normalizedApplicationValues(query.AppIDs)
	families := normalizedApplicationValues(query.BrowserFamilies)
	processNames := normalizedApplicationValues(query.ProcessNames)
	processExecutables := normalizedApplicationValues(query.ProcessExecutables)
	if len(appIDs) == 0 && len(families) == 0 && len(processNames) == 0 &&
		len(processExecutables) == 0 {
		return "", nil, false
	}
	process := "CASE WHEN json_valid(" + processExpression + ") THEN " + processExpression + " END"
	appID := "LOWER(TRIM(COALESCE(json_extract(" + process + ", '$.app_id'), '')))"
	name := "LOWER(TRIM(COALESCE(json_extract(" + process + ", '$.name'), '')))"
	executable := "LOWER(TRIM(COALESCE(json_extract(" + process + ", '$.executable'), '')))"
	clauses := make([]string, 0, 3)
	arguments := make([]any, 0, len(appIDs)+len(families)*2+len(processNames)+len(processExecutables))
	if len(appIDs) > 0 {
		clauses = append(clauses, appID+" IN ("+sqlPlaceholders(len(appIDs))+")")
		for _, value := range appIDs {
			arguments = append(arguments, value)
		}
	}
	if len(families) > 0 {
		parts := make([]string, 0, len(families)*2)
		for _, family := range families {
			parts = append(parts, appID+"=?", appID+" LIKE ?")
			arguments = append(arguments, family, family+".%")
		}
		clauses = append(clauses, "("+strings.Join(parts, " OR ")+")")
	}
	if len(processNames) > 0 {
		clauses = append(clauses, name+" IN ("+sqlPlaceholders(len(processNames))+")")
		for _, value := range processNames {
			arguments = append(arguments, value)
		}
	}
	if len(processExecutables) > 0 {
		clauses = append(
			clauses,
			executable+" IN ("+sqlPlaceholders(len(processExecutables))+")",
		)
		for _, value := range processExecutables {
			arguments = append(arguments, value)
		}
	}
	return "(" + strings.Join(clauses, " OR ") + ")", arguments, true
}

func sqlPlaceholders(count int) string {
	if count <= 0 {
		return ""
	}
	return strings.TrimSuffix(strings.Repeat("?,", count), ",")
}

// SessionByID reads one complete session on demand. List queries omit the
// role-aware content structures; explicit inspection still receives them.
func (store *SQLiteDB) SessionByID(id string) (*Session, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	row := store.db.QueryRow(
		`SELECT id, mode, route, protocol, state, source, destination,
		        guard_endpoint, process_json, method, host, path, status_code,
		        request_bytes, response_bytes, classification_json, ai_content_json, latency_ms,
		        started_at, updated_at, ended_at, duration_ms, error
		 FROM sessions WHERE id=?`,
		id,
	)
	return scanSessionRow(row)
}
