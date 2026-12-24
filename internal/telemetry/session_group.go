package telemetry

import (
	"database/sql"
	"errors"
	"sort"
	"strings"
)

const maxSessionGroupItems = 500

// SessionGroupByID returns every retained turn represented by an AI session
// row, oldest first. Browser chat providers commonly create one HTTP request
// per conversation turn; the detail view needs the full group to show every
// message pair instead of only the newest transport connection.
func (store *Store) SessionGroupByID(id string, limit int) []Session {
	if store == nil || strings.TrimSpace(id) == "" {
		return nil
	}
	if limit <= 0 {
		limit = 200
	}
	if limit > maxSessionGroupItems {
		limit = maxSessionGroupItems
	}
	store.mu.RLock()
	database := store.persistence
	store.mu.RUnlock()
	if database != nil {
		items, err := database.SessionGroupByID(id, limit)
		if err == nil {
			return items
		}
		if !errors.Is(err, sql.ErrNoRows) {
			store.recordStorageError(err)
		}
	}

	store.mu.RLock()
	anchor, found := store.sessions[id]
	if !found {
		store.mu.RUnlock()
		return nil
	}
	anchorCopy := *anchor
	items := make([]Session, 0, min(len(store.sessions), limit))
	for _, session := range store.sessions {
		if sessionsShareAIGroup(&anchorCopy, session) {
			items = append(items, *session)
		}
	}
	store.mu.RUnlock()
	sortSessionGroup(items)
	if len(items) > limit {
		items = items[len(items)-limit:]
	}
	return items
}

// SessionGroupByID is the SQLite-backed implementation. Filters and ordering
// stay in SQLite so one detail request never loads the full retained history
// into Guard's bounded in-memory cache.
func (store *SQLiteDB) SessionGroupByID(id string, limit int) ([]Session, error) {
	if store == nil || strings.TrimSpace(id) == "" {
		return nil, sql.ErrNoRows
	}
	if limit <= 0 {
		limit = 200
	}
	if limit > maxSessionGroupItems {
		limit = maxSessionGroupItems
	}
	anchor, err := store.SessionByID(id)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(anchor.TrafficClass, "ai") {
		return []Session{*anchor}, nil
	}
	agentKey := sessionAgentGroupKey(anchor)

	store.mu.Lock()
	defer store.mu.Unlock()
	rows, err := store.db.Query(
		`SELECT id, mode, route, protocol, state, source, destination,
		        guard_endpoint, process_json, method, host, path, status_code,
		        request_bytes, response_bytes, classification_json, ai_content_json, latency_ms,
		        started_at, updated_at, ended_at, duration_ms, error
		 FROM sessions
		 WHERE LOWER(COALESCE(
		         CASE WHEN json_valid(classification_json)
		              THEN json_extract(classification_json, '$.traffic_class') END, ''))='ai'
		   AND `+aiAgentKeySQL("")+`=?
		 ORDER BY started_at DESC, id DESC
		 LIMIT ?`,
		agentKey, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]Session, 0, limit)
	for rows.Next() {
		session, scanErr := scanSessionRow(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		items = append(items, *session)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return []Session{*anchor}, nil
	}
	sortSessionGroup(items)
	return items, nil
}

func (store *SQLiteDB) sessionGroupCountLocked(anchor *Session) (int, error) {
	if anchor == nil || !strings.EqualFold(anchor.TrafficClass, "ai") {
		return 1, nil
	}
	var count int
	err := store.db.QueryRow(
		`SELECT COUNT(*) FROM sessions
		 WHERE LOWER(COALESCE(
		         CASE WHEN json_valid(classification_json)
		              THEN json_extract(classification_json, '$.traffic_class') END, ''))='ai'
		   AND `+aiAgentKeySQL("")+`=?`,
		sessionAgentGroupKey(anchor),
	).Scan(&count)
	return count, err
}

func sessionsShareAIGroup(anchor, candidate *Session) bool {
	if anchor == nil || candidate == nil ||
		!strings.EqualFold(anchor.TrafficClass, "ai") ||
		!strings.EqualFold(candidate.TrafficClass, "ai") {
		return false
	}
	return sessionAgentGroupKey(anchor) == sessionAgentGroupKey(candidate)
}

func firstNonEmptyString(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func sortSessionGroup(items []Session) {
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].StartedAt.Equal(items[j].StartedAt) {
			return items[i].ID < items[j].ID
		}
		return items[i].StartedAt.Before(items[j].StartedAt)
	})
}
