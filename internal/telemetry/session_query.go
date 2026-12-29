package telemetry

import (
	"database/sql"
	"errors"
	"sort"
	"strconv"
	"strings"
)

type SessionQuery struct {
	Search string
	State  string
	Route  string
	Class  string
	// AppIDs, BrowserFamilies and ProcessNames limit a query to sessions owned
	// by one application. They are combined as alternatives within the
	// application filter so an app can include child executables without
	// admitting unrelated applications.
	AppIDs             []string
	BrowserFamilies    []string
	ProcessNames       []string
	ProcessExecutables []string
	// ContentEvidence optionally narrows AI sessions to rows that carry a
	// parsed model preview or protocol payload. "substantive" excludes
	// provider WebSocket/TLS connections that were only observed at transport
	// level; an empty value retains all classified AI connections.
	ContentEvidence string
	Page            int
	PageSize        int
	Sort            string
	Order           string
	// Summary omits role-aware AI message structures and other detail-only
	// fields. Lists use this mode; opening one session requests the full row.
	Summary bool
}

type SessionPage struct {
	Items    []Session `json:"items"`
	Total    int       `json:"total"`
	Page     int       `json:"page"`
	PageSize int       `json:"page_size"`
	Pages    int       `json:"pages"`
}

// SessionByID resolves one session without loading the dashboard list. The
// persisted row is authoritative; the bounded memory cache is a fallback when
// the terminal is running without SQLite.
func (store *Store) SessionByID(id string) (Session, bool) {
	if store == nil || strings.TrimSpace(id) == "" {
		return Session{}, false
	}
	store.flushSessionPersistenceNow()
	store.mu.RLock()
	database := store.persistence
	store.mu.RUnlock()
	if database != nil {
		session, err := database.SessionByID(id)
		if err == nil {
			return *session, true
		}
		if !errors.Is(err, sql.ErrNoRows) {
			store.recordStorageError(err)
		}
	}
	store.mu.RLock()
	session, found := store.sessions[id]
	store.mu.RUnlock()
	if !found {
		return Session{}, false
	}
	copied := *session
	if session.AIContent != nil {
		copied.AIContent = cloneAIContent(session.AIContent)
		normalizeCurrentAIRegexContent(copied.AIContent)
	}
	return copied, true
}

func (store *Store) QuerySessions(query SessionQuery) SessionPage {
	store.flushSessionPersistenceNow()
	store.mu.RLock()
	database := store.persistence
	store.mu.RUnlock()
	if database != nil {
		if page, err := database.QuerySessions(query); err == nil {
			return page
		} else {
			store.recordStorageError(err)
		}
	}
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
	if class != "" && class != "ai" && class != "non_ai" {
		return SessionPage{Page: query.Page, PageSize: query.PageSize}
	}
	if contentEvidence != "" && contentEvidence != "all" && contentEvidence != "substantive" {
		return SessionPage{Page: query.Page, PageSize: query.PageSize}
	}

	store.mu.RLock()
	filtered := make([]Session, 0, len(store.sessions))
	for _, session := range store.sessions {
		if state != "" && strings.ToLower(session.State) != state {
			continue
		}
		if route != "" && strings.ToLower(session.Route) != route {
			continue
		}
		if class != "" && normalizeTrafficClass(session.TrafficClass) != class {
			continue
		}
		if contentEvidence == "substantive" && !sessionHasSubstantiveAIContent(session) {
			continue
		}
		if !sessionMatchesApplicationFilter(*session, query) {
			continue
		}
		if search != "" && !strings.Contains(strings.ToLower(sessionSearchText(session)), search) {
			continue
		}
		copied := *session
		if session.AIContent != nil {
			copied.AIContent = cloneAIContent(session.AIContent)
			normalizeCurrentAIRegexContent(copied.AIContent)
		}
		filtered = append(filtered, copied)
	}
	store.mu.RUnlock()

	sortKey := strings.ToLower(strings.TrimSpace(query.Sort))
	descending := sortKey == "" || strings.EqualFold(strings.TrimSpace(query.Order), "desc")
	sort.SliceStable(filtered, func(i, j int) bool {
		comparison := 0
		switch sortKey {
		case "process":
			comparison = strings.Compare(strings.ToLower(sessionProcessName(filtered[i])), strings.ToLower(sessionProcessName(filtered[j])))
		case "mode":
			comparison = strings.Compare(filtered[i].Mode, filtered[j].Mode)
		case "target":
			comparison = strings.Compare(strings.ToLower(sessionHost(filtered[i])), strings.ToLower(sessionHost(filtered[j])))
		case "request":
			comparison = strings.Compare(strings.ToLower(sessionRequestText(filtered[i])), strings.ToLower(sessionRequestText(filtered[j])))
		case "route":
			comparison = strings.Compare(filtered[i].Route, filtered[j].Route)
		case "state":
			comparison = strings.Compare(filtered[i].State, filtered[j].State)
		case "duration":
			comparison = compareInt64(filtered[i].DurationMS, filtered[j].DurationMS)
		case "bytes":
			comparison = compareInt64(filtered[i].RequestBytes+filtered[i].ResponseBytes, filtered[j].RequestBytes+filtered[j].ResponseBytes)
		case "started", "":
			comparison = filtered[i].StartedAt.Compare(filtered[j].StartedAt)
		}
		if comparison == 0 {
			comparison = strings.Compare(filtered[i].ID, filtered[j].ID)
		}
		if descending {
			return comparison > 0
		}
		return comparison < 0
	})
	total := len(filtered)
	pages := (total + query.PageSize - 1) / query.PageSize
	if pages > 0 && query.Page > pages {
		query.Page = pages
	}
	start := (query.Page - 1) * query.PageSize
	if start > total {
		start = total
	}
	end := start + query.PageSize
	if end > total {
		end = total
	}
	return SessionPage{
		Items:    filtered[start:end],
		Total:    total,
		Page:     query.Page,
		PageSize: query.PageSize,
		Pages:    pages,
	}
}

func normalizedApplicationValues(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.ToLower(strings.TrimSpace(value))
		if value == "" {
			continue
		}
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	return result
}

func sessionMatchesApplicationFilter(session Session, query SessionQuery) bool {
	appIDs := normalizedApplicationValues(query.AppIDs)
	families := normalizedApplicationValues(query.BrowserFamilies)
	processNames := normalizedApplicationValues(query.ProcessNames)
	processExecutables := normalizedApplicationValues(query.ProcessExecutables)
	if len(appIDs) == 0 && len(families) == 0 && len(processNames) == 0 &&
		len(processExecutables) == 0 {
		return true
	}
	appID := strings.ToLower(strings.TrimSpace(session.Process.AppID))
	for _, candidate := range appIDs {
		if appID == candidate {
			return true
		}
	}
	for _, family := range families {
		if appID == family || appID == family+"." ||
			strings.HasPrefix(appID, family+".") {
			return true
		}
	}
	name := strings.ToLower(strings.TrimSpace(session.Process.Name))
	for _, candidate := range processNames {
		if name == candidate {
			return true
		}
	}
	executable := strings.ToLower(strings.TrimSpace(session.Process.Executable))
	for _, candidate := range processExecutables {
		if executable == candidate {
			return true
		}
	}
	return false
}

func sessionHasSubstantiveAIContent(session *Session) bool {
	if session == nil || session.AIContent == nil {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(session.ClassificationReason), "JSON-RPC MCP method") {
		for _, evidence := range session.ClassificationEvidence {
			method, ok := strings.CutPrefix(strings.TrimSpace(evidence), "method=")
			if ok && isMCPDiscoveryMethod(method) {
				return false
			}
		}
	}
	content := session.AIContent
	if strings.TrimSpace(content.Model) != "" ||
		strings.TrimSpace(content.ResponsePreview) != "" {
		return true
	}
	for _, structure := range []*AIContentStructure{content.RequestStructure, content.ResponseStructure} {
		if structure != nil && (len(structure.Messages) > 0 || len(structure.Tools) > 0) {
			return true
		}
	}
	// Registered browser endpoints may contain opaque request envelopes. A
	// lone request preview (often just a message UUID) is not enough to claim
	// that a conversation has substantive captured content unless a model or
	// parsed response/message structure is also available.
	if strings.EqualFold(
		strings.TrimSpace(session.ClassificationReason),
		"registered AI provider browser conversation endpoint",
	) {
		return false
	}
	if strings.TrimSpace(content.RequestPreview) != "" {
		return true
	}
	return false
}

// SessionHasSubstantiveAIContent lets detail APIs apply the same
// "has a model, parsed messages, or protocol content" contract as the list
// filter. Transport-only WebSocket handshakes must not reappear as empty
// conversations merely because the user opened an agent that also has real
// captured turns.
func SessionHasSubstantiveAIContent(session *Session) bool {
	return sessionHasSubstantiveAIContent(session)
}

func isMCPDiscoveryMethod(method string) bool {
	switch strings.ToLower(strings.TrimSpace(method)) {
	case "initialize", "notifications/initialized", "tools/list", "resources/list",
		"resources/templates/list", "prompts/list", "ping", "logging/setlevel":
		return true
	default:
		return false
	}
}

func compareInt64(left, right int64) int {
	switch {
	case left < right:
		return -1
	case left > right:
		return 1
	default:
		return 0
	}
}

func sessionProcessName(session Session) string {
	if session.Process.Name != "" {
		return session.Process.Name
	}
	return session.Process.Executable
}

func sessionHost(session Session) string {
	if session.Host != "" {
		return session.Host
	}
	return session.Destination
}

func sessionRequestText(session Session) string {
	return strings.TrimSpace(session.Method + " " + session.Path)
}

func sessionSearchText(session *Session) string {
	process := session.Process
	return strings.Join([]string{
		session.ID,
		session.Mode,
		session.Route,
		session.Protocol,
		session.State,
		session.Source,
		session.Destination,
		session.GuardEndpoint,
		session.Method,
		session.Host,
		session.Path,
		session.TrafficClass,
		session.ClassificationConfidence,
		session.ClassificationReason,
		strings.Join(session.ClassificationEvidence, " "),
		session.LocalRoute,
		session.Error,
		process.Name,
		process.Executable,
		process.AppID,
		process.TeamID,
		strconv.Itoa(process.PID),
		strconv.Itoa(process.UID),
	}, " ")
}
