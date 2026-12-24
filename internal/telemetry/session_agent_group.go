package telemetry

import "strings"

var browserApplicationFamilies = []string{
	"com.google.chrome",
	"com.apple.safari",
	"com.microsoft.edgemac",
	"org.mozilla.firefox",
	"com.brave.browser",
	"company.thebrowser.browser",
	"com.vivaldi.vivaldi",
}

// aiAgentGroupIdentity collapses transports and chat sessions into the
// installed agent or web provider that owns them. ChatSessionID remains the
// second-level key used inside a detail view.
func aiAgentGroupIdentity(
	process ProcessInfo,
	host, destination, sessionID string,
) string {
	if value := strings.ToLower(strings.TrimSpace(process.AppID)); value != "" {
		return "app:" + canonicalBrowserApplicationID(value)
	}
	// Browser executables are shared by unrelated web AI providers. For a
	// browser session, the verified provider host is the agent identity.
	if browserAgentProcessName(process.Name) {
		if value := strings.ToLower(strings.TrimSpace(firstNonEmptyString(host, destination))); value != "" {
			return "provider:" + value
		}
	}
	if value := strings.ToLower(strings.TrimSpace(process.Executable)); value != "" {
		return "exe:" + value
	}
	if value := strings.ToLower(strings.TrimSpace(firstNonEmptyString(host, destination))); value != "" {
		return "provider:" + value
	}
	if value := strings.ToLower(strings.TrimSpace(process.Name)); value != "" {
		return "name:" + value
	}
	return "session:" + strings.ToLower(strings.TrimSpace(sessionID))
}

func browserAgentProcessName(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "safari", "google chrome", "chrome", "chromium", "microsoft edge", "edge",
		"firefox", "mozilla firefox", "arc", "brave", "brave browser":
		return true
	default:
		return false
	}
}

func sessionAgentGroupKey(session *Session) string {
	if session == nil {
		return ""
	}
	return aiAgentGroupIdentity(
		session.Process, session.Host, session.Destination, session.ID,
	)
}

// aiAgentKeySQL must remain semantically identical to
// aiAgentGroupIdentity. It is shared by paginated list grouping and detail
// retrieval so the row and its details can never disagree.
func aiAgentKeySQL(prefix string) string {
	process := prefix + "process_json"
	validProcess := "CASE WHEN json_valid(" + process + ") THEN " + process + " END"
	appID := "json_extract(" + validProcess + ", '$.app_id')"
	executable := "json_extract(" + validProcess + ", '$.executable')"
	name := "json_extract(" + validProcess + ", '$.name')"
	host := "COALESCE(NULLIF(TRIM(" + prefix + "host), ''), NULLIF(TRIM(" + prefix + "destination), ''))"
	canonicalAppID := canonicalBrowserApplicationIDSQL(appID)
	return `CASE
		WHEN TRIM(COALESCE(` + appID + `, ''))<>'' THEN 'app:' || ` + canonicalAppID + `
		WHEN LOWER(TRIM(COALESCE(` + name + `, ''))) IN (
			'safari','google chrome','chrome','chromium','microsoft edge','edge',
			'firefox','mozilla firefox','arc','brave','brave browser'
		) AND TRIM(COALESCE(` + host + `, ''))<>'' THEN 'provider:' || LOWER(TRIM(` + host + `))
		WHEN TRIM(COALESCE(` + executable + `, ''))<>'' THEN 'exe:' || LOWER(TRIM(` + executable + `))
		WHEN TRIM(COALESCE(` + host + `, ''))<>'' THEN 'provider:' || LOWER(TRIM(` + host + `))
		WHEN TRIM(COALESCE(` + name + `, ''))<>'' THEN 'name:' || LOWER(TRIM(` + name + `))
		ELSE 'session:' || LOWER(TRIM(` + prefix + `id))
	END`
}

func canonicalBrowserApplicationID(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	for _, family := range browserApplicationFamilies {
		if value == family || strings.HasPrefix(value, family+".") {
			return family
		}
	}
	return value
}

func canonicalBrowserApplicationIDSQL(appIDExpression string) string {
	lower := "LOWER(TRIM(COALESCE(" + appIDExpression + ", '')))"
	clauses := make([]string, 0, len(browserApplicationFamilies))
	for _, family := range browserApplicationFamilies {
		clauses = append(
			clauses,
			"WHEN "+lower+"='"+family+"' OR "+lower+" LIKE '"+family+".%' THEN '"+family+"'",
		)
	}
	return "CASE " + strings.Join(clauses, " ") + " ELSE " + lower + " END"
}
