package telemetry

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net"
	"net/url"
	"sort"
	"strings"
	"time"

	"agentic-agent/internal/proxypolicy"
)

type DomainSummary struct {
	Pattern       string    `json:"pattern"`
	PolicyID      string    `json:"policy_id"`
	MatchType     string    `json:"match_type"`
	ProxyEnabled  bool      `json:"proxy_enabled"`
	Status        string    `json:"status"`
	Observed      bool      `json:"observed"`
	ActiveFlows   int       `json:"active_flows"`
	TotalFlows    int       `json:"total_flows"`
	RequestBytes  int64     `json:"request_bytes"`
	ResponseBytes int64     `json:"response_bytes"`
	LastSeen      time.Time `json:"last_seen"`
}

type DomainPage struct {
	Items    []DomainSummary `json:"items"`
	Total    int             `json:"total"`
	Page     int             `json:"page"`
	PageSize int             `json:"page_size"`
	Pages    int             `json:"pages"`
}

func normalizeDomainPattern(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	value = strings.ReplaceAll(value, "%2a", "*")
	if value == "" {
		return "", errors.New("domain pattern is required")
	}
	if strings.Contains(value, "://") {
		parsed, err := url.Parse(value)
		if err != nil {
			return "", errors.New("invalid domain pattern")
		}
		value = parsed.Host
	}
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	value = strings.TrimSuffix(strings.TrimPrefix(value, "."), ".")
	if value == "" || strings.ContainsAny(value, "/\\ \t\r\n") || value == "*" {
		return "", errors.New("invalid domain pattern")
	}
	if strings.Contains(value, "*") && !strings.HasPrefix(value, "*.") {
		return "", errors.New("wildcard must use *.example.com")
	}
	if strings.HasPrefix(value, "*.") && len(value) <= 2 {
		return "", errors.New("invalid wildcard domain")
	}
	return value, nil
}

func normalizeHost(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	value = strings.TrimSuffix(strings.TrimPrefix(value, "["), "]")
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	return strings.TrimSuffix(strings.TrimPrefix(value, "."), ".")
}

func (store *Store) SetDomainProxy(pattern string, enabled bool) (DomainSummary, error) {
	normalized, err := normalizeDomainPattern(pattern)
	if err != nil {
		return DomainSummary{}, err
	}
	store.mu.RLock()
	database := store.persistence
	store.mu.RUnlock()
	if database != nil {
		if err := database.SaveDomainPolicy(normalized, enabled); err != nil {
			return DomainSummary{}, err
		}
	}
	store.mu.Lock()
	store.domainOverrides[normalized] = enabled
	store.mu.Unlock()
	for _, domain := range store.DomainSummaries("", 0, 0).Items {
		if domain.Pattern == normalized {
			return domain, nil
		}
	}
	// The domain may not have a session yet, so it is absent from the summaries.
	// The policy is stored, so report it directly instead of failing the toggle.
	return DomainSummary{
		Pattern:      normalized,
		PolicyID:     domainPolicyID(normalized),
		MatchType:    domainMatchType(normalized),
		ProxyEnabled: enabled,
		Status:       domainStatus(enabled),
	}, nil
}

func (store *Store) RemoveDomainPolicy(pattern string) error {
	normalized, err := normalizeDomainPattern(pattern)
	if err != nil {
		return err
	}
	store.mu.RLock()
	database := store.persistence
	store.mu.RUnlock()
	if database != nil {
		if err := database.DeleteDomainPolicy(normalized); err != nil {
			return err
		}
	}
	store.mu.Lock()
	delete(store.domainOverrides, normalized)
	store.mu.Unlock()
	return nil
}

func (store *Store) DomainDecision(host string) (bool, bool) {
	store.mu.RLock()
	defer store.mu.RUnlock()
	enabled, _, matched := store.domainDecisionLocked(host)
	return enabled, matched
}

// LocalDomainDecision reports a rule explicitly configured in the desktop
// application. Unlike DomainDecision it does not merge management-plane
// policy, so callers can let a manual terminal override outrank a learned
// non-AI direct route without overriding an explicit asset policy.
func (store *Store) LocalDomainDecision(host string) (bool, bool) {
	if store == nil {
		return false, false
	}
	store.mu.RLock()
	defer store.mu.RUnlock()
	enabled, _, matched := store.localDomainDecisionLocked(host)
	return enabled, matched
}

func (store *Store) domainDecisionLocked(host string) (bool, string, bool) {
	enabled, pattern, matched := store.localDomainDecisionLocked(host)
	if store.gatewayPolicy != nil && store.gatewayPolicy.Configured {
		gatewayEnabled, gatewayPattern, gatewayMatched := proxypolicy.DomainDecisionWithPattern(
			store.gatewayPolicy, normalizeHost(host))
		if gatewayMatched {
			// Operator-delivered policy is authoritative for this terminal.
			// Terminal-local rules are fallback policy only when the platform did
			// not match the destination at all.
			return gatewayEnabled, gatewayPattern, true
		}
	}
	return enabled, pattern, matched
}

// localDomainDecisionLocked matches only rules set through the guard UI, longest
// pattern first.
func (store *Store) localDomainDecisionLocked(host string) (bool, string, bool) {
	host = normalizeHost(host)
	if host == "" {
		return false, "", false
	}
	bestPattern := ""
	enabled := false
	for pattern, value := range store.domainOverrides {
		if !domainPatternMatches(pattern, host) {
			continue
		}
		if bestPattern == "" || domainPatternMoreSpecific(pattern, bestPattern) {
			bestPattern = pattern
			enabled = value
		}
	}
	return enabled, bestPattern, bestPattern != ""
}

func (store *Store) ProxyEnabledFor(process ProcessInfo, host string) (bool, string) {
	return store.ProxyEnabledForTarget(process, host, "")
}

// ProxyEnabledForTarget applies the connection route for a process. Agent
// selection is intentionally independent from the destination: once an AI
// agent is selected, all of its traffic is routed by that selection. The host
// and target arguments remain for asset audit rules whose only stable identity
// is a gateway-observed network service.
func (store *Store) ProxyEnabledForTarget(process ProcessInfo, host, target string) (bool, string) {
	store.mu.RLock()
	defer store.mu.RUnlock()
	if ProcessTreeContainsAgenticGuard(process) {
		return false, "app"
	}
	if decision, ok := store.assetDecisionForTargetLocked(process, host, target); ok {
		enabled := decision.Action == proxypolicy.AssetAuditRequired
		source := decision.Source
		if decision.AssetID != "" {
			source += ":" + decision.AssetID
		}
		return enabled, source
	}
	// Network proxy enablement and runtime capture share this agent-level
	// decision. Domain rules remain observable metadata for compatibility, but
	// they no longer form a second condition that can silently disable a selected
	// agent.
	enabled := store.processProxyEnabledLocked(process)
	if store.processBelongsToAIAgentAssetLocked(process) {
		return enabled, "agent"
	}
	return enabled, "app"
}

// AssetDecisionForTarget applies the platform-delivered asset policy before
// legacy App/domain rules. Stable host/network mappings can therefore route a
// destination even when socket-owner identity is unavailable.
func (store *Store) AssetDecisionForTarget(
	process ProcessInfo,
	host, target string,
) (proxypolicy.AssetDecision, bool) {
	store.mu.RLock()
	defer store.mu.RUnlock()
	return store.assetDecisionForTargetLocked(process, host, target)
}

func (store *Store) assetDecisionForTargetLocked(
	process ProcessInfo,
	host, target string,
) (proxypolicy.AssetDecision, bool) {
	if store.gatewayPolicy == nil || !store.gatewayPolicy.Configured {
		return proxypolicy.AssetDecision{Action: proxypolicy.AssetUnknown}, false
	}
	decision := proxypolicy.AssetDecisionForTarget(
		store.gatewayPolicy,
		process.Executable,
		process.Name,
		process.AppID,
		host,
		target,
	)
	if decision.Action == "" || decision.Action == proxypolicy.AssetUnknown {
		return decision, false
	}
	return decision, true
}

func (store *Store) DomainSummaries(search string, page, pageSize int) DomainPage {
	return store.DomainSummariesSorted(search, page, pageSize, "", "")
}

func (store *Store) DomainSummariesSorted(search string, page, pageSize int, sortKey, order string) DomainPage {
	store.mu.RLock()
	items := store.summarizeDomainsLocked()
	store.mu.RUnlock()
	search = strings.ToLower(strings.TrimSpace(search))
	filtered := items[:0]
	for _, item := range items {
		if search == "" || strings.Contains(strings.ToLower(item.Pattern+" "+item.Status), search) {
			filtered = append(filtered, item)
		}
	}
	sortKey = strings.ToLower(strings.TrimSpace(sortKey))
	descending := strings.EqualFold(strings.TrimSpace(order), "desc")
	sort.SliceStable(filtered, func(i, j int) bool {
		comparison := 0
		switch sortKey {
		case "status":
			comparison = compareInt(domainStatusRank(filtered[i].Status), domainStatusRank(filtered[j].Status))
		case "proxy":
			comparison = compareInt(booleanRank(filtered[i].ProxyEnabled), booleanRank(filtered[j].ProxyEnabled))
		case "flows":
			comparison = compareInt(filtered[i].TotalFlows, filtered[j].TotalFlows)
		case "bytes":
			comparison = compareInt64(filtered[i].RequestBytes+filtered[i].ResponseBytes, filtered[j].RequestBytes+filtered[j].ResponseBytes)
		case "last_seen":
			comparison = filtered[i].LastSeen.Compare(filtered[j].LastSeen)
		case "pattern", "":
			comparison = strings.Compare(strings.ToLower(filtered[i].Pattern), strings.ToLower(filtered[j].Pattern))
		}
		if comparison == 0 {
			comparison = strings.Compare(strings.ToLower(filtered[i].Pattern), strings.ToLower(filtered[j].Pattern))
		}
		if descending {
			return comparison > 0
		}
		return comparison < 0
	})
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 25
	}
	if pageSize > 100 {
		pageSize = 100
	}
	total := len(filtered)
	pages := (total + pageSize - 1) / pageSize
	if pages > 0 && page > pages {
		page = pages
	}
	start := (page - 1) * pageSize
	if start > total {
		start = total
	}
	end := start + pageSize
	if end > total {
		end = total
	}
	return DomainPage{
		Items:    filtered[start:end],
		Total:    total,
		Page:     page,
		PageSize: pageSize,
		Pages:    pages,
	}
}

func domainStatusRank(status string) int {
	switch strings.ToLower(status) {
	case "proxied":
		return 2
	case "unproxied":
		return 1
	case "unconfigured":
		return 0
	default:
		return -1
	}
}

func booleanRank(value bool) int {
	if value {
		return 1
	}
	return 0
}

func (store *Store) summarizeDomainsLocked() []DomainSummary {
	summaries := make(map[string]*DomainSummary)
	for pattern, enabled := range store.domainOverrides {
		summaries[pattern] = &DomainSummary{
			Pattern:      pattern,
			PolicyID:     domainPolicyID(pattern),
			MatchType:    domainMatchType(pattern),
			ProxyEnabled: enabled,
			Status:       domainStatus(enabled),
		}
	}
	if store.gatewayPolicy != nil && store.gatewayPolicy.Configured {
		for _, rule := range store.gatewayPolicy.Domains {
			summaries[rule.Pattern] = &DomainSummary{
				Pattern:      rule.Pattern,
				PolicyID:     domainPolicyID(rule.Pattern),
				MatchType:    domainMatchType(rule.Pattern),
				ProxyEnabled: rule.Enabled,
				Status:       domainStatus(rule.Enabled),
			}
		}
		// A terminal-local rule with the same literal pattern is ineffective
		// whenever operator-delivered policy matches it. Keep the rule visible,
		// but report the effective platform decision.
		for pattern, summary := range summaries {
			enabled, _, matched := store.domainDecisionLocked(pattern)
			if matched {
				summary.ProxyEnabled = enabled
				summary.Status = domainStatus(enabled)
			}
		}
	}
	for _, session := range store.sessions {
		host := normalizeHost(session.Host)
		if host == "" {
			continue
		}
		enabled, matchedPattern, matched := store.domainDecisionLocked(host)
		summary := summaries[host]
		if summary == nil && matchedPattern != "" {
			summary = summaries[matchedPattern]
		}
		if summary == nil {
			summary = &DomainSummary{
				Pattern:      host,
				PolicyID:     domainPolicyID(host),
				MatchType:    "observed",
				ProxyEnabled: enabled,
				Status:       "unconfigured",
			}
			if matched {
				summary.Status = domainStatus(enabled)
			}
			summaries[host] = summary
		}
		summary.Observed = true
		summary.TotalFlows++
		summary.RequestBytes += session.RequestBytes
		summary.ResponseBytes += session.ResponseBytes
		if session.State == "active" {
			summary.ActiveFlows++
		}
		if session.UpdatedAt.After(summary.LastSeen) {
			summary.LastSeen = session.UpdatedAt
		}
	}
	result := make([]DomainSummary, 0, len(summaries))
	for _, summary := range summaries {
		result = append(result, *summary)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].ActiveFlows != result[j].ActiveFlows {
			return result[i].ActiveFlows > result[j].ActiveFlows
		}
		return result[i].Pattern < result[j].Pattern
	})
	return result
}

func domainPatternMatches(pattern, host string) bool {
	if strings.HasPrefix(pattern, "*.") {
		base := strings.TrimPrefix(pattern, "*.")
		return host == base || strings.HasSuffix(host, "."+base)
	}
	return host == pattern
}

func domainPatternMoreSpecific(candidate, current string) bool {
	candidateExact := !strings.HasPrefix(candidate, "*.")
	currentExact := current != "" && !strings.HasPrefix(current, "*.")
	if candidateExact != currentExact {
		return candidateExact
	}
	return len(candidate) > len(current)
}

func domainPolicyID(pattern string) string {
	sum := sha256.Sum256([]byte("domain:" + pattern))
	return base64.RawURLEncoding.EncodeToString(sum[:12])
}

func domainMatchType(pattern string) string {
	if strings.HasPrefix(pattern, "*.") {
		return "wildcard"
	}
	return "exact"
}

func domainStatus(enabled bool) string {
	if enabled {
		return "proxied"
	}
	return "unproxied"
}
