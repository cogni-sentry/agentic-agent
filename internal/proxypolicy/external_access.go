package proxypolicy

import (
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"
)

const (
	ExternalAccessAllow   = "allow"
	ExternalAccessBlock   = "block"
	ExternalAccessObserve = "observe"
)

// ExternalAccessPolicy controls destinations reachable by protected AI
// agents. Requests without an explicit block remain allowed and observable;
// there is no global default-deny mode. An empty APIPath is a domain-wide
// rule, host "*" is an agent-wide rule, and Method plus APIPath form an exact
// endpoint rule after path canonicalization.
type ExternalAccessPolicy struct {
	Enabled       bool                 `json:"enabled"`
	DefaultAction string               `json:"default_action"`
	ForceOverride bool                 `json:"force_override,omitempty"`
	Rules         []ExternalAccessRule `json:"rules,omitempty"`
	UpdatedAt     time.Time            `json:"updated_at,omitempty"`
}

type ExternalAccessRule struct {
	ID        string    `json:"id"`
	AgentID   string    `json:"agent_id"`
	Host      string    `json:"host"`
	Method    string    `json:"method,omitempty"`
	APIPath   string    `json:"api_path,omitempty"`
	Action    string    `json:"action"`
	Enabled   bool      `json:"enabled"`
	UpdatedAt time.Time `json:"updated_at,omitempty"`
}

func NormalizeExternalAccess(policy ExternalAccessPolicy, now time.Time) (ExternalAccessPolicy, error) {
	policy.DefaultAction = strings.ToLower(strings.TrimSpace(policy.DefaultAction))
	if policy.DefaultAction != "" &&
		policy.DefaultAction != ExternalAccessAllow &&
		policy.DefaultAction != ExternalAccessBlock {
		return ExternalAccessPolicy{}, fmt.Errorf("external access default action %q is invalid", policy.DefaultAction)
	}
	// Older policies may contain default_action=block. Keep the field for wire
	// compatibility, but it is never allowed to become a global deny policy.
	policy.DefaultAction = ExternalAccessAllow
	if len(policy.Rules) > 10000 {
		return ExternalAccessPolicy{}, errors.New("external access policy exceeds the 10000-rule limit")
	}
	now = now.UTC()
	if policy.UpdatedAt.IsZero() && (policy.Enabled || len(policy.Rules) > 0) {
		policy.UpdatedAt = now
	} else if !policy.UpdatedAt.IsZero() {
		policy.UpdatedAt = policy.UpdatedAt.UTC()
	}
	seen := make(map[string]struct{}, len(policy.Rules))
	seenKeys := make(map[string]int, len(policy.Rules))
	result := make([]ExternalAccessRule, 0, len(policy.Rules))
	for index, rule := range policy.Rules {
		rule.AgentID = strings.TrimSpace(rule.AgentID)
		rule.Host = canonicalExternalHost(rule.Host)
		rule.Method = strings.ToUpper(strings.TrimSpace(rule.Method))
		rule.APIPath = CanonicalAPIPath(rule.APIPath)
		rule.Action = strings.ToLower(strings.TrimSpace(rule.Action))
		rule.ID = strings.TrimSpace(rule.ID)
		if rule.ID == "" {
			rule.ID = fmt.Sprintf("external-rule-%d", index+1)
		}
		if rule.AgentID == "" || rule.Host == "" {
			return ExternalAccessPolicy{}, errors.New("external access rule requires agent_id and host")
		}
		if len(rule.AgentID) > 512 || len(rule.Host) > 253 || len(rule.APIPath) > 1024 {
			return ExternalAccessPolicy{}, errors.New("external access rule field is too long")
		}
		if rule.Method != "" && !isHTTPMethod(rule.Method) {
			return ExternalAccessPolicy{}, fmt.Errorf("external access rule %q has invalid method %q", rule.ID, rule.Method)
		}
		if rule.APIPath != "" && rule.Method == "" {
			return ExternalAccessPolicy{}, fmt.Errorf("external access rule %q requires a method for an API rule", rule.ID)
		}
		if rule.Action != ExternalAccessAllow && rule.Action != ExternalAccessBlock {
			return ExternalAccessPolicy{}, fmt.Errorf("external access rule %q has invalid action %q", rule.ID, rule.Action)
		}
		if rule.UpdatedAt.IsZero() {
			rule.UpdatedAt = policy.UpdatedAt
		} else {
			rule.UpdatedAt = rule.UpdatedAt.UTC()
		}
		key := externalRuleKey(rule.AgentID, rule.Host, rule.Method, rule.APIPath)
		if index, exists := seenKeys[key]; exists {
			// A later allow rule can never turn an equivalent block into an
			// allow. If the first duplicate was an allow, replace it with the
			// block while retaining one canonical rule for this target.
			if result[index].Action == ExternalAccessAllow && rule.Action == ExternalAccessBlock {
				if rule.ID != result[index].ID {
					if _, idUsed := seen[rule.ID]; idUsed {
						return ExternalAccessPolicy{}, fmt.Errorf("duplicate external access rule id %q", rule.ID)
					}
					delete(seen, result[index].ID)
					seen[rule.ID] = struct{}{}
				}
				result[index] = rule
			}
			continue
		}
		if _, exists := seen[rule.ID]; exists {
			return ExternalAccessPolicy{}, fmt.Errorf("duplicate external access rule id %q", rule.ID)
		}
		seenKeys[key] = len(result)
		seen[rule.ID] = struct{}{}
		result = append(result, rule)
	}
	result = pruneDescendantExternalAccessRules(result)
	sort.Slice(result, func(i, j int) bool {
		left := externalRuleKey(result[i].AgentID, result[i].Host, result[i].Method, result[i].APIPath)
		right := externalRuleKey(result[j].AgentID, result[j].Host, result[j].Method, result[j].APIPath)
		return left < right
	})
	policy.Rules = result
	return policy, nil
}

// A concrete domain rule owns the whole domain subtree. URL rules remain
// independent only when no domain rule exists for that agent and exact host.
// This makes "allow/block domain" cover every URL without stale child blocks.
func pruneDescendantExternalAccessRules(rules []ExternalAccessRule) []ExternalAccessRule {
	domainRules := make(map[string]struct{}, len(rules))
	for _, rule := range rules {
		if rule.Host != "*" && rule.APIPath == "" && rule.Method == "" {
			domainRules[strings.ToLower(rule.AgentID)+"\x00"+rule.Host] = struct{}{}
		}
	}
	result := make([]ExternalAccessRule, 0, len(rules))
	for _, rule := range rules {
		if rule.Host != "*" && rule.APIPath != "" {
			if _, shadowed := domainRules[strings.ToLower(rule.AgentID)+"\x00"+rule.Host]; shadowed {
				continue
			}
		}
		result = append(result, rule)
	}
	return result
}

// ExternalAccessDecision applies deny precedence. Any enabled matching block,
// including an agent-wide block, wins over every allow rule. Without a block,
// the most specific matching allow rule applies; otherwise the request stays
// allowed and observable.
func ExternalAccessDecision(
	policy ExternalAccessPolicy,
	agentID, host, method, apiPath string,
) (action, ruleID, source string) {
	agentID = strings.TrimSpace(agentID)
	host = canonicalExternalHost(host)
	method = strings.ToUpper(strings.TrimSpace(method))
	apiPath = CanonicalAPIPath(apiPath)
	var blockRule, allowDomainRule, allowAPIRule ExternalAccessRule
	blockFound, allowDomainFound, allowAPIFound := false, false, false
	for _, rule := range policy.Rules {
		if !rule.Enabled || !strings.EqualFold(rule.AgentID, agentID) ||
			!domainMatches(rule.Host, host) {
			continue
		}
		if rule.APIPath != "" && (rule.Method != method || rule.APIPath != apiPath) {
			continue
		}
		switch rule.Action {
		case ExternalAccessBlock:
			if !blockFound || externalRuleMoreSpecific(rule, blockRule) {
				blockRule, blockFound = rule, true
			}
		case ExternalAccessAllow:
			if rule.APIPath == "" {
				if !allowDomainFound || externalRuleMoreSpecific(rule, allowDomainRule) {
					allowDomainRule, allowDomainFound = rule, true
				}
			} else if !allowAPIFound || externalRuleMoreSpecific(rule, allowAPIRule) {
				allowAPIRule, allowAPIFound = rule, true
			}
		}
	}
	if blockFound {
		switch {
		case blockRule.Host == "*" && blockRule.APIPath == "":
			return ExternalAccessBlock, blockRule.ID, "external-access-agent"
		case blockRule.APIPath == "":
			return ExternalAccessBlock, blockRule.ID, "external-access-domain"
		default:
			return ExternalAccessBlock, blockRule.ID, "external-access-api"
		}
	}
	if allowAPIFound {
		return ExternalAccessAllow, allowAPIRule.ID, "external-access-api"
	}
	if allowDomainFound {
		return ExternalAccessAllow, allowDomainRule.ID, "external-access-domain"
	}
	return ExternalAccessAllow, "", "external-access-default"
}

// ExternalAccessDomainDecision selects only an explicit domain rule. It is
// used for connections whose application bytes cannot be inspected, so the
// configured default and exact API rules must not be guessed from CONNECT.
func ExternalAccessDomainDecision(
	policy ExternalAccessPolicy,
	agentID, host string,
) (action, ruleID string, matched bool) {
	if !policy.Enabled {
		return "", "", false
	}
	agentID = strings.TrimSpace(agentID)
	host = canonicalExternalHost(host)
	var bestBlock, bestAllow ExternalAccessRule
	blockMatched, allowMatched := false, false
	for _, rule := range policy.Rules {
		if !rule.Enabled || !strings.EqualFold(rule.AgentID, agentID) ||
			rule.APIPath != "" || !domainMatches(rule.Host, host) {
			continue
		}
		switch rule.Action {
		case ExternalAccessBlock:
			if !blockMatched || externalRuleMoreSpecific(rule, bestBlock) {
				bestBlock, blockMatched = rule, true
			}
		case ExternalAccessAllow:
			if !allowMatched || externalRuleMoreSpecific(rule, bestAllow) {
				bestAllow, allowMatched = rule, true
			}
		}
	}
	// Opaque connections cannot reveal a method or path, so an explicit block
	// must win regardless of whether an allow rule is more host-specific.
	// This is the same precedence used once the complete request is visible.
	if blockMatched {
		return bestBlock.Action, bestBlock.ID, true
	}
	if allowMatched {
		return bestAllow.Action, bestAllow.ID, true
	}
	return "", "", false
}

// ExternalAccessDomainBlocked allows the CONNECT path to enforce an explicit
// agent-wide or domain block even when a connection later proves impossible
// to inspect. Allow rules never override that block.
func ExternalAccessDomainBlocked(policy ExternalAccessPolicy, agentID, host string) bool {
	if !policy.Enabled {
		return false
	}
	agentID = strings.TrimSpace(agentID)
	host = canonicalExternalHost(host)
	action, _, found := ExternalAccessDomainDecision(policy, agentID, host)
	if !found || action != ExternalAccessBlock {
		return false
	}
	return true
}

func externalRuleMoreSpecific(candidate, current ExternalAccessRule) bool {
	candidateSpecificity := externalHostSpecificity(candidate.Host)
	currentSpecificity := externalHostSpecificity(current.Host)
	if candidateSpecificity != currentSpecificity {
		return candidateSpecificity > currentSpecificity
	}
	candidateHasMethod := candidate.Method != "" || candidate.APIPath != ""
	currentHasMethod := current.Method != "" || current.APIPath != ""
	if candidateHasMethod != currentHasMethod {
		return candidateHasMethod
	}
	if candidate.UpdatedAt.Equal(current.UpdatedAt) {
		return false
	}
	return candidate.UpdatedAt.After(current.UpdatedAt)
}

func ExternalRuleKey(agentID, host, method, apiPath string) string {
	return externalRuleKey(agentID, host, method, apiPath)
}

func externalRuleKey(agentID, host, method, apiPath string) string {
	return strings.ToLower(strings.TrimSpace(agentID)) + "\x00" +
		canonicalExternalHost(host) + "\x00" +
		strings.ToUpper(strings.TrimSpace(method)) + "\x00" + CanonicalAPIPath(apiPath)
}

func canonicalExternalHost(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if strings.Contains(value, "://") {
		value = strings.TrimPrefix(strings.SplitN(value, "://", 2)[1], "//")
		if slash := strings.IndexAny(value, "/?#"); slash >= 0 {
			value = value[:slash]
		}
	}
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	value = strings.TrimSuffix(strings.TrimPrefix(value, "["), "]")
	// Trailing dots are DNS root labels and are preserved by TLS SNI. Strip
	// them so policy matching is idempotent before deciding whether a
	// connection may leave the terminal. Multiple dots are malformed, but
	// normalizing them to the same deny domain keeps failure handling
	// conservative instead of opening a bypass.
	return strings.TrimRight(value, ".")
}

// CanonicalAPIPath removes query strings and credentials, replaces volatile
// path parameters, and bounds cardinality without retaining request content.
func CanonicalAPIPath(value string) string {
	value = strings.TrimSpace(value)
	if index := strings.IndexAny(value, "?#"); index >= 0 {
		value = value[:index]
	}
	if value == "" {
		return ""
	}
	segments := strings.Split(value, "/")
	for index := range segments {
		segment := segments[index]
		if segment == "" || isVolatilePathSegment(segment) {
			if segment != "" {
				segments[index] = ":id"
			}
		}
	}
	result := strings.Join(segments, "/")
	if !strings.HasPrefix(result, "/") {
		result = "/" + result
	}
	if len(result) > 1024 {
		result = strings.ToValidUTF8(result[:1024], "")
	}
	return result
}

func isVolatilePathSegment(value string) bool {
	if len(value) >= 2 && value[0] == '{' && value[len(value)-1] == '}' {
		return true
	}
	allDigits := true
	for _, char := range value {
		if char < '0' || char > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return true
	}
	token := value
	if padding := len(value) - len(strings.TrimRight(value, "=")); padding > 0 {
		if padding > 2 {
			return false
		}
		token = strings.TrimRight(value, "=")
	}
	if len(token) >= 32 {
		for _, char := range token {
			if !((char >= '0' && char <= '9') || (char >= 'a' && char <= 'z') ||
				(char >= 'A' && char <= 'Z') || char == '-' || char == '_' || char == '.') {
				return false
			}
		}
		return true
	}
	return false
}

func externalHostSpecificity(pattern string) int {
	if pattern == "*" {
		return 0
	}
	if strings.HasPrefix(pattern, "*.") {
		return 1
	}
	return 2
}

func isHTTPMethod(method string) bool {
	switch method {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
		return true
	default:
		return false
	}
}
