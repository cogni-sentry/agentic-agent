package proxypolicy

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"
)

const (
	AssetAuditRequired = "audit_required"
	AssetBypassAllowed = "bypass_allowed"
	AssetBlock         = "block"
	AssetUnknown       = "unknown"
)

// AssetRule is the terminal-side policy for one AI asset. Hosts and Networks
// are the asset's network endpoint mapping, not a separately managed proxy
// domain condition. Process criteria optionally bind the endpoint to an
// observed application.
type AssetRule struct {
	AssetID      string    `json:"asset_id"`
	AuditPolicy  string    `json:"audit_policy"`
	ProcessPaths []string  `json:"process_paths,omitempty"`
	ProcessNames []string  `json:"process_names,omitempty"`
	AppIDs       []string  `json:"app_ids,omitempty"`
	Hosts        []string  `json:"hosts,omitempty"`
	Networks     []string  `json:"networks,omitempty"`
	Ports        []int     `json:"ports,omitempty"`
	UpdatedAt    time.Time `json:"updated_at,omitempty"`
}

// AssetDecision is the terminal action selected for a destination.
type AssetDecision struct {
	Action  string
	AssetID string
	Source  string
	Matched bool
	Policy  string
}

func normalizeAssetPolicy(value string, allowEmpty bool) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" && allowEmpty {
		return "", nil
	}
	switch value {
	case AssetAuditRequired, AssetBypassAllowed, AssetBlock:
		return value, nil
	default:
		return "", fmt.Errorf("invalid asset audit policy %q", value)
	}
}

func NormalizeAssetAction(value string) (string, error) {
	return normalizeAssetPolicy(value, false)
}

func normalizeAssetRules(rules []AssetRule, now time.Time) ([]AssetRule, error) {
	if len(rules) > 2000 {
		return nil, errors.New("proxy policy exceeds the 2000-asset-rule limit")
	}
	seen := make(map[string]struct{}, len(rules))
	result := make([]AssetRule, 0, len(rules))
	for _, rule := range rules {
		rule.AssetID = strings.TrimSpace(rule.AssetID)
		if rule.AssetID == "" {
			return nil, errors.New("asset rule requires asset_id")
		}
		if len(rule.AssetID) > 256 {
			return nil, errors.New("asset rule asset_id exceeds 256 bytes")
		}
		if _, ok := seen[rule.AssetID]; ok {
			return nil, fmt.Errorf("duplicate asset rule %q", rule.AssetID)
		}
		seen[rule.AssetID] = struct{}{}
		policy, err := normalizeAssetPolicy(rule.AuditPolicy, false)
		if err != nil {
			return nil, fmt.Errorf("asset %q: %w", rule.AssetID, err)
		}
		rule.AuditPolicy = policy

		rule.ProcessPaths = normalizeAssetProcessPaths(rule.ProcessPaths)
		rule.ProcessNames = normalizeStringSet(rule.ProcessNames, false)
		rule.AppIDs = normalizeStringSet(rule.AppIDs, false)
		hosts := rule.Hosts
		rule.Hosts = make([]string, 0, len(hosts))
		hostSeen := make(map[string]struct{}, len(hosts))
		for _, host := range hosts {
			normalized, normalizeErr := normalizeDomain(host)
			if normalizeErr != nil {
				return nil, fmt.Errorf("asset %q host %q: %w", rule.AssetID, host, normalizeErr)
			}
			if _, ok := hostSeen[normalized]; ok {
				continue
			}
			hostSeen[normalized] = struct{}{}
			rule.Hosts = append(rule.Hosts, normalized)
		}
		sort.Strings(rule.Hosts)

		networks := rule.Networks
		rule.Networks = make([]string, 0, len(networks))
		networkSeen := make(map[string]struct{}, len(networks))
		for _, network := range networks {
			prefix, parseErr := netip.ParsePrefix(strings.TrimSpace(network))
			if parseErr != nil {
				return nil, fmt.Errorf("asset %q network %q: %w", rule.AssetID, network, parseErr)
			}
			normalized := prefix.Masked().String()
			if _, ok := networkSeen[normalized]; ok {
				continue
			}
			networkSeen[normalized] = struct{}{}
			rule.Networks = append(rule.Networks, normalized)
		}
		sort.Strings(rule.Networks)

		rule.Ports = normalizeAssetPorts(rule.Ports)
		if len(rule.ProcessPaths)+len(rule.ProcessNames)+len(rule.AppIDs)+
			len(rule.Hosts)+len(rule.Networks) == 0 {
			return nil, fmt.Errorf("asset %q requires a process or network mapping", rule.AssetID)
		}
		if rule.UpdatedAt.IsZero() {
			rule.UpdatedAt = now.UTC()
		} else {
			rule.UpdatedAt = rule.UpdatedAt.UTC()
		}
		result = append(result, rule)
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].AssetID < result[j].AssetID
	})
	return result, nil
}

func normalizeAssetProcessPaths(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		normalized := CanonicalProcessPath(value)
		if normalized == "" {
			continue
		}
		if _, ok := seen[normalized]; ok {
			continue
		}
		seen[normalized] = struct{}{}
		result = append(result, normalized)
	}
	sort.Strings(result)
	return result
}

func normalizeStringSet(values []string, lower bool) []string {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if lower {
			value = strings.ToLower(value)
		}
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func normalizeAssetPorts(values []int) []int {
	seen := make(map[int]struct{}, len(values))
	result := make([]int, 0, len(values))
	for _, port := range values {
		if port <= 0 || port > 65535 {
			continue
		}
		if _, ok := seen[port]; ok {
			continue
		}
		seen[port] = struct{}{}
		result = append(result, port)
	}
	sort.Ints(result)
	return result
}

// AssetDecisionForTarget evaluates asset rules before legacy process/domain
// rules. A matched BLOCK wins over AUDIT_REQUIRED, which wins over
// BYPASS_ALLOWED.
func AssetDecisionForTarget(
	policy *Policy,
	processPath, processName, appID, host, target string,
) AssetDecision {
	decision := AssetDecision{Action: AssetUnknown, Source: "unmatched"}
	if policy == nil || !policy.Configured {
		return decision
	}
	bestRank := 0
	bestSpecificity := -1
	var bestUpdated time.Time
	for _, rule := range policy.Assets {
		if !assetRuleMatches(rule, processPath, processName, appID, host, target) {
			continue
		}
		rank := assetPolicyRank(rule.AuditPolicy)
		specificity := assetRuleSpecificity(rule)
		better := decision.AssetID == ""
		if !better {
			switch {
			case rule.UpdatedAt.After(bestUpdated):
				// The most recent explicit asset management action wins. A
				// stale generic rule must not silently override a policy the
				// operator has just changed for the asset.
				better = true
			case rule.UpdatedAt.Equal(bestUpdated) && rank > bestRank:
				better = true
			case rule.UpdatedAt.Equal(bestUpdated) && rank == bestRank && specificity > bestSpecificity:
				better = true
			case rule.UpdatedAt.Equal(bestUpdated) && rank == bestRank && specificity == bestSpecificity && rule.AssetID < decision.AssetID:
				better = true
			}
		}
		if better {
			bestRank = rank
			bestSpecificity = specificity
			bestUpdated = rule.UpdatedAt
			decision = AssetDecision{
				Action:  rule.AuditPolicy,
				AssetID: rule.AssetID,
				Source:  "asset",
				Matched: true,
				Policy:  rule.AuditPolicy,
			}
		}
	}
	if decision.Matched {
		return decision
	}
	if action, err := normalizeAssetPolicy(policy.AssetDefaultAction, true); err == nil && action != "" {
		return AssetDecision{
			Action: action,
			Source: "asset-default",
			Policy: action,
		}
	}
	return decision
}

func assetRuleSpecificity(rule AssetRule) int {
	specificity := len(rule.ProcessPaths) + len(rule.ProcessNames) + len(rule.AppIDs) +
		len(rule.Hosts) + len(rule.Networks) + len(rule.Ports)
	if len(rule.Hosts) > 0 || len(rule.Networks) > 0 {
		specificity++
	}
	return specificity
}

func AssetRuleByID(policy *Policy, assetID string) (AssetRule, bool) {
	if policy == nil || !policy.Configured {
		return AssetRule{}, false
	}
	assetID = strings.TrimSpace(assetID)
	for _, rule := range policy.Assets {
		if rule.AssetID == assetID {
			return cloneAssetRule(rule), true
		}
	}
	return AssetRule{}, false
}

func cloneAssetRule(rule AssetRule) AssetRule {
	rule.ProcessPaths = append([]string(nil), rule.ProcessPaths...)
	rule.ProcessNames = append([]string(nil), rule.ProcessNames...)
	rule.AppIDs = append([]string(nil), rule.AppIDs...)
	rule.Hosts = append([]string(nil), rule.Hosts...)
	rule.Networks = append([]string(nil), rule.Networks...)
	rule.Ports = append([]int(nil), rule.Ports...)
	return rule
}

func assetPolicyRank(action string) int {
	switch action {
	case AssetBlock:
		return 3
	case AssetAuditRequired:
		return 2
	case AssetBypassAllowed:
		return 1
	default:
		return 0
	}
}

func assetRuleMatches(
	rule AssetRule,
	processPath, processName, appID, host, target string,
) bool {
	hasProcess := len(rule.ProcessPaths)+len(rule.ProcessNames)+len(rule.AppIDs) > 0
	hasDestination := len(rule.Hosts)+len(rule.Networks) > 0
	if !hasProcess && !hasDestination {
		return false
	}
	if hasProcess && !assetProcessMatches(rule, processPath, processName, appID) {
		return false
	}
	if !hasDestination {
		return true
	}
	destinationHost, destinationPort := destinationIdentity(host, target)
	if len(rule.Ports) > 0 && !assetPortMatches(rule.Ports, destinationPort) {
		return false
	}
	if assetHostMatches(rule.Hosts, destinationHost) {
		return true
	}
	return assetNetworkMatches(rule.Networks, destinationHost, target)
}

func assetProcessMatches(rule AssetRule, processPath, processName, appID string) bool {
	processPath = CanonicalProcessPath(processPath)
	for _, candidate := range rule.ProcessPaths {
		if processPath != "" && processPathMatch(processPath, candidate) {
			return true
		}
	}
	for _, candidate := range rule.ProcessNames {
		if processName != "" && strings.EqualFold(strings.TrimSpace(processName), candidate) {
			return true
		}
	}
	for _, candidate := range rule.AppIDs {
		if appID != "" && strings.EqualFold(strings.TrimSpace(appID), candidate) {
			return true
		}
	}
	return false
}

func assetHostMatches(patterns []string, host string) bool {
	host = normalizeAssetHost(host)
	for _, pattern := range patterns {
		if domainMatches(pattern, host) {
			return true
		}
	}
	return false
}

func assetNetworkMatches(prefixes []string, host, target string) bool {
	addresses := make([]netip.Addr, 0, 2)
	if addr, err := netip.ParseAddr(stripHostPort(host)); err == nil {
		addresses = append(addresses, addr.Unmap())
	}
	if addr, err := netip.ParseAddr(stripHostPort(target)); err == nil {
		addresses = append(addresses, addr.Unmap())
	}
	for _, value := range prefixes {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			continue
		}
		for _, address := range addresses {
			if prefix.Contains(address) {
				return true
			}
		}
	}
	return false
}

func assetPortMatches(ports []int, port int) bool {
	if port == 0 {
		return false
	}
	for _, candidate := range ports {
		if candidate == port {
			return true
		}
	}
	return false
}

func destinationIdentity(host, target string) (string, int) {
	destinationHost, destinationPort := parseDestinationIdentity(host)
	if destinationHost == "" {
		destinationHost, destinationPort = parseDestinationIdentity(target)
	} else if destinationPort == 0 {
		_, destinationPort = parseDestinationIdentity(target)
	}
	return destinationHost, destinationPort
}

func parseDestinationIdentity(value string) (string, int) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", 0
	}
	if strings.Contains(value, "://") {
		parsed, err := url.Parse(value)
		if err != nil {
			return "", 0
		}
		if port := parsed.Port(); port != "" {
			if number, parseErr := net.LookupPort("tcp", port); parseErr == nil {
				return normalizeAssetHost(parsed.Hostname()), number
			}
		}
		return normalizeAssetHost(parsed.Hostname()), 0
	}
	if parsedHost, parsedPort, err := net.SplitHostPort(value); err == nil {
		port := 0
		if number, parseErr := net.LookupPort("tcp", parsedPort); parseErr == nil {
			port = number
		}
		return normalizeAssetHost(parsedHost), port
	}
	return normalizeAssetHost(value), 0
}

func stripHostPort(value string) string {
	value = strings.TrimSpace(value)
	if host, _, err := net.SplitHostPort(value); err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(value, "[]")
}

func normalizeAssetHost(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if strings.Contains(value, "://") {
		if parsed, err := url.Parse(value); err == nil {
			value = parsed.Hostname()
		}
	}
	value = strings.TrimSpace(value)
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	value = strings.TrimPrefix(strings.TrimSuffix(value, "]"), "[")
	return strings.TrimSuffix(strings.TrimPrefix(value, "."), ".")
}
