package proxypolicy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

const HeaderRevision = "X-AgenticGuard-Policy-Revision"

type DomainRule struct {
	Pattern string `json:"pattern"`
	Enabled bool   `json:"enabled"`
}

type ProcessRule struct {
	PolicyID string `json:"policy_id,omitempty"`
	AgentID  string `json:"agent_id,omitempty"`
	Path     string `json:"path,omitempty"`
	Name     string `json:"name,omitempty"`
	AppID    string `json:"app_id,omitempty"`
	Enabled  bool   `json:"enabled"`
}

// ProcessProofRule limits signed process assertions to explicitly managed AI
// principals. A rule must match every populated criterion, so an App ID rule
// cannot accidentally sign unrelated processes that only share a path.
type ProcessProofRule struct {
	AID            string `json:"aid"`
	AppID          string `json:"app_id,omitempty"`
	TeamID         string `json:"team_id,omitempty"`
	ProcessPath    string `json:"process_path,omitempty"`
	ExecutableHash string `json:"executable_sha256,omitempty"`
	Enabled        bool   `json:"enabled"`
}

// LearnedTrafficTarget is terminal-scoped state produced by bounded Gateway
// inspection. It is deliberately separate from administrator-managed asset
// rules so learning can expire without changing the configured policy.
type LearnedTrafficTarget struct {
	AppID       string    `json:"app_id,omitempty"`
	ProcessPath string    `json:"process_path,omitempty"`
	Host        string    `json:"host"`
	TargetIP    string    `json:"target_ip,omitempty"`
	Port        int       `json:"port"`
	Decision    string    `json:"decision"`
	Confidence  string    `json:"confidence"`
	Reason      string    `json:"reason,omitempty"`
	ExpiresAt   time.Time `json:"expires_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// NonAIBypassRule is an explicit operator allowlist for a dedicated, non-AI
// destination. It is intentionally scoped to an application identity and an
// exact host:port; provider domains are never inferred or bypassed globally.
type NonAIBypassRule struct {
	AppID       string `json:"app_id,omitempty"`
	ProcessPath string `json:"process_path,omitempty"`
	Host        string `json:"host"`
	Port        int    `json:"port,omitempty"`
	Enabled     bool   `json:"enabled"`
}

type Policy struct {
	Configured            bool                   `json:"configured"`
	TrafficEnabled        bool                   `json:"traffic_enabled"`
	RuntimeCaptureEnabled bool                   `json:"runtime_capture_enabled"`
	DowngradeQUIC         *bool                  `json:"quic_downgrade_enabled,omitempty"`
	SyncIntervalSeconds   int                    `json:"sync_interval_seconds"`
	Domains               []DomainRule           `json:"domains"`
	Processes             []ProcessRule          `json:"processes"`
	PrivateNetworks       []string               `json:"private_networks,omitempty"`
	Assets                []AssetRule            `json:"assets,omitempty"`
	AssetDefaultAction    string                 `json:"asset_default_action,omitempty"`
	NonAIBypassRules      []NonAIBypassRule      `json:"non_ai_bypass_rules,omitempty"`
	ProcessProofRules     []ProcessProofRule     `json:"process_proof_rules,omitempty"`
	LearnedTrafficTargets []LearnedTrafficTarget `json:"learned_traffic_targets,omitempty"`
	ExternalAccess        ExternalAccessPolicy   `json:"external_access"`
	Revision              string                 `json:"revision,omitempty"`
	UpdatedAt             time.Time              `json:"updated_at,omitempty"`
}

// QUICDowngradeEnabled keeps missing legacy policy fields compatible with the
// availability-first default. TCP interception may still probe applications,
// but it must not globally disable HTTP/3 for clients outside the selected
// protection policy.
func (policy Policy) QUICDowngradeEnabled() bool {
	return policy.DowngradeQUIC != nil && *policy.DowngradeQUIC
}

func Normalize(policy Policy, now time.Time) (Policy, error) {
	if !policy.Configured {
		rules, err := normalizeProcessProofRules(policy.ProcessProofRules)
		if err != nil {
			return Policy{}, err
		}
		learned, err := normalizeLearnedTrafficTargets(policy.LearnedTrafficTargets, now)
		if err != nil {
			return Policy{}, err
		}
		if len(rules) == 0 && len(learned) == 0 {
			return Policy{Configured: false}, nil
		}
		policy = Policy{
			Configured: false, TrafficEnabled: false,
			SyncIntervalSeconds: policy.SyncIntervalSeconds,
			ProcessProofRules:   rules, LearnedTrafficTargets: learned,
			UpdatedAt: policy.UpdatedAt,
		}
		return finalizePolicy(policy, now)
	}
	if len(policy.Domains) > 1000 || len(policy.Processes) > 1000 {
		return Policy{}, errors.New("proxy policy exceeds the 1000-rule limit")
	}
	if policy.DowngradeQUIC == nil {
		enabled := false
		policy.DowngradeQUIC = &enabled
	}
	domains := make(map[string]DomainRule, len(policy.Domains))
	for _, rule := range policy.Domains {
		pattern, err := normalizeDomain(rule.Pattern)
		if err != nil {
			return Policy{}, err
		}
		domains[pattern] = DomainRule{Pattern: pattern, Enabled: rule.Enabled}
	}
	processes := make(map[string]ProcessRule, len(policy.Processes))
	for _, rule := range policy.Processes {
		rule.Path = strings.TrimSpace(rule.Path)
		rule.Name = strings.TrimSpace(rule.Name)
		rule.AppID = strings.TrimSpace(rule.AppID)
		rule.PolicyID = strings.TrimSpace(rule.PolicyID)
		rule.AgentID = strings.TrimSpace(rule.AgentID)
		if rule.Path == "" && rule.Name == "" && rule.AppID == "" {
			return Policy{}, errors.New("proxy process rule requires path, name or app_id")
		}
		key := CanonicalProcessPath(rule.Path)
		if key == "" {
			key = strings.ToLower(rule.Name + "\x00" + rule.AppID)
		}
		processes[key] = rule
	}
	policy.Domains = make([]DomainRule, 0, len(domains))
	for _, rule := range domains {
		policy.Domains = append(policy.Domains, rule)
	}
	sort.Slice(policy.Domains, func(i, j int) bool {
		return policy.Domains[i].Pattern < policy.Domains[j].Pattern
	})
	policy.Processes = make([]ProcessRule, 0, len(processes))
	for _, rule := range processes {
		policy.Processes = append(policy.Processes, rule)
	}
	sort.Slice(policy.Processes, func(i, j int) bool {
		return processRuleKey(policy.Processes[i]) < processRuleKey(policy.Processes[j])
	})
	privateNetworks, err := NormalizePrivateNetworks(policy.PrivateNetworks)
	if err != nil {
		return Policy{}, err
	}
	policy.PrivateNetworks = privateNetworks
	assetDefaultAction, err := normalizeAssetPolicy(policy.AssetDefaultAction, true)
	if err != nil {
		return Policy{}, err
	}
	policy.AssetDefaultAction = assetDefaultAction
	assets, err := normalizeAssetRules(policy.Assets, now)
	if err != nil {
		return Policy{}, err
	}
	policy.Assets = assets
	nonAIBypassRules, err := NormalizeNonAIBypassRules(policy.NonAIBypassRules)
	if err != nil {
		return Policy{}, err
	}
	policy.NonAIBypassRules = nonAIBypassRules
	rules, err := normalizeProcessProofRules(policy.ProcessProofRules)
	if err != nil {
		return Policy{}, err
	}
	policy.ProcessProofRules = rules
	learned, err := normalizeLearnedTrafficTargets(policy.LearnedTrafficTargets, now)
	if err != nil {
		return Policy{}, err
	}
	policy.LearnedTrafficTargets = learned
	externalAccess, err := NormalizeExternalAccess(policy.ExternalAccess, now)
	if err != nil {
		return Policy{}, err
	}
	policy.ExternalAccess = externalAccess
	return finalizePolicy(policy, now)
}

func NormalizeNonAIBypassRules(rules []NonAIBypassRule) ([]NonAIBypassRule, error) {
	if len(rules) > 500 {
		return nil, errors.New("non-AI bypass whitelist exceeds the 500-rule limit")
	}
	result := make([]NonAIBypassRule, 0, len(rules))
	seen := make(map[string]struct{}, len(rules))
	for _, rule := range rules {
		rule.AppID = strings.TrimSpace(rule.AppID)
		rule.ProcessPath = CanonicalProcessPath(rule.ProcessPath)
		rule.Host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rule.Host), "."))
		if rule.AppID == "" && rule.ProcessPath == "" {
			return nil, errors.New("non-AI bypass rule requires app_id or process_path")
		}
		if rule.Host == "" || strings.ContainsAny(rule.Host, "*:/[]") {
			return nil, fmt.Errorf("non-AI bypass rule requires an exact host, got %q", rule.Host)
		}
		if rule.Port == 0 {
			rule.Port = 443
		}
		if rule.Port < 1 || rule.Port > 65535 {
			return nil, fmt.Errorf("non-AI bypass rule port %d is invalid", rule.Port)
		}
		key := strings.ToLower(rule.AppID) + "\x00" + rule.ProcessPath + "\x00" +
			rule.Host + "\x00" + strconv.Itoa(rule.Port)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		result = append(result, rule)
	}
	sort.Slice(result, func(i, j int) bool {
		return strings.ToLower(result[i].AppID)+"\x00"+result[i].ProcessPath+
			"\x00"+result[i].Host+"\x00"+strconv.Itoa(result[i].Port) <
			strings.ToLower(result[j].AppID)+"\x00"+result[j].ProcessPath+
				"\x00"+result[j].Host+"\x00"+strconv.Itoa(result[j].Port)
	})
	return result, nil
}

// NonAIBypassDecision matches exact operator allowlist entries. Matching a
// process path covers a signed application bundle's helper processes only when
// the operator explicitly supplied that bundle path.
func NonAIBypassDecision(
	rules []NonAIBypassRule,
	appID string,
	processPath string,
	host string,
	port int,
) bool {
	appID = strings.ToLower(strings.TrimSpace(appID))
	processPath = CanonicalProcessPath(processPath)
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	for _, rule := range rules {
		if !rule.Enabled || rule.Host != host ||
			(rule.Port != 0 && rule.Port != port) {
			continue
		}
		appMatched := rule.AppID == "" || strings.EqualFold(rule.AppID, appID)
		pathMatched := rule.ProcessPath == "" ||
			(processPath != "" &&
				(processPath == rule.ProcessPath ||
					strings.HasPrefix(processPath, rule.ProcessPath+"/")))
		if appMatched && pathMatched {
			return true
		}
	}
	return false
}

func normalizeLearnedTrafficTargets(
	rules []LearnedTrafficTarget,
	now time.Time,
) ([]LearnedTrafficTarget, error) {
	if len(rules) > 10000 {
		return nil, errors.New("proxy policy exceeds the 10000 learned-traffic-target limit")
	}
	result := make([]LearnedTrafficTarget, 0, len(rules))
	seen := make(map[string]int, len(rules))
	for _, rule := range rules {
		rule.AppID = strings.TrimSpace(rule.AppID)
		rule.ProcessPath = CanonicalProcessPath(rule.ProcessPath)
		rule.Host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rule.Host), "."))
		rule.TargetIP = normalizeTargetIP(rule.TargetIP)
		rule.Decision = strings.ToLower(strings.TrimSpace(rule.Decision))
		rule.Confidence = strings.ToLower(strings.TrimSpace(rule.Confidence))
		rule.Reason = strings.TrimSpace(rule.Reason)
		if rule.AppID == "" && rule.ProcessPath == "" && rule.TargetIP == "" {
			return nil, errors.New("learned traffic target requires app_id, process_path or target_ip")
		}
		if rule.Host == "" || len(rule.Host) > 253 {
			return nil, errors.New("learned traffic target host is invalid")
		}
		if rule.Port <= 0 {
			rule.Port = 443
		}
		if rule.Port > 65535 {
			return nil, fmt.Errorf("learned traffic target port %d is invalid", rule.Port)
		}
		if rule.Decision != "direct" && rule.Decision != "audit" {
			return nil, fmt.Errorf("learned traffic target decision %q is invalid", rule.Decision)
		}
		if rule.Confidence != "confirmed" && rule.Confidence != "mixed" {
			rule.Confidence = "confirmed"
		}
		if rule.ExpiresAt.IsZero() {
			rule.ExpiresAt = now.Add(15 * time.Minute)
		}
		rule.ExpiresAt = rule.ExpiresAt.UTC()
		if rule.UpdatedAt.IsZero() {
			rule.UpdatedAt = now
		}
		rule.UpdatedAt = rule.UpdatedAt.UTC()
		key := learnedTargetKey(rule)
		if index, ok := seen[key]; ok {
			current := result[index]
			if current.Decision != "audit" && current.Confidence != "mixed" &&
				(rule.Decision == "audit" || rule.Confidence == "mixed") {
				result[index] = rule
			}
			continue
		}
		seen[key] = len(result)
		result = append(result, rule)
	}
	sort.Slice(result, func(i, j int) bool {
		left := learnedTargetKey(result[i])
		right := learnedTargetKey(result[j])
		return left < right
	})
	return result, nil
}

func learnedTargetKey(rule LearnedTrafficTarget) string {
	if rule.TargetIP != "" {
		return strings.Join([]string{
			"target", rule.Host, rule.TargetIP, strconv.Itoa(rule.Port),
		}, "\x00")
	}
	identity := strings.TrimSpace(rule.AppID)
	if identity != "" {
		identity = "app:" + identity
	} else {
		identity = "path:" + CanonicalProcessPath(rule.ProcessPath)
	}
	return strings.Join([]string{
		identity, rule.TargetIP, rule.Host, strconv.Itoa(rule.Port),
	}, "\x00")
}

func normalizeTargetIP(value string) string {
	value = strings.TrimSpace(value)
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	address, err := netip.ParseAddr(strings.Trim(value, "[]"))
	if err != nil {
		return ""
	}
	return address.Unmap().String()
}

func finalizePolicy(policy Policy, now time.Time) (Policy, error) {
	if policy.UpdatedAt.IsZero() {
		policy.UpdatedAt = now.UTC()
	} else {
		policy.UpdatedAt = policy.UpdatedAt.UTC()
	}
	if policy.SyncIntervalSeconds <= 0 {
		policy.SyncIntervalSeconds = 2
	}
	if policy.SyncIntervalSeconds < 2 || policy.SyncIntervalSeconds > 3600 {
		return Policy{}, errors.New("proxy policy sync interval must be between 2 and 3600 seconds")
	}
	policy.Revision = ""
	encoded, err := json.Marshal(policy)
	if err != nil {
		return Policy{}, err
	}
	sum := sha256.Sum256(encoded)
	policy.Revision = hex.EncodeToString(sum[:12])
	return policy, nil
}

func normalizeProcessProofRules(rules []ProcessProofRule) ([]ProcessProofRule, error) {
	if len(rules) > 5000 {
		return nil, errors.New("proxy policy exceeds the 5000-process-proof-rule limit")
	}
	result := make([]ProcessProofRule, 0, len(rules))
	seen := make(map[string]struct{}, len(rules))
	for _, rule := range rules {
		rule.AID = strings.TrimSpace(rule.AID)
		rule.AppID = strings.TrimSpace(rule.AppID)
		rule.TeamID = strings.TrimSpace(rule.TeamID)
		rule.ProcessPath = CanonicalProcessPath(rule.ProcessPath)
		rule.ExecutableHash = strings.ToLower(strings.TrimSpace(rule.ExecutableHash))
		if rule.AID == "" {
			return nil, errors.New("process proof rule requires aid")
		}
		if rule.AppID == "" && rule.ProcessPath == "" && rule.ExecutableHash == "" {
			return nil, fmt.Errorf("process proof rule %q requires app_id, process_path or executable_sha256", rule.AID)
		}
		key := strings.Join([]string{
			rule.AID, strings.ToLower(rule.AppID), rule.TeamID, rule.ProcessPath, rule.ExecutableHash,
		}, "\x00")
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		result = append(result, rule)
	}
	sort.Slice(result, func(i, j int) bool {
		left := result[i].AID + "\x00" + result[i].AppID + "\x00" + result[i].ProcessPath + "\x00" + result[i].ExecutableHash
		right := result[j].AID + "\x00" + result[j].AppID + "\x00" + result[j].ProcessPath + "\x00" + result[j].ExecutableHash
		return left < right
	})
	return result, nil
}

// ProcessProofDecision returns the managed AID whose explicit process-proof
// rule matches the local process. No rule means no assertion is signed.
func ProcessProofDecision(policy *Policy, path, appID, teamID, executableHash string) (string, bool) {
	if policy == nil {
		return "", false
	}
	path = CanonicalProcessPath(path)
	appID = strings.TrimSpace(appID)
	teamID = strings.TrimSpace(teamID)
	executableHash = strings.ToLower(strings.TrimSpace(executableHash))
	for _, rule := range policy.ProcessProofRules {
		if !rule.Enabled {
			continue
		}
		if rule.AppID != "" && !strings.EqualFold(rule.AppID, appID) {
			continue
		}
		if rule.TeamID != "" && rule.TeamID != teamID {
			continue
		}
		if rule.ProcessPath != "" && path != rule.ProcessPath {
			continue
		}
		if rule.ExecutableHash != "" && rule.ExecutableHash != executableHash {
			continue
		}
		return rule.AID, true
	}
	return "", false
}

func DomainDecision(policy *Policy, host string) (enabled, matched bool) {
	enabled, _, matched = DomainDecisionWithPattern(policy, host)
	return enabled, matched
}

// DomainDecisionWithPattern also reports the rule that won. Exact rules always
// outrank wildcards, even when the textual wildcard is longer, because an exact
// rule can only match the named host.
func DomainDecisionWithPattern(policy *Policy, host string) (enabled bool, pattern string, matched bool) {
	if policy == nil || !policy.Configured {
		return false, "", false
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if parsed, err := url.Parse("//" + host); err == nil && parsed.Hostname() != "" {
		host = parsed.Hostname()
	}
	host = strings.TrimSuffix(host, ".")
	for _, rule := range policy.Domains {
		if !domainMatches(rule.Pattern, host) {
			continue
		}
		if !matched || domainPatternMoreSpecific(rule.Pattern, pattern) {
			pattern = rule.Pattern
			enabled = rule.Enabled
			matched = true
		}
	}
	return enabled, pattern, matched
}

// PrivateNetworkDecision matches a resolved IP destination against the
// operator-selected private CIDRs. Selection is a destination condition and
// still requires the App policy to allow the process.
func PrivateNetworkDecision(policy *Policy, host string) (enabled, matched bool) {
	if policy == nil || !policy.Configured {
		return false, false
	}
	host = strings.TrimSpace(host)
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		host = parsedHost
	} else {
		host = strings.Trim(host, "[]")
	}
	address, err := netip.ParseAddr(host)
	if err != nil {
		return false, false
	}
	address = address.Unmap()
	bestBits := -1
	for _, value := range policy.PrivateNetworks {
		prefix, parseErr := netip.ParsePrefix(value)
		if parseErr != nil {
			continue
		}
		if prefix.Contains(address) && prefix.Bits() > bestBits {
			bestBits = prefix.Bits()
			enabled = true
			matched = true
		}
	}
	return enabled, matched
}

func ProcessDecision(policy *Policy, path, name, appID string) (enabled, matched bool) {
	if policy == nil || !policy.Configured {
		return false, false
	}
	path = strings.TrimSpace(path)
	name = strings.TrimSpace(name)
	appID = strings.TrimSpace(appID)
	for _, rule := range policy.Processes {
		if ProcessRuleMatches(rule, path, name, appID) {
			return rule.Enabled, true
		}
	}
	return false, false
}

func ProcessRuleMatches(rule ProcessRule, path, name, appID string) bool {
	path = strings.TrimSpace(path)
	name = strings.TrimSpace(name)
	appID = strings.TrimSpace(appID)
	if rule.Path != "" && processPathMatch(path, rule.Path) {
		return true
	}
	if rule.Name != "" && name != "" && strings.HasPrefix(name, rule.Name) {
		return true
	}
	return rule.AppID != "" && appID == rule.AppID
}

func processPathMatch(candidate, rule string) bool {
	candidate = CanonicalProcessPath(candidate)
	rule = CanonicalProcessPath(rule)
	if candidate == "" || rule == "" {
		return false
	}
	return candidate == rule ||
		(strings.HasPrefix(candidate, rule+"/") && len(candidate) > len(rule))
}

// CanonicalProcessPath returns the stable identity used for process policy
// matching. Versioned WindowsApps package directories are normalized to the
// package name plus publisher identity so an application update does not
// silently orphan an existing proxy rule.
func CanonicalProcessPath(value string) string {
	value = strings.ReplaceAll(strings.TrimSpace(value), `\`, "/")
	value = strings.TrimRight(path.Clean(value), "/")
	if value == "." {
		return ""
	}
	value = normalizeWindowsAppsPath(strings.ToLower(value))
	return normalizeVersionedBinaryPath(value)
}

func normalizeWindowsAppsPath(value string) string {
	parts := strings.Split(value, "/")
	for index := 0; index+1 < len(parts); index++ {
		if parts[index] != "windowsapps" {
			continue
		}
		packageParts := strings.Split(parts[index+1], "_")
		for version := 1; version+3 < len(packageParts); version++ {
			if !startsNumeric(packageParts[version]) ||
				!windowsPackageArchitecture(packageParts[version+1]) ||
				packageParts[version+2] != "" {
				continue
			}
			parts[index+1] = strings.Join(packageParts[:version], "_") +
				"__" + packageParts[version+3]
			break
		}
	}
	return strings.Join(parts, "/")
}

func startsNumeric(value string) bool {
	return value != "" && value[0] >= '0' && value[0] <= '9'
}

func windowsPackageArchitecture(value string) bool {
	switch value {
	case "x64", "x86", "arm", "arm64":
		return true
	default:
		return false
	}
}

func normalizeVersionedBinaryPath(value string) string {
	parts := strings.Split(value, "/")
	for index := 1; index+1 < len(parts); index++ {
		if parts[index-1] == "bin" && versionDirectory(parts[index]) {
			parts[index] = "<version>"
		}
	}
	return strings.Join(parts, "/")
}

func versionDirectory(value string) bool {
	if len(value) < 8 || len(value) > 64 {
		return false
	}
	for _, character := range value {
		if (character < '0' || character > '9') &&
			(character < 'a' || character > 'f') {
			return false
		}
	}
	return true
}

var supportedPrivatePrefixes = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

func NormalizePrivateNetworks(values []string) ([]string, error) {
	if len(values) > 256 {
		return nil, errors.New("proxy policy exceeds the 256 private-network limit")
	}
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return nil, fmt.Errorf("invalid private network %q", value)
		}
		prefix = prefix.Masked()
		if !supportedPrivatePrefix(prefix) {
			return nil, fmt.Errorf("private network %q is outside supported private ranges", value)
		}
		normalized := prefix.String()
		if _, ok := seen[normalized]; ok {
			continue
		}
		seen[normalized] = struct{}{}
		result = append(result, normalized)
	}
	sort.Strings(result)
	return result, nil
}

func supportedPrivatePrefix(prefix netip.Prefix) bool {
	for _, parent := range supportedPrivatePrefixes {
		if prefix.Addr().Is4() == parent.Addr().Is4() &&
			prefix.Bits() >= parent.Bits() &&
			parent.Contains(prefix.Addr()) {
			return true
		}
	}
	return false
}

func normalizeDomain(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	// URL parsers serialize a leading wildcard as %2a. Accept policies created
	// by older consoles while storing the canonical *.example.com form.
	value = strings.ReplaceAll(value, "%2a", "*")
	if value == "" {
		return "", errors.New("domain pattern is required")
	}
	if strings.Contains(value, "://") {
		parsed, err := url.Parse(value)
		if err != nil || parsed.Hostname() == "" {
			return "", errors.New("invalid domain pattern")
		}
		value = parsed.Hostname()
	} else if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	value = strings.TrimSuffix(strings.TrimPrefix(value, "."), ".")
	if value == "" || value == "*" || strings.ContainsAny(value, "/\\ \t\r\n") {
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

func domainMatches(pattern, host string) bool {
	if pattern == "*" {
		return true
	}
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

func processRuleKey(rule ProcessRule) string {
	return strings.ToLower(rule.Path + "\x00" + rule.Name + "\x00" + rule.AppID)
}
