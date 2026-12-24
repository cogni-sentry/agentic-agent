package accesscontrol

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	ModeObserve = "observe"
	ModeProtect = "protect"
)

type PolicyDocument struct {
	Mode      string    `json:"mode"`
	Rules     []Rule    `json:"rules"`
	UpdatedAt time.Time `json:"updated_at,omitempty"`
}

type Rule struct {
	ID                  string   `json:"id"`
	Name                string   `json:"name"`
	Description         string   `json:"description,omitempty"`
	Effect              string   `json:"effect"`
	Enabled             bool     `json:"enabled"`
	AssetIDs            []string `json:"asset_ids,omitempty"`
	AssetTypes          []string `json:"asset_types,omitempty"`
	Actions             []string `json:"actions"`
	ResourceIDs         []string `json:"resource_ids,omitempty"`
	ResourceTypes       []string `json:"resource_types,omitempty"`
	Hosts               []string `json:"hosts,omitempty"`
	Capabilities        []string `json:"capabilities,omitempty"`
	Environments        []string `json:"environments,omitempty"`
	RequireApproval     bool     `json:"require_approval,omitempty"`
	RequireProcessProof bool     `json:"require_process_proof,omitempty"`
}

type Grant struct {
	RuleID              string   `json:"rule_id"`
	Name                string   `json:"name"`
	Effect              string   `json:"effect"`
	Enabled             bool     `json:"enabled"`
	AssetIDs            []string `json:"asset_ids,omitempty"`
	AssetTypes          []string `json:"asset_types,omitempty"`
	Actions             []string `json:"actions"`
	ResourceIDs         []string `json:"resource_ids,omitempty"`
	ResourceTypes       []string `json:"resource_types,omitempty"`
	Hosts               []string `json:"hosts,omitempty"`
	Capabilities        []string `json:"capabilities,omitempty"`
	RequireProcessProof bool     `json:"require_process_proof,omitempty"`
}

func NormalizePolicy(raw json.RawMessage) (PolicyDocument, error) {
	var document PolicyDocument
	if len(raw) == 0 {
		return document, errors.New("policy payload is empty")
	}
	if err := json.Unmarshal(raw, &document); err != nil {
		return document, err
	}
	document.Mode = strings.ToLower(strings.TrimSpace(document.Mode))
	if document.Mode == "" {
		document.Mode = ModeObserve
	}
	if document.Mode != ModeObserve && document.Mode != ModeProtect {
		return document, fmt.Errorf("unsupported policy mode %q", document.Mode)
	}
	seen := make(map[string]struct{}, len(document.Rules))
	for index := range document.Rules {
		rule := &document.Rules[index]
		rule.ID = strings.TrimSpace(rule.ID)
		if rule.ID == "" {
			rule.ID = fmt.Sprintf("rule-%d", index+1)
		}
		if _, ok := seen[rule.ID]; ok {
			return document, fmt.Errorf("duplicate rule id %q", rule.ID)
		}
		seen[rule.ID] = struct{}{}
		rule.Name = strings.TrimSpace(rule.Name)
		if rule.Name == "" {
			rule.Name = rule.ID
		}
		rule.Effect = strings.ToLower(strings.TrimSpace(rule.Effect))
		if rule.Effect != "allow" && rule.Effect != "deny" {
			return document, fmt.Errorf("rule %q has unsupported effect %q", rule.ID, rule.Effect)
		}
		rule.AssetIDs = normalizeList(rule.AssetIDs)
		rule.AssetTypes = normalizeList(rule.AssetTypes)
		rule.Actions = normalizeActions(rule.Actions)
		rule.ResourceIDs = normalizeList(rule.ResourceIDs)
		rule.ResourceTypes = normalizeList(rule.ResourceTypes)
		rule.Hosts = normalizeHosts(rule.Hosts)
		rule.Capabilities = normalizeList(rule.Capabilities)
		rule.Environments = normalizeList(rule.Environments)
		if len(rule.Actions) == 0 {
			return document, fmt.Errorf("rule %q requires at least one action", rule.ID)
		}
		if len(rule.ResourceIDs) == 0 && len(rule.ResourceTypes) == 0 && len(rule.Hosts) == 0 {
			return document, fmt.Errorf("rule %q requires a resource matcher", rule.ID)
		}
	}
	document.UpdatedAt = time.Now().UTC()
	return document, nil
}

func FlattenGrants(document PolicyDocument) []Grant {
	result := make([]Grant, 0, len(document.Rules))
	for _, rule := range document.Rules {
		result = append(result, Grant{
			RuleID: rule.ID, Name: rule.Name, Effect: rule.Effect, Enabled: rule.Enabled,
			AssetIDs: append([]string(nil), rule.AssetIDs...), AssetTypes: append([]string(nil), rule.AssetTypes...),
			Actions: append([]string(nil), rule.Actions...), ResourceIDs: append([]string(nil), rule.ResourceIDs...),
			ResourceTypes: append([]string(nil), rule.ResourceTypes...), Hosts: append([]string(nil), rule.Hosts...),
			Capabilities: append([]string(nil), rule.Capabilities...), RequireProcessProof: rule.RequireProcessProof,
		})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].RuleID < result[j].RuleID })
	return result
}

func (rule Rule) Matches(subject Subject, resource Resource, action string) bool {
	if !rule.Enabled {
		return false
	}
	if len(rule.AssetIDs) > 0 {
		matched := containsFold(rule.AssetIDs, subject.AID) ||
			containsFold(rule.AssetIDs, subject.ProductAID)
		if !matched {
			for _, alias := range subject.AliasAIDs {
				if containsFold(rule.AssetIDs, alias) {
					matched = true
					break
				}
			}
		}
		if !matched {
			return false
		}
	}
	if rule.RequireProcessProof && !subject.ProcessVerified {
		return false
	}
	if len(rule.AssetTypes) > 0 && !containsFold(rule.AssetTypes, subject.Type) {
		return false
	}
	if !actionMatches(rule.Actions, action) {
		return false
	}
	if len(rule.Environments) > 0 && !containsFold(rule.Environments, subject.Environment) {
		return false
	}
	if len(rule.ResourceIDs) > 0 && !containsFold(rule.ResourceIDs, resource.ResourceID) {
		return false
	}
	if len(rule.ResourceTypes) > 0 && !containsFold(rule.ResourceTypes, resource.Type) {
		return false
	}
	if len(rule.Hosts) > 0 && !hostMatches(rule.Hosts, resource.Host) {
		return false
	}
	if len(rule.Capabilities) > 0 && !containsFold(rule.Capabilities, resource.Capability) {
		return false
	}
	return true
}

func EvaluateDocument(document PolicyDocument, subject Subject, resource Resource, action string) (string, []string, []RuleResult) {
	decision := "allow"
	reasonMatched := false
	matched := []string{}
	results := []RuleResult{}
	approvalRequired := false
	for _, rule := range document.Rules {
		result := RuleResult{RuleID: rule.ID, Effect: rule.Effect}
		if rule.Matches(subject, resource, action) {
			result.Matched = true
			matched = append(matched, rule.ID)
			reasonMatched = true
			if rule.Effect == "deny" {
				decision = "deny"
			} else if decision != "deny" {
				if rule.RequireApproval {
					approvalRequired = true
				} else {
					decision = "allow"
				}
			}
			if rule.RequireApproval {
				result.Reason = "approval required"
			}
		}
		results = append(results, result)
	}
	if decision != "deny" && approvalRequired {
		decision = "review"
	}
	if !reasonMatched && document.Mode == ModeProtect {
		decision = "deny"
	}
	return decision, matched, results
}

func actionMatches(patterns []string, action string) bool {
	for _, pattern := range patterns {
		pattern = strings.ToLower(strings.TrimSpace(pattern))
		switch {
		case pattern == "*", pattern == action:
			return true
		case strings.HasSuffix(pattern, ".*") && strings.HasPrefix(action, strings.TrimSuffix(pattern, "*")):
			return true
		}
	}
	return false
}

func ActionCompatibleWithResource(action, resourceType string) bool {
	action = strings.ToLower(strings.TrimSpace(action))
	resourceType = strings.ToLower(strings.TrimSpace(resourceType))
	if action == "" || resourceType == "" {
		return false
	}
	if action == "net.connect" {
		return true
	}
	prefix := "endpoint"
	switch resourceType {
	case "mcp":
		prefix = "mcp"
	case "a2a":
		prefix = "a2a"
	case "rag":
		prefix = "rag"
	case "model":
		prefix = "model"
	}
	return prefix != "endpoint" && strings.HasPrefix(action, prefix+".")
}

func hostMatches(patterns []string, host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	for _, pattern := range patterns {
		pattern = strings.ToLower(strings.TrimSpace(pattern))
		if host == pattern {
			return true
		}
		if strings.HasPrefix(pattern, "*.") && strings.HasSuffix(host, strings.TrimPrefix(pattern, "*")) {
			return true
		}
	}
	return false
}

func normalizeList(values []string) []string {
	result := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		key := strings.ToLower(value)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func normalizeActions(values []string) []string {
	result := normalizeList(values)
	for index := range result {
		result[index] = strings.ToLower(result[index])
	}
	return result
}

func normalizeHosts(values []string) []string {
	result := normalizeList(values)
	for index := range result {
		result[index] = strings.ToLower(result[index])
	}
	return result
}

func containsFold(values []string, target string) bool {
	target = strings.ToLower(strings.TrimSpace(target))
	for _, value := range values {
		if strings.ToLower(strings.TrimSpace(value)) == target {
			return true
		}
	}
	return false
}
