package scanner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ai-asset-discovery/internal/model"
)

// A2AScanner discovers A2A Agent Cards that are present on the endpoint.
// The canonical network location is /.well-known/agent-card.json; local cards
// are common in agent frameworks and test harnesses. A card is inventory
// evidence, not proof that the remote agent is currently reachable.
type A2AScanner struct{ config model.DiscoveryConfig }

func NewA2AScanner() *A2AScanner { return &A2AScanner{} }

func (scanner *A2AScanner) Configure(config model.DiscoveryConfig) {
	scanner.config = config
}

func (scanner *A2AScanner) Scan(rules []model.AgentRule) ([]model.DiscoveredAgent, error) {
	return scanner.ScanContext(context.Background(), rules)
}

func (scanner *A2AScanner) ScanContext(ctx context.Context, rules []model.AgentRule) ([]model.DiscoveredAgent, error) {
	var results []model.DiscoveredAgent
	seen := make(map[string]bool)
	for _, rule := range rules {
		if err := ctx.Err(); err != nil {
			return results, err
		}
		if rule.A2A == nil {
			continue
		}
		for _, cardPath := range rule.A2A.CardPaths {
			if !PlatformPathEligible(cardPath.OS, cardPath.Path) {
				continue
			}
			paths, err := expandConfigPaths(cardPath.Path)
			if err != nil {
				continue
			}
			for _, path := range paths {
				for _, asset := range scanner.scanCard(rule, path) {
					if !seen[asset.Name] {
						seen[asset.Name] = true
						results = append(results, asset)
					}
				}
			}
		}
	}
	sort.Slice(results, func(i, j int) bool { return results[i].Name < results[j].Name })
	return results, nil
}

type a2aAgentCard struct {
	Name               string         `json:"name"`
	Description        string         `json:"description"`
	Version            string         `json:"version"`
	URL                string         `json:"url"`
	ProtocolVersion    string         `json:"protocolVersion"`
	PreferredTransport string         `json:"preferredTransport"`
	Capabilities       map[string]any `json:"capabilities"`
	Skills             []a2aSkill     `json:"skills"`
	SecuritySchemes    map[string]any `json:"securitySchemes"`
	DefaultInputModes  []string       `json:"defaultInputModes"`
	DefaultOutputModes []string       `json:"defaultOutputModes"`
}

type a2aSkill struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Tags        []string `json:"tags"`
}

func (scanner *A2AScanner) scanCard(rule model.AgentRule, path string) []model.DiscoveredAgent {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 8<<20 {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var card a2aAgentCard
	if err := json.Unmarshal(data, &card); err != nil {
		return nil
	}
	if strings.TrimSpace(card.Name) == "" {
		return nil
	}
	identity := "a2a|" + canonicalConfigPath(path) + "|" + strings.ToLower(card.Name)
	displayName := strings.TrimSpace(card.Name)
	if displayName == "" {
		displayName = filepath.Base(path)
	}
	capabilities := a2aCapabilities(card)
	risk := &model.RiskInfo{
		Transport: strings.ToLower(firstText(card.PreferredTransport, "jsonrpc")),
	}
	if len(card.SecuritySchemes) > 0 {
		risk.Factors = append(risk.Factors, "auth_declared")
	}
	if strings.TrimSpace(card.URL) != "" {
		risk.Factors = append(risk.Factors, "remote")
	}
	asset := model.DiscoveredAgent{
		Name:         a2aAssetName(identity),
		DisplayName:  displayName,
		Version:      card.Version,
		Confidence:   model.ConfidenceConfirmed,
		AssetType:    model.AssetTypeAgentCard,
		Category:     "a2a_agent",
		Identity:     identity,
		Liveness:     "declared_only",
		InstallPath:  path,
		Capabilities: append([]string(nil), capabilities...),
		Risk:         risk,
		Files: []model.FileEvidence{{
			Path: path, RuleSource: rule.Name, MatchType: "a2a_agent_card",
		}},
		Evidence: []model.Evidence{{
			Channel: model.EvidenceConfig, Source: "a2a", Path: path,
			Proof:      "A2A Agent Card declares agent identity and capabilities",
			Confidence: model.ConfidenceConfirmed,
		}},
		Metadata: map[string]any{
			"client":              rule.DisplayName,
			"description":         card.Description,
			"card_url":            redactMCPURL(card.URL),
			"protocol_version":    card.ProtocolVersion,
			"preferred_transport": card.PreferredTransport,
			"capabilities":        capabilities,
			"skills":              a2aSkillNames(card.Skills),
			"skill_count":         len(card.Skills),
			"input_modes":         uniqueSorted(card.DefaultInputModes),
			"output_modes":        uniqueSorted(card.DefaultOutputModes),
			"security_schemes":    sortedMapKeys(card.SecuritySchemes),
			"config_scope":        artifactScope(path, scanner.config.Scope),
		},
	}
	for _, skill := range card.Skills {
		if strings.TrimSpace(skill.Name) == "" {
			continue
		}
		asset.Skills = append(asset.Skills, model.Skill{
			Name:        strings.TrimSpace(skill.Name),
			Description: skill.Description,
			FilePath:    path,
			Format:      "a2a",
		})
	}
	if strings.TrimSpace(card.URL) != "" {
		asset.Evidence = append(asset.Evidence, model.Evidence{
			Channel: model.EvidenceNetwork, Source: "a2a",
			Path: redactMCPURL(card.URL), Proof: "Agent Card advertises a remote endpoint",
			Confidence: model.ConfidenceConfirmed,
		})
	}
	return []model.DiscoveredAgent{asset}
}

func a2aCapabilities(card a2aAgentCard) []string {
	var result []string
	for _, key := range []string{
		"streaming", "pushNotifications", "stateTransitionHistory", "extensions",
	} {
		value, exists := card.Capabilities[key]
		if !exists || !truthy(value) {
			continue
		}
		result = append(result, "a2a:"+strings.ToLower(key))
	}
	for _, mode := range card.DefaultInputModes {
		if mode = strings.TrimSpace(strings.ToLower(mode)); mode != "" {
			result = append(result, "input:"+mode)
		}
	}
	for _, mode := range card.DefaultOutputModes {
		if mode = strings.TrimSpace(strings.ToLower(mode)); mode != "" {
			result = append(result, "output:"+mode)
		}
	}
	return uniqueSorted(result)
}

func truthy(value any) bool {
	switch typed := value.(type) {
	case bool:
		return typed
	case string:
		return strings.EqualFold(typed, "true")
	case []any:
		return len(typed) > 0
	case map[string]any:
		return len(typed) > 0
	default:
		return value != nil
	}
}

func a2aSkillNames(skills []a2aSkill) []string {
	result := make([]string, 0, len(skills))
	for _, skill := range skills {
		if name := strings.TrimSpace(skill.Name); name != "" {
			result = append(result, name)
		}
	}
	return uniqueSorted(result)
}

func firstText(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func a2aAssetName(identity string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(identity)))
	return "a2a-agent:" + hex.EncodeToString(sum[:8])
}
