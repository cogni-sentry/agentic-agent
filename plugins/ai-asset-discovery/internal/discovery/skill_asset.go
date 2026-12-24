package discovery

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ai-asset-discovery/internal/model"
)

// skillAssetsFromAgent materializes each discovered SKILL.md as an inventory
// asset in its own right. A skill is executable behaviour configured into an
// agent, not merely a property of that agent: benchmarks, policy and
// remediation all need a stable entity for it. The host agent keeps its
// existing Skills slice, so older clients and the Skill scanner remain
// compatible.
func skillAssetsFromAgent(host model.DiscoveredAgent) []model.DiscoveredAgent {
	if len(host.Skills) == 0 {
		return nil
	}
	hostIdentity := firstNonEmpty(host.Identity, host.InstallPath, host.Name)
	result := make([]model.DiscoveredAgent, 0, len(host.Skills))
	seen := make(map[string]bool)
	for _, skill := range host.Skills {
		// A2A Agent Cards describe remote skills as capabilities of the
		// advertised agent. They are not local SKILL.md packages and must not
		// be materialized as independent endpoint assets.
		if strings.TrimSpace(skill.FilePath) == "" ||
			strings.EqualFold(strings.TrimSpace(skill.Format), "a2a") ||
			!strings.EqualFold(filepath.Base(skill.FilePath), "SKILL.md") {
			continue
		}
		directory := filepath.Dir(skill.FilePath)
		absolute, err := filepath.Abs(directory)
		if err == nil {
			directory = absolute
		}
		directory = filepath.Clean(directory)
		identity := strings.ToLower(filepath.ToSlash(directory))
		if seen[identity] {
			continue
		}
		seen[identity] = true
		name := "skill:" + slugValue(firstNonEmpty(skill.Name, filepath.Base(directory)))
		sum := sha256.Sum256([]byte(identity))
		name += ":" + hex.EncodeToString(sum[:6])
		capabilities := make([]string, 0, len(skill.Tools))
		for _, tool := range skill.Tools {
			if strings.TrimSpace(tool.Name) != "" {
				capabilities = append(capabilities, "skill:tool:"+tool.Name)
			}
		}
		sort.Strings(capabilities)
		confidence := model.ConfidenceConfirmed
		if skill.ContentStatus != "" && skill.ContentStatus != "complete" {
			confidence = model.ConfidencePossible
		}
		asset := model.DiscoveredAgent{
			Name:             name,
			DisplayName:      firstNonEmpty(skill.DisplayName, skill.Name, filepath.Base(directory)),
			Version:          skill.Version,
			Confidence:       confidence,
			ConfidenceReason: "SKILL.md parsed with a stable folder identity",
			AssetType:        model.AssetTypeSkill,
			Category:         "skill",
			Identity:         identity,
			Liveness:         "declared_only",
			InstallPath:      directory,
			Capabilities:     capabilities,
			SkillDir:         directory,
			Skills:           []model.Skill{skill},
			Metadata: map[string]any{
				"host_asset_id":  host.Name,
				"host_name":      firstNonEmpty(host.DisplayName, host.Name),
				"host_identity":  hostIdentity,
				"content_hash":   skill.ContentHash,
				"content_status": skill.ContentStatus,
			},
			Evidence: []model.Evidence{{
				Channel: model.EvidenceFilesystem, Source: "skill",
				Path: skill.FilePath, Proof: "SKILL.md parsed",
				Confidence: confidence,
			}},
		}
		if skill.Description != "" {
			asset.Metadata["description"] = skill.Description
		}
		asset.Skills[0].HostAssetID = host.Name
		asset.Skills[0].HostName = firstNonEmpty(host.DisplayName, host.Name)
		asset.Skills[0].Identity = identity
		if skill.ContentHash != "" {
			asset.Evidence = append(asset.Evidence, model.Evidence{
				Channel: model.EvidenceConfig, Source: "skill",
				Path: directory, Proof: "skill folder content hash " + skill.ContentHash,
				Confidence: confidence,
			})
		}
		attachAuditRisk(&asset, skill.FilePath)
		result = append(result, asset)
	}
	return result
}

// appendSkillAssets preserves hosts with independent installation or runtime
// evidence and always adds the independent skill entities after scanners have
// merged. A project containing .cursor/skills or .claude/skills is not proof
// that the corresponding desktop Agent is installed on this host.
func appendSkillAssets(agents []model.DiscoveredAgent) []model.DiscoveredAgent {
	if len(agents) == 0 {
		return agents
	}
	byIdentity := make(map[string]int, len(agents))
	for index := range agents {
		key := strings.ToLower(agents[index].Name)
		if existing, ok := byIdentity[key]; ok {
			if confidenceRank(agents[index].Confidence) > confidenceRank(agents[existing].Confidence) {
				byIdentity[key] = index
			}
			continue
		}
		byIdentity[key] = index
	}
	preserved := make([]model.DiscoveredAgent, 0, len(agents))
	added := make([]model.DiscoveredAgent, 0)
	seen := make(map[string]bool)
	for index := range agents {
		host := agents[index]
		if isSkillOnlyHost(host) {
			host = preserveSkillOnlyHostAsWorkspace(host)
		}
		preserved = append(preserved, host)
		for _, skillAsset := range skillAssetsFromAgent(host) {
			if seen[skillAsset.Identity] {
				continue
			}
			seen[skillAsset.Identity] = true
			added = append(added, skillAsset)
		}
	}
	return append(preserved, added...)
}

func isSkillOnlyHost(agent model.DiscoveredAgent) bool {
	return agent.AssetType != model.AssetTypeAgentCard &&
		agent.AssetType != model.AssetTypeSkill &&
		len(agent.Skills) > 0 &&
		!hasPersistentInventoryEvidence(agent) &&
		(agent.Process == nil || agent.Process.PID <= 0)
}

func preserveSkillOnlyHostAsWorkspace(agent model.DiscoveredAgent) model.DiscoveredAgent {
	originalName := firstNonEmpty(agent.Name, agent.DisplayName)
	if originalName == "" {
		originalName = "agent"
	}
	agent.Name = originalName + "-workspace"
	agent.DisplayName = firstNonEmpty(agent.DisplayName, originalName) + " Workspace"
	agent.AssetType = model.AssetTypeArtifact
	agent.Category = "ai_workspace"
	agent.Confidence = model.ConfidencePossible
	agent.Liveness = "declared_only"
	agent.InstallPath = ""
	if agent.Metadata == nil {
		agent.Metadata = make(map[string]any)
	}
	agent.Metadata["detection_tier"] = "workspace"
	agent.Metadata["inferred_agent"] = originalName
	if len(agent.Evidence) == 0 && len(agent.Skills) > 0 {
		agent.Evidence = append(agent.Evidence, model.Evidence{
			Channel: model.EvidenceFilesystem, Source: "skill",
			Path: agent.Skills[0].FilePath, Proof: "SKILL.md host binding",
			Confidence: model.ConfidencePossible,
		})
	}
	return agent
}

func slugValue(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	var builder strings.Builder
	lastDash := false
	for _, char := range value {
		if (char >= 'a' && char <= 'z') || (char >= '0' && char <= '9') || char > 127 {
			builder.WriteRune(char)
			lastDash = false
			continue
		}
		if !lastDash {
			builder.WriteByte('-')
			lastDash = true
		}
	}
	result := strings.Trim(builder.String(), "-")
	if result == "" {
		return "unnamed"
	}
	return result
}
