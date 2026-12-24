package plugin

import (
	"strings"

	"github.com/ai-asset-discovery/connectors"
)

// ScanPlatformExports converts platform-native connector entities into the
// same Asset shape as endpoint discovery. Callers remain responsible for
// obtaining and authorizing the exports; this function never fetches them.
func ScanPlatformExports(surface, root string) (Result, error) {
	connectorResult, err := connectors.Scan(surface, root)
	if err != nil {
		return Result{}, err
	}
	result := Result{
		APIVersion: APIVersion,
		Assets:     make([]Asset, 0, len(connectorResult.Entities)),
		Summary: Summary{
			ByType: make(map[string]int),
		},
		Coverage: Coverage{
			Complete:     len(connectorResult.Issues) == 0,
			ScannedRoots: append([]string(nil), connectorResult.ScannedFiles...),
		},
	}
	for _, issue := range connectorResult.Issues {
		result.Coverage.Issues = append(result.Coverage.Issues, ScanIssue{
			Surface: surface, Status: "partial", Reason: issue,
		})
	}
	for _, entity := range connectorResult.Entities {
		assetType := platformAssetType(entity.Kind)
		category := platformCategory(entity)
		confidence := firstNonEmpty(entity.Details["confidence"], "confirmed")
		liveness := firstNonEmpty(entity.Details["liveness"], "declared_only")
		result.Assets = append(result.Assets, Asset{
			ID:               entity.Key,
			Name:             firstNonEmpty(entity.Name, entity.Key),
			DisplayName:      firstNonEmpty(entity.Name, entity.Key),
			Description:      entity.Evidence,
			Confidence:       confidence,
			ConfidenceReason: entity.Evidence,
			AssetType:        assetType,
			Category:         category,
			Identity:         entity.Platform + "|" + entity.Key,
			Liveness:         liveness,
			Evidence:         []string{entity.Evidence},
			Metadata: map[string]any{
				"platform":    entity.Platform,
				"surface":     surface,
				"label":       entity.Label,
				"entity_kind": entity.Kind,
			},
		})
		if entity.Label == connectors.LabelAgent {
			result.Summary.TotalAgents++
			switch confidence {
			case "confirmed":
				result.Summary.ConfirmedAgents++
			case "possible":
				result.Summary.PossibleAgents++
			case "ghost":
				result.Summary.GhostAgents++
			}
		}
		result.Summary.ByType[assetType]++
	}
	return result, nil
}

func platformAssetType(kind string) string {
	switch kind {
	case "app", "caller", "bot", "flow", "workflow":
		return "config"
	case "resource":
		return "binary"
	case "workload", "service":
		return "network_service"
	case "agent_config":
		return "config"
	default:
		return kind
	}
}

func platformCategory(entity connectors.Entity) string {
	if entity.Label == connectors.LabelAgent {
		switch entity.Kind {
		case "service", "web_tool":
			return "ai_service"
		case "mcp_service":
			return "mcp_server"
		case "bot", "flow", "workflow", "app", "caller":
			return "desktop_assistant"
		case "workload", "agent_config":
			return "agent_framework"
		default:
			return "ai_service"
		}
	}
	if entity.Kind == "service" || entity.Kind == "resource" || entity.Kind == "workload" {
		return "model_runtime"
	}
	return "model_gateway"
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
