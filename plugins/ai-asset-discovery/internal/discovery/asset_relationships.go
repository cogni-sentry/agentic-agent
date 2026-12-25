package discovery

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strconv"
	"strings"

	"github.com/ai-asset-discovery/internal/model"
)

const deploymentsMetadataKey = "deployments"

// seedAssetDeployments records every native declaration before deduplication.
// Deduplication can then collapse identical MCP identities without losing the
// other agents and configuration files that declare the same capability.
func seedAssetDeployments(assets []model.DiscoveredAgent) {
	for index := range assets {
		asset := &assets[index]
		if _, _, ok := correlationDescriptor(*asset); !ok {
			continue
		}
		if len(deploymentsFrom(*asset)) > 0 {
			continue
		}
		deployment, ok := deploymentOf(*asset)
		if !ok {
			continue
		}
		setDeployments(asset, []model.AssetDeployment{deployment})
	}
}

// correlateAssetDeployments attaches a logical lineage to independent
// endpoint assets. It intentionally receives after asset materialization so
// skills and artifacts are represented by their own stable identities.
func correlateAssetDeployments(assets []model.DiscoveredAgent) {
	seedAssetDeployments(assets)
	type member struct {
		index      int
		kind, key  string
		deployment model.AssetDeployment
	}
	groups := make(map[string][]member)
	order := make([]string, 0)
	for index := range assets {
		kind, key, ok := correlationDescriptor(assets[index])
		if !ok {
			continue
		}
		groupKey := kind + "\x00" + key
		if _, exists := groups[groupKey]; !exists {
			order = append(order, groupKey)
		}
		deployments := deploymentsFrom(assets[index])
		if len(deployments) == 0 {
			if deployment, found := deploymentOf(assets[index]); found {
				deployments = []model.AssetDeployment{deployment}
			}
		}
		if len(deployments) == 0 {
			continue
		}
		for _, deployment := range deployments {
			groups[groupKey] = append(groups[groupKey], member{
				index: index, kind: kind, key: key, deployment: deployment,
			})
		}
	}
	sort.Strings(order)
	for _, groupKey := range order {
		members := groups[groupKey]
		if len(members) == 0 {
			continue
		}
		kind, key := members[0].kind, members[0].key
		indices := make(map[int]struct{})
		clients := make(map[string]struct{})
		fingerprints := make(map[string]struct{})
		deploymentSeen := make(map[string]struct{})
		deploymentList := make([]model.AssetDeployment, 0, len(members))
		for _, item := range members {
			indices[item.index] = struct{}{}
			if client := strings.TrimSpace(item.deployment.Client); client != "" {
				clients[client] = struct{}{}
			}
			if fingerprint := strings.TrimSpace(item.deployment.Fingerprint); fingerprint != "" {
				fingerprints[fingerprint] = struct{}{}
			}
			key := deploymentKey(item.deployment)
			if _, exists := deploymentSeen[key]; !exists {
				deploymentSeen[key] = struct{}{}
				deploymentList = append(deploymentList, item.deployment)
			}
		}
		sort.Slice(deploymentList, func(i, j int) bool {
			return deploymentKey(deploymentList[i]) < deploymentKey(deploymentList[j])
		})
		clientList := sortedKeys(clients)
		variantCount := len(fingerprints)
		if variantCount == 0 {
			variantCount = 1
		}
		state := "single"
		switch {
		case len(members) > 1 && variantCount > 1:
			state = "variants"
		case len(members) > 1:
			state = "mirrored"
		}
		digest := sha256.Sum256([]byte(kind + "\x00" + key))
		lineageID := kind + ":" + hex.EncodeToString(digest[:8])
		for index := range indices {
			asset := &assets[index]
			asset.Correlation = &model.AssetCorrelation{
				LineageID: lineageID,
				Kind:      kind,
				State:     state,
				Clients:   append([]string(nil), clientList...),
				Variants:  variantCount,
			}
			asset.Correlation.Deployments = append(
				[]model.AssetDeployment(nil), deploymentList...,
			)
			if asset.Metadata == nil {
				asset.Metadata = make(map[string]any)
			}
			asset.Metadata["asset_lineage_id"] = lineageID
			asset.Metadata["asset_lineage_kind"] = kind
			asset.Metadata["deployment_state"] = state
			asset.Metadata["deployment_clients"] = append([]string(nil), clientList...)
			asset.Metadata["deployment_count"] = len(asset.Correlation.Deployments)
			asset.Metadata["variant_count"] = variantCount
		}
	}
}

func correlationDescriptor(asset model.DiscoveredAgent) (kind, key string, ok bool) {
	switch {
	case strings.EqualFold(asset.Category, "mcp_server"):
		name := strings.ToLower(strings.TrimSpace(firstNonEmpty(asset.DisplayName, asset.Name)))
		if name == "" {
			return "", "", false
		}
		return "mcp_server", name, true
	case asset.AssetType == model.AssetTypeSkill || strings.EqualFold(asset.Category, "skill"):
		name := ""
		if len(asset.Skills) > 0 {
			name = strings.TrimSpace(asset.Skills[0].Name)
		}
		name = firstNonEmpty(name, asset.DisplayName, asset.Name)
		if name == "" {
			return "", "", false
		}
		return "skill", strings.ToLower(name), true
	default:
		rawKind, _ := asset.Metadata["artifact_kind"].(string)
		rawKind = strings.ToLower(strings.TrimSpace(rawKind))
		if rawKind == "" || rawKind == "configuration" || rawKind == "conversation_store" ||
			rawKind == "database" {
			return "", "", false
		}
		name := strings.ToLower(strings.TrimSpace(firstNonEmpty(asset.DisplayName, asset.Name)))
		if name == "" {
			return "", "", false
		}
		if rawKind == "hook" {
			// A lifecycle event is not the logical asset; its command and
			// matcher are. The irreversible command fingerprint keeps distinct
			// hooks in one event separate while linking identical hooks across
			// clients without retaining secret-bearing command text.
			fingerprint := metadataText(asset.Metadata, "content_hash")
			if fingerprint == "" {
				fingerprint = strings.TrimSpace(asset.Identity)
			}
			name += "|" + fingerprint
		}
		return "artifact:" + rawKind, name, true
	}
}

func deploymentOf(asset model.DiscoveredAgent) (model.AssetDeployment, bool) {
	kind, _, ok := correlationDescriptor(asset)
	if !ok {
		return model.AssetDeployment{}, false
	}
	metadata := asset.Metadata
	client := metadataText(metadata, "client")
	if client == "" && kind == "skill" && len(asset.Skills) > 0 {
		client = strings.TrimSpace(asset.Skills[0].HostName)
	}
	if client == "" && kind == "skill" {
		client = metadataText(metadata, "host_name")
	}
	path := metadataText(metadata, "config_path")
	if path == "" {
		path = strings.TrimSpace(asset.InstallPath)
	}
	scope := metadataText(metadata, "config_scope")
	fingerprint := metadataText(metadata, "content_hash")
	if fingerprint == "" {
		fingerprint = metadataText(metadata, "config_fingerprint")
	}
	if fingerprint == "" {
		fingerprint = metadataText(metadata, "launch_signature")
	}
	if fingerprint == "" && len(asset.Skills) > 0 {
		fingerprint = strings.TrimSpace(asset.Skills[0].ContentHash)
	}
	if fingerprint == "" {
		fingerprint = strings.TrimSpace(asset.Identity)
	}
	return model.AssetDeployment{
		Client:      client,
		Path:        path,
		Scope:       scope,
		Liveness:    strings.TrimSpace(asset.Liveness),
		Fingerprint: fingerprint,
	}, true
}

func deploymentsFrom(asset model.DiscoveredAgent) []model.AssetDeployment {
	if asset.Correlation != nil && len(asset.Correlation.Deployments) > 0 {
		return append([]model.AssetDeployment(nil), asset.Correlation.Deployments...)
	}
	raw := asset.Metadata[deploymentsMetadataKey]
	switch values := raw.(type) {
	case []model.AssetDeployment:
		return append([]model.AssetDeployment(nil), values...)
	case []any:
		out := make([]model.AssetDeployment, 0, len(values))
		for _, item := range values {
			object, ok := item.(map[string]any)
			if !ok {
				continue
			}
			out = append(out, model.AssetDeployment{
				Client:      metadataText(object, "client"),
				Path:        metadataText(object, "path"),
				Scope:       metadataText(object, "scope"),
				Liveness:    metadataText(object, "liveness"),
				Fingerprint: metadataText(object, "fingerprint"),
			})
		}
		return out
	}
	return nil
}

func setDeployments(asset *model.DiscoveredAgent, deployments []model.AssetDeployment) {
	if asset == nil {
		return
	}
	if asset.Metadata == nil {
		asset.Metadata = make(map[string]any)
	}
	asset.Metadata[deploymentsMetadataKey] = append(
		[]model.AssetDeployment(nil), deployments...,
	)
}

func mergeDeploymentMetadata(dst, src *model.DiscoveredAgent) {
	if dst == nil || src == nil {
		return
	}
	merged := deploymentsFrom(*dst)
	seen := make(map[string]struct{}, len(merged))
	for _, deployment := range merged {
		seen[deploymentKey(deployment)] = struct{}{}
	}
	for _, deployment := range deploymentsFrom(*src) {
		key := deploymentKey(deployment)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		merged = append(merged, deployment)
	}
	if len(merged) > 0 {
		setDeployments(dst, merged)
	}
}

func deploymentKey(deployment model.AssetDeployment) string {
	return strings.Join([]string{
		deployment.Client, deployment.Path, deployment.Scope,
		deployment.Liveness, deployment.Fingerprint,
	}, "\x00")
}

func metadataText(metadata map[string]any, key string) string {
	if metadata == nil {
		return ""
	}
	switch value := metadata[key].(type) {
	case string:
		return strings.TrimSpace(value)
	case []string:
		return strings.Join(value, ", ")
	case int:
		return strconv.Itoa(value)
	default:
		return ""
	}
}

func sortedKeys(values map[string]struct{}) []string {
	result := make([]string, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}
