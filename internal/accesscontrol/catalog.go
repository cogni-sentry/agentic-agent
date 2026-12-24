package accesscontrol

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"agentic-agent/internal/protocol"
)

func BuildCatalog(inventories []protocol.AgentInventory, metadata []Metadata) Catalog {
	return BuildCatalogWithAliases(inventories, metadata, nil)
}

func BuildCatalogWithAliases(inventories []protocol.AgentInventory, metadata []Metadata, aliases []IdentityAlias) Catalog {
	identityByID := make(map[string]*Identity)
	instanceByID := make(map[string]Instance)
	resourceByID := make(map[string]*Resource)
	resourceCallers := make(map[string]map[string]struct{})
	terminalSets := make(map[string]map[string]struct{})
	aliasSets := make(map[string]map[string]struct{})
	activeExecutions := make(map[string]int)
	strongIdentitySeeds := make(map[string]map[string]struct{})
	metadataByKey := make(map[string]Metadata, len(metadata))
	for _, item := range metadata {
		metadataByKey[metadataKey(item.Kind, item.ID)] = item
	}

	for _, inventory := range inventories {
		protocol.NormalizeAssetClasses(&inventory)
		for _, asset := range inventory.Assets {
			rawAID := StableAssetID(asset)
			if rawAID == "" {
				continue
			}
			v2AID := V2StableAssetID(asset)
			legacyAID := LegacyStableAssetID(asset)
			productAID := canonicalAssetAID(aliases, rawAID, v2AID, legacyAID)
			if rawAID != productAID {
				if aliasSets[productAID] == nil {
					aliasSets[productAID] = make(map[string]struct{})
				}
				aliasSets[productAID][rawAID] = struct{}{}
			}
			if legacyAID != "" && legacyAID != productAID {
				if aliasSets[productAID] == nil {
					aliasSets[productAID] = make(map[string]struct{})
				}
				aliasSets[productAID][legacyAID] = struct{}{}
			}
			if v2AID != "" && v2AID != productAID {
				if aliasSets[productAID] == nil {
					aliasSets[productAID] = make(map[string]struct{})
				}
				aliasSets[productAID][v2AID] = struct{}{}
			}
			identityType := assetType(asset)
			principal := isPrincipalType(identityType)
			installKey := stableInstallKey(asset)
			iid := StableInstanceID(productAID, inventory.TerminalID, installKey)
			principalID := StablePrincipalID(productAID, inventory.TerminalID)
			lastSeen := firstTime(asset.LastSeen, inventory.ScannedAt)
			status := instanceStatus(asset)
			instance := Instance{
				IID: iid, AID: principalID, ProductAID: productAID, TerminalID: inventory.TerminalID,
				AppID: firstNonEmpty(asset.AppID, inventory.AppID), TeamID: firstNonEmpty(asset.TeamID, inventory.TeamID),
				Executable: firstNonEmpty(asset.Executable, asset.BinaryPath, asset.InstallPath),
				InstallKey: installKey, Version: asset.Version, Status: status,
				Running: asset.Running, LastSeen: lastSeen, Evidence: append([]string(nil), asset.Evidence...),
				ProxyStatus: asset.ProxyStatus, DiscoveryType: asset.AssetType,
			}
			instanceByID[iid] = instance

			if principal {
				identity := identityByID[principalID]
				if identity == nil {
					identity = &Identity{
						AID: principalID, PID: principalID, ProductAID: productAID, IID: iid,
						Name: firstNonEmpty(asset.DisplayName, asset.Name),
						Type: identityType, Principal: true, Category: asset.Category, AssetClass: asset.AssetClass,
						Publisher: assetPublisher(asset), Version: asset.Version,
						TrustState: trustState(asset), NativeIdentity: stableIdentitySeed(asset, identityType),
						LastSeen: lastSeen, Evidence: append([]string(nil), asset.Evidence...),
						Risk: assetRisk(asset), CredentialMode: credentialModeForAsset(asset),
					}
					identityByID[principalID] = identity
				}
				if lastSeen.After(identity.LastSeen) {
					identity.LastSeen = lastSeen
				}
				if identity.Version == "" {
					identity.Version = asset.Version
				}
				if identity.Publisher == "" {
					identity.Publisher = assetPublisher(asset)
				}
				if compareEvidence(trustState(asset), identity.TrustState) > 0 {
					identity.TrustState = trustState(asset)
				}
				identity.Risk = maxRisk(identity.Risk, assetRisk(asset))
				if identityType == "agent" {
					if appID := strings.TrimSpace(asset.AppID); appID != "" {
						if strongIdentitySeeds[principalID] == nil {
							strongIdentitySeeds[principalID] = make(map[string]struct{})
						}
						strongIdentitySeeds[principalID][strings.ToLower(appID)] = struct{}{}
					}
				}
				identity.CredentialMode = mergeCredentialMode(identity.CredentialMode, credentialModeForAsset(asset))
				if terminalSets[principalID] == nil {
					terminalSets[principalID] = make(map[string]struct{})
				}
				terminalSets[principalID][inventory.TerminalID] = struct{}{}
				for _, process := range inventory.Processes {
					if processMatchesAsset(process, asset) {
						activeExecutions[principalID]++
					}
				}
			}

			for _, resource := range resourcesForAsset(inventory.TerminalID, asset, principalID, identityType) {
				existing := resourceByID[resource.ResourceID]
				if existing == nil {
					copy := resource
					existing = &copy
					resourceByID[resource.ResourceID] = existing
					resourceCallers[resource.ResourceID] = make(map[string]struct{})
				}
				if resource.LastSeen.After(existing.LastSeen) {
					existing.LastSeen = resource.LastSeen
				}
				existing.RequestCount += resource.RequestCount
				if existing.Version == "" {
					existing.Version = resource.Version
				}
				if principal {
					resourceCallers[resource.ResourceID][principalID] = struct{}{}
				}
			}
		}
	}

	for _, identity := range identityByID {
		identity.AliasAIDs = sortedSet(aliasSets[identity.ProductAID])
		for _, id := range append([]string{identity.ProductAID}, identity.AliasAIDs...) {
			if meta, ok := metadataByKey[metadataKey("identity", id)]; ok {
				applyIdentityMetadata(identity, meta)
			}
		}
		if meta, ok := metadataByKey[metadataKey("identity", identity.AID)]; ok {
			applyIdentityMetadata(identity, meta)
		}
	}
	for _, meta := range metadataByKey {
		if meta.Kind != "resource" {
			continue
		}
		if resource := resourceByID[meta.ID]; resource != nil {
			applyResourceMetadata(resource, meta)
		}
	}

	for id, callers := range resourceCallers {
		resource := resourceByID[id]
		if resource == nil {
			continue
		}
		for aid := range callers {
			resource.CallerAIDs = append(resource.CallerAIDs, aid)
		}
		sort.Strings(resource.CallerAIDs)
		resource.CallerCount = len(resource.CallerAIDs)
	}

	identities := make([]Identity, 0, len(identityByID))
	resourcesByAID := make(map[string]int)
	for _, resource := range resourceByID {
		for _, aid := range resource.CallerAIDs {
			resourcesByAID[aid]++
		}
	}
	for _, identity := range identityByID {
		identity.InstanceCount = 0
		identity.RunningInstances = 0
		identity.ActiveExecutions = activeExecutions[identity.AID]
		identity.ResourceCount = resourcesByAID[identity.AID]
		identity.TerminalCount = len(terminalSets[identity.AID])
		identity.TerminalNames = sortedSet(terminalSets[identity.AID])
		identity.AliasAIDs = sortedSet(aliasSets[identity.ProductAID])
		if len(strongIdentitySeeds[identity.AID]) > 1 {
			identity.Conflict = true
			identity.TrustState = "candidate"
			identity.Status = "candidate"
			identity.Evidence = append(identity.Evidence, "多个原生 App ID 指向同一产品名，需要人工确认")
			identity.RecommendedAction = "review_identity_conflict"
		}
		if identity.Status == "" {
			if identity.Owner != "" {
				identity.Status = "managed"
			} else if identity.TrustState == "verified" {
				identity.Status = "verified"
			} else {
				identity.Status = "candidate"
			}
		}
		refreshIdentitySigningState(identity)
		identities = append(identities, *identity)
	}
	for _, instance := range instanceByID {
		if index := identityIndex(identities, instance.AID); index >= 0 {
			identities[index].InstanceCount++
			if instance.Running {
				identities[index].RunningInstances++
			}
		}
	}
	resources := make([]Resource, 0, len(resourceByID))
	for _, resource := range resourceByID {
		if resource.Status == "" {
			resource.Status = "registered"
		}
		if resource.TrustState == "" {
			resource.TrustState = "verified"
		}
		resources = append(resources, *resource)
	}
	instances := make([]Instance, 0, len(instanceByID))
	for _, instance := range instanceByID {
		instances = append(instances, instance)
	}
	sort.Slice(identities, func(i, j int) bool {
		if identities[i].Name == identities[j].Name {
			return identities[i].AID < identities[j].AID
		}
		return identities[i].Name < identities[j].Name
	})
	sort.Slice(instances, func(i, j int) bool {
		if instances[i].AID == instances[j].AID {
			return instances[i].TerminalID < instances[j].TerminalID
		}
		return instances[i].AID < instances[j].AID
	})
	sort.Slice(resources, func(i, j int) bool {
		if resources[i].Type == resources[j].Type {
			return resources[i].Name < resources[j].Name
		}
		return resources[i].Type < resources[j].Type
	})
	catalog := Catalog{Identities: identities, Instances: instances, Resources: resources}
	catalog.Summary = summarizeCatalog(catalog)
	return catalog
}

func V2StableAssetID(asset protocol.AgentAsset) string {
	if strings.TrimSpace(asset.Name) == "" && strings.TrimSpace(asset.DisplayName) == "" {
		return ""
	}
	typ := assetType(asset)
	native := normalizeIdentity(v2IdentitySeed(asset, typ))
	if native == "" {
		return ""
	}
	return "ag:a:local:" + typ + ":" + shortDigest("asset-v2", typ, native)
}

func ApplyCredentialModes(catalog *Catalog, managedHosts, agentPassHosts []string) {
	if catalog == nil {
		return
	}
	managed := make(map[string]struct{}, len(managedHosts))
	for _, host := range managedHosts {
		managed[strings.ToLower(strings.TrimSpace(host))] = struct{}{}
	}
	agentPass := make(map[string]struct{}, len(agentPassHosts))
	for _, host := range agentPassHosts {
		agentPass[strings.ToLower(strings.TrimSpace(host))] = struct{}{}
	}
	modesByAID := make(map[string]string)
	for index := range catalog.Resources {
		resource := &catalog.Resources[index]
		host := strings.ToLower(strings.TrimSpace(resource.Host))
		if _, ok := agentPass[host]; ok {
			resource.CredentialMode = "agent_pass"
		} else if _, ok := managed[host]; ok {
			resource.CredentialMode = "gateway_managed"
		}
		if resource.CredentialMode == "agent_owned" {
			continue
		}
		for _, aid := range resource.CallerAIDs {
			modesByAID[aid] = mergeCredentialMode(modesByAID[aid], resource.CredentialMode)
		}
	}
	for index := range catalog.Identities {
		identity := &catalog.Identities[index]
		if identity.CredentialMode != "agent_owned" {
			identity.CredentialMode = mergeCredentialMode(identity.CredentialMode, modesByAID[identity.AID])
		}
	}
	catalog.Summary = summarizeCatalog(*catalog)
}

func StableAssetID(asset protocol.AgentAsset) string {
	if strings.TrimSpace(asset.Name) == "" && strings.TrimSpace(asset.DisplayName) == "" {
		return ""
	}
	typ := assetType(asset)
	native := normalizeIdentity(stableIdentitySeed(asset, typ))
	if native == "" {
		return ""
	}
	digest := shortDigest("asset-v2", typ, native)
	return "ag:a:local:" + typ + ":" + digest
}

// LegacyStableAssetID preserves identities generated before the v2 identity
// rules. Historical decisions, policy references and metadata resolve through
// aliases after canonicalization.
func LegacyStableAssetID(asset protocol.AgentAsset) string {
	if strings.TrimSpace(asset.Name) == "" && strings.TrimSpace(asset.DisplayName) == "" {
		return ""
	}
	typ := assetType(asset)
	native := normalizeIdentity(legacyIdentitySeed(asset, typ))
	product := normalizeIdentity(firstNonEmpty(asset.DisplayName, asset.Name))
	digest := shortDigest("asset", typ, native, product)
	return "ag:a:local:" + typ + ":" + slug(firstNonEmpty(asset.Name, asset.DisplayName)) + "-" + digest
}

func v2IdentitySeed(asset protocol.AgentAsset, typ string) string {
	if typ == "agent" {
		if appID := strings.TrimSpace(asset.AppID); appID != "" {
			return "app:" + appID
		}
	}
	return legacyIdentitySeed(asset, typ)
}

func stableIdentitySeed(asset protocol.AgentAsset, typ string) string {
	endpoint := firstNonEmpty(asset.Details["endpoint"], asset.Details["url"])
	switch typ {
	case "agent":
		if product := normalizeProductName(firstNonEmpty(asset.DisplayName, asset.Name)); product != "" {
			return "product:" + product
		}
		if appID := strings.TrimSpace(asset.AppID); appID != "" {
			// Team ID is signing evidence, not a partition key. Missing or
			// rotating signing metadata must not create a new product AID.
			return "app:" + appID
		}
		return firstNonEmpty(asset.ExtensionID, asset.Name, asset.DisplayName)
	case "extension":
		return firstNonEmpty(asset.ExtensionID, asset.Identity, asset.Name, asset.DisplayName)
	case "model":
		return firstNonEmpty(endpoint, asset.Identity, asset.Name, asset.DisplayName)
	case "mcp":
		return firstNonEmpty(asset.Identity, endpoint, asset.Name, asset.DisplayName)
	case "rag", "a2a":
		return firstNonEmpty(endpoint, asset.Identity, asset.Name, asset.DisplayName)
	default:
		return firstNonEmpty(asset.Identity, asset.ExtensionID, asset.AppID, asset.TeamID, asset.Name, asset.DisplayName)
	}
}

func normalizeProductName(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	value = filepath.ToSlash(value)
	value = strings.TrimSuffix(value, "/")
	replacer := strings.NewReplacer(
		" — ", " ", " - ", " ", "_", " ", "-", " ", ".exe", "", ".cmd", "", ".bat", "",
	)
	value = replacer.Replace(value)
	return strings.Join(strings.Fields(value), " ")
}

func legacyIdentitySeed(asset protocol.AgentAsset, typ string) string {
	endpoint := firstNonEmpty(asset.Details["endpoint"], asset.Details["url"])
	switch typ {
	case "agent":
		if appID := strings.TrimSpace(asset.AppID); appID != "" {
			return "app:" + strings.TrimSpace(asset.TeamID) + ":" + appID
		}
		return firstNonEmpty(asset.Identity, asset.ExtensionID, asset.Name, asset.DisplayName)
	case "extension":
		return firstNonEmpty(asset.ExtensionID, asset.Identity, asset.Name, asset.DisplayName)
	case "model":
		return firstNonEmpty(endpoint, asset.Identity, asset.Name, asset.DisplayName)
	case "mcp":
		return firstNonEmpty(asset.Identity, endpoint, asset.Name, asset.DisplayName)
	case "rag", "a2a":
		return firstNonEmpty(endpoint, asset.Identity, asset.Name, asset.DisplayName)
	default:
		return firstNonEmpty(asset.Identity, asset.ExtensionID, asset.AppID, asset.TeamID, asset.Name, asset.DisplayName)
	}
}

func stableInstallKey(asset protocol.AgentAsset) string {
	return firstNonEmpty(
		asset.AppID,
		asset.ExtensionID,
		asset.Identity,
		asset.TeamID,
		asset.Executable,
		asset.BinaryPath,
		asset.Name,
		asset.DisplayName,
	)
}

func StableInstanceID(aid, terminalID, installKey string) string {
	digest := shortDigest("instance", aid, terminalID, normalizeIdentity(installKey))
	return "ag:i:" + digest
}

// StablePrincipalID creates the governance subject for one product deployment
// on one terminal. The product AID remains a family identifier; permissions,
// owners and signing authorization use this terminal-scoped principal.
func StablePrincipalID(productAID, terminalID string) string {
	productAID = strings.TrimSpace(productAID)
	terminalID = strings.TrimSpace(terminalID)
	if productAID == "" || terminalID == "" {
		return ""
	}
	return "ag:p:" + shortDigest("principal-v1", productAID, terminalID)
}

func canonicalAID(aliases []IdentityAlias, aid string) string {
	aid = strings.TrimSpace(aid)
	if aid == "" || len(aliases) == 0 {
		return aid
	}
	mapping := make(map[string]string, len(aliases))
	for _, item := range aliases {
		alias := strings.TrimSpace(item.AliasAID)
		canonical := strings.TrimSpace(item.CanonicalAID)
		if alias != "" && canonical != "" && alias != canonical {
			mapping[alias] = canonical
		}
	}
	current := aid
	seen := map[string]struct{}{current: {}}
	for range aliases {
		next := strings.TrimSpace(mapping[current])
		if next == "" {
			return current
		}
		if _, duplicate := seen[next]; duplicate {
			return current
		}
		seen[next] = struct{}{}
		current = next
	}
	return current
}

func canonicalAssetAID(aliases []IdentityAlias, candidates ...string) string {
	for _, candidate := range candidates {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" {
			continue
		}
		canonical := canonicalAID(aliases, candidate)
		if canonical != candidate {
			return canonical
		}
	}
	for _, candidate := range candidates {
		if strings.TrimSpace(candidate) != "" {
			return strings.TrimSpace(candidate)
		}
	}
	return ""
}

func StableResourceID(typ, native string) string {
	digest := shortDigest("resource", typ, normalizeIdentity(native))
	return "ag:r:local:" + typ + ":" + digest
}

func StableExecutionID(iid string, pid int, process string) string {
	return StableExecutionIDWithEvidence(iid, pid, process, "", "", "")
}

func StableExecutionIDWithEvidence(iid string, pid int, process, processStart, executableHash, bootID string) string {
	if iid == "" {
		return ""
	}
	return "ag:e:" + shortDigest(
		"execution", iid, strconv.Itoa(pid), normalizeIdentity(process),
		strings.TrimSpace(processStart), strings.ToLower(strings.TrimSpace(executableHash)),
		strings.TrimSpace(bootID),
	)
}

func StableTaskID(eid, sessionID string) string {
	if eid == "" || sessionID == "" {
		return ""
	}
	return "ag:t:" + shortDigest("task", eid, sessionID)
}

func resourcesForAsset(terminalID string, asset protocol.AgentAsset, aid, typ string) []Resource {
	lastSeen := firstTime(asset.LastSeen, time.Time{})
	version := asset.Version
	var result []Resource
	seen := make(map[string]struct{})
	add := func(resourceType, name, endpoint, host, path string, requests int) {
		native := endpoint
		if native == "" {
			native = firstNonEmpty(host, asset.Identity, asset.Name, asset.DisplayName)
		}
		resourceType = normalizeResourceType(resourceType)
		id := StableResourceID(resourceType, native)
		if _, ok := seen[id]; ok {
			return
		}
		seen[id] = struct{}{}
		result = append(result, Resource{
			ResourceID: id, AID: aid, Name: firstNonEmpty(name, host, asset.DisplayName, asset.Name),
			Type: resourceType, Protocol: protocolForResourceType(resourceType),
			Endpoint: endpoint, Host: host, Path: path, Version: version,
			Capabilities: append([]string(nil), asset.Capabilities...),
			Status:       "registered", TrustState: trustState(asset), RequestCount: requests,
			LastSeen: lastSeen, PolicyMode: "observe", CredentialMode: credentialModeForAsset(asset),
		})
	}

	serviceHost := ""
	if isResourceAsset(typ) {
		endpoint := firstNonEmpty(asset.Details["endpoint"], asset.Details["url"])
		host, path := endpointParts(endpoint)
		serviceHost = host
		if endpoint != "" || len(asset.DomainObservations) == 0 && len(asset.ObservedDomains) == 0 {
			add(typ, firstNonEmpty(asset.DisplayName, asset.Name), endpoint, host, path, asset.NetworkRequests)
		}
	}
	for _, observation := range asset.DomainObservations {
		host := strings.ToLower(strings.TrimSpace(observation.Host))
		if host == "" {
			continue
		}
		resourceType := observedResourceType(host, typ, serviceHost)
		add(resourceType, host, "https://"+host, host, "", observation.RequestCount)
	}
	for _, host := range asset.ObservedDomains {
		host = strings.ToLower(strings.TrimSpace(host))
		if host == "" {
			continue
		}
		resourceType := observedResourceType(host, typ, serviceHost)
		add(resourceType, host, "https://"+host, host, "", 0)
	}
	if len(result) == 0 && isResourceAsset(typ) {
		add(typ, firstNonEmpty(asset.DisplayName, asset.Name), "", "", "", 0)
	}
	_ = terminalID
	return result
}

func observedResourceType(host, contextType, serviceHost string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	serviceHost = strings.ToLower(strings.TrimSpace(serviceHost))
	if host != "" && host == serviceHost && isResourceAsset(contextType) {
		return contextType
	}
	if isKnownModelHost(host) {
		return "model"
	}
	if contextType == "model" {
		return "model"
	}
	return "endpoint"
}

func isKnownModelHost(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	for _, suffix := range []string{
		"api.openai.com",
		"api.anthropic.com",
		"api.deepseek.com",
		"generativelanguage.googleapis.com",
		"openai.azure.com",
	} {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}

func summarizeCatalog(catalog Catalog) CatalogSummary {
	summary := CatalogSummary{
		Identities: len(catalog.Identities), Resources: len(catalog.Resources),
	}
	typeCounts := make(map[string]int)
	protocols := make(map[string]*ProtocolStat)
	for _, identity := range catalog.Identities {
		typeCounts[identity.Type]++
		if identity.TrustState == "verified" || identity.TrustState == "confirmed" {
			summary.VerifiedIdentities++
		}
		if identity.Owner != "" {
			summary.OwnedIdentities++
		}
		if identity.Status == "managed" {
			summary.ManagedIdentities++
		}
		if identity.SigningEligible {
			summary.SigningEligible++
		}
		if identity.SigningEnabled {
			summary.SigningEnabled++
		}
		if identity.Status == "unresolved" || identity.Status == "candidate" {
			summary.Unresolved++
		}
		switch identity.CredentialMode {
		case "agent_owned":
			summary.AgentOwnedCredentials++
		case "gateway_managed", "agent_pass":
			summary.GatewayCredentials++
		default:
			summary.UnknownCredentials++
		}
		if identity.GrantCount == 0 || identity.PolicyMode != "protect" {
			summary.Unprotected++
		}
		summary.RunningInstances += identity.RunningInstances
	}
	for _, resource := range catalog.Resources {
		stat := protocols[resource.Type]
		if stat == nil {
			stat = &ProtocolStat{Protocol: resource.Type}
			protocols[resource.Type] = stat
		}
		stat.Total++
		stat.Observed++
		switch resource.CredentialMode {
		case "agent_owned":
			summary.AgentOwnedCredentials++
		case "gateway_managed", "agent_pass":
			summary.GatewayCredentials++
		default:
			summary.UnknownCredentials++
		}
		if resource.PolicyMode == "protect" {
			summary.ProtectedResources++
			stat.Protected++
		}
		if resource.CallerCount > 0 {
			stat.Granted++
		}
	}
	summary.UnprotectedResources = summary.Resources - summary.ProtectedResources
	if summary.Identities > 0 {
		summary.CoveragePercent = float64(summary.ManagedIdentities) / float64(summary.Identities) * 100
	}
	for name, count := range typeCounts {
		summary.ByType = append(summary.ByType, CountItem{Name: name, Count: count})
	}
	sort.Slice(summary.ByType, func(i, j int) bool { return summary.ByType[i].Name < summary.ByType[j].Name })
	for _, item := range protocols {
		summary.ProtocolCoverage = append(summary.ProtocolCoverage, *item)
	}
	sort.Slice(summary.ProtocolCoverage, func(i, j int) bool {
		return summary.ProtocolCoverage[i].Protocol < summary.ProtocolCoverage[j].Protocol
	})
	return summary
}

func assetType(asset protocol.AgentAsset) string {
	category := strings.ToLower(strings.TrimSpace(asset.Category))
	class := strings.ToLower(strings.TrimSpace(asset.AssetClass))
	kind := strings.ToLower(strings.TrimSpace(asset.AssetType))

	switch category {
	case "a2a_agent":
		return "a2a"
	case "mcp_server", "mcp_service":
		return "mcp"
	case "rag_platform", "rag_component", "vector_database", "embedding_service":
		return "rag"
	case "model_runtime":
		return "model"
	case "skill", "agent_skill":
		return "skill"
	case "ai_command", "ai_agent_definition", "ai_plugin", "ai_hook", "ai_instruction",
		"ai_output_style", "ai_artifact", "ai_secret_exposure", "model_artifact", "ai_workspace":
		return "artifact"
	case "cli_agent", "desktop_assistant", "browser_agent", "web_tool":
		return "agent"
	case "ide_extension", "ai_browser_extension":
		return "extension"
	}

	switch class {
	case "agent":
		return "agent"
	case "mcp_server":
		return "mcp"
	case "rag_component":
		return "rag"
	case "model_runtime":
		return "model"
	case "agent_skill":
		return "skill"
	case "browser_extension", "editor_extension":
		return "extension"
	case "ai_artifact":
		return "artifact"
	}

	switch kind {
	case "agent_card":
		return "a2a"
	case "skill":
		return "skill"
	case "artifact":
		return "artifact"
	}

	if isKnownModelName(firstNonEmpty(asset.Name, asset.DisplayName)) {
		return "model"
	}
	return "asset"
}

func isKnownModelName(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	for _, provider := range []string{"openai", "anthropic", "deepseek", "gemini", "ollama", "bedrock", "qwen", "doubao"} {
		if strings.Contains(value, provider) {
			return true
		}
	}
	return false
}

func isPrincipalType(value string) bool {
	return value == "agent"
}

func processMatchesAsset(process protocol.AgentProcess, asset protocol.AgentAsset) bool {
	processPath := normalizeIdentity(process.Executable)
	if processPath == "" {
		return false
	}
	for _, candidate := range []string{asset.Executable, asset.BinaryPath} {
		candidate = normalizeIdentity(candidate)
		if candidate == "" {
			continue
		}
		if processPath == candidate || path.Base(processPath) == path.Base(candidate) {
			return true
		}
	}
	return false
}

func sortedSet(values map[string]struct{}) []string {
	result := make([]string, 0, len(values))
	for value := range values {
		if strings.TrimSpace(value) != "" {
			result = append(result, value)
		}
	}
	sort.Strings(result)
	return result
}

func isResourceAsset(typ string) bool {
	return typ == "a2a" || typ == "mcp" || typ == "rag" || typ == "model"
}

func normalizeResourceType(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "a2a":
		return "a2a"
	case "mcp", "mcp_server", "mcp_server_tool":
		return "mcp"
	case "rag", "rag_collection", "rag_component":
		return "rag"
	case "model", "model_runtime", "model_api":
		return "model"
	default:
		return "endpoint"
	}
}

func protocolForResourceType(typ string) string {
	switch typ {
	case "a2a":
		return "a2a"
	case "mcp":
		return "mcp"
	case "rag":
		return "http"
	case "model":
		return "https"
	default:
		return "tcp"
	}
}

func endpointParts(raw string) (string, string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", ""
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", ""
	}
	return strings.ToLower(parsed.Hostname()), parsed.EscapedPath()
}

func assetPublisher(asset protocol.AgentAsset) string {
	for _, key := range []string{"publisher", "vendor", "manufacturer"} {
		if value := strings.TrimSpace(asset.Details[key]); value != "" {
			return value
		}
	}
	return strings.TrimSpace(asset.TeamID)
}

func trustState(asset protocol.AgentAsset) string {
	switch strings.ToLower(strings.TrimSpace(asset.Confidence)) {
	case "confirmed", "verified":
		return "verified"
	case "possible", "candidate":
		return "candidate"
	case "ghost":
		return "unresolved"
	default:
		if asset.Running {
			return "verified"
		}
		return "candidate"
	}
}

func instanceStatus(asset protocol.AgentAsset) string {
	if asset.Running {
		return "active"
	}
	if strings.EqualFold(asset.Liveness, "inactive") {
		return "inactive"
	}
	return "declared"
}

func assetRisk(asset protocol.AgentAsset) string {
	if asset.Risk == nil {
		return "low"
	}
	if len(asset.Risk.AuditSignals) > 0 || len(asset.Risk.Factors) > 0 || len(asset.Risk.EnvNames) > 0 || len(asset.Risk.HeaderNames) > 0 {
		return "medium"
	}
	return "low"
}

func credentialModeForAsset(asset protocol.AgentAsset) string {
	if value := strings.ToLower(strings.TrimSpace(asset.Details["credential_mode"])); value != "" {
		switch value {
		case "agent_owned", "gateway_managed", "agent_pass", "unknown":
			return value
		}
	}
	if asset.Risk == nil {
		return "unknown"
	}
	values := append([]string(nil), asset.Risk.EnvNames...)
	values = append(values, asset.Risk.HeaderNames...)
	for _, value := range values {
		value = strings.ToLower(strings.TrimSpace(value))
		if strings.Contains(value, "api_key") || strings.Contains(value, "token") ||
			strings.Contains(value, "secret") || strings.Contains(value, "credential") ||
			strings.Contains(value, "authorization") {
			return "agent_owned"
		}
	}
	return "unknown"
}

func mergeCredentialMode(current, next string) string {
	if current == "agent_owned" || next == "agent_owned" {
		return "agent_owned"
	}
	if current == "agent_pass" || next == "agent_pass" {
		return "agent_pass"
	}
	if current == "gateway_managed" || next == "gateway_managed" {
		return "gateway_managed"
	}
	return "unknown"
}

func applyIdentityMetadata(identity *Identity, meta Metadata) {
	identity.Owner = meta.Owner
	identity.BusinessUnit = meta.BusinessUnit
	identity.Tags = append([]string(nil), meta.Tags...)
	identity.SigningEnabled = meta.SigningEnabled
	identity.SigningUpdatedAt = meta.UpdatedAt
	if strings.TrimSpace(meta.Status) != "" {
		identity.Status = strings.TrimSpace(meta.Status)
	}
}

func refreshIdentitySigningState(identity *Identity) {
	if identity == nil {
		return
	}
	reason := ""
	switch {
	case identity.Type != "agent" || !identity.Principal:
		reason = "只有确认后的 AI 智能体可以启用进程证明签名"
	case identity.TrustState != "verified" && identity.TrustState != "confirmed":
		reason = "身份证据尚未确认"
	case strings.TrimSpace(identity.Owner) == "":
		reason = "需要先指定负责人"
	case identity.Status != "managed":
		reason = "身份需处于正常纳管状态"
	}
	identity.SigningEligible = reason == ""
	identity.SigningReason = reason
	if !identity.SigningEligible {
		identity.SigningEnabled = false
	}
	switch {
	case identity.SigningEnabled:
		identity.SigningStatus = "enabled"
	case identity.SigningEligible:
		identity.SigningStatus = "eligible"
	default:
		identity.SigningStatus = "ineligible"
	}
}

func identitiesFromMap(identities map[string]*Identity) []*Identity {
	result := make([]*Identity, 0, len(identities))
	for _, identity := range identities {
		result = append(result, identity)
	}
	return result
}

func identityForMetadata(identities []*Identity, id string) *Identity {
	id = strings.TrimSpace(id)
	for _, identity := range identities {
		if identity.AID == id || containsFold(identity.AliasAIDs, id) || identity.NativeIdentity == id {
			return identity
		}
	}
	return nil
}

func applyResourceMetadata(resource *Resource, meta Metadata) {
	resource.Owner = meta.Owner
	resource.BusinessUnit = meta.BusinessUnit
	resource.Tags = append([]string(nil), meta.Tags...)
	if strings.TrimSpace(meta.Status) != "" {
		resource.Status = strings.TrimSpace(meta.Status)
	}
}

func metadataKey(kind, id string) string {
	return strings.ToLower(strings.TrimSpace(kind)) + "\x00" + strings.TrimSpace(id)
}

func identityIndex(identities []Identity, aid string) int {
	for index := range identities {
		if identities[index].AID == aid {
			return index
		}
	}
	return -1
}

func maxRisk(left, right string) string {
	rank := func(value string) int {
		switch value {
		case "high":
			return 3
		case "medium":
			return 2
		case "low":
			return 1
		default:
			return 0
		}
	}
	if rank(right) > rank(left) {
		return right
	}
	return left
}

func compareEvidence(left, right string) int {
	rank := map[string]int{"unresolved": 0, "candidate": 1, "possible": 1, "confirmed": 2, "verified": 2}
	return rank[left] - rank[right]
}

func firstTime(values ...time.Time) time.Time {
	for _, value := range values {
		if !value.IsZero() {
			return value
		}
	}
	return time.Time{}
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func normalizeIdentity(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	value = filepath.ToSlash(value)
	value = strings.TrimSuffix(value, "/")
	return value
}

func shortDigest(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:8])
}

func slug(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	var builder strings.Builder
	dash := false
	for _, char := range value {
		if unicode.IsLetter(char) || unicode.IsDigit(char) {
			builder.WriteRune(char)
			dash = false
		} else if !dash && builder.Len() > 0 {
			builder.WriteByte('-')
			dash = true
		}
		if builder.Len() >= 32 {
			break
		}
	}
	result := strings.Trim(builder.String(), "-")
	if result == "" {
		return "asset"
	}
	return result
}
