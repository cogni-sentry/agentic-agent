package accesscontrol

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"agentic-agent/internal/protocol"
)

type Repository interface {
	LoadAgentInventory(terminalID string) (protocol.AgentInventory, bool, error)
	LoadAgentInventories() ([]protocol.AgentInventory, error)
	RecordAccessDecision(Decision) error
	LoadAccessDecisions(DecisionFilter) (DecisionPage, error)
	LoadAccessDecision(string) (Decision, bool, error)
	LoadAccessMetadata() ([]Metadata, error)
	LoadIdentityAliases() ([]IdentityAlias, error)
	LoadActiveAccessRevocations(now time.Time) ([]Revocation, error)
	LoadActiveApprovalGrants(now time.Time) ([]ApprovalGrant, error)
}

type Subject struct {
	AID                  string
	ProductAID           string
	AliasAIDs            []string
	IID                  string
	EID                  string
	TID                  string
	Name                 string
	Type                 string
	TerminalID           string
	AppID                string
	Environment          string
	ProcessPath          string
	ProcessStart         string
	ExecutableHash       string
	BootID               string
	ProcessVerified      bool
	ProcessProofAID      string
	ProcessProofMismatch bool
	FlowID               string
	Resolved             bool
}

type RequestFacts struct {
	TerminalID      string
	AppID           string
	TeamID          string
	Environment     string
	ProcessPath     string
	ProcessStart    string
	ExecutableHash  string
	BootID          string
	ProcessVerified bool
	ProcessProofAID string
	PID             int
	FlowID          string
	ChatSessionID   string
	Method          string
	Host            string
	Path            string
	Scheme          string
	MCPMethod       string
	MCPTool         string
	MCPResource     string
	MCPSessionID    string
	RAGCollection   string
	A2ATaskID       string
	A2ASkill        string
	ModelDeployment string
}

type Service struct {
	mu          sync.RWMutex
	repo        Repository
	policy      PolicyDocument
	revision    string
	inventories map[string]cachedInventory
	metadata    cachedMetadata
	aliases     cachedAliases
	revocations cachedRevocations
	approvals   cachedApprovals
}

type cachedInventory struct {
	value protocol.AgentInventory
	found bool
	at    time.Time
	err   error
}

type cachedMetadata struct {
	items []Metadata
	at    time.Time
	err   error
}

type cachedAliases struct {
	items []IdentityAlias
	at    time.Time
	err   error
}

type cachedRevocations struct {
	items []Revocation
	at    time.Time
	err   error
}

type cachedApprovals struct {
	items []ApprovalGrant
	at    time.Time
	err   error
}

func NewService(repo Repository) *Service {
	policy, _ := NormalizePolicy(json.RawMessage(`{"mode":"observe","rules":[]}`))
	return &Service{repo: repo, policy: policy, inventories: make(map[string]cachedInventory)}
}

func (s *Service) SetRepository(repo Repository) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.repo = repo
	s.inventories = make(map[string]cachedInventory)
	s.metadata = cachedMetadata{}
	s.aliases = cachedAliases{}
	s.revocations = cachedRevocations{}
	s.approvals = cachedApprovals{}
}

func (s *Service) SetPolicy(document PolicyDocument, revision string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.policy = document
	s.revision = strings.TrimSpace(revision)
}

func (s *Service) Policy() (PolicyDocument, string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.policy, s.revision
}

func (s *Service) InvalidateTerminal(terminalID string) {
	s.mu.Lock()
	delete(s.inventories, strings.TrimSpace(terminalID))
	s.mu.Unlock()
}

func (s *Service) InvalidateMetadata() {
	s.mu.Lock()
	s.metadata = cachedMetadata{}
	s.aliases = cachedAliases{}
	s.revocations = cachedRevocations{}
	s.approvals = cachedApprovals{}
	s.mu.Unlock()
}

func (s *Service) Catalog(ctx context.Context) (Catalog, error) {
	inventories, err := s.allInventories(ctx)
	if err != nil {
		return Catalog{}, err
	}
	return s.CatalogForInventories(ctx, inventories)
}

func (s *Service) CatalogForInventories(ctx context.Context, inventories []protocol.AgentInventory) (Catalog, error) {
	metadata, _ := s.loadMetadata(ctx)
	aliases, _ := s.loadAliases(ctx)
	catalog := BuildCatalogWithAliases(inventories, metadata, aliases)
	policy, _ := s.Policy()
	applyPolicyCoverage(&catalog, policy)
	return catalog, nil
}

func (s *Service) Evaluate(ctx context.Context, facts RequestFacts) Decision {
	started := time.Now()
	subject := s.resolveSubject(ctx, facts)
	action, resource := classifyRequest(facts)
	policy, revision := s.Policy()
	metadata, _ := s.loadMetadata(ctx)
	revocations, _ := s.loadRevocations(ctx)
	approvals, _ := s.loadApprovals(ctx)
	trace := DecisionTrace{
		SubjectResolved:      subject.Resolved,
		ResourceResolved:     resource.ResourceID != "",
		ProcessProofVerified: subject.ProcessVerified,
		ProcessProofMismatch: subject.ProcessProofMismatch,
		TaskInferred: facts.ChatSessionID == "" && facts.MCPSessionID == "" &&
			facts.A2ATaskID == "" && facts.FlowID != "",
	}
	policyDecision := "allow"
	policyReason := "no matching access rule"
	defaultApplied := true
	var matched []string
	denyMatched := false
	denyRuleID := ""
	approvalRuleID := ""

	for _, rule := range policy.Rules {
		result := RuleResult{RuleID: rule.ID, Effect: rule.Effect}
		if rule.Matches(subject, resource, action) {
			result.Matched = true
			if rule.RequireApproval {
				result.Reason = "approval required"
			}
			matched = append(matched, rule.ID)
			defaultApplied = false
			if rule.Effect == "deny" {
				denyMatched = true
				denyRuleID = rule.ID
				policyDecision = "deny"
				policyReason = "matched deny rule " + rule.ID
			} else if !denyMatched {
				if rule.RequireApproval {
					approvalRuleID = rule.ID
					policyDecision = "review"
					policyReason = "approval required by rule " + rule.ID
				} else {
					policyDecision = "allow"
					policyReason = "matched allow rule " + rule.ID
				}
			}
		}
		trace.RuleResults = append(trace.RuleResults, result)
	}

	if revocation := activeRevocation(revocations, subject, time.Now().UTC()); revocation != nil {
		policyDecision = "deny"
		policyReason = "revoked by " + revocation.Scope + " policy"
		trace.RevokedBy = revocation.RevocationID
		defaultApplied = false
	}
	if meta := metadataForIdentity(metadata, subject.AID); meta.Status == "suspended" || meta.Status == "revoked" {
		policyDecision = "deny"
		policyReason = "identity status is " + meta.Status
		trace.Metadata = meta
		defaultApplied = false
	}
	if policyDecision == "review" {
		if len(approvals) == 0 && s.repo != nil {
			approvals, _ = s.repo.LoadActiveApprovalGrants(time.Now().UTC())
		}
		if approval := activeApproval(approvals, subject, action, resource, time.Now().UTC()); approval != nil {
			policyDecision = "allow"
			policyReason = "approved by " + approval.ApprovalID
			approvalRuleID = ""
		}
	}
	if policyDecision == "allow" && policy.Mode == ModeProtect && defaultApplied {
		policyDecision = "deny"
		policyReason = "protect mode denies an unmatched request"
	}
	if !subject.Resolved {
		if policy.Mode == ModeProtect {
			policyDecision = "deny"
			policyReason = "protect mode requires a resolved stable identity"
		}
	}
	if denyMatched {
		policyReason = "matched deny rule " + denyRuleID
	} else if approvalRuleID != "" && policyDecision != "deny" {
		policyDecision = "review"
		policyReason = "approval required by rule " + approvalRuleID
	}

	decision := policyDecision
	reason := policyReason
	enforcedDeny := trace.RevokedBy != "" || trace.Metadata.Status == "suspended" || trace.Metadata.Status == "revoked"
	if policy.Mode == ModeObserve && !enforcedDeny {
		decision = "allow"
		switch {
		case policyDecision == "deny":
			reason = "observe mode would deny: " + policyReason
		case defaultApplied && !subject.Resolved:
			reason = "unresolved subject allowed by observe mode"
		case defaultApplied:
			reason = "observe mode allows unmatched request"
		default:
			reason = "observe mode observed: " + policyReason
		}
	}
	trace.DefaultApplied = defaultApplied
	trace.WouldDecision = policyDecision
	trace.WouldReason = policyReason
	trace.EnforcementMode = policy.Mode
	traceJSON, _ := json.Marshal(trace)
	result := Decision{
		DecisionID: "ag:d:" + strconv.FormatInt(started.UnixNano(), 36) + ":" + shortDigest(subject.AID, facts.TerminalID, facts.Host, facts.Path),
		OccurredAt: started.UTC(), TerminalID: facts.TerminalID, FlowID: facts.FlowID,
		TID: subject.TID, AID: subject.AID, IID: subject.IID, EID: subject.EID,
		IdentityName: subject.Name, IdentityType: subject.Type, AppID: facts.AppID, ProcessPath: facts.ProcessPath,
		ProcessStart: subject.ProcessStart, ExecutableHash: subject.ExecutableHash, BootID: subject.BootID,
		Action: action, ResourceID: resource.ResourceID, ResourceName: resource.Name, ResourceType: resource.Type,
		Host: facts.Host, Method: facts.Method, Path: facts.Path, Decision: decision, Reason: reason,
		MatchedRules: matched, PolicyMode: policy.Mode, PolicyRevision: revision,
		LatencyMS: float64(time.Since(started).Microseconds()) / 1000, Trace: traceJSON,
	}
	if s.repo != nil {
		if err := s.repo.RecordAccessDecision(result); err != nil {
			log.Printf("record access decision %s: %v", result.DecisionID, err)
		}
	}
	return result
}

func (s *Service) resolveSubject(ctx context.Context, facts RequestFacts) Subject {
	subject := Subject{
		TerminalID: facts.TerminalID, AppID: facts.AppID, Environment: facts.Environment,
		ProcessPath:  facts.ProcessPath,
		ProcessStart: facts.ProcessStart, ExecutableHash: facts.ExecutableHash,
		BootID: facts.BootID, ProcessVerified: facts.ProcessVerified, FlowID: facts.FlowID,
	}
	inventory, found := s.inventory(ctx, facts.TerminalID)
	if !found {
		return subject
	}
	asset, ok := matchInventoryAsset(inventory, facts.AppID, facts.ProcessPath)
	if !ok {
		return subject
	}
	rawAID := StableAssetID(asset)
	v2AID := V2StableAssetID(asset)
	legacyAID := LegacyStableAssetID(asset)
	aliases, _ := s.loadAliases(ctx)
	productAID := canonicalAssetAID(aliases, rawAID, v2AID, legacyAID)
	installKey := stableInstallKey(asset)
	iid := StableInstanceID(productAID, facts.TerminalID, installKey)
	principalID := StablePrincipalID(productAID, facts.TerminalID)
	eid := StableExecutionIDWithEvidence(
		iid, facts.PID, facts.ProcessPath, facts.ProcessStart, facts.ExecutableHash, facts.BootID,
	)
	tid := StableTaskID(eid, firstNonEmpty(facts.ChatSessionID, facts.MCPSessionID, facts.A2ATaskID, facts.FlowID))
	subject.AID = principalID
	subject.ProductAID = productAID
	for _, alias := range []string{rawAID, v2AID, legacyAID} {
		alias = strings.TrimSpace(alias)
		if alias != "" && alias != principalID && !containsFold(subject.AliasAIDs, alias) {
			subject.AliasAIDs = append(subject.AliasAIDs, alias)
		}
	}
	subject.IID = iid
	subject.EID = eid
	subject.TID = tid
	subject.Name = firstNonEmpty(asset.DisplayName, asset.Name)
	subject.Type = assetType(asset)
	subject.Resolved = true
	if facts.ProcessVerified && strings.TrimSpace(facts.ProcessProofAID) != "" {
		signedAID := strings.TrimSpace(facts.ProcessProofAID)
		if signedAID != principalID && signedAID != productAID && !containsFold(subject.AliasAIDs, signedAID) {
			subject.ProcessVerified = false
			subject.ProcessProofMismatch = true
			subject.Resolved = false
		}
	}
	return subject
}

func (s *Service) inventory(ctx context.Context, terminalID string) (protocol.AgentInventory, bool) {
	terminalID = strings.TrimSpace(terminalID)
	if terminalID == "" {
		return protocol.AgentInventory{}, false
	}
	s.mu.RLock()
	cached, ok := s.inventories[terminalID]
	s.mu.RUnlock()
	if ok && time.Since(cached.at) < 30*time.Second {
		return cached.value, cached.found
	}
	if s.repo == nil {
		return protocol.AgentInventory{}, false
	}
	value, found, err := s.repo.LoadAgentInventory(terminalID)
	s.mu.Lock()
	s.inventories[terminalID] = cachedInventory{value: value, found: found, at: time.Now(), err: err}
	s.mu.Unlock()
	return value, found
}

func (s *Service) allInventories(ctx context.Context) ([]protocol.AgentInventory, error) {
	if s.repo == nil {
		return nil, nil
	}
	return s.repo.LoadAgentInventories()
}

func (s *Service) loadMetadata(ctx context.Context) ([]Metadata, error) {
	s.mu.RLock()
	cached := s.metadata
	s.mu.RUnlock()
	if time.Since(cached.at) < 15*time.Second {
		return cached.items, cached.err
	}
	if s.repo == nil {
		return nil, nil
	}
	items, err := s.repo.LoadAccessMetadata()
	s.mu.Lock()
	s.metadata = cachedMetadata{items: items, at: time.Now(), err: err}
	s.mu.Unlock()
	return items, err
}

func (s *Service) loadAliases(ctx context.Context) ([]IdentityAlias, error) {
	s.mu.RLock()
	cached := s.aliases
	s.mu.RUnlock()
	if time.Since(cached.at) < 15*time.Second {
		return cached.items, cached.err
	}
	if s.repo == nil {
		return nil, nil
	}
	items, err := s.repo.LoadIdentityAliases()
	s.mu.Lock()
	s.aliases = cachedAliases{items: items, at: time.Now(), err: err}
	s.mu.Unlock()
	return items, err
}

func (s *Service) loadRevocations(ctx context.Context) ([]Revocation, error) {
	s.mu.RLock()
	cached := s.revocations
	s.mu.RUnlock()
	if time.Since(cached.at) < 5*time.Second {
		return cached.items, cached.err
	}
	if s.repo == nil {
		return nil, nil
	}
	items, err := s.repo.LoadActiveAccessRevocations(time.Now().UTC())
	s.mu.Lock()
	s.revocations = cachedRevocations{items: items, at: time.Now(), err: err}
	s.mu.Unlock()
	return items, err
}

func (s *Service) loadApprovals(ctx context.Context) ([]ApprovalGrant, error) {
	s.mu.RLock()
	cached := s.approvals
	s.mu.RUnlock()
	if time.Since(cached.at) < 5*time.Second {
		return cached.items, cached.err
	}
	if s.repo == nil {
		return nil, nil
	}
	items, err := s.repo.LoadActiveApprovalGrants(time.Now().UTC())
	s.mu.Lock()
	s.approvals = cachedApprovals{items: items, at: time.Now(), err: err}
	s.mu.Unlock()
	return items, err
}

func matchInventoryAsset(inventory protocol.AgentInventory, appID, processPath string) (protocol.AgentAsset, bool) {
	best := -1
	var result protocol.AgentAsset
	for _, asset := range inventory.Assets {
		score := 0
		if appID != "" && strings.EqualFold(strings.TrimSpace(asset.AppID), strings.TrimSpace(appID)) {
			score += 100
		}
		if strings.EqualFold(strings.TrimSpace(inventory.AppID), strings.TrimSpace(appID)) && asset.AssetClass == "agent" {
			score += 30
		}
		candidates := []string{asset.Executable, asset.BinaryPath, asset.InstallPath}
		for _, candidate := range candidates {
			if processPath != "" && strings.EqualFold(strings.TrimSpace(candidate), strings.TrimSpace(processPath)) {
				score += 80
				break
			}
		}
		if processPath != "" && strings.EqualFold(path.Base(strings.ReplaceAll(asset.Executable, "\\", "/")), path.Base(strings.ReplaceAll(processPath, "\\", "/"))) {
			score += 40
		}
		if score > best {
			best = score
			result = asset
		}
	}
	return result, best > 0
}

func classifyRequest(facts RequestFacts) (string, Resource) {
	host := strings.ToLower(strings.TrimSpace(facts.Host))
	requestPath := strings.TrimSpace(facts.Path)
	lowerPath := strings.ToLower(requestPath)
	action := "net.connect"
	resourceType := "endpoint"
	detail := ""
	switch {
	case strings.Contains(lowerPath, "/mcp") || strings.Contains(lowerPath, "/sse"):
		action, resourceType = mcpAction(facts.MCPMethod), "mcp"
		detail = firstNonEmpty(facts.MCPTool, facts.MCPResource)
	case strings.Contains(lowerPath, "/a2a") || strings.Contains(lowerPath, "agent-card"):
		action, resourceType = "a2a.invoke", "a2a"
		if strings.Contains(lowerPath, "/tasks/") && strings.EqualFold(facts.Method, "GET") {
			action = "a2a.read_task"
		}
		detail = firstNonEmpty(facts.A2ASkill, facts.A2ATaskID)
	case strings.Contains(lowerPath, "/rag") || strings.Contains(lowerPath, "/retrieval") ||
		strings.Contains(lowerPath, "/knowledge") || strings.Contains(lowerPath, "/collections"):
		action, resourceType = "rag.search", "rag"
		if strings.Contains(lowerPath, "download") || strings.Contains(lowerPath, "/documents/") {
			action = "rag.download_document"
		}
		detail = facts.RAGCollection
	case isModelRequest(host, lowerPath):
		action, resourceType = "model.invoke", "model"
		detail = facts.ModelDeployment
	}
	native := host + "\x00" + requestPath
	if detail != "" {
		native += "\x00" + detail
	}
	resourceID := StableResourceID(resourceType, native)
	name := host
	if detail != "" {
		name = firstNonEmpty(host, resourceType) + "/" + detail
	}
	if host == "" {
		name = resourceType + " " + requestPath
	}
	return action, Resource{
		ResourceID: resourceID, Name: name, Type: resourceType,
		Protocol: protocolForResourceType(resourceType), Endpoint: facts.Scheme + "://" + host + requestPath,
		Host: host, Path: requestPath, Capability: detail, Status: "observed", TrustState: "verified",
	}
}

func mcpAction(method string) string {
	switch strings.ToLower(strings.TrimSpace(method)) {
	case "tools/list", "list_tools":
		return "mcp.list_tools"
	case "resources/read", "read_resource":
		return "mcp.read_resource"
	default:
		return "mcp.call_tool"
	}
}

func isModelRequest(host, lowerPath string) bool {
	if strings.Contains(lowerPath, "/chat/completions") ||
		strings.Contains(lowerPath, "/responses") ||
		strings.Contains(lowerPath, "/embeddings") {
		return true
	}
	if strings.Contains(lowerPath, "/messages") {
		return strings.Contains(host, "anthropic.com")
	}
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

func activeRevocation(items []Revocation, subject Subject, now time.Time) *Revocation {
	for index := range items {
		item := &items[index]
		if item.ExpiresAt != nil && !item.ExpiresAt.After(now) {
			continue
		}
		switch item.Scope {
		case ScopeTermID:
			if item.TargetID == subject.TerminalID {
				return item
			}
		case ScopeAID:
			if item.TargetID == subject.AID || item.TargetID == subject.ProductAID ||
				containsFold(subject.AliasAIDs, item.TargetID) {
				return item
			}
		case ScopeIID:
			if item.TargetID == subject.IID {
				return item
			}
		case ScopeEID:
			if item.TargetID == subject.EID {
				return item
			}
		}
	}
	return nil
}

func activeApproval(items []ApprovalGrant, subject Subject, action string, resource Resource, now time.Time) *ApprovalGrant {
	for index := range items {
		item := &items[index]
		approvalSubject := item.AID == subject.AID || item.AID == subject.ProductAID ||
			containsFold(subject.AliasAIDs, item.AID)
		if !item.ExpiresAt.After(now) || !approvalSubject || item.Action != action {
			continue
		}
		if item.ResourceID != "" && item.ResourceID != resource.ResourceID {
			continue
		}
		if item.Host != "" && !strings.EqualFold(item.Host, resource.Host) {
			continue
		}
		return item
	}
	return nil
}

func metadataForIdentity(items []Metadata, aid string) Metadata {
	for _, item := range items {
		if item.Kind == "identity" && item.ID == aid {
			return item
		}
	}
	return Metadata{}
}

func applyPolicyCoverage(catalog *Catalog, policy PolicyDocument) {
	rules := policy.Rules
	allowByResource := make(map[string]int)
	for _, rule := range rules {
		if !rule.Enabled || rule.Effect != "allow" {
			continue
		}
		for _, rid := range rule.ResourceIDs {
			allowByResource[rid]++
		}
	}
	for index := range catalog.Identities {
		identity := &catalog.Identities[index]
		identity.GrantCount = 0
		for _, rule := range rules {
			if !rule.Enabled || rule.Effect != "allow" {
				continue
			}
			if len(rule.AssetIDs) > 0 {
				if ruleReferencesIdentity(rule, *identity) {
					identity.GrantCount++
				}
				continue
			}
			if len(rule.AssetTypes) == 0 || containsFold(rule.AssetTypes, identity.Type) {
				identity.GrantCount++
			}
		}
		identity.PolicyMode = policy.Mode
		if identity.Conflict {
			identity.RecommendedAction = "review_identity_conflict"
		} else if identity.Owner == "" {
			identity.RecommendedAction = "assign_owner"
		} else if identity.GrantCount == 0 {
			identity.RecommendedAction = "bind_policy"
		}
	}
	for index := range catalog.Resources {
		resource := &catalog.Resources[index]
		if allowByResource[resource.ResourceID] > 0 || policy.Mode == ModeProtect {
			resource.PolicyMode = policy.Mode
		}
		if resource.Owner == "" {
			resource.Recommended = "assign_owner"
		} else if resource.PolicyMode != ModeProtect {
			resource.Recommended = "enable_protect"
		}
	}
	catalog.Summary = summarizeCatalog(*catalog)
}

func ruleReferencesIdentity(rule Rule, identity Identity) bool {
	if containsFold(rule.AssetIDs, identity.AID) || containsFold(rule.AssetIDs, identity.ProductAID) {
		return true
	}
	for _, alias := range identity.AliasAIDs {
		if containsFold(rule.AssetIDs, alias) {
			return true
		}
	}
	return false
}

func SubjectFromRequest(request *http.Request) RequestFacts {
	if request == nil {
		return RequestFacts{}
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(request.Header.Get(protocol.HeaderClientPID)))
	host := request.URL.Hostname()
	if host == "" {
		host = request.Header.Get(protocol.HeaderDestination)
		if hostOnly, _, err := netSplitHostPort(host); err == nil {
			host = hostOnly
		}
	}
	scheme := request.URL.Scheme
	if scheme == "" {
		scheme = request.Header.Get(protocol.HeaderTargetScheme)
	}
	return RequestFacts{
		TerminalID:      request.Header.Get(protocol.HeaderTerminalID),
		AppID:           request.Header.Get(protocol.HeaderAppID),
		TeamID:          request.Header.Get(protocol.HeaderTeamID),
		Environment:     request.Header.Get(protocol.HeaderEnvironment),
		ProcessPath:     request.Header.Get(protocol.HeaderProcessPath),
		ProcessStart:    request.Header.Get(protocol.HeaderProcessStart),
		ExecutableHash:  request.Header.Get(protocol.HeaderExecutableSHA256),
		BootID:          request.Header.Get(protocol.HeaderBootID),
		ProcessVerified: strings.EqualFold(strings.TrimSpace(request.Header.Get(protocol.HeaderProcessVerified)), "1"),
		ProcessProofAID: request.Header.Get(protocol.HeaderProcessProofAID),
		PID:             pid, FlowID: request.Header.Get(protocol.HeaderFlowID),
		ChatSessionID: request.Header.Get(protocol.HeaderChatSessionID),
		Method:        request.Method, Host: strings.ToLower(strings.TrimSpace(host)),
		Path: request.URL.Path, Scheme: scheme,
		MCPMethod:       request.Header.Get(protocol.HeaderMCPMethod),
		MCPTool:         request.Header.Get(protocol.HeaderMCPTool),
		MCPResource:     request.Header.Get(protocol.HeaderMCPResource),
		MCPSessionID:    request.Header.Get(protocol.HeaderMCPSessionID),
		RAGCollection:   request.Header.Get(protocol.HeaderRAGCollection),
		A2ATaskID:       request.Header.Get(protocol.HeaderA2ATaskID),
		A2ASkill:        request.Header.Get(protocol.HeaderA2ASkill),
		ModelDeployment: request.Header.Get(protocol.HeaderModelDeployment),
	}
}

func netSplitHostPort(value string) (string, string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", "", nil
	}
	host, port, err := netSplitHostPortInternal(value)
	return host, port, err
}

func netSplitHostPortInternal(value string) (string, string, error) {
	lastColon := strings.LastIndex(value, ":")
	if lastColon > 0 && !strings.Contains(value[lastColon+1:], "]") {
		return value[:lastColon], value[lastColon+1:], nil
	}
	return value, "", nil
}

func (s *Service) RecentDecisions(ctx context.Context, filter DecisionFilter) (DecisionPage, error) {
	if s.repo == nil {
		return DecisionPage{Items: []Decision{}, Page: max(1, filter.Page), PageSize: max(1, filter.PageSize)}, nil
	}
	if filter.Page <= 0 {
		filter.Page = 1
	}
	if filter.PageSize <= 0 {
		filter.PageSize = 20
	}
	return s.repo.LoadAccessDecisions(filter)
}

func (s *Service) Decision(ctx context.Context, id string) (Decision, bool, error) {
	if s.repo == nil {
		return Decision{}, false, nil
	}
	return s.repo.LoadAccessDecision(id)
}

func (s *Service) Metadata(ctx context.Context) ([]Metadata, error) {
	return s.loadMetadata(ctx)
}

func (s *Service) Revocations(ctx context.Context) ([]Revocation, error) {
	return s.loadRevocations(ctx)
}

func (s *Service) ListRules() []Rule {
	document, _ := s.Policy()
	return document.Rules
}

func (s *Service) RulesFor(aid string) []Rule {
	document, _ := s.Policy()
	var result []Rule
	for _, rule := range document.Rules {
		if rule.Enabled && (len(rule.AssetIDs) == 0 || containsFold(rule.AssetIDs, aid)) {
			result = append(result, rule)
		}
	}
	return result
}

func (s *Service) ClearDecisionCache() {}

func (s *Service) SortedMetadata(items []Metadata) []Metadata {
	result := append([]Metadata(nil), items...)
	sort.Slice(result, func(i, j int) bool {
		if result[i].Kind == result[j].Kind {
			return result[i].ID < result[j].ID
		}
		return result[i].Kind < result[j].Kind
	})
	return result
}
