package accesscontrol

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"agentic-agent/internal/protocol"
)

func TestBuildCatalogKeepsAssetIdentityAcrossVersionsAndTerminals(t *testing.T) {
	first := protocol.AgentAsset{
		ID: "codex-local", Name: "codex", DisplayName: "Codex CLI",
		AppID: "com.openai.codex", Identity: "vendor:openai:codex",
		Category: "cli_agent", AssetClass: "agent", Version: "1.0.0",
		Running: true, Confidence: "confirmed", Evidence: []string{"process"},
		ObservedDomains: []string{"api.deepseek.com"},
	}
	second := first
	second.Version = "1.1.0"
	inventories := []protocol.AgentInventory{
		{TerminalID: "terminal-a", Assets: []protocol.AgentAsset{first}},
		{TerminalID: "terminal-b", Assets: []protocol.AgentAsset{second}},
	}
	catalog := BuildCatalog(inventories, []Metadata{{
		Kind: "identity", ID: StableAssetID(first), Owner: "security", BusinessUnit: "platform",
		Status: "suspended",
	}})
	if len(catalog.Identities) != 2 {
		t.Fatalf("identities=%d, want one per terminal: %#v", len(catalog.Identities), catalog.Identities)
	}
	for _, identity := range catalog.Identities {
		if identity.ProductAID != StableAssetID(first) || identity.InstanceCount != 1 ||
			identity.TerminalCount != 1 || len(identity.TerminalNames) != 1 {
			t.Fatalf("terminal identity=%#v", identity)
		}
		if identity.Owner != "security" || identity.Status != "suspended" {
			t.Fatalf("legacy product metadata not applied: %#v", identity)
		}
	}
	if len(catalog.Resources) == 0 {
		t.Fatal("expected observed model resource")
	}
}

func TestProcessProofSigningRequiresVerifiedManagedAgent(t *testing.T) {
	asset := protocol.AgentAsset{
		ID: "managed-codex", Name: "codex", DisplayName: "OpenAI Codex CLI",
		AppID: "com.openai.codex", Category: "cli_agent", AssetClass: "agent",
		AssetType: "process", Running: true, Confidence: "confirmed",
	}
	aid := StableAssetID(asset)
	inventories := []protocol.AgentInventory{{
		TerminalID: "terminal-a", Assets: []protocol.AgentAsset{asset},
	}}
	catalog := BuildCatalog(inventories, []Metadata{{
		Kind: "identity", ID: aid, Status: "verified", SigningEnabled: true,
	}})
	if len(catalog.Identities) != 1 {
		t.Fatalf("identities=%#v", catalog.Identities)
	}
	identity := catalog.Identities[0]
	if identity.SigningEnabled || identity.SigningEligible || identity.SigningStatus != "ineligible" {
		t.Fatalf("unowned identity signing state=%#v", identity)
	}

	catalog = BuildCatalog(inventories, []Metadata{{
		Kind: "identity", ID: aid, Owner: "security-team", Status: "managed", SigningEnabled: true,
	}})
	identity = catalog.Identities[0]
	if !identity.SigningEnabled || !identity.SigningEligible || identity.SigningStatus != "enabled" {
		t.Fatalf("managed identity signing state=%#v", identity)
	}
	if catalog.Summary.SigningEnabled != 1 || catalog.Summary.SigningEligible != 1 {
		t.Fatalf("signing summary=%#v", catalog.Summary)
	}
}

func TestBuildCatalogAtHundredThousandAssetScale(t *testing.T) {
	if testing.Short() {
		t.Skip("large catalog scale test")
	}
	const products = 20_000
	const terminals = 5
	inventories := make([]protocol.AgentInventory, 0, terminals)
	for terminalIndex := 0; terminalIndex < terminals; terminalIndex++ {
		assets := make([]protocol.AgentAsset, 0, products)
		for productIndex := 0; productIndex < products; productIndex++ {
			assets = append(assets, protocol.AgentAsset{
				Name:        fmt.Sprintf("agent-%05d", productIndex),
				DisplayName: fmt.Sprintf("Scale Agent %05d", productIndex),
				AppID:       fmt.Sprintf("com.example.agent.%05d", productIndex),
				Category:    "cli_agent", AssetClass: "agent", AssetType: "process",
				Running: productIndex%2 == 0, Confidence: "confirmed",
			})
		}
		inventories = append(inventories, protocol.AgentInventory{
			TerminalID: fmt.Sprintf("terminal-%d", terminalIndex), Assets: assets,
		})
	}
	started := time.Now()
	catalog := BuildCatalog(inventories, nil)
	if len(catalog.Identities) != products*terminals || len(catalog.Instances) != products*terminals {
		t.Fatalf("identities=%d instances=%d", len(catalog.Identities), len(catalog.Instances))
	}
	t.Logf("built %d assets into %d identities in %s", products*terminals, len(catalog.Identities), time.Since(started))
}

func TestBuildCatalogSeparatesPrincipalsServicesAndArtifacts(t *testing.T) {
	agent := protocol.AgentAsset{
		ID: "codex", Name: "codex-cli", DisplayName: "OpenAI Codex CLI",
		AppID: "com.openai.codex", TeamID: "TEAM123", Identity: "/Applications/Codex.app/codex",
		Category: "cli_agent", AssetClass: "agent", AssetType: "process",
		Running: true, Confidence: "confirmed",
	}
	instructions := protocol.AgentAsset{
		ID: "agents-md", Name: "AGENTS", DisplayName: "AGENTS",
		Identity: "artifact|instructions|/Users/test/AGENTS.md",
		Category: "ai_instruction", AssetClass: "ai_artifact", AssetType: "artifact",
		Confidence: "confirmed",
	}
	extension := protocol.AgentAsset{
		ID: "browser-extension", Name: "browser-extension:chat", DisplayName: "Chat Assistant",
		ExtensionID: "extension-123", Category: "ai_browser_extension",
		AssetClass: "browser_extension", AssetType: "browser_extension",
		Confidence: "possible",
	}
	model := protocol.AgentAsset{
		ID: "network:openai", Name: "openai", DisplayName: "OpenAI API",
		AssetType: "network_service", Category: "network_service", AssetClass: "network_service",
		DomainObservations: []protocol.AgentDomainObservation{{Host: "api.openai.com", RequestCount: 5}},
		Confidence:         "confirmed",
	}
	catalog := BuildCatalog([]protocol.AgentInventory{{
		TerminalID: "terminal-a",
		Assets:     []protocol.AgentAsset{agent, instructions, extension, model},
	}}, nil)

	if len(catalog.Identities) != 1 || catalog.Identities[0].Name != "OpenAI Codex CLI" {
		t.Fatalf("principal catalog = %#v", catalog.Identities)
	}
	if catalog.Identities[0].Type != "agent" {
		t.Fatalf("principal type = %q", catalog.Identities[0].Type)
	}
	resourceTypes := make(map[string]int)
	for _, resource := range catalog.Resources {
		resourceTypes[resource.Type]++
	}
	if resourceTypes["model"] != 1 || resourceTypes["mcp"] != 0 {
		t.Fatalf("resource types = %#v resources=%#v", resourceTypes, catalog.Resources)
	}
}

func TestBuildCatalogGroupsAgentByAppIdentityAndExposesTerminalNames(t *testing.T) {
	first := protocol.AgentAsset{
		Name: "codex-cli", DisplayName: "OpenAI Codex CLI",
		AppID: "com.openai.codex", TeamID: "TEAM123",
		Identity: "/Applications/ChatGPT.app/Contents/Resources/codex",
		Category: "cli_agent", AssetClass: "agent", AssetType: "process",
		Running: true, Confidence: "confirmed",
	}
	second := first
	second.Identity = "/Users/test/.local/bin/codex"
	catalog := BuildCatalog([]protocol.AgentInventory{
		{TerminalID: "macbook-air", Assets: []protocol.AgentAsset{first}},
		{TerminalID: "macbook-pro", Assets: []protocol.AgentAsset{second}},
	}, nil)
	if len(catalog.Identities) != 2 {
		t.Fatalf("identities = %#v", catalog.Identities)
	}
	if catalog.Identities[0].ProductAID != catalog.Identities[1].ProductAID {
		t.Fatalf("terminal principals lost product lineage = %#v", catalog.Identities)
	}
	for _, identity := range catalog.Identities {
		if identity.TerminalCount != 1 || len(identity.TerminalNames) != 1 {
			t.Fatalf("terminal principal = %#v", identity)
		}
	}
}

func TestBuildCatalogKeepsOwnershipAndSigningIndependentPerTerminal(t *testing.T) {
	asset := protocol.AgentAsset{
		Name: "codex-cli", DisplayName: "OpenAI Codex CLI", AppID: "com.openai.codex",
		Category: "cli_agent", AssetClass: "agent", AssetType: "process",
		Running: true, Confidence: "confirmed",
	}
	inventories := []protocol.AgentInventory{
		{TerminalID: "terminal-a", Assets: []protocol.AgentAsset{asset}},
		{TerminalID: "terminal-b", Assets: []protocol.AgentAsset{asset}},
	}
	initial := BuildCatalog(inventories, nil)
	if len(initial.Identities) != 2 || initial.Identities[0].ProductAID != initial.Identities[1].ProductAID {
		t.Fatalf("terminal principals=%#v", initial.Identities)
	}
	first, second := initial.Identities[0], initial.Identities[1]
	catalog := BuildCatalog(inventories, []Metadata{
		{Kind: "identity", ID: first.AID, Owner: "owner-a", Status: "managed", SigningEnabled: true},
		{Kind: "identity", ID: second.AID, Owner: "owner-b", Status: "managed", SigningEnabled: false},
	})
	byTerminal := map[string]Identity{}
	for _, identity := range catalog.Identities {
		byTerminal[identity.TerminalNames[0]] = identity
	}
	if byTerminal["terminal-a"].Owner != "owner-a" || !byTerminal["terminal-a"].SigningEnabled {
		t.Fatalf("terminal-a principal=%#v", byTerminal["terminal-a"])
	}
	if byTerminal["terminal-b"].Owner != "owner-b" || byTerminal["terminal-b"].SigningEnabled {
		t.Fatalf("terminal-b principal=%#v", byTerminal["terminal-b"])
	}
}

func TestBuildCatalogGroupsCLIWithoutAppIDByProductNotInstallPath(t *testing.T) {
	windows := protocol.AgentAsset{
		Name: "claude-code", DisplayName: "Claude Code",
		Identity: `D:\Users\analyst\.claude\claude-code`,
		Category: "cli_agent", AssetClass: "agent", AssetType: "file",
		Confidence: "possible",
	}
	linux := windows
	linux.Identity = "/root/.local/bin/claude"
	linux.AssetType = "process"
	linux.Running = true
	catalog := BuildCatalog([]protocol.AgentInventory{
		{TerminalID: "windows-host", Assets: []protocol.AgentAsset{windows}},
		{TerminalID: "linux-host", Assets: []protocol.AgentAsset{linux}},
	}, nil)
	if len(catalog.Identities) != 2 {
		t.Fatalf("identities = %#v", catalog.Identities)
	}
	if catalog.Identities[0].ProductAID != StableAssetID(windows) ||
		catalog.Identities[0].ProductAID != StableAssetID(linux) ||
		catalog.Identities[1].ProductAID != StableAssetID(windows) {
		t.Fatalf("product AID is not stable across install paths: %#v", catalog.Identities)
	}
	for _, identity := range catalog.Identities {
		if identity.TerminalCount != 1 || identity.InstanceCount != 1 {
			t.Fatalf("deployments were not retained separately: %#v", identity)
		}
	}
}

func TestBuildCatalogCountsActiveExecutionsFromProcessSnapshot(t *testing.T) {
	asset := protocol.AgentAsset{
		Name: "codex", DisplayName: "OpenAI Codex CLI", AppID: "com.openai.codex",
		Category: "cli_agent", AssetClass: "agent", Executable: "/usr/local/bin/codex",
		Running: true, Confidence: "confirmed",
	}
	catalog := BuildCatalog([]protocol.AgentInventory{{
		TerminalID: "terminal-a", Assets: []protocol.AgentAsset{asset},
		Processes: []protocol.AgentProcess{
			{PID: 10, Executable: "/usr/local/bin/codex"},
			{PID: 11, Executable: "/usr/local/bin/codex"},
		},
	}}, nil)
	if len(catalog.Identities) != 1 || catalog.Identities[0].ActiveExecutions != 2 {
		t.Fatalf("active executions = %#v", catalog.Identities)
	}
}

func TestBuildCatalogAppliesIdentityAliasAndPreservesMapping(t *testing.T) {
	first := protocol.AgentAsset{
		Name: "codex-cli", DisplayName: "OpenAI Codex CLI", AppID: "com.openai.codex",
		Category: "cli_agent", AssetClass: "agent", AssetType: "process",
		Running: true, Confidence: "confirmed",
	}
	second := first
	second.Name = "codex-preview"
	second.DisplayName = "OpenAI Codex Preview"
	second.AppID = "com.openai.codex.preview"
	canonical := StableAssetID(first)
	alias := StableAssetID(second)
	catalog := BuildCatalogWithAliases([]protocol.AgentInventory{{
		TerminalID: "terminal-a", Assets: []protocol.AgentAsset{first, second},
	}}, nil, []IdentityAlias{{
		AliasAID: alias, CanonicalAID: canonical, Reason: "confirmed same product",
	}})
	if len(catalog.Identities) != 1 {
		t.Fatalf("identities = %#v", catalog.Identities)
	}
	identity := catalog.Identities[0]
	if identity.ProductAID != canonical || !containsFold(identity.AliasAIDs, alias) {
		t.Fatalf("canonical identity = %#v", identity)
	}
}

func TestBuildCatalogCanonicalizesTeamIDsNamesAndPathsByAppID(t *testing.T) {
	first := protocol.AgentAsset{
		Name: "codex-cli", DisplayName: "OpenAI Codex CLI",
		AppID: "com.openai.codex", TeamID: "TEAM-A",
		Identity: "/Applications/Codex.app/Contents/Resources/codex",
		Category: "cli_agent", AssetClass: "agent", AssetType: "process",
		Running: true, Confidence: "confirmed", Version: "1.0.0",
	}
	second := first
	second.TeamID = ""
	second.Identity = "/Users/test/.local/bin/codex"
	second.Version = "1.1.0"

	legacyAID := LegacyStableAssetID(first)
	v2AID := V2StableAssetID(first)
	catalog := BuildCatalog([]protocol.AgentInventory{
		{TerminalID: "macbook-air", Assets: []protocol.AgentAsset{first}},
		{TerminalID: "macbook-pro", Assets: []protocol.AgentAsset{second}},
	}, []Metadata{{
		Kind: "identity", ID: legacyAID, Owner: "platform-security", Status: "managed",
	}})

	if len(catalog.Identities) != 2 {
		t.Fatalf("identities = %#v", catalog.Identities)
	}
	for _, identity := range catalog.Identities {
		if identity.ProductAID != StableAssetID(first) || identity.ProductAID != StableAssetID(second) {
			t.Fatalf("stable product AID mismatch: %#v", identity)
		}
		if !containsFold(identity.AliasAIDs, legacyAID) || !containsFold(identity.AliasAIDs, v2AID) {
			t.Fatalf("legacy AIDs are not retained as aliases: %#v", identity.AliasAIDs)
		}
		if identity.Owner != "platform-security" || identity.Status != "managed" {
			t.Fatalf("legacy product metadata was not applied: %#v", identity)
		}
		if identity.InstanceCount != 1 || identity.TerminalCount != 1 {
			t.Fatalf("terminal principal instances=%d terminals=%d", identity.InstanceCount, identity.TerminalCount)
		}
	}
}

func TestBuildCatalogFlagsConflictingNativeProductEvidence(t *testing.T) {
	first := protocol.AgentAsset{
		Name: "agent", DisplayName: "Shared Agent", AppID: "com.example.agent",
		Category: "cli_agent", AssetClass: "agent", Running: true, Confidence: "confirmed",
	}
	second := first
	second.AppID = "com.example.agent.preview"
	catalog := BuildCatalog([]protocol.AgentInventory{{
		TerminalID: "terminal-a", Assets: []protocol.AgentAsset{first, second},
	}}, nil)
	if len(catalog.Identities) != 1 {
		t.Fatalf("identities = %#v", catalog.Identities)
	}
	identity := catalog.Identities[0]
	if !identity.Conflict || identity.Status != "candidate" ||
		identity.RecommendedAction != "review_identity_conflict" {
		t.Fatalf("conflicting identity was not flagged: %#v", identity)
	}
}

func TestPolicyAssetIDMatchesCanonicalAlias(t *testing.T) {
	rule := Rule{
		ID: "legacy-aid", Name: "legacy aid", Effect: "allow", Enabled: true,
		AssetIDs: []string{"ag:a:legacy"}, Actions: []string{"mcp.call_tool"},
		ResourceTypes: []string{"mcp"},
	}
	if !rule.Matches(
		Subject{AID: "ag:a:v2", AliasAIDs: []string{"ag:a:legacy"}, Type: "agent", Resolved: true},
		Resource{ResourceID: "mcp", Type: "mcp"}, "mcp.call_tool",
	) {
		t.Fatal("policy did not match historical asset alias")
	}
}

func TestCredentialModesDistinguishAgentOwnedAndGatewayManaged(t *testing.T) {
	asset := protocol.AgentAsset{
		Name: "codex", DisplayName: "OpenAI Codex CLI", AppID: "com.openai.codex",
		Category: "cli_agent", AssetClass: "agent", Running: true, Confidence: "confirmed",
		ObservedDomains: []string{"api.openai.com"},
		Risk:            &protocol.AgentRisk{HeaderNames: []string{"Authorization"}},
	}
	catalog := BuildCatalog([]protocol.AgentInventory{{
		TerminalID: "terminal-a", Assets: []protocol.AgentAsset{asset},
	}}, nil)
	if len(catalog.Identities) != 1 || catalog.Identities[0].CredentialMode != "agent_owned" {
		t.Fatalf("identity credential mode = %#v", catalog.Identities)
	}
	ApplyCredentialModes(&catalog, []string{"api.openai.com"}, []string{"api.openai.com"})
	if len(catalog.Resources) != 1 || catalog.Resources[0].CredentialMode != "agent_pass" {
		t.Fatalf("resource credential mode = %#v", catalog.Resources)
	}
	if catalog.Identities[0].CredentialMode != "agent_owned" {
		t.Fatalf("agent-owned credential risk was hidden: %#v", catalog.Identities[0])
	}
}

func TestBuildCatalogDoesNotCloneIncidentalDomainsIntoMCPResources(t *testing.T) {
	mcp := protocol.AgentAsset{
		ID: "mcp:node-repl", Name: "node_repl", DisplayName: "node_repl",
		Identity: "node_repl|abc", Category: "mcp_server", AssetClass: "mcp_server",
		AssetType: "config", Confidence: "confirmed",
		Details: map[string]string{"endpoint": "https://mcp.example"},
		DomainObservations: []protocol.AgentDomainObservation{
			{Host: "mcp.example", RequestCount: 3},
			{Host: "model.example.test", RequestCount: 20},
			{Host: "assets.example.test", RequestCount: 4},
		},
	}
	catalog := BuildCatalog([]protocol.AgentInventory{{
		TerminalID: "terminal-a",
		Assets:     []protocol.AgentAsset{mcp},
	}}, nil)
	byHost := make(map[string]string)
	for _, resource := range catalog.Resources {
		byHost[resource.Host] = resource.Type
	}
	if byHost["mcp.example"] != "mcp" {
		t.Fatalf("mcp host type = %q resources=%#v", byHost["mcp.example"], catalog.Resources)
	}
	if byHost["model.example.test"] != "endpoint" {
		t.Fatalf("unconfirmed model host type = %q resources=%#v", byHost["model.example.test"], catalog.Resources)
	}
	if byHost["assets.example.test"] != "endpoint" {
		t.Fatalf("helper host type = %q resources=%#v", byHost["assets.example.test"], catalog.Resources)
	}
	for _, resource := range catalog.Resources {
		if resource.CallerCount != 0 {
			t.Fatalf("service resource counted itself as caller: %#v", resource)
		}
	}
}

func TestPolicyExplicitDenyWinsAndProtectDefaultsDeny(t *testing.T) {
	raw := json.RawMessage(`{
		"mode":"protect",
		"rules":[
			{"id":"allow-mcp","name":"allow","effect":"allow","enabled":true,"asset_types":["agent"],"actions":["mcp.*"],"resource_types":["mcp"]},
			{"id":"deny-github","name":"deny github","effect":"deny","enabled":true,"asset_types":["agent"],"actions":["mcp.call_tool"],"hosts":["github.example"]}
		]
	}`)
	document, err := NormalizePolicy(raw)
	if err != nil {
		t.Fatal(err)
	}
	subject := Subject{AID: "ag:a:one", Type: "agent", Resolved: true}
	allowDecision, matched, _ := EvaluateDocument(document, subject, Resource{ResourceID: "mcp-a", Type: "mcp", Host: "safe.example"}, "mcp.call_tool")
	if allowDecision != "allow" || len(matched) != 1 || matched[0] != "allow-mcp" {
		t.Fatalf("allow decision=%s matched=%v", allowDecision, matched)
	}
	denyDecision, matched, _ := EvaluateDocument(document, subject, Resource{ResourceID: "mcp-b", Type: "mcp", Host: "github.example"}, "mcp.call_tool")
	if denyDecision != "deny" || len(matched) != 2 {
		t.Fatalf("deny decision=%s matched=%v", denyDecision, matched)
	}
	unmatchedDecision, _, _ := EvaluateDocument(document, subject, Resource{ResourceID: "rag-a", Type: "rag"}, "rag.search")
	if unmatchedDecision != "deny" {
		t.Fatalf("protect unmatched=%s, want deny", unmatchedDecision)
	}
}

func TestActionCompatibilityRequiresProtocolResourceMatch(t *testing.T) {
	cases := []struct {
		action       string
		resourceType string
		want         bool
	}{
		{"mcp.call_tool", "mcp", true},
		{"mcp.call_tool", "a2a", false},
		{"rag.search", "rag", true},
		{"rag.search", "model", false},
		{"model.invoke", "model", true},
		{"a2a.invoke", "a2a", true},
		{"net.connect", "endpoint", true},
		{"net.connect", "mcp", true},
	}
	for _, item := range cases {
		if got := ActionCompatibleWithResource(item.action, item.resourceType); got != item.want {
			t.Fatalf("ActionCompatibleWithResource(%q,%q)=%v want %v", item.action, item.resourceType, got, item.want)
		}
	}
}

func TestClassifyRequestAvoidsGenericPathFalsePositives(t *testing.T) {
	cases := []struct {
		name   string
		facts  RequestFacts
		action string
		kind   string
	}{
		{"ordinary search", RequestFacts{Host: "app.example", Path: "/search"}, "net.connect", "endpoint"},
		{"ordinary messages", RequestFacts{Host: "app.example", Path: "/messages"}, "net.connect", "endpoint"},
		{"model messages", RequestFacts{Host: "api.example.test", Path: "/v1/messages"}, "model.invoke", "model"},
		{"model responses", RequestFacts{Host: "api.example.test", Path: "/v1/responses"}, "model.invoke", "model"},
		{"rag retrieval", RequestFacts{Host: "kb.example", Path: "/v1/retrieval"}, "rag.search", "rag"},
		{"mcp stream", RequestFacts{Host: "mcp.example", Path: "/mcp", MCPMethod: "tools/call", MCPTool: "search"}, "mcp.call_tool", "mcp"},
		{"mcp list", RequestFacts{Host: "mcp.example", Path: "/mcp", MCPMethod: "tools/list"}, "mcp.list_tools", "mcp"},
	}
	for _, item := range cases {
		action, resource := classifyRequest(item.facts)
		if action != item.action || resource.Type != item.kind {
			t.Fatalf("%s action=%q type=%q", item.name, action, resource.Type)
		}
	}
}

func TestPolicyRequireApprovalReturnsReview(t *testing.T) {
	document := ProtocolPolicyForTest(t, `{
		"mode":"protect",
		"rules":[{"id":"approve-model","name":"approve model","effect":"allow","enabled":true,"require_approval":true,"asset_types":["agent"],"actions":["model.invoke"],"resource_types":["model"]}]
	}`)
	decision, matched, _ := EvaluateDocument(document, Subject{AID: "agent", Type: "agent", Resolved: true},
		Resource{ResourceID: "model", Type: "model"}, "model.invoke")
	if decision != "review" || len(matched) != 1 {
		t.Fatalf("approval decision=%q matched=%v", decision, matched)
	}
}

func TestPolicyEnvironmentCondition(t *testing.T) {
	rule := Rule{
		ID: "prod-model", Name: "prod model", Effect: "allow", Enabled: true,
		AssetTypes: []string{"agent"}, Actions: []string{"model.invoke"},
		ResourceTypes: []string{"model"}, Environments: []string{"production"},
	}
	resource := Resource{ResourceID: "model", Type: "model"}
	if !rule.Matches(Subject{Type: "agent", Environment: "production", Resolved: true}, resource, "model.invoke") {
		t.Fatal("production rule did not match production request")
	}
	if rule.Matches(Subject{Type: "agent", Environment: "staging", Resolved: true}, resource, "model.invoke") {
		t.Fatal("production rule matched staging request")
	}
}

func TestPolicyRequireProcessProof(t *testing.T) {
	rule := Rule{
		ID: "strong-agent", Name: "strong agent", Effect: "allow", Enabled: true,
		AssetTypes: []string{"agent"}, Actions: []string{"mcp.call_tool"},
		ResourceTypes: []string{"mcp"}, RequireProcessProof: true,
	}
	resource := Resource{ResourceID: "mcp", Type: "mcp"}
	if rule.Matches(Subject{Type: "agent", Resolved: true}, resource, "mcp.call_tool") {
		t.Fatal("weak process identity matched a proof-required rule")
	}
	if !rule.Matches(Subject{Type: "agent", Resolved: true, ProcessVerified: true}, resource, "mcp.call_tool") {
		t.Fatal("verified process identity did not match")
	}
}

func TestPolicyCapabilityCondition(t *testing.T) {
	rule := Rule{
		ID: "mcp-read", Name: "read tool", Effect: "allow", Enabled: true,
		AssetTypes: []string{"agent"}, Actions: []string{"mcp.call_tool"},
		ResourceTypes: []string{"mcp"}, Capabilities: []string{"search_issues"},
	}
	if !rule.Matches(
		Subject{Type: "agent", Environment: "production", Resolved: true},
		Resource{ResourceID: "mcp", Type: "mcp", Capability: "search_issues"}, "mcp.call_tool",
	) {
		t.Fatal("capability rule did not match")
	}
	if rule.Matches(
		Subject{Type: "agent", Environment: "production", Resolved: true},
		Resource{ResourceID: "mcp", Type: "mcp", Capability: "delete_issue"}, "mcp.call_tool",
	) {
		t.Fatal("capability rule matched a different capability")
	}
}

func TestServiceObserveAndProtectResolveStableSubject(t *testing.T) {
	asset := protocol.AgentAsset{
		Name: "Codex", DisplayName: "Codex", AppID: "com.openai.codex",
		Identity: "vendor:openai:codex", Category: "cli_agent", AssetClass: "agent",
		Running: true, Confidence: "confirmed",
	}
	repository := &testRepository{inventory: protocol.AgentInventory{TerminalID: "terminal-a", Assets: []protocol.AgentAsset{asset}}}
	service := NewService(repository)
	facts := RequestFacts{
		TerminalID: "terminal-a", AppID: "com.openai.codex", PID: 42,
		FlowID: "flow-a", ChatSessionID: "chat-a", Method: "POST",
		Host: "mcp.example", Path: "/mcp",
	}
	observe := service.Evaluate(context.Background(), facts)
	if observe.Decision != "allow" || observe.AID == "" || observe.EID == "" {
		t.Fatalf("observe decision=%#v", observe)
	}
	policy, err := NormalizePolicy(json.RawMessage(`{"mode":"protect","rules":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	service.SetPolicy(policy, "access-r1")
	protect := service.Evaluate(context.Background(), facts)
	if protect.Decision != "deny" || protect.PolicyRevision != "access-r1" {
		t.Fatalf("protect decision=%#v", protect)
	}
	if len(repository.decisions) != 2 {
		t.Fatalf("recorded decisions=%d", len(repository.decisions))
	}

	allowOnly := ProtocolPolicyForTest(t, `{
		"mode":"protect",
		"rules":[{"id":"allow-rag","name":"allow rag","effect":"allow","enabled":true,"asset_types":["agent"],"actions":["rag.search"],"resource_types":["rag"]}]
	}`)
	service.SetPolicy(allowOnly, "access-r2")
	unmatched := service.Evaluate(context.Background(), facts)
	if unmatched.Decision != "deny" || unmatched.PolicyRevision != "access-r2" {
		t.Fatalf("protect unmatched decision=%#v", unmatched)
	}

	denyFirst := ProtocolPolicyForTest(t, `{
		"mode":"protect",
		"rules":[
			{"id":"deny-first","name":"deny first","effect":"deny","enabled":true,"asset_types":["agent"],"actions":["mcp.call_tool"],"resource_types":["mcp"]},
			{"id":"allow-later","name":"allow later","effect":"allow","enabled":true,"asset_types":["agent"],"actions":["mcp.call_tool"],"resource_types":["mcp"]}
		]
	}`)
	service.SetPolicy(denyFirst, "access-r3")
	denied := service.Evaluate(context.Background(), facts)
	if denied.Decision != "deny" || denied.Reason != "matched deny rule deny-first" {
		t.Fatalf("deny-first decision=%#v", denied)
	}
}

func TestServiceUsesFlowBoundaryAsInferredTaskID(t *testing.T) {
	asset := protocol.AgentAsset{
		Name: "Codex", DisplayName: "Codex", AppID: "com.openai.codex",
		Category: "cli_agent", AssetClass: "agent", Running: true, Confidence: "confirmed",
	}
	repository := &testRepository{inventory: protocol.AgentInventory{TerminalID: "terminal-a", Assets: []protocol.AgentAsset{asset}}}
	service := NewService(repository)
	decision := service.Evaluate(context.Background(), RequestFacts{
		TerminalID: "terminal-a", AppID: "com.openai.codex", PID: 42,
		FlowID: "flow-only", Host: "api.openai.com", Path: "/v1/responses", Method: "POST",
	})
	if decision.TID == "" {
		t.Fatal("flow boundary did not produce a task correlation ID")
	}
	var trace DecisionTrace
	if err := json.Unmarshal(decision.Trace, &trace); err != nil {
		t.Fatal(err)
	}
	if !trace.TaskInferred {
		t.Fatalf("flow-derived TID was not marked inferred: %#v", trace)
	}
}

func TestServiceRejectsProcessProofForDifferentManagedAID(t *testing.T) {
	asset := protocol.AgentAsset{
		Name: "Codex", DisplayName: "Codex", AppID: "com.openai.codex",
		Category: "cli_agent", AssetClass: "agent", Running: true, Confidence: "confirmed",
	}
	repository := &testRepository{inventory: protocol.AgentInventory{
		TerminalID: "terminal-a", Assets: []protocol.AgentAsset{asset},
	}}
	service := NewService(repository)
	expectedAID := StablePrincipalID(StableAssetID(asset), "terminal-a")
	subject := service.resolveSubject(context.Background(), RequestFacts{
		TerminalID: "terminal-a", AppID: "com.openai.codex", ProcessPath: asset.Executable,
		ProcessVerified: true, ProcessProofAID: "ag:a:different-managed-agent",
	})
	if subject.Resolved || subject.ProcessVerified || !subject.ProcessProofMismatch {
		t.Fatalf("mismatched proof subject=%#v", subject)
	}
	subject = service.resolveSubject(context.Background(), RequestFacts{
		TerminalID: "terminal-a", AppID: "com.openai.codex", ProcessPath: asset.Executable,
		ProcessVerified: true, ProcessProofAID: expectedAID,
	})
	if !subject.Resolved || !subject.ProcessVerified || subject.ProcessProofMismatch {
		t.Fatalf("matching proof subject=%#v", subject)
	}
}

func TestServiceObserveRecordsWouldDenyWithoutBlocking(t *testing.T) {
	asset := protocol.AgentAsset{
		Name: "Codex", DisplayName: "Codex", AppID: "com.openai.codex",
		Identity: "vendor:openai:codex", Category: "cli_agent", AssetClass: "agent",
		Running: true, Confidence: "confirmed",
	}
	repository := &testRepository{inventory: protocol.AgentInventory{TerminalID: "terminal-a", Assets: []protocol.AgentAsset{asset}}}
	service := NewService(repository)
	service.SetPolicy(ProtocolPolicyForTest(t, `{
		"mode":"observe",
		"rules":[{"id":"deny-mcp","name":"deny mcp","effect":"deny","enabled":true,"asset_types":["agent"],"actions":["mcp.call_tool"],"resource_types":["mcp"]}]
	}`), "access-observe")
	decision := service.Evaluate(context.Background(), RequestFacts{
		TerminalID: "terminal-a", AppID: "com.openai.codex", PID: 42,
		FlowID: "flow-a", Method: "POST", Host: "mcp.example", Path: "/mcp",
	})
	if decision.Decision != "allow" || decision.PolicyMode != ModeObserve {
		t.Fatalf("observe decision = %#v", decision)
	}
	if !strings.Contains(decision.Reason, "observe mode would deny") {
		t.Fatalf("observe reason = %q", decision.Reason)
	}
	var trace DecisionTrace
	if err := json.Unmarshal(decision.Trace, &trace); err != nil {
		t.Fatal(err)
	}
	if trace.WouldDecision != "deny" || trace.EnforcementMode != ModeObserve ||
		!strings.Contains(trace.WouldReason, "deny-mcp") {
		t.Fatalf("trace = %#v", trace)
	}
}

func TestServiceApprovedReviewAllowsRequest(t *testing.T) {
	asset := protocol.AgentAsset{
		Name: "Codex", DisplayName: "Codex", AppID: "com.openai.codex",
		Category: "cli_agent", AssetClass: "agent", Running: true, Confidence: "confirmed",
	}
	repository := &testRepository{inventory: protocol.AgentInventory{TerminalID: "terminal-a", Assets: []protocol.AgentAsset{asset}}}
	service := NewService(repository)
	service.SetPolicy(ProtocolPolicyForTest(t, `{
		"mode":"protect",
		"rules":[{"id":"approve-model","name":"approve model","effect":"allow","enabled":true,"require_approval":true,"asset_types":["agent"],"actions":["model.invoke"],"resource_types":["model"],"hosts":["api.openai.com"]}]
	}`), "access-approval")
	facts := RequestFacts{TerminalID: "terminal-a", AppID: "com.openai.codex", Host: "api.openai.com", Path: "/v1/responses", Method: "POST"}
	pending := service.Evaluate(context.Background(), facts)
	if pending.Decision != "review" {
		t.Fatalf("pending decision = %#v", pending)
	}
	repository.approvals = []ApprovalGrant{{
		ApprovalID: "approval-a", AID: pending.AID, Action: pending.Action,
		ResourceID: pending.ResourceID, Host: pending.Host, ExpiresAt: time.Now().UTC().Add(time.Minute),
	}}
	if activeApproval(repository.approvals, Subject{AID: pending.AID}, pending.Action,
		Resource{ResourceID: pending.ResourceID, Host: pending.Host}, time.Now().UTC()) == nil {
		t.Fatalf("approval did not match pending decision: pending=%#v approvals=%#v", pending, repository.approvals)
	}
	service.InvalidateMetadata()
	if loaded, err := service.loadApprovals(context.Background()); err != nil || len(loaded) != 1 {
		t.Fatalf("loaded approvals=%#v err=%v", loaded, err)
	}
	resolved := service.resolveSubject(context.Background(), facts)
	resolvedAction, resolvedResource := classifyRequest(facts)
	if approval := activeApproval(repository.approvals, resolved, resolvedAction, resolvedResource, time.Now().UTC()); approval == nil {
		t.Fatalf("service approval mismatch subject=%#v action=%q resource=%#v approvals=%#v", resolved, resolvedAction, resolvedResource, repository.approvals)
	}
	approved := service.Evaluate(context.Background(), facts)
	if approved.Decision != "allow" || !strings.Contains(approved.Reason, "approval-a") {
		t.Fatalf("approved decision = %#v", approved)
	}
}

func ProtocolPolicyForTest(t *testing.T, raw string) PolicyDocument {
	t.Helper()
	policy, err := NormalizePolicy(json.RawMessage(raw))
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

type testRepository struct {
	inventory protocol.AgentInventory
	decisions []Decision
	approvals []ApprovalGrant
}

func (r *testRepository) LoadAgentInventory(terminalID string) (protocol.AgentInventory, bool, error) {
	if terminalID != r.inventory.TerminalID {
		return protocol.AgentInventory{}, false, nil
	}
	return r.inventory, true, nil
}

func (r *testRepository) LoadAgentInventories() ([]protocol.AgentInventory, error) {
	return []protocol.AgentInventory{r.inventory}, nil
}

func (r *testRepository) RecordAccessDecision(item Decision) error {
	r.decisions = append(r.decisions, item)
	return nil
}

func (r *testRepository) LoadAccessDecisions(filter DecisionFilter) (DecisionPage, error) {
	return DecisionPage{Items: r.decisions, Page: 1, PageSize: len(r.decisions), Pages: 1, Total: len(r.decisions)}, nil
}

func (r *testRepository) LoadAccessDecision(id string) (Decision, bool, error) {
	for _, item := range r.decisions {
		if item.DecisionID == id {
			return item, true, nil
		}
	}
	return Decision{}, false, nil
}

func (r *testRepository) LoadAccessMetadata() ([]Metadata, error) {
	return nil, nil
}

func (r *testRepository) LoadIdentityAliases() ([]IdentityAlias, error) {
	return nil, nil
}

func (r *testRepository) LoadActiveAccessRevocations(now time.Time) ([]Revocation, error) {
	return nil, nil
}

func (r *testRepository) LoadActiveApprovalGrants(now time.Time) ([]ApprovalGrant, error) {
	return r.approvals, nil
}
