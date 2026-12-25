package scanner

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ai-asset-discovery/internal/config"
	"github.com/ai-asset-discovery/internal/model"
)

func writeMCPFixture(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestMCPScannerDiscoversJSONAndTOMLServers(t *testing.T) {
	root := t.TempDir()
	jsonPath := filepath.Join(root, "claude-mcp.json")
	tomlPath := filepath.Join(root, "codex-config.toml")
	if err := os.WriteFile(jsonPath, []byte(`{
		"mcpServers": {
			"filesystem": {
				"command": "npx",
				"args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"]
			},
			"remote": {
				"url": "https://mcp.example.com/mcp?token=secret",
				"type": "http"
			}
		}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tomlPath, []byte(`
[mcp_servers.docs]
command = "uvx"
args = ["mcp-server-docs", "--port", "9000"]

[mcp_servers.remote_docs]
url = "https://docs.example.com/mcp"
`), 0o600); err != nil {
		t.Fatal(err)
	}
	rules := []model.AgentRule{{
		Name: "codex-cli", DisplayName: "Codex CLI", Category: "mcp_server",
		MCP: &model.MCPRule{ConfigPaths: []model.MCPConfigPath{
			{Path: jsonPath},
			{Path: tomlPath},
		}},
	}}
	assets, err := newTestMCPScanner().Scan(rules)
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 4 {
		t.Fatalf("MCP assets = %#v", assets)
	}
	byDisplayName := make(map[string]model.DiscoveredAgent)
	for _, asset := range assets {
		byDisplayName[asset.DisplayName] = asset
		if asset.Category != "mcp_server" || asset.AssetType != model.AssetTypeConfig {
			t.Fatalf("MCP asset classification = %#v", asset)
		}
	}
	if _, ok := byDisplayName["filesystem"]; !ok {
		t.Fatalf("JSON MCP server not found: %#v", byDisplayName)
	}
	if _, ok := byDisplayName["docs"]; !ok {
		t.Fatalf("TOML MCP server not found: %#v", byDisplayName)
	}
	for _, evidence := range byDisplayName["remote"].Files {
		if evidence.MatchType == "mcp_endpoint" && evidence.Path != "https://mcp.example.com/mcp" {
			t.Fatalf("MCP endpoint was not sanitized: %#v", evidence)
		}
	}
}

func TestMCPScannerKeepsSameNameInSeparateUserConfigs(t *testing.T) {
	home := t.TempDir()
	restore := config.SetHomeDirectory(home)
	defer restore()
	first := filepath.Join(home, ".claude.json")
	second := filepath.Join(home, ".cursor", "mcp.json")
	body := `{"mcpServers":{"shared":{"command":"node","args":["server.js"]}}}`
	writeMCPFixture(t, first, body)
	writeMCPFixture(t, second, body)
	rule := model.AgentRule{
		Name: "client", DisplayName: "Client", Category: "mcp_server",
		MCP: &model.MCPRule{ConfigPaths: []model.MCPConfigPath{
			{Path: "~/.claude.json"}, {Path: "~/.cursor/mcp.json"},
		}},
	}
	assets, audits := newTestMCPScanner().ScanDetailed([]model.AgentRule{rule})
	if len(assets) != 2 {
		t.Fatalf("same name in different configs must remain distinct: %#v", assets)
	}
	if assets[0].Name == assets[1].Name {
		t.Fatalf("asset identities collided: %q", assets[0].Name)
	}
	if len(audits) != 2 || audits[0].Status != "scanned" || audits[1].Status != "scanned" {
		t.Fatalf("audits = %#v", audits)
	}
}

func TestMCPScannerIdentifiesOwningClientFromConfigPath(t *testing.T) {
	home := t.TempDir()
	claudePath := filepath.Join(home, ".claude.json")
	cursorPath := filepath.Join(home, ".cursor", "mcp.json")
	if err := os.MkdirAll(filepath.Dir(cursorPath), 0o700); err != nil {
		t.Fatal(err)
	}
	config := `{"mcpServers":{"filesystem":{"command":"npx","args":["@modelcontextprotocol/server-filesystem","/tmp"]}}}`
	if err := os.WriteFile(claudePath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cursorPath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	assets, err := newTestMCPScanner().Scan([]model.AgentRule{{
		Name: "mcp", DisplayName: "MCP Client", Category: "mcp_server",
		MCP: &model.MCPRule{ConfigPaths: []model.MCPConfigPath{
			{Path: claudePath}, {Path: cursorPath},
		}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	clients := make(map[string]bool)
	for _, asset := range assets {
		client, _ := asset.Metadata["client"].(string)
		clients[client] = true
	}
	if !clients["Claude Code"] || !clients["Cursor"] || len(clients) != 2 {
		t.Fatalf("clients=%#v assets=%#v", clients, assets)
	}
}

func TestInferMCPClientPathMatrix(t *testing.T) {
	tests := map[string]string{
		"/Users/me/Library/Application Support/Claude/claude_desktop_config.json": "Claude Desktop",
		"/home/me/.claude.json":                                   "Claude Code",
		"/home/me/.cursor/mcp.json":                               "Cursor",
		"/home/me/.codex/config.toml":                             "Codex",
		"C:/Users/me/AppData/Roaming/Codex/config.toml":           "Codex",
		"/home/me/.gemini/antigravity-cli/settings.json":          "Antigravity",
		"/home/me/.gemini/settings.json":                          "Gemini CLI",
		"/home/me/.qwen/settings.json":                            "Qwen Code",
		"/home/me/.qoder/settings.json":                           "Qoder",
		"/home/me/.pi/agent/mcp.json":                             "Pi",
		"/home/me/.omp/mcp.json":                                  "oh-my-pi",
		"/home/me/.config/opencode/opencode.json":                 "OpenCode",
		"/home/me/.cline/data/settings/cline_mcp_settings.json":   "Cline",
		"/home/me/.codeium/windsurf/mcp_config.json":              "Windsurf",
		"/home/me/.continue/config.json":                          "Continue",
		"/home/me/.config/zed/settings.json":                      "Zed",
		"/home/me/.config/goose/config.yaml":                      "Goose",
		"/home/me/.factory/mcp.json":                              "Droid",
		"/home/me/.trae/mcp.json":                                 "Trae",
		"/home/me/.juggler/mcp.json":                              "Juggler",
		"/home/me/.config/crush/crush.json":                       "Crush",
		"/home/me/.codebuddy/.mcp.json":                           "CodeBuddy",
		"/home/me/.config/alma/mcp.json":                          "Alma",
		"/home/me/.kimi-code/mcp.json":                            "Kimi Code",
		"/home/me/.aws/amazonq/mcp.json":                          "Amazon Q",
		"/home/me/Library/Application Support/Code/User/mcp.json": "VS Code",
		"C:/Users/me/AppData/Roaming/Code/User/mcp.json":          "VS Code",
		"/home/me/.vscode/mcp.json":                               "VS Code",
		"/home/me/.config/JetBrains/options/mcp.json":             "JetBrains",
		"/tmp/shared/mcp.json":                                    "",
	}
	for path, want := range tests {
		if got := inferMCPClient(path); got != want {
			t.Errorf("inferMCPClient(%q)=%q want=%q", path, got, want)
		}
	}
}

func TestMCPScannerFingerprintIgnoresSecretValuesAndNeverExposesThem(t *testing.T) {
	home := t.TempDir()
	claudePath := filepath.Join(home, ".claude.json")
	cursorPath := filepath.Join(home, ".cursor", "mcp.json")
	codexPath := filepath.Join(home, ".codex", "config.toml")
	if err := os.MkdirAll(filepath.Dir(cursorPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(codexPath), 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(path, token string) {
		body := `{"mcpServers":{"remote":{"command":"node","args":["server.js"],"env":{"API_TOKEN":"` + token + `"}}}}`
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(claudePath, "secret-one")
	write(cursorPath, "secret-two")
	if err := os.WriteFile(codexPath, []byte(`
[mcp_servers.remote]
command = "node"
args = ["server.js"]
[mcp_servers.remote.env]
API_TOKEN = "secret-three"
`), 0o600); err != nil {
		t.Fatal(err)
	}
	assets, err := newTestMCPScanner().Scan([]model.AgentRule{{
		Name: "mcp", DisplayName: "MCP Client", Category: "mcp_server",
		MCP: &model.MCPRule{ConfigPaths: []model.MCPConfigPath{
			{Path: claudePath}, {Path: cursorPath}, {Path: codexPath},
		}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 3 {
		t.Fatalf("assets=%#v", assets)
	}
	fingerprints := make(map[string]bool)
	for _, asset := range assets {
		fingerprint, _ := asset.Metadata["config_fingerprint"].(string)
		if fingerprint == "" {
			t.Fatalf("config fingerprints=%#v", fingerprints)
		}
		fingerprints[fingerprint] = true
	}
	if len(fingerprints) != 1 {
		t.Fatalf("secret-only changes forked the fingerprint: %#v", fingerprints)
	}
	encoded, err := json.Marshal(assets)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "secret-one") ||
		strings.Contains(string(encoded), "secret-two") ||
		strings.Contains(string(encoded), "secret-three") {
		t.Fatalf("MCP env value leaked into asset: %s", encoded)
	}
}

func TestMCPConfigFingerprintIsFormatNeutral(t *testing.T) {
	jsonDefinition := map[string]any{
		"command": "node",
		"args":    []any{"server.js"},
		"env":     map[string]any{"API_TOKEN": "same-secret"},
	}
	jsonItem, err := parseMCPServerDefinition("remote", jsonDefinition)
	if err != nil {
		t.Fatal(err)
	}
	tomlResult := parseMCPTOML(`
[mcp_servers.remote]
command = "node"
args = ["server.js"]
[mcp_servers.remote.env]
API_TOKEN = "same-secret"
`)
	if len(tomlResult.Definitions) != 1 {
		t.Fatalf("TOML definitions=%#v errors=%#v", tomlResult.Definitions, tomlResult.Errors)
	}
	if jsonItem.ConfigFingerprint == "" ||
		jsonItem.ConfigFingerprint != tomlResult.Definitions[0].ConfigFingerprint {
		t.Fatalf("JSON/TOML fingerprints differ: %q / %q",
			jsonItem.ConfigFingerprint, tomlResult.Definitions[0].ConfigFingerprint)
	}
}

func TestMCPConfigFingerprintTracksSemanticsWithoutSecretValueChurn(t *testing.T) {
	fingerprint := func(definition map[string]any) string {
		t.Helper()
		item, err := parseMCPServerDefinition("remote", definition)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(item.ConfigFingerprint, "secret") {
			t.Fatalf("fingerprint contains secret text: %q", item.ConfigFingerprint)
		}
		return item.ConfigFingerprint
	}
	base := fingerprint(map[string]any{
		"url": "https://user:secret-one@mcp.example.test/v1?token=query-one", "env": map[string]any{"API_TOKEN": "env-one"},
	})
	rotated := fingerprint(map[string]any{
		"url": "https://user:secret-two@mcp.example.test/v1?token=query-two", "env": map[string]any{"API_TOKEN": "env-two"},
	})
	if base == "" || base != rotated {
		t.Fatalf("secret rotation changed config lineage: %q / %q", base, rotated)
	}
	otherEnvName := fingerprint(map[string]any{
		"url": "https://user:secret-one@mcp.example.test/v1?token=query-one", "env": map[string]any{"OTHER_TOKEN": "env-one"},
	})
	otherEndpoint := fingerprint(map[string]any{
		"url": "https://user:secret-one@mcp.example.test/v2?token=query-one", "env": map[string]any{"API_TOKEN": "env-one"},
	})
	if otherEnvName == base || otherEndpoint == base {
		t.Fatalf("semantic changes did not change fingerprint: base=%q env=%q endpoint=%q",
			base, otherEnvName, otherEndpoint)
	}
}

func TestMCPScannerManagedScopeWinsForSameLaunch(t *testing.T) {
	home := t.TempDir()
	restore := config.SetHomeDirectory(home)
	defer restore()
	userPath := filepath.Join(home, ".claude.json")
	managedPath := filepath.Join(home, "etc", "claude-code", "managed-settings.json")
	body := `{"mcpServers":{"shared":{"command":"node","args":["server.js"]}}}`
	writeMCPFixture(t, userPath, body)
	writeMCPFixture(t, managedPath, body)
	assets, _ := newTestMCPScanner().ScanDetailed([]model.AgentRule{{
		Name: "client", DisplayName: "Client", Category: "mcp_server",
		MCP: &model.MCPRule{ConfigPaths: []model.MCPConfigPath{
			{Path: userPath}, {Path: managedPath},
		}},
	}})
	if len(assets) != 1 {
		t.Fatalf("managed definition must take precedence over user duplicate: %#v", assets)
	}
	scope, _ := assets[0].Metadata["config_scope"].(string)
	if scope != "enterprise_managed" {
		t.Fatalf("scope = %q, want enterprise_managed", scope)
	}
}

func TestMCPScannerDisabledDeclarationIsNotAnActiveServer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcp.json")
	writeMCPFixture(t, path, `{"mcpServers":{
		"active":{"command":"node","args":["active.js"]},
		"paused":{"command":"node","args":["paused.js"],"disabled":true},
		"switched-off":{"url":"https://mcp.example.invalid/mcp","enabled":false}
	}}`)
	assets, _ := newTestMCPScanner().ScanDetailed([]model.AgentRule{{
		Name: "client", DisplayName: "Client", Category: "mcp_server",
		MCP: &model.MCPRule{ConfigPaths: []model.MCPConfigPath{{Path: path}}},
	}})
	if len(assets) != 3 {
		t.Fatalf("MCP assets = %#v", assets)
	}
	for _, asset := range assets {
		switch asset.DisplayName {
		case "active":
			if asset.Liveness != "declared_only" || asset.Confidence != model.ConfidenceConfirmed {
				t.Fatalf("active declaration = %#v", asset)
			}
		case "paused", "switched-off":
			if asset.Liveness != "disabled" || asset.Confidence != model.ConfidencePossible {
				t.Fatalf("disabled declaration = %#v", asset)
			}
		default:
			t.Fatalf("unexpected MCP asset %#v", asset)
		}
	}
}

func TestMCPScannerPinningMatchesADRLaunchTable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcp.json")
	writeMCPFixture(t, path, `{"mcpServers":{
		"filesystem":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem@2025.8.21"]},
		"git":{"command":"npx","args":["-y","@modelcontextprotocol/server-git"]},
		"github":{"command":"docker","args":["run","-i","--rm","ghcr.io/github/github-mcp-server:v0.5.0"]},
		"memory":{"command":"docker","args":["run","-i","--rm","mcp/memory:latest"]},
		"range":{"command":"npx","args":["@playwright/mcp@1.x"]},
		"local":{"command":"node","args":["server.js"]},
		"remote":{"url":"https://mcp.example.invalid/sse","type":"sse"}
	}}`)
	assets, _ := newTestMCPScanner().ScanDetailed([]model.AgentRule{{
		Name: "client", DisplayName: "Client", Category: "mcp_server",
		MCP: &model.MCPRule{ConfigPaths: []model.MCPConfigPath{{Path: path}}},
	}})
	want := map[string]string{
		"filesystem": "true", "git": "false", "github": "true",
		"memory": "false", "range": "false", "local": "false", "remote": "none",
	}
	for _, asset := range assets {
		if asset.Risk == nil || asset.Risk.Pinned == nil {
			if want[asset.DisplayName] != "none" {
				t.Errorf("%s pinning = none, want %s", asset.DisplayName, want[asset.DisplayName])
			}
			continue
		}
		got := "false"
		if *asset.Risk.Pinned {
			got = "true"
		}
		if got != want[asset.DisplayName] {
			t.Errorf("%s pinning = %s, want %s", asset.DisplayName, got, want[asset.DisplayName])
		}
	}
}

func TestMCPScannerYAMLMalformedSiblingAndSecretNames(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	writeMCPFixture(t, path, `
mcp_servers:
  good:
    command: node
    args: [server.js]
    env:
      ANTHROPIC_API_KEY: super-secret-value
  broken:
    args: "--port 8080"
`)
	assets, audits := newTestMCPScanner().ScanDetailed([]model.AgentRule{{
		Name: "client", DisplayName: "Client", Category: "mcp_server",
		MCP: &model.MCPRule{ConfigPaths: []model.MCPConfigPath{{Path: path}}},
	}})
	if len(assets) != 1 || assets[0].DisplayName != "good" {
		t.Fatalf("valid sibling was lost: %#v", assets)
	}
	if len(audits) != 1 || audits[0].Declared != 2 || audits[0].Found != 1 ||
		audits[0].Status != "scanned" {
		t.Fatalf("audit = %#v", audits)
	}
	encoded, err := json.Marshal(assets[0])
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "super-secret-value") {
		t.Fatalf("environment value leaked: %s", encoded)
	}
	if !strings.Contains(string(encoded), "ANTHROPIC_API_KEY") {
		t.Fatalf("environment name was over-redacted: %s", encoded)
	}
}

func TestMCPScannerCapturesDeclaredCapabilitiesAndOAuthWithoutSecrets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcp.json")
	writeMCPFixture(t, path, `{"mcpServers":{
		"docs":{
			"command":"node","args":["server.js"],
			"capabilities":{"tools":{},"resources":{},"prompts":{}},
			"tools":[{"name":"search"}],
			"auth":{"type":"oauth2","token":"do-not-export"}
		},
		"plain":{"command":"node","args":["plain.js"]}
	}}`)
	assets, _ := newTestMCPScanner().ScanDetailed([]model.AgentRule{{
		Name: "client", DisplayName: "Client", Category: "mcp_server",
		MCP: &model.MCPRule{ConfigPaths: []model.MCPConfigPath{{Path: path}}},
	}})
	if len(assets) != 2 {
		t.Fatalf("MCP assets = %#v", assets)
	}
	byName := make(map[string]model.DiscoveredAgent)
	for _, asset := range assets {
		byName[asset.DisplayName] = asset
	}
	docs := byName["docs"]
	for _, capability := range []string{
		"mcp:tools", "mcp:resources", "mcp:prompts",
	} {
		if !containsFold(docs.Capabilities, capability) {
			t.Errorf("docs capabilities = %#v, missing %q", docs.Capabilities, capability)
		}
	}
	if docs.Risk == nil || !containsFold(docs.Risk.Factors, "oauth") {
		t.Fatalf("OAuth declaration was not captured: %#v", docs.Risk)
	}
	if identity, _ := docs.Metadata["server_identity"].(string); identity == "" {
		t.Fatalf("server identity missing: %#v", docs.Metadata)
	}
	encoded, err := json.Marshal(docs)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "do-not-export") {
		t.Fatalf("MCP auth value leaked: %s", encoded)
	}
	if len(byName["plain"].Capabilities) != 0 ||
		containsFold(byName["plain"].Risk.Factors, "oauth") {
		t.Fatalf("plain MCP server gained inferred capabilities: %#v", byName["plain"])
	}
}

func TestMCPScannerDistinguishesUserAndProjectConfigScope(t *testing.T) {
	home := t.TempDir()
	restore := config.SetHomeDirectory(home)
	defer restore()
	userPath := filepath.Join(home, ".cursor", "mcp.json")
	projectPath := filepath.Join(home, "dev", "demo", ".cursor", "mcp.json")
	for path, name := range map[string]string{userPath: "user-server", projectPath: "project-server"} {
		writeMCPFixture(t, path, `{"mcpServers":{"`+name+`":{"command":"node","args":["server.js"]}}}`)
	}
	assets, _ := newTestMCPScanner().ScanDetailed([]model.AgentRule{{
		Name: "client", DisplayName: "Client", Category: "mcp_server",
		MCP: &model.MCPRule{ConfigPaths: []model.MCPConfigPath{
			{Path: "~/.cursor/mcp.json"},
			{Path: "~/dev/*/.cursor/mcp.json"},
		}},
	}})
	if len(assets) != 2 {
		t.Fatalf("assets = %#v", assets)
	}
	scopes := make(map[string]string)
	for _, asset := range assets {
		scope, _ := asset.Metadata["config_scope"].(string)
		scopes[asset.DisplayName] = scope
	}
	if scopes["user-server"] != "user" || scopes["project-server"] != "project" {
		t.Fatalf("MCP scopes = %#v", scopes)
	}
}

func TestDiscoveryConfigDrivesMCPParserPinningAndScope(t *testing.T) {
	home := t.TempDir()
	restore := config.SetHomeDirectory(home)
	defer restore()
	path := filepath.Join(home, "lab", "demo", ".mcp.json")
	writeMCPFixture(t, path, `{"custom_surfaces":{"internal":{"command":"internal-installer",
		"args":["internal-mcp@rolling"]}}}`)
	discoveryConfig := scannerTestConfig()
	discoveryConfig.Scope.ProjectRoots = []string{"lab"}
	discoveryConfig.MCP.ServerKeys = []string{"custom_surfaces"}
	discoveryConfig.MCP.PackageLaunchers = []model.MCPLauncherRule{{Command: "internal-installer"}}
	discoveryConfig.MCP.MutableVersions = []string{"rolling"}
	scanner := NewMCPScanner()
	scanner.Configure(discoveryConfig)
	assets, _ := scanner.ScanDetailed([]model.AgentRule{{
		Name: "custom", DisplayName: "Custom", Category: "mcp_server",
		MCP: &model.MCPRule{ConfigPaths: []model.MCPConfigPath{{Path: path}}},
	}})
	if len(assets) != 1 || assets[0].DisplayName != "internal" {
		t.Fatalf("config-driven parser assets = %#v", assets)
	}
	if scope, _ := assets[0].Metadata["config_scope"].(string); scope != "project" {
		t.Fatalf("scope = %q, want project", scope)
	}
	if assets[0].Risk == nil || assets[0].Risk.Pinned == nil || *assets[0].Risk.Pinned {
		t.Fatalf("configured mutable version was not recognized: %#v", assets[0].Risk)
	}
}

func TestMCPScannerContinueArrayAndGooseExtensions(t *testing.T) {
	root := t.TempDir()
	continuePath := filepath.Join(root, ".continue", "config.yaml")
	goosePath := filepath.Join(root, ".config", "goose", "config.yaml")
	writeMCPFixture(t, continuePath, `name: Local Assistant
version: 1.0.0
schema: v1
mcpServers:
  - name: sqlite
    command: uvx
    args: [mcp-server-sqlite, --db-path, /tmp/app.db]
`)
	writeMCPFixture(t, goosePath, `GOOSE_PROVIDER: openai
GOOSE_MODEL: gpt-5
extensions:
  developer:
    enabled: true
    name: developer
    type: builtin
  github:
    enabled: true
    name: github
    cmd: npx
    args: ['-y', '@modelcontextprotocol/server-github']
    type: stdio
`)
	rule := model.AgentRule{
		Name: "client", DisplayName: "Client", Category: "mcp_server",
		MCP: &model.MCPRule{ConfigPaths: []model.MCPConfigPath{
			{Path: continuePath},
			{Path: goosePath, ServerKeys: []string{"extensions"}},
		}},
	}
	assets, audits := newTestMCPScanner().ScanDetailed([]model.AgentRule{rule})
	if len(assets) != 2 {
		t.Fatalf("assets = %#v, audits = %#v", assets, audits)
	}
	for _, audit := range audits {
		if audit.Path == goosePath && (audit.Declared != 1 || audit.Found != 1 || audit.Status != "scanned") {
			t.Fatalf("builtin extension was counted as an MCP declaration: %#v", audit)
		}
	}
	byName := make(map[string]model.DiscoveredAgent)
	for _, asset := range assets {
		byName[asset.DisplayName] = asset
	}
	sqlite, ok := byName["sqlite"]
	if !ok || sqlite.Identity == "" || !strings.Contains(strings.ToLower(sqlite.Identity), "sqlite") {
		t.Fatalf("Continue array server not parsed: %#v", byName)
	}
	github, ok := byName["github"]
	if !ok || !strings.HasPrefix(strings.ToLower(github.Identity), "github|") {
		t.Fatalf("Goose extension not parsed: %#v", byName)
	}
	if github.Risk == nil || !containsFold(github.Risk.Factors, "unpinned") {
		t.Fatalf("Goose npx package should be unpinned: %#v", github.Risk)
	}
}
