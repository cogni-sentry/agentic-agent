package plugin

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ai-asset-discovery/internal/model"
)

func TestDiscoverReturnsStablePluginResult(t *testing.T) {
	directory := t.TempDir()
	if err := os.Mkdir(filepath.Join(directory, ".demo-agent"), 0o700); err != nil {
		t.Fatal(err)
	}
	rules := []byte(`
version: "1"
agents:
  - name: demo-agent
    display_name: Demo Agent
    category: cli_agent
    min_confidence: possible
    paths:
      - path: ` + filepath.Join(directory, ".demo-agent") + `
        required: true
`)
	result, err := New().Discover(context.Background(), rules)
	if err != nil {
		t.Fatal(err)
	}
	if result.APIVersion != APIVersion || len(result.Assets) != 1 {
		t.Fatalf("result = %#v", result)
	}
	asset := result.Assets[0]
	if asset.ID != "demo-agent" || asset.DisplayName != "Demo Agent" {
		t.Fatalf("asset = %#v", asset)
	}
}

func TestConvertAssetPreservesInstalledApplicationEvidence(t *testing.T) {
	asset := convertAsset(model.DiscoveredAgent{
		Name: "workbuddy", DisplayName: "WorkBuddy", Version: "1.4.2",
		AssetType: model.AssetTypeApplication, Category: "desktop_assistant",
		Identity:    "application:macos_application|com.tencent.workbuddy.mac",
		InstallPath: "/Applications/WorkBuddy.app",
		Application: &model.ApplicationInfo{
			ID: "com.tencent.workbuddy.mac", Name: "WorkBuddy", Version: "1.4.2",
			InstallPath: "/Applications/WorkBuddy.app",
			Executable:  "/Applications/WorkBuddy.app/Contents/MacOS/Electron",
			Source:      "macos_application",
		},
		Metadata: map[string]any{
			"application_id":  "com.tencent.workbuddy.mac",
			"software_source": "macos_application",
		},
	})
	if asset.AssetType != "application" || asset.Version != "1.4.2" ||
		asset.InstallPath != "/Applications/WorkBuddy.app" ||
		asset.Metadata["application_id"] != "com.tencent.workbuddy.mac" ||
		!slices.Contains(asset.Evidence, "/Applications/WorkBuddy.app/Contents/MacOS/Electron") {
		t.Fatalf("converted application asset = %#v", asset)
	}
}

func TestDiscoverRequiresRules(t *testing.T) {
	if _, err := New().Discover(context.Background(), nil); err == nil {
		t.Fatal("expected missing rules to fail")
	}
}

func TestDiscoverWithHomeDirectory(t *testing.T) {
	home := t.TempDir()
	if err := os.Mkdir(filepath.Join(home, ".demo-home"), 0o700); err != nil {
		t.Fatal(err)
	}
	rules := []byte(`
version: "1"
agents:
  - name: demo-home
    display_name: Demo Home
    category: desktop_app
    min_confidence: possible
    paths:
      - path: ~/.demo-home
        required: true
`)
	result, err := New().DiscoverWithOptions(
		context.Background(),
		rules,
		Options{HomeDir: home},
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Assets) != 1 || result.Assets[0].ID != "demo-home" {
		t.Fatalf("result = %#v", result)
	}
	if result.Assets[0].Category != "desktop_app" {
		t.Fatalf("category = %q, want desktop_app", result.Assets[0].Category)
	}
}

func TestProcessRefreshPreservesFullDiscoveryMetadata(t *testing.T) {
	directory := t.TempDir()
	assetPath := filepath.Join(directory, ".demo-runtime")
	if err := os.Mkdir(assetPath, 0o700); err != nil {
		t.Fatal(err)
	}
	rules := []byte(`
version: "1"
agents:
  - name: demo-runtime
    display_name: Demo Runtime
    category: cli_agent
    min_confidence: possible
    paths:
      - path: ` + assetPath + `
        required: true
`)

	plugin := New()
	full, err := plugin.DiscoverWithOptions(context.Background(), rules, Options{Mode: ScanFull})
	if err != nil {
		t.Fatal(err)
	}
	if len(full.Assets) != 1 {
		t.Fatalf("full result = %#v", full)
	}

	refreshed, err := plugin.DiscoverWithOptions(context.Background(), rules, Options{Mode: ScanProcesses})
	if err != nil {
		t.Fatal(err)
	}
	if len(refreshed.Assets) != 1 || refreshed.Assets[0].ID != "demo-runtime" {
		t.Fatalf("process refresh discarded full metadata: %#v", refreshed)
	}
}

func TestColdProcessRefreshIncludesDirectFileRulesWithoutFullScan(t *testing.T) {
	directory := t.TempDir()
	assetPath := filepath.Join(directory, ".demo-cold")
	if err := os.Mkdir(assetPath, 0o700); err != nil {
		t.Fatal(err)
	}
	rules := []byte(`
version: "1"
agents:
  - name: demo-cold
    display_name: Demo Cold
    category: cli_agent
    min_confidence: possible
    paths:
      - path: ` + assetPath + `
        required: true
`)
	plugin := New()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result, err := plugin.DiscoverWithOptions(
		ctx,
		rules,
		Options{Mode: ScanProcesses},
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Assets) != 1 || result.Assets[0].ID != "demo-cold" {
		t.Fatalf("quick bootstrap missing direct file evidence: %#v", result)
	}
	refreshed, err := plugin.DiscoverWithOptions(
		context.Background(),
		rules,
		Options{Mode: ScanProcesses},
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(refreshed.Assets) != 1 || refreshed.Assets[0].ID != "demo-cold" {
		t.Fatalf("process refresh discarded quick file evidence: %#v", refreshed)
	}
}

func TestEmbeddedRulesDiscoverMCPBrowserAndRAGFixtures(t *testing.T) {
	home := t.TempDir()
	rulesData, err := os.ReadFile(filepath.Join("..", "rules", "agents.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".codex"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".codex", "config.toml"), []byte(`
[mcp_servers.filesystem]
command = "npx"
args = ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"]
`), 0o600); err != nil {
		t.Fatal(err)
	}
	for path, body := range map[string]string{
		filepath.Join(home, ".codex", "skills", "demo", "SKILL.md"):          "---\nname: demo\ndescription: demo skill\n---\nUse it.\n",
		filepath.Join(home, ".codex", "skills", "demo", "scripts", "run.sh"): "#!/bin/sh\necho demo\n",
		filepath.Join(home, ".claude", "commands", "ship.md"):                "# ship\n",
		filepath.Join(home, ".codex", "AGENTS.md"):                           "instruction metadata only",
		filepath.Join(home, ".claude", "settings.json"):                      `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"audit --token adr-e2e-canary-mcp-token"}]}]}}`,
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	extensionRoots := []string{
		filepath.Join(home, "Library", "Application Support", "Google", "Chrome", "Default", "Extensions"),
		filepath.Join(home, ".config", "google-chrome", "Default", "Extensions"),
	}
	if runtime.GOOS == "windows" {
		_ = os.Setenv("LOCALAPPDATA", filepath.Join(home, "AppData", "Local"))
		extensionRoots = append(extensionRoots,
			filepath.Join(home, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Extensions"))
	}
	for _, root := range extensionRoots {
		extensionPath := filepath.Join(root, "jgjaeacdkonaoafenlfkkkmbaopkbilf", "1.0.0")
		if err := os.MkdirAll(extensionPath, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(extensionPath, "manifest.json"), []byte(`{
		"name": "ChatGPT for Google",
		"version": "1.0.0"
	}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(home, ".ollama", "models"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".ragflow"), 0o700); err != nil {
		t.Fatal(err)
	}
	a2aPath := filepath.Join(home, ".well-known", "agent-card.json")
	if err := os.MkdirAll(filepath.Dir(a2aPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a2aPath, []byte(`{
		"name":"A2A Research Agent","version":"0.9.0",
		"url":"https://agent.example.com/a2a?token=hidden",
		"capabilities":{"streaming":true},
		"skills":[{"id":"research","name":"Research"}]
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	result, err := New().DiscoverWithOptions(
		context.Background(),
		rulesData,
		Options{HomeDir: home, Mode: ScanFull},
	)
	if err != nil {
		t.Fatal(err)
	}
	byCategory := make(map[string][]Asset)
	for _, asset := range result.Assets {
		byCategory[asset.Category] = append(byCategory[asset.Category], asset)
	}
	if len(byCategory["mcp_server"]) != 1 || byCategory["mcp_server"][0].DisplayName != "filesystem" {
		t.Fatalf("MCP assets = %#v", byCategory["mcp_server"])
	}
	mcpAsset := byCategory["mcp_server"][0]
	if len(mcpAsset.EvidenceDetails) == 0 || mcpAsset.Identity == "" || mcpAsset.Liveness != "declared_only" ||
		mcpAsset.Risk == nil || mcpAsset.Risk.Pinned == nil || *mcpAsset.Risk.Pinned {
		t.Fatalf("MCP audit metadata = %#v", mcpAsset)
	}
	if len(byCategory["ai_browser_extension"]) != 1 || byCategory["ai_browser_extension"][0].AssetType != "browser_extension" {
		t.Fatalf("browser assets = %#v", byCategory["ai_browser_extension"])
	}
	if len(byCategory["model_runtime"]) == 0 || len(byCategory["rag_platform"]) == 0 {
		t.Fatalf("RAG/model assets = %#v", byCategory)
	}
	if len(byCategory["a2a_agent"]) != 1 || byCategory["a2a_agent"][0].DisplayName != "A2A Research Agent" ||
		byCategory["a2a_agent"][0].Capabilities[0] != "a2a:streaming" {
		t.Fatalf("A2A assets = %#v", byCategory["a2a_agent"])
	}
	for _, category := range []string{"ai_command", "ai_instruction", "ai_hook"} {
		if len(byCategory[category]) == 0 {
			t.Fatalf("%s artifact missing: %#v", category, byCategory)
		}
	}
	var codex *Asset
	for index := range byCategory["cli_agent"] {
		if byCategory["cli_agent"][index].Name == "codex-cli" {
			codex = &byCategory["cli_agent"][index]
			break
		}
	}
	if codex == nil || len(codex.Skills) != 1 || codex.Skills[0].ContentHash == "" {
		t.Fatalf("Skill hash did not cross plugin boundary: %#v", byCategory["cli_agent"])
	}
	for _, issue := range result.Coverage.Issues {
		if strings.Contains(issue.Reason, "adr-e2e-canary-mcp-token") {
			t.Fatalf("credential leaked into coverage: %#v", issue)
		}
	}
}
