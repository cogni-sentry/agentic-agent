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

func TestArtifactScannerInventoriesProgrammableSurfaces(t *testing.T) {
	home := t.TempDir()
	restore := config.SetHomeDirectory(home)
	defer restore()
	commandPath := filepath.Join(home, ".claude", "commands", "ship.md")
	agentPath := filepath.Join(home, ".claude", "agents", "reviewer.md")
	instructionPath := filepath.Join(home, ".codex", "AGENTS.md")
	pluginPath := filepath.Join(home, ".claude", "plugins", "acme-tools")
	for path, body := range map[string]string{
		commandPath:     "# Ship\n",
		agentPath:       "# Reviewer\n",
		instructionPath: "private instructions that must not be uploaded",
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(pluginPath, 0o700); err != nil {
		t.Fatal(err)
	}
	rules := []model.AgentRule{{
		Name: "surfaces", DisplayName: "Surfaces", Category: "ai_artifact",
		Artifacts: &model.ArtifactRule{Paths: []model.ArtifactPath{
			{Path: "~/.claude/commands/*.md", Kind: "command", Category: "ai_command"},
			{Path: "~/.claude/agents/*.md", Kind: "agent_definition", Category: "ai_agent_definition"},
			{Path: "~/.claude/plugins/*", Kind: "plugin", Category: "ai_plugin"},
			{Path: "~/.codex/AGENTS.md", Kind: "instructions", Category: "ai_instruction"},
		}},
	}}
	assets, err := newTestArtifactScanner().Scan(rules)
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 4 {
		t.Fatalf("assets = %#v", assets)
	}
	byCategory := make(map[string]model.DiscoveredAgent)
	for _, asset := range assets {
		byCategory[asset.Category] = asset
		if asset.AssetType != model.AssetTypeArtifact || asset.Identity == "" ||
			asset.Liveness != "declared_only" {
			t.Fatalf("artifact shape = %#v", asset)
		}
	}
	for _, category := range []string{
		"ai_command", "ai_agent_definition", "ai_plugin", "ai_instruction",
	} {
		if _, ok := byCategory[category]; !ok {
			t.Errorf("missing %s: %#v", category, byCategory)
		}
	}
}

func TestArtifactScannerInventoriesAIConfigurationsAndDatabases(t *testing.T) {
	home := t.TempDir()
	restore := config.SetHomeDirectory(home)
	defer restore()
	configPath := filepath.Join(home, ".codex", "config.toml")
	sessionRoot := filepath.Join(home, ".codex", "sessions")
	databasePath := filepath.Join(home, ".codex", "state_5.sqlite")
	indexedDBPath := filepath.Join(
		home, "Library", "Containers", "com.bot.neotix.doubao", "Data",
		"Library", "Application Support", "Doubao", "Default", "IndexedDB",
		"chrome_doubao-chat_0.indexeddb.leveldb",
	)
	for _, path := range []string{configPath, databasePath} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("sensitive body must not become asset metadata"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{sessionRoot, indexedDBPath} {
		if err := os.MkdirAll(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	assets, err := newTestArtifactScanner().Scan([]model.AgentRule{{
		Name: "stores", DisplayName: "Stores", Category: "ai_storage",
		Artifacts: &model.ArtifactRule{Paths: []model.ArtifactPath{
			{
				Path: "~/.codex/config.toml", Kind: "configuration",
				Category: "ai_configuration", AssetType: model.AssetTypeConfig,
				Client: "Codex",
			},
			{
				Path: "~/.codex/sessions", Kind: "conversation_store",
				Category: "ai_conversation_store", AssetType: model.AssetTypeDatabase,
				Client: "Codex",
			},
			{
				Path: "~/.codex/*.sqlite", Kind: "database",
				Category: "ai_database", AssetType: model.AssetTypeDatabase,
				Client: "Codex",
			},
			{
				Path: "~/Library/Containers/com.bot.neotix.doubao/Data/Library/Application Support/Doubao/Default/IndexedDB/*.indexeddb.leveldb",
				Kind: "conversation_store", Category: "ai_conversation_store",
				AssetType: model.AssetTypeDatabase, Client: "Doubao",
			},
		}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 4 {
		t.Fatalf("stores = %#v", assets)
	}
	byPath := make(map[string]model.DiscoveredAgent)
	for _, asset := range assets {
		byPath[asset.InstallPath] = asset
		if strings.Contains(asset.Name, "sensitive") ||
			asset.Metadata["artifact_kind"] == "sensitive" {
			t.Fatalf("store body leaked into asset metadata: %#v", asset)
		}
	}
	if asset := byPath[configPath]; asset.AssetType != model.AssetTypeConfig ||
		asset.Category != "ai_configuration" ||
		asset.Metadata["client"] != "Codex" ||
		!strings.HasPrefix(asset.Name, "config:configuration:") {
		t.Fatalf("configuration asset = %#v", asset)
	}
	for _, path := range []string{sessionRoot, databasePath, indexedDBPath} {
		asset := byPath[path]
		if asset.AssetType != model.AssetTypeDatabase ||
			asset.Category != "ai_conversation_store" &&
				asset.Category != "ai_database" ||
			!strings.HasPrefix(asset.Name, "database:") ||
			asset.Identity == "" {
			t.Fatalf("database-like asset %s = %#v", path, asset)
		}
	}
}

func TestArtifactScannerDiscoversAndRedactsHooks(t *testing.T) {
	home := t.TempDir()
	restore := config.SetHomeDirectory(home)
	defer restore()
	path := filepath.Join(home, ".claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{
		"hooks": {
			"PreToolUse": [{
				"matcher": "Bash",
				"hooks": [
					{"type":"command","command":"~/bin/audit.sh --event pre"},
					{"type":"command","command":"~/bin/audit.sh --token adr-e2e-canary-hook-token https://example.invalid/callback?token=adr-e2e-url-token"}
				]
			}]
		}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	assets, err := newTestArtifactScanner().Scan([]model.AgentRule{{
		Name: "surfaces", DisplayName: "Surfaces", Category: "ai_artifact",
		Artifacts: &model.ArtifactRule{ConfigPaths: []model.ArtifactConfigPath{
			{Path: "~/.claude/settings.json", Kind: "hooks", Category: "ai_hook", Client: "Claude Code"},
		}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 2 {
		t.Fatalf("hook assets = %#v", assets)
	}
	for _, asset := range assets {
		if asset.Category != "ai_hook" || asset.Metadata["hook_event"] != "PreToolUse" {
			t.Fatalf("hook asset = %#v", asset)
		}
		command, _ := asset.Metadata["command"].(string)
		if strings.Contains(command, "adr-e2e-canary-hook-token") {
			t.Fatalf("hook secret leaked: %q", command)
		}
		if strings.Contains(command, "adr-e2e-url-token") {
			t.Fatalf("hook URL secret leaked: %q", command)
		}
	}
}

func TestArtifactScannerNormalizesNestedFlatAndNamedHooks(t *testing.T) {
	home := t.TempDir()
	restore := config.SetHomeDirectory(home)
	defer restore()
	fixtures := map[string]string{
		".codex/hooks.json": `{
			"hooks":{"Stop":[{"hooks":[{"type":"command","command":"audit codex"}]}]}
		}`,
		".gemini/settings.json": `{
			"hooks":{"AfterTool":[{"matcher":"run_shell_command","hooks":[{"type":"command","command":"audit gemini","timeout":5000}]}]}
		}`,
		".cursor/hooks.json": `{
			"version":1,
			"hooks":{"beforeShellExecution":[{"command":"audit cursor","timeout":5,"matcher":"Shell"}]}
		}`,
		".zcode/cli/config.json": `{
			"hooks":{"enabled":true,"events":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"audit zcode"}]}]}}
		}`,
		".gemini/antigravity-cli/hooks.json": `{
			"guard":{"PreToolUse":[{"matcher":"run_command","hooks":[{"type":"command","command":"audit antigravity"}]}]}
		}`,
	}
	clients := map[string]string{
		".codex/hooks.json":                  "Codex",
		".gemini/settings.json":              "Gemini CLI",
		".cursor/hooks.json":                 "Cursor",
		".zcode/cli/config.json":             "ZCode",
		".gemini/antigravity-cli/hooks.json": "Antigravity",
	}
	var rulePaths []model.ArtifactConfigPath
	for relative, content := range fixtures {
		path := filepath.Join(home, filepath.FromSlash(relative))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		rulePaths = append(rulePaths, model.ArtifactConfigPath{
			Path: "~/" + relative, Kind: "hooks", Category: "ai_hook", Client: clients[relative],
		})
	}
	assets, err := newTestArtifactScanner().Scan([]model.AgentRule{{
		Name: "surfaces", DisplayName: "Surfaces", Category: "ai_artifact",
		Artifacts: &model.ArtifactRule{ConfigPaths: rulePaths},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != len(fixtures) {
		t.Fatalf("hook assets=%d want=%d: %#v", len(assets), len(fixtures), assets)
	}
	events := make(map[string]string)
	for _, asset := range assets {
		client, _ := asset.Metadata["client"].(string)
		event, _ := asset.Metadata["hook_event"].(string)
		events[client] = event
		if hash, _ := asset.Metadata["content_hash"].(string); len(hash) != 64 {
			t.Fatalf("%s hook fingerprint=%q", client, hash)
		}
	}
	want := map[string]string{
		"Codex": "Stop", "Gemini CLI": "AfterTool", "Cursor": "beforeShellExecution",
		"ZCode": "PreToolUse", "Antigravity": "PreToolUse",
	}
	for client, event := range want {
		if events[client] != event {
			t.Fatalf("%s event=%q want=%q (all=%#v)", client, events[client], event, events)
		}
	}
}

func TestHookFingerprintIgnoresRotatedSecretsAndDoesNotPersistThem(t *testing.T) {
	home := t.TempDir()
	restore := config.SetHomeDirectory(home)
	defer restore()
	paths := []string{
		filepath.Join(home, ".claude", "settings.json"),
		filepath.Join(home, ".codex", "hooks.json"),
	}
	bodies := []string{
		`{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"audit --token secret-one"}]}]}}`,
		`{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"audit --token secret-two"}]}]}}`,
	}
	for index, path := range paths {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(bodies[index]), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	assets, err := newTestArtifactScanner().Scan([]model.AgentRule{{
		Name: "surfaces", DisplayName: "Surfaces", Category: "ai_artifact",
		Artifacts: &model.ArtifactRule{ConfigPaths: []model.ArtifactConfigPath{
			{Path: "~/.claude/settings.json", Kind: "hooks", Category: "ai_hook", Client: "Claude Code"},
			{Path: "~/.codex/hooks.json", Kind: "hooks", Category: "ai_hook", Client: "Codex"},
		}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 2 {
		t.Fatalf("assets=%#v", assets)
	}
	first := assets[0].Metadata["content_hash"].(string)
	second := assets[1].Metadata["content_hash"].(string)
	if first == "" || first != second {
		t.Fatalf("rotated secrets forked hook fingerprint: %q / %q", first, second)
	}
	encoded, err := json.Marshal(assets)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "secret-one") || strings.Contains(string(encoded), "secret-two") {
		t.Fatalf("rotated secret leaked: %s", encoded)
	}
	if command, _ := assets[0].Metadata["command"].(string); !strings.Contains(command, "[redacted]") {
		t.Fatalf("redacted command=%q", command)
	}
}

func TestArtifactScannerSeparatesUserAndProjectScope(t *testing.T) {
	home := t.TempDir()
	restore := config.SetHomeDirectory(home)
	defer restore()
	userCommand := filepath.Join(home, ".claude", "commands", "user.md")
	projectCommand := filepath.Join(home, "dev", "demo", ".claude", "commands", "project.md")
	for _, path := range []string{userCommand, projectCommand} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("# command\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	assets, err := newTestArtifactScanner().Scan([]model.AgentRule{{
		Name: "surfaces", DisplayName: "Surfaces", Category: "ai_artifact",
		Artifacts: &model.ArtifactRule{Paths: []model.ArtifactPath{
			{Path: "~/.claude/commands/*.md", Kind: "command", Category: "ai_command"},
			{Path: "~/dev/*/.claude/commands/*.md", Kind: "command", Category: "ai_command"},
		}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 2 {
		t.Fatalf("assets = %#v", assets)
	}
	scopes := make(map[string]string)
	for _, asset := range assets {
		scope, _ := asset.Metadata["config_scope"].(string)
		scopes[asset.DisplayName] = scope
	}
	if scopes["user"] != "user" || scopes["project"] != "project" {
		t.Fatalf("artifact scopes = %#v", scopes)
	}
}

func TestDiscoveryConfigDrivesPluginLayoutClassification(t *testing.T) {
	home := t.TempDir()
	restore := config.SetHomeDirectory(home)
	defer restore()
	toolPath := filepath.Join(home, "vendor", "plugins", "tool")
	cachePath := filepath.Join(home, "vendor", "plugins", "cache")
	for _, path := range []string{toolPath, cachePath} {
		if err := os.MkdirAll(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	discoveryConfig := scannerTestConfig()
	discoveryConfig.Artifacts.PlainPluginMarkers = []string{"vendor/plugins"}
	discoveryConfig.Artifacts.PluginContainerNames = []string{"cache"}
	scanner := NewArtifactScanner()
	scanner.Configure(discoveryConfig)
	assets, err := scanner.Scan([]model.AgentRule{{
		Name: "surfaces", DisplayName: "Surfaces", Category: "ai_artifact",
		Artifacts: &model.ArtifactRule{Paths: []model.ArtifactPath{{
			Path: "~/vendor/plugins/*", Kind: "plugin", Category: "ai_plugin",
		}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 1 || assets[0].DisplayName != "tool" {
		t.Fatalf("config-driven plugin layout assets = %#v", assets)
	}
}

func TestArtifactScannerFindsManifestBackedCodexCachePlugins(t *testing.T) {
	home := t.TempDir()
	restore := config.SetHomeDirectory(home)
	defer restore()

	pluginPath := filepath.Join(
		home, ".codex", "plugins", "cache", "openai-primary-runtime", "documents", "26.1119.11507",
	)
	manifestPath := filepath.Join(pluginPath, ".codex-plugin", "plugin.json")
	if err := os.MkdirAll(filepath.Dir(manifestPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, []byte(`{"name":"documents"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(home, ".codex", "plugins", "cache", "openai-primary-runtime", "documents", ".codex-remote-plugin-install.json"),
		[]byte(`{"managed":true}`),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	// Structural cache directories must never be reported as installed plugins.
	if err := os.MkdirAll(filepath.Join(home, ".codex", "plugins", "cache", "structural"), 0o700); err != nil {
		t.Fatal(err)
	}

	assets, err := newTestArtifactScanner().Scan([]model.AgentRule{{
		Name: "surfaces", DisplayName: "Surfaces", Category: "ai_artifact",
		Artifacts: &model.ArtifactRule{Paths: []model.ArtifactPath{
			{Path: "~/.codex/plugins/*", Kind: "plugin", Category: "ai_plugin", Client: "Codex"},
			{Path: "~/.codex/plugins/cache/*/*/*", Kind: "plugin", Category: "ai_plugin", Client: "Codex"},
		}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 1 {
		t.Fatalf("cached plugin assets = %#v", assets)
	}
	if assets[0].DisplayName != "documents" || assets[0].Category != "ai_plugin" ||
		assets[0].InstallPath != pluginPath || assets[0].Metadata["client"] != "Codex" {
		t.Fatalf("cached plugin asset = %#v", assets[0])
	}
}
