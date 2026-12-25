package assetdiscovery

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	assetplugin "github.com/ai-asset-discovery/plugin"

	"agentic-agent/internal/assets"
	"agentic-agent/internal/telemetry"
)

func TestProcessExecutableFallsBackToCommandLine(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("processExecutable reads a ps command line, which does not exist on Windows")
	}
	executable := filepath.Join(t.TempDir(), "agent")
	if err := os.WriteFile(executable, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := processExecutable("/usr/lib/dyld", executable+" --run"); got != executable {
		t.Fatalf("processExecutable() = %q", got)
	}
}

func TestExecutableCandidateSupportsWindowsInstalledFiles(t *testing.T) {
	executable := filepath.Join(t.TempDir(), "Agent.exe")
	mode := os.FileMode(0o600)
	if runtime.GOOS != "windows" {
		mode = 0o755
	}
	if err := os.WriteFile(executable, []byte("MZ"), mode); err != nil {
		t.Fatal(err)
	}
	if !executableCandidate(executable) {
		t.Fatal("installed executable was rejected")
	}
}

func TestPromoteApplicationLivenessRequiresConcreteExecutable(t *testing.T) {
	executable := filepath.Join(t.TempDir(), "Agent")
	mode := os.FileMode(0o600)
	if runtime.GOOS != "windows" {
		mode = 0o755
	}
	if err := os.WriteFile(executable, []byte("agent"), mode); err != nil {
		t.Fatal(err)
	}
	installed := telemetry.AssetSummary{
		Category: "desktop_app", Liveness: "declared_only", Executable: executable,
	}
	promoteApplicationLiveness(&installed)
	if installed.Liveness != "installed" {
		t.Fatalf("application with executable liveness = %q", installed.Liveness)
	}
	configOnly := telemetry.AssetSummary{
		Category: "desktop_app", Liveness: "declared_only",
		InstallPath: filepath.Join(t.TempDir(), ".cursor"),
	}
	promoteApplicationLiveness(&configOnly)
	if configOnly.Liveness != "declared_only" {
		t.Fatalf("config-only application liveness = %q", configOnly.Liveness)
	}
	configWithLauncher := telemetry.AssetSummary{
		Category: "mcp_server", Liveness: "declared_only", Executable: executable,
	}
	promoteApplicationLiveness(&configWithLauncher)
	if configWithLauncher.Liveness != "declared_only" {
		t.Fatalf("MCP declaration was promoted to installed: %q", configWithLauncher.Liveness)
	}
}

func TestApplicationExecutableReadsMacOSBundle(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS application bundle layout")
	}
	base := t.TempDir()
	app := filepath.Join(base, "Example.app")
	binaryDir := filepath.Join(app, "Contents", "MacOS")
	if err := os.MkdirAll(binaryDir, 0o755); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(binaryDir, "Example")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := applicationExecutable([]string{app}); got != binary {
		t.Fatalf("applicationExecutable(%q) = %q, want %q", app, got, binary)
	}
}

func TestEmbeddedRulesLoad(t *testing.T) {
	if len(rules) < 1024 {
		t.Fatalf("embedded rules are unexpectedly small: %d", len(rules))
	}
}

func TestAssetDetailsPreservesInstalledApplicationMetadata(t *testing.T) {
	details := assetDetails(assetplugin.Asset{Metadata: map[string]any{
		"application_id":         "com.tencent.workbuddy.mac",
		"bundle_id":              "com.tencent.workbuddy.mac",
		"software_source":        "macos_application",
		"install_scope":          "machine",
		"application_executable": "/Applications/WorkBuddy.app/Contents/MacOS/Electron",
		"publisher":              "Tencent",
	}})
	if details["application_id"] != "com.tencent.workbuddy.mac" ||
		details["bundle_id"] != "com.tencent.workbuddy.mac" ||
		details["software_source"] != "macos_application" ||
		details["publisher"] != "Tencent" {
		t.Fatalf("application details = %#v", details)
	}
}

func TestAssetDetailsExposeCrossAgentDeploymentCorrelation(t *testing.T) {
	details := assetDetails(assetplugin.Asset{
		Correlation: &assetplugin.Correlation{
			LineageID: "mcp_server:1234",
			Kind:      "mcp_server",
			State:     "mirrored",
			Clients:   []string{"Claude Code", "Cursor"},
			Variants:  1,
			Deployments: []assetplugin.AssetDeployment{
				{Client: "Claude Code", Path: "/home/me/.claude.json"},
				{Client: "Cursor", Path: "/home/me/.cursor/mcp.json"},
			},
		},
	})
	if details["asset_lineage_id"] != "mcp_server:1234" ||
		details["deployment_state"] != "mirrored" ||
		details["deployment_clients"] != "Claude Code, Cursor" ||
		details["deployment_count"] != "2" ||
		details["variant_count"] != "1" {
		t.Fatalf("correlation details = %#v", details)
	}
}

func TestEmbeddedRulesMatchPluginSourceOfTruth(t *testing.T) {
	source, err := os.ReadFile(filepath.Join(
		"..", "..", "..", "plugins", "ai-asset-discovery", "rules", "agents.yaml",
	))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(source, rules) {
		t.Fatal("embedded Guard rules drifted from plugins/ai-asset-discovery/rules/agents.yaml")
	}
}

func TestReadSkillFilesListsAllFilesWithBoundedPreview(t *testing.T) {
	root := filepath.Join(t.TempDir(), "large-skill")
	if err := os.MkdirAll(filepath.Join(root, "references"), 0o700); err != nil {
		t.Fatal(err)
	}
	skillPath := filepath.Join(root, "SKILL.md")
	if err := os.WriteFile(skillPath, []byte("# Large skill\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 250; index++ {
		path := filepath.Join(root, "references", fmt.Sprintf("%03d.txt", index))
		if err := os.WriteFile(path, []byte(strings.Repeat("r", 4096)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	largePath := filepath.Join(root, "references", "large.txt")
	if err := os.WriteFile(largePath, []byte(strings.Repeat("x", 128<<10+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	binaryPath := filepath.Join(root, "assets", "payload.bin")
	if err := os.MkdirAll(filepath.Dir(binaryPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binaryPath, []byte{0, 1, 2, 3}, 0o600); err != nil {
		t.Fatal(err)
	}

	files := readSkillFiles(skillPath)
	if len(files) != 253 {
		t.Fatalf("files = %d, want 253", len(files))
	}
	if files[0].Path != "SKILL.md" {
		t.Fatalf("first preview file = %q, want SKILL.md", files[0].Path)
	}
	byPath := make(map[string]struct {
		contentLoaded bool
		truncated     bool
		reason        string
	}, len(files))
	var contentBytes int
	for _, file := range files {
		byPath[file.Path] = struct {
			contentLoaded bool
			truncated     bool
			reason        string
		}{file.ContentLoaded, file.Truncated, file.UnavailableReason}
		contentBytes += len(file.Content)
	}
	if contentBytes > 512<<10 {
		t.Fatalf("preview content = %d bytes, exceeds limit", contentBytes)
	}
	if item := byPath["references/000.txt"]; !item.contentLoaded || item.truncated {
		t.Fatalf("normal file metadata = %#v", item)
	}
	if item := byPath["references/large.txt"]; item.contentLoaded || !item.truncated || item.reason == "" {
		t.Fatalf("large file metadata = %#v", item)
	}
	if item := byPath["assets/payload.bin"]; item.contentLoaded || item.reason == "" {
		t.Fatalf("binary file metadata = %#v", item)
	}
}

func TestSkillInventoryMetadataDoesNotReadBodies(t *testing.T) {
	root := filepath.Join(t.TempDir(), "private-skill")
	if err := os.MkdirAll(filepath.Join(root, "scripts"), 0o700); err != nil {
		t.Fatal(err)
	}
	skillPath := filepath.Join(root, "SKILL.md")
	if err := os.WriteFile(skillPath, []byte("private prompt body"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "scripts", "run.sh"), []byte("secret script"), 0o700); err != nil {
		t.Fatal(err)
	}
	files := readSkillFileMetadata(skillPath)
	if len(files) != 2 || files[0].Path != "SKILL.md" {
		t.Fatalf("metadata files = %#v", files)
	}
	for _, file := range files {
		if file.Content != "" || file.ContentLoaded {
			t.Fatalf("inventory metadata loaded %q: %#v", file.Path, file)
		}
	}
}

func TestProcessRefreshReusesSkillFileMetadataUntilFullScan(t *testing.T) {
	home := t.TempDir()
	skillDir := filepath.Join(home, ".codex", "skills", "review")
	if err := os.MkdirAll(skillDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte("# Review\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	plugin := newWithHomeDirectory(home)
	standaloneFiles := func(items []telemetry.AssetSummary) int {
		t.Helper()
		for _, item := range items {
			if item.AssetType == "skill" &&
				item.Skills[0].FilePath == filepath.Join(skillDir, "SKILL.md") {
				return len(item.Skills[0].Files)
			}
		}
		t.Fatalf("standalone review skill missing: %#v", items)
		return 0
	}

	full, err := plugin.Scan(context.Background(), assets.ScanFull)
	if err != nil {
		t.Fatal(err)
	}
	if got := standaloneFiles(full); got != 1 {
		t.Fatalf("full scan skill files = %d, want 1", got)
	}
	for _, item := range full {
		if item.Name == "codex-cli" && len(item.Skills) > 0 && len(item.Skills[0].Files) != 0 {
			t.Fatalf("host copy duplicated standalone skill files: %#v", item.Skills[0].Files)
		}
	}

	if err := os.WriteFile(filepath.Join(skillDir, "notes.md"), []byte("new\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	refreshed, err := plugin.Scan(context.Background(), assets.ScanProcesses)
	if err != nil {
		t.Fatal(err)
	}
	if got := standaloneFiles(refreshed); got != 1 {
		t.Fatalf("process refresh walked skill files: got %d, want cached 1", got)
	}

	full, err = plugin.Scan(context.Background(), assets.ScanFull)
	if err != nil {
		t.Fatal(err)
	}
	if got := standaloneFiles(full); got != 2 {
		t.Fatalf("full scan did not refresh skill files: got %d, want 2", got)
	}
}

func TestScanCarriesEvidenceCoverageArtifactsAndSkillHash(t *testing.T) {
	home := t.TempDir()
	for path, body := range map[string]string{
		filepath.Join(home, ".codex", "config.toml"): `
[mcp_servers.filesystem]
command = "npx"
args = ["-y", "@modelcontextprotocol/server-filesystem"]
`,
		filepath.Join(home, ".codex", "skills", "demo", "SKILL.md"):                                                                       "---\nname: demo\ndescription: demo\n---\nUse it.\n",
		filepath.Join(home, ".codex", "skills", "demo", "scripts", "run.sh"):                                                              "#!/bin/sh\necho demo\n",
		filepath.Join(home, ".codex", "plugins", "cache", "openai-bundled", "bundled-demo", "1.0.0", "skills", "plugin-demo", "SKILL.md"): "---\nname: plugin-demo\ndescription: installed plugin skill\n---\nUse the installed plugin.\n",
		filepath.Join(home, ".codex", ".tmp", "bundled-marketplaces", "staging", "skills", "staged-demo", "SKILL.md"):                     "---\nname: staged-demo\ndescription: marketplace staging\n---\nDo not inventory staging.\n",
		filepath.Join(home, ".claude", "commands", "ship.md"):                                                                             "# ship\n",
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	plugin := newWithHomeDirectory(home)
	items, err := plugin.Scan(context.Background(), assets.ScanFull)
	if err != nil {
		t.Fatal(err)
	}
	byCategory := make(map[string][]telemetry.AssetSummary)
	for _, item := range items {
		byCategory[item.Category] = append(byCategory[item.Category], item)
	}
	if len(byCategory["mcp_server"]) != 1 {
		t.Fatalf("MCP assets = %#v", byCategory["mcp_server"])
	}
	mcp := byCategory["mcp_server"][0]
	if len(mcp.EvidenceDetails) == 0 || mcp.Identity == "" ||
		mcp.Risk == nil || mcp.Risk.Pinned == nil || *mcp.Risk.Pinned {
		t.Fatalf("MCP telemetry metadata = %#v", mcp)
	}
	if mcp.Details["client"] == "" || mcp.Details["config_scope"] == "" ||
		mcp.Details["server_identity"] == "" {
		t.Fatalf("MCP protocol details = %#v", mcp.Details)
	}
	if len(byCategory["ai_command"]) != 1 {
		t.Fatalf("artifact assets = %#v", byCategory["ai_command"])
	}
	var codex *telemetry.AssetSummary
	for index := range byCategory["cli_agent"] {
		if byCategory["cli_agent"][index].Name == "codex-cli" &&
			len(byCategory["cli_agent"][index].Skills) == 2 {
			codex = &byCategory["cli_agent"][index]
			break
		}
	}
	if codex == nil || len(codex.Skills) != 2 || codex.Skills[0].ContentHash == "" ||
		codex.Skills[0].Content != "" || codex.Skills[0].ContentStatus != "not_transferred" {
		t.Fatalf("codex skill hash = %#v", codex)
	}
	seenSkillNames := make(map[string]bool)
	for _, skill := range codex.Skills {
		seenSkillNames[skill.Name] = true
	}
	if !seenSkillNames["demo"] || !seenSkillNames["plugin-demo"] || seenSkillNames["staged-demo"] {
		t.Fatalf("codex installed/staging skills = %#v", seenSkillNames)
	}
	for _, file := range codex.Skills[0].Files {
		if file.Content != "" || file.ContentLoaded {
			t.Fatalf("inventory uploaded skill body %q", file.Path)
		}
	}
	report := plugin.LastReport()
	if runtime.GOOS == "darwin" && report.ProcessParents[os.Getpid()] != os.Getppid() {
		t.Fatalf("reported parent PID = %d, want %d", report.ProcessParents[os.Getpid()], os.Getppid())
	}
	if len(report.Coverage.ScannedRoots) == 0 ||
		len(report.Coverage.OutOfScope) == 0 {
		t.Fatalf("coverage report = %#v", report.Coverage)
	}
	refreshed, err := plugin.Scan(context.Background(), assets.ScanProcesses)
	if err != nil {
		t.Fatal(err)
	}
	foundHash := false
	for _, item := range refreshed {
		for _, skill := range item.Skills {
			if skill.Name == "demo" && skill.ContentHash != "" {
				foundHash = true
			}
		}
	}
	if !foundHash {
		t.Fatalf("process refresh lost skill hash: %#v", refreshed)
	}
}

func TestScanDiscoversWorkProjectMCPArtifactsAndSkills(t *testing.T) {
	home := t.TempDir()
	project := filepath.Join(home, "work", "demo")
	for path, body := range map[string]string{
		filepath.Join(project, ".mcp.json"): `
{"mcpServers":{"docs":{"type":"http","url":"https://example.com/mcp"}}}
`,
		filepath.Join(project, ".vscode", "mcp.json"): `
{"servers":{"local":{"type":"stdio","command":"node","args":["server.js"]}}}
`,
		filepath.Join(project, ".claude", "skills", "review", "SKILL.md"):  "---\nname: review\ndescription: review changes\n---\nReview.\n",
		filepath.Join(project, ".cursor", "skills", "inspect", "SKILL.md"): "---\nname: inspect\ndescription: inspect files\n---\nInspect.\n",
		filepath.Join(project, "AGENTS.md"):                                "# Project instructions\n",
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	plugin := newWithHomeDirectory(home)
	items, err := plugin.Scan(context.Background(), assets.ScanFull)
	if err != nil {
		t.Fatal(err)
	}
	var mcpServers, skills, instructions int
	for _, item := range items {
		switch item.Category {
		case "mcp_server":
			mcpServers++
		case "skill":
			skills++
		case "ai_instruction":
			instructions++
		}
	}
	if mcpServers != 2 || skills != 2 || instructions != 1 {
		t.Fatalf("work project assets: mcp=%d skills=%d instructions=%d; items=%#v",
			mcpServers, skills, instructions, items)
	}
}

func TestScanDiscoversNestedOrganizationProjectArtifactsAndSkills(t *testing.T) {
	home := t.TempDir()
	project := filepath.Join(home, "work", "cogni-sentry", "agentic-agent")
	for path, body := range map[string]string{
		filepath.Join(project, ".mcp.json"): `
{"mcpServers":{"docs":{"type":"http","url":"https://example.com/mcp"}}}
`,
		filepath.Join(project, ".claude", "skills", "review", "SKILL.md"):  "---\nname: review\ndescription: review nested project changes\n---\nReview.\n",
		filepath.Join(project, ".claude", "commands", "verify.md"):         "# Verify\n",
		filepath.Join(project, ".cursor", "skills", "inspect", "SKILL.md"): "---\nname: inspect\ndescription: inspect nested project files\n---\nInspect.\n",
		filepath.Join(project, "AGENTS.md"):                                "# Nested project instructions\n",
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	plugin := newWithHomeDirectory(home)
	items, err := plugin.Scan(context.Background(), assets.ScanFull)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, item := range items {
		counts[item.Category]++
	}
	if counts["mcp_server"] != 1 || counts["skill"] != 2 ||
		counts["ai_command"] != 1 || counts["ai_instruction"] != 1 {
		t.Fatalf(
			"nested project assets: mcp=%d skills=%d commands=%d instructions=%d; items=%#v",
			counts["mcp_server"], counts["skill"], counts["ai_command"],
			counts["ai_instruction"], items,
		)
	}
}

func TestMergeUniquePackageEvidenceJoinsPackageProbeToPathBinary(t *testing.T) {
	items := mergeUniquePackageEvidence([]telemetry.AssetSummary{
		{
			ID: "/root/.local/bin/claude", Name: "claude-code", DisplayName: "Claude Code",
			Category: "cli_agent", AssetClass: "agent", AssetType: "binary",
			Confidence: "possible", ConfidenceScore: 58,
			InstallPath: "/root/.local/bin/claude", BinaryPath: "/root/.local/bin/claude",
		},
		{
			ID: "claude-code", Name: "claude-code", DisplayName: "Claude Code",
			Category: "cli_agent", AssetClass: "agent", AssetType: "probe",
			Confidence: "confirmed", ConfidenceScore: 80,
			EvidenceDetails: []telemetry.AssetEvidence{{
				Channel: "package", Source: "npm",
				Proof: "@anthropic-ai/claude-code@2.1.220", Confidence: "confirmed",
			}},
		},
	})
	if len(items) != 1 {
		t.Fatalf("package-backed probe did not merge with PATH binary: %#v", items)
	}
	if items[0].BinaryPath != "/root/.local/bin/claude" ||
		len(items[0].EvidenceDetails) != 1 ||
		items[0].EvidenceDetails[0].Channel != "package" {
		t.Fatalf("merged Claude Code asset = %#v", items[0])
	}
}

func TestMergeUniquePackageEvidenceKeepsConflictingGlobalVersionsSeparate(t *testing.T) {
	items := mergeUniquePackageEvidence([]telemetry.AssetSummary{
		{
			ID: "/opt/homebrew/bin/qwen", Name: "qwen-code", DisplayName: "Qwen Code",
			Category: "cli_agent", AssetClass: "agent", AssetType: "binary",
			Version: "0.11.1", Confidence: "possible",
			InstallPath: "/opt/homebrew/bin/qwen", BinaryPath: "/opt/homebrew/bin/qwen",
		},
		{
			ID: "qwen-package", Name: "qwen-code", DisplayName: "Qwen Code",
			Category: "cli_agent", AssetClass: "agent", AssetType: "package",
			Version: "0.13.1", Confidence: "possible",
		},
	})
	if len(items) != 2 {
		t.Fatalf("conflicting package versions merged: %#v", items)
	}
}

func TestMergeUniqueExecutableProbeEvidencePreservesSeparatePackageInstall(t *testing.T) {
	items := mergeAssetSummaries([]telemetry.AssetSummary{
		{
			ID: "qwen-code", Name: "qwen-code", Category: "cli_agent", AssetClass: "agent",
			AssetType: "probe", Version: "0.11.1", Confidence: "confirmed",
		},
		{
			ID: "/opt/homebrew/bin/qwen", Name: "qwen-code", Category: "cli_agent", AssetClass: "agent",
			AssetType: "binary", Version: "0.11.1", Confidence: "possible",
			BinaryPath: "/opt/homebrew/bin/qwen", InstallPath: "/opt/homebrew/bin/qwen",
		},
		{
			ID: "qwen-package", Name: "qwen-code", Category: "cli_agent", AssetClass: "agent",
			AssetType: "package", Version: "0.13.1", Confidence: "possible",
		},
	})
	if len(items) != 2 {
		t.Fatalf("Qwen executable/package evidence = %#v", items)
	}
	var executableMerged, packageSeparate bool
	for _, item := range items {
		if item.AssetType == "binary" && item.BinaryPath == "/opt/homebrew/bin/qwen" &&
			item.Version == "0.11.1" {
			executableMerged = true
		}
		if item.AssetType == "package" && item.Version == "0.13.1" {
			packageSeparate = true
		}
	}
	if !executableMerged || !packageSeparate {
		t.Fatalf("Qwen evidence grouping = %#v", items)
	}
}

func TestScanGenericIDEAssetsExcludesModelToolProviders(t *testing.T) {
	home := t.TempDir()
	extensionRoot := filepath.Join(home, ".vscode", "extensions")
	if err := os.MkdirAll(filepath.Join(home, ".cursor"), 0o700); err != nil {
		t.Fatal(err)
	}
	fixtures := map[string]map[string]any{
		"ms-python.python-1.0.0": {
			"publisher":   "ms-python",
			"name":        "python",
			"displayName": "Python",
			"version":     "1.0.0",
			"description": "Python language support with IntelliSense and debugging.",
			"contributes": map[string]any{
				"languageModelTools": []any{
					map[string]any{"name": "get_python_environment_details"},
				},
			},
		},
		"ms-vscode.cpptools-1.0.0": {
			"publisher":   "ms-vscode",
			"name":        "cpptools",
			"displayName": "C/C++",
			"version":     "1.0.0",
			"keywords":    []any{"C++", "copilot"},
			"contributes": map[string]any{
				"languageModelTools": []any{
					map[string]any{
						"name":             "cpp-symbol-search",
						"modelDescription": "A C++ language model tool.",
					},
				},
			},
		},
		"acme.review-agent-1.0.0": {
			"publisher":   "acme",
			"name":        "review-agent",
			"displayName": "Review Agent",
			"version":     "1.0.0",
			"contributes": map[string]any{
				"chatAgents": []any{map[string]any{"id": "reviewer"}},
			},
		},
		"codeium.codeium-1.48.2": {
			"publisher":   "Codeium",
			"name":        "codeium",
			"displayName": "Windsurf Plugin (formerly Codeium): AI Coding Chat",
			"version":     "1.48.2",
			"description": "AI code acceleration plugin for VS Code.",
			"categories":  []any{"AI", "Chat", "Programming Languages"},
		},
	}
	for directory, manifest := range fixtures {
		path := filepath.Join(extensionRoot, directory)
		if err := os.MkdirAll(path, 0o700); err != nil {
			t.Fatal(err)
		}
		encoded, err := json.Marshal(manifest)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(path, "package.json"), encoded, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	items, err := newWithHomeDirectory(home).Scan(context.Background(), assets.ScanFull)
	if err != nil {
		t.Fatal(err)
	}
	found := make(map[string]telemetry.AssetSummary)
	for _, item := range items {
		if item.Category == "ide_extension" {
			found[item.ExtensionID] = item
		}
	}
	if _, exists := found["ms-python.python"]; exists {
		t.Fatalf("language-model tool provider was counted as an AI asset: %#v", found["ms-python.python"])
	}
	if _, exists := found["ms-vscode.cpptools"]; exists {
		t.Fatalf("Copilot tool provider was counted as an AI asset: %#v", found["ms-vscode.cpptools"])
	}
	reviewAgent, exists := found["acme.review-agent"]
	if !exists || reviewAgent.Confidence != "confirmed" {
		t.Fatalf("explicit chat agent was not kept: %#v", reviewAgent)
	}
	var cursor *telemetry.AssetSummary
	for index := range items {
		if items[index].Name == "cursor" {
			cursor = &items[index]
			break
		}
	}
	if cursor == nil || cursor.Category != "desktop_app" || cursor.AssetClass != "ai_application" {
		t.Fatalf("AI IDE was classified as an extension: %#v", cursor)
	}
	codeium, exists := found["Codeium.codeium"]
	if !exists || codeium.Category != "ide_extension" {
		t.Fatalf("VS Code AI extension was not preserved: %#v", codeium)
	}
	for _, item := range items {
		if item.Name == "windsurf" && item.Category == "desktop_app" {
			t.Fatalf("VS Code Codeium extension was counted as a Windsurf IDE installation: %#v", item)
		}
	}
}

func TestScanCarriesA2ACapabilitiesAndSkills(t *testing.T) {
	home := t.TempDir()
	cardPath := filepath.Join(home, ".well-known", "agent-card.json")
	if err := os.MkdirAll(filepath.Dir(cardPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cardPath, []byte(`{
		"name":"Interop Agent","version":"2.0.0","protocolVersion":"0.3.0",
		"url":"https://interop.example/a2a?api_key=leaked",
		"capabilities":{"streaming":true,"pushNotifications":true},
		"securitySchemes":{"oauth":{"type":"oauth2"}},
		"skills":[{"id":"find","name":"Find","description":"Search sources"}]
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	items, err := newWithHomeDirectory(home).Scan(context.Background(), assets.ScanFull)
	if err != nil {
		t.Fatal(err)
	}
	var card *telemetry.AssetSummary
	for index := range items {
		if items[index].Category == "a2a_agent" {
			card = &items[index]
			break
		}
	}
	if card == nil {
		t.Fatalf("A2A asset missing: %#v", items)
	}
	if card.AssetType != "agent_card" || card.AssetClass != "agent" ||
		card.SkillCount != 1 || len(card.Capabilities) != 2 {
		t.Fatalf("A2A asset = %#v", card)
	}
	if card.Risk == nil || !slices.Contains(card.Risk.Factors, "auth_declared") {
		t.Fatalf("A2A risk = %#v", card.Risk)
	}
	if card.Details["protocol_version"] != "0.3.0" ||
		card.Details["card_url"] != "https://interop.example/a2a" ||
		card.Details["security_schemes"] != "oauth" {
		t.Fatalf("A2A details = %#v", card.Details)
	}
	encoded, err := json.Marshal(card)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "api_key=leaked") {
		t.Fatalf("A2A endpoint credential leaked: %s", encoded)
	}
}

func TestScanMergesExplicitPlatformExports(t *testing.T) {
	home := t.TempDir()
	exportRoot := t.TempDir()
	path := filepath.Join(exportRoot, "okta", "apps.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	body := `[{"id":"agent-1","label":"Sierra","status":"ACTIVE","settings":{"oauthClient":{"grant_types":["authorization_code"],"redirect_uris":["https://sierra.ai/oauth/okta/callback"]}}}]`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	plugin := newWithHomeDirectory(home).WithPlatformExports(map[string]string{"identity": exportRoot})
	items, err := plugin.Scan(context.Background(), assets.ScanFull)
	if err != nil {
		t.Fatal(err)
	}
	var platform *telemetry.AssetSummary
	for index := range items {
		if items[index].ID == "platform:identity:app:agent-1" {
			platform = &items[index]
			break
		}
	}
	if platform == nil {
		t.Fatalf("platform export asset missing: %#v", items)
	}
	if platform.DiscoverySource != "platform:identity" || platform.Source != "identity" ||
		platform.Liveness != "declared_only" || platform.AssetClass != "agent" ||
		platform.Details["platform_surface"] != "identity" {
		t.Fatalf("platform asset = %#v", platform)
	}
	if report := plugin.LastReport(); len(report.Coverage.ScannedRoots) == 0 {
		t.Fatalf("platform coverage missing: %#v", report.Coverage)
	}
}

func TestProcessScanDoesNotFetchPlatformExports(t *testing.T) {
	home := t.TempDir()
	exportRoot := t.TempDir()
	plugin := newWithHomeDirectory(home).WithPlatformExports(map[string]string{"identity": exportRoot})
	items, err := plugin.Scan(context.Background(), assets.ScanProcesses)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range items {
		if strings.HasPrefix(item.ID, "platform:") {
			t.Fatalf("lightweight scan fetched platform export: %#v", item)
		}
	}
}
