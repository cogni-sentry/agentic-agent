package rule

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/ai-asset-discovery/internal/model"
)

// loadAgentsYAML loads and parses the actual agents.yaml rules file.
func loadAgentsYAML(t *testing.T) *model.RulesFile {
	t.Helper()

	// Resolve rules/agents.yaml relative to project root (go up 2 levels from internal/rule)
	projectRoot, err := findProjectRoot()
	if err != nil {
		t.Fatalf("cannot find project root: %v", err)
	}
	rulesPath := filepath.Join(projectRoot, "rules", "agents.yaml")

	data, err := os.ReadFile(rulesPath)
	if err != nil {
		t.Fatalf("read agents.yaml: %v", err)
	}

	loader := NewLoader()
	rf, err := loader.Parse(data)
	if err != nil {
		t.Fatalf("parse agents.yaml: %v", err)
	}
	return rf
}

func findProjectRoot() (string, error) {
	// Walk up from the test file's directory looking for go.mod
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("go.mod not found")
		}
		dir = parent
	}
}

// TestAgentsYAML_AllRulesParse validates that every rule in agents.yaml parses correctly.
func TestAgentsYAML_AllRulesParse(t *testing.T) {
	rf := loadAgentsYAML(t)

	if rf.Version != "1.0" {
		t.Errorf("Version = %q, want 1.0", rf.Version)
	}
	if len(rf.Agents) == 0 {
		t.Fatal("no agents found in rules file")
	}

	t.Logf("Loaded %d agent rules from agents.yaml", len(rf.Agents))

	for _, agent := range rf.Agents {
		if agent.Name == "" {
			t.Error("found agent rule with empty name")
		}
	}
}

func TestAgentsYAML_InstalledApplicationAndPackageFingerprints(t *testing.T) {
	rf := loadAgentsYAML(t)
	byName := make(map[string]model.AgentRule, len(rf.Agents))
	for _, rule := range rf.Agents {
		byName[rule.Name] = rule
	}
	for name, applicationID := range map[string]string{
		"workbuddy":         "com.tencent.workbuddy.mac",
		"qclaw":             "com.tencent.qclaw",
		"doubao-pro":        "com.bot.neotix.doubao",
		"qianwen-desktop":   "com.alibaba.tongyi",
		"lingguang-desktop": "com.antgroup.leopard.ios",
	} {
		rule, ok := byName[name]
		if !ok || rule.Application == nil || !slices.Contains(rule.Application.IDs, applicationID) {
			t.Errorf("%s application fingerprint = %#v, want %s", name, rule.Application, applicationID)
		}
	}
	qwen, ok := byName["qwen-code"]
	if !ok || qwen.Binary == nil || qwen.Package == nil || qwen.Probe == nil {
		t.Fatalf("qwen-code detection is incomplete: %#v", qwen)
	}
	foundBinary, foundPackage := false, false
	for _, pattern := range qwen.Binary.Names {
		foundBinary = foundBinary || pattern.Value == "qwen"
	}
	for _, pattern := range qwen.Package.Packages {
		foundPackage = foundPackage || pattern.Name == "@qwen-code/qwen-code"
	}
	if !foundBinary || !foundPackage {
		t.Fatalf("qwen fingerprints binary=%v package=%v", foundBinary, foundPackage)
	}
	if generic := byName["generic-ai-application"]; generic.Application == nil ||
		!generic.Application.DiscoverAllAI || len(generic.Application.Keywords) == 0 {
		t.Fatalf("generic installed application rule = %#v", generic.Application)
	}
}

// TestAgentsYAML_AIComponentRules protects the component coverage derived from
// the AI memory landscape. It checks both the public classification and the
// normalized package fingerprints consumed by PackageScanner.
func TestAgentsYAML_AIComponentRules(t *testing.T) {
	rf := loadAgentsYAML(t)

	tests := []struct {
		name     string
		category string
		packages []string
	}{
		{name: "mem0", category: "memory_layer", packages: []string{"mem0ai"}},
		{name: "letta", category: "memory_layer", packages: []string{"letta", "memgpt"}},
		{name: "zep", category: "memory_layer", packages: []string{"zep-cloud", "graphiti-core"}},
		{name: "chroma", category: "vector_database", packages: []string{"chromadb"}},
		{name: "qdrant", category: "vector_database", packages: []string{"qdrant-client"}},
		{name: "weaviate", category: "vector_database", packages: []string{"weaviate-client"}},
		{name: "milvus", category: "vector_database", packages: []string{"pymilvus"}},
		{name: "lancedb", category: "vector_database", packages: []string{"lancedb"}},
		{name: "sentence-transformers", category: "embedding_service", packages: []string{"sentence-transformers"}},
		{name: "flagembedding", category: "embedding_service", packages: []string{"FlagEmbedding"}},
		{name: "langfuse", category: "observability", packages: []string{"langfuse"}},
		{name: "arize-phoenix", category: "observability", packages: []string{"arize-phoenix"}},
		{name: "pydantic-ai", category: "agent_framework", packages: []string{"pydantic-ai"}},
		{name: "smolagents", category: "agent_framework", packages: []string{"smolagents"}},
	}

	byName := make(map[string]model.AgentRule, len(rf.Agents))
	for _, agent := range rf.Agents {
		byName[agent.Name] = agent
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			agent, ok := byName[tt.name]
			if !ok {
				t.Fatalf("component rule %q not found", tt.name)
			}
			if agent.Category != tt.category {
				t.Errorf("category = %q, want %q", agent.Category, tt.category)
			}
			if agent.MinConfidence != "ghost" {
				t.Errorf("min_confidence = %q, want ghost for package-only evidence", agent.MinConfidence)
			}
			if agent.Package == nil {
				t.Fatal("package rule was not normalized from features.packages")
			}

			got := make(map[string]string, len(agent.Package.Packages))
			for _, pkg := range agent.Package.Packages {
				got[pkg.Name] = pkg.Type
			}
			for _, pkg := range tt.packages {
				if got[pkg] != "exact" {
					t.Errorf("package %q match type = %q, want exact", pkg, got[pkg])
				}
			}
		})
	}
}

// TestAgentsYAML_MinConfidenceValues validates that all min_confidence values are valid.
func TestAgentsYAML_MinConfidenceValues(t *testing.T) {
	rf := loadAgentsYAML(t)
	validConfidences := map[string]bool{"confirmed": true, "possible": true, "ghost": true}

	for _, agent := range rf.Agents {
		if !validConfidences[agent.MinConfidence] {
			t.Errorf("agent %q has invalid min_confidence %q (want: confirmed, possible, or ghost)",
				agent.Name, agent.MinConfidence)
		}
	}
}

// TestAgentsYAML_ProcessRules validates process detection rules consistency.
func TestAgentsYAML_ProcessRules(t *testing.T) {
	rf := loadAgentsYAML(t)
	validTypes := map[string]bool{"exact": true, "contains": true, "regex": true, "word": true}
	validMatchLogic := map[string]bool{"and": true, "or": true, "": true} // empty defaults to "or"

	for _, agent := range rf.Agents {
		if agent.Process == nil {
			continue
		}
		pr := agent.Process

		// match_logic must be valid
		if !validMatchLogic[pr.MatchLogic] {
			t.Errorf("agent %q: invalid process.match_logic %q", agent.Name, pr.MatchLogic)
		}

		// Must have at least one pattern field
		hasPatterns := len(pr.NamePatterns) > 0 || len(pr.CmdPatterns) > 0 ||
			len(pr.ExePatterns) > 0 || len(pr.DirPatterns) > 0
		if !hasPatterns {
			t.Errorf("agent %q: process rule has no pattern fields", agent.Name)
		}

		// Validate name_patterns
		for i, p := range pr.NamePatterns {
			if !validTypes[p.Type] {
				t.Errorf("agent %q: name_patterns[%d] invalid type %q", agent.Name, i, p.Type)
			}
			if p.Value == "" {
				t.Errorf("agent %q: name_patterns[%d] empty value", agent.Name, i)
			}
			if p.Type == "regex" {
				if err := validateRegex(p.Value); err != nil {
					t.Errorf("agent %q: name_patterns[%d] regex %q: %v", agent.Name, i, p.Value, err)
				}
			}
		}

		// Validate cmd_patterns
		for i, p := range pr.CmdPatterns {
			if !validTypes[p.Type] {
				t.Errorf("agent %q: cmd_patterns[%d] invalid type %q", agent.Name, i, p.Type)
			}
			if p.Value == "" {
				t.Errorf("agent %q: cmd_patterns[%d] empty value", agent.Name, i)
			}
			if p.Type == "regex" {
				if err := validateRegex(p.Value); err != nil {
					t.Errorf("agent %q: cmd_patterns[%d] regex %q: %v", agent.Name, i, p.Value, err)
				}
			}
		}

		// Validate exe_patterns
		for i, p := range pr.ExePatterns {
			if !validTypes[p.Type] {
				t.Errorf("agent %q: exe_patterns[%d] invalid type %q", agent.Name, i, p.Type)
			}
			if p.Value == "" {
				t.Errorf("agent %q: exe_patterns[%d] empty value", agent.Name, i)
			}
			if p.Type == "regex" {
				if err := validateRegex(p.Value); err != nil {
					t.Errorf("agent %q: exe_patterns[%d] regex %q: %v", agent.Name, i, p.Value, err)
				}
			}
		}

		// Validate dir_patterns
		for i, p := range pr.DirPatterns {
			if !validTypes[p.Type] {
				t.Errorf("agent %q: dir_patterns[%d] invalid type %q", agent.Name, i, p.Type)
			}
			if p.Value == "" {
				t.Errorf("agent %q: dir_patterns[%d] empty value", agent.Name, i)
			}
			if p.Type == "regex" {
				if err := validateRegex(p.Value); err != nil {
					t.Errorf("agent %q: dir_patterns[%d] regex %q: %v", agent.Name, i, p.Value, err)
				}
			}
		}

		// version_regex should be valid Go regex if present
		if pr.VersionRegex != "" {
			if err := validateRegex(pr.VersionRegex); err != nil {
				t.Errorf("agent %q: invalid version_regex %q: %v", agent.Name, pr.VersionRegex, err)
			}
		}
	}
}

// TestAgentsYAML_FileRules validates file detection rules consistency.
func TestAgentsYAML_FileRules(t *testing.T) {
	rf := loadAgentsYAML(t)
	validFileTypes := map[string]bool{"file": true, "directory": true, "any": true}

	for _, agent := range rf.Agents {
		for i, fr := range agent.Files {
			if fr.Path == "" {
				t.Errorf("agent %q: files[%d] empty path", agent.Name, i)
			}

			if !validFileTypes[fr.FileType] {
				t.Errorf("agent %q: files[%d] invalid file_type %q (want file or directory)",
					agent.Name, i, fr.FileType)
			}

			// OS filter must be valid
			if fr.OS != "" && fr.OS != "all" {
				validOS := map[string]bool{"linux": true, "darwin": true, "windows": true}
				if !validOS[fr.OS] {
					t.Errorf("agent %q: files[%d] invalid OS filter %q", agent.Name, i, fr.OS)
				}
			}

			// Directory type with MaxDepth=0 is valid (means "just check existence")
		}
	}
}

func TestAgentsYAML_ADRMCPDeclarationSitesAndArtifacts(t *testing.T) {
	rf := loadAgentsYAML(t)
	if len(rf.Discovery.ScannedSurfaces) == 0 ||
		len(rf.Discovery.OutOfScope) == 0 ||
		rf.Discovery.Limits.MaxAssets <= 0 ||
		rf.Discovery.Limits.MaxReviewItems <= 0 ||
		rf.Discovery.Limits.MaxCoverageIssues <= 0 ||
		len(rf.Discovery.Scope.ProjectRoots) == 0 ||
		len(rf.Discovery.MCP.ServerKeys) == 0 ||
		len(rf.Discovery.MCP.PackageLaunchers) == 0 ||
		len(rf.Discovery.Artifacts.PluginManifestFiles) == 0 ||
		len(rf.Discovery.Review.Signals) == 0 ||
		len(rf.Discovery.Redaction.SecretArgs) == 0 ||
		len(rf.Discovery.Process.IDEExtensionMarkers) == 0 {
		t.Fatalf("discovery adaptation config is incomplete: %#v", rf.Discovery)
	}
	if !slices.Contains(rf.Discovery.Scope.ProjectRoots, "work") {
		t.Fatalf("work project root is not inventoried: %#v", rf.Discovery.Scope.ProjectRoots)
	}
	var mcpRule *model.AgentRule
	var artifactRule *model.AgentRule
	var localStoreRule *model.AgentRule
	for index := range rf.Agents {
		switch rf.Agents[index].Name {
		case "mcp-client-config":
			mcpRule = &rf.Agents[index]
		case "ai-programmable-surfaces":
			artifactRule = &rf.Agents[index]
		case "ai-local-stores":
			localStoreRule = &rf.Agents[index]
		}
	}
	if mcpRule == nil || mcpRule.MCP == nil {
		t.Fatal("mcp-client-config rule is missing")
	}
	var configured strings.Builder
	for _, path := range mcpRule.MCP.ConfigPaths {
		configured.WriteString(strings.ToLower(path.Path))
		configured.WriteByte('\n')
	}
	for _, expected := range []string{
		"~/.claude.json",
		"claude_desktop_config.json",
		"~/.cursor/mcp.json",
		"~/.codeium/windsurf/mcp_config.json",
		"code/user/mcp.json",
		"cline_mcp_settings.json",
		"~/.config/zed/settings.json",
		"jetbrains/options/mcp.json",
		"~/.config/opencode/opencode.json",
		"~/.codex/config.toml",
		"~/.config/goose/config.yaml",
		"/.mcp.json",
		"~/*/*/.mcp.json",
		"~/*/*/.vscode/mcp.json",
		"managed-settings.json",
	} {
		if !strings.Contains(configured.String(), expected) {
			t.Errorf("ADR MCP declaration site %q is missing", expected)
		}
	}
	if artifactRule == nil || artifactRule.Artifacts == nil ||
		len(artifactRule.Artifacts.Paths) == 0 ||
		len(artifactRule.Artifacts.ConfigPaths) == 0 {
		t.Fatal("programmable surface rule is missing")
	}
	categories := make(map[string]bool)
	for _, path := range artifactRule.Artifacts.Paths {
		categories[path.Category] = true
	}
	for _, expected := range []string{
		"ai_command", "ai_agent_definition", "ai_plugin", "ai_instruction", "ai_output_style",
	} {
		if !categories[expected] {
			t.Errorf("programmable surface category %q is missing", expected)
		}
	}
	if localStoreRule == nil || localStoreRule.Artifacts == nil {
		t.Fatal("AI local store rule is missing")
	}
	var sawConfig, sawDatabase, sawConversationStore bool
	for _, path := range localStoreRule.Artifacts.Paths {
		switch path.Category {
		case "ai_configuration":
			sawConfig = sawConfig || path.AssetType == model.AssetTypeConfig
		case "ai_database":
			sawDatabase = sawDatabase || path.AssetType == model.AssetTypeDatabase
		case "ai_conversation_store":
			sawConversationStore = sawConversationStore ||
				path.AssetType == model.AssetTypeDatabase
		}
	}
	if !sawConfig || !sawDatabase || !sawConversationStore {
		t.Fatalf("AI local store coverage config=%v database=%v conversations=%v",
			sawConfig, sawDatabase, sawConversationStore)
	}
}

// TestAgentsYAML_IDERules validates IDE detection rules consistency.
func TestAgentsYAML_IDERules(t *testing.T) {
	rf := loadAgentsYAML(t)

	for _, agent := range rf.Agents {
		if agent.IDE == nil {
			continue
		}
		ide := agent.IDE

		// Must have scan_paths
		if len(ide.ScanPaths) == 0 {
			t.Errorf("agent %q: IDE rule has no scan_paths", agent.Name)
		}

		// Must have a matching strategy. Manifest-wide discovery is an
		// alternative to explicit IDs and keyword heuristics.
		if len(ide.ExtIDs) == 0 && len(ide.Keywords) == 0 && !ide.DiscoverAllAI {
			t.Errorf("agent %q: IDE rule has neither ext_ids nor keywords", agent.Name)
		}
	}
}

// TestAgentsYAML_SkillRules validates skill discovery rules.
func TestAgentsYAML_SkillRules(t *testing.T) {
	rf := loadAgentsYAML(t)

	for _, agent := range rf.Agents {
		if agent.Skills == nil {
			continue
		}
		sr := agent.Skills

		// scan_paths is optional when auto_discover is enabled (default true);
		// only require it when auto_discover is explicitly disabled.
		adEnabled := sr.AutoDiscover == nil || *sr.AutoDiscover
		if !adEnabled && len(sr.ScanPaths) == 0 {
			t.Errorf("agent %q: skill rule has no scan_paths and auto_discover is disabled", agent.Name)
		}

		// Check defaults applied
		if sr.MaxDepth == 0 {
			t.Errorf("agent %q: skill MaxDepth default not applied (got 0)", agent.Name)
		}
		if sr.MaxSizeKB == 0 {
			t.Errorf("agent %q: skill MaxSizeKB default not applied (got 0)", agent.Name)
		}
	}
}

// TestAgentsYAML_ConfigRules validates config extraction rules.
func TestAgentsYAML_ConfigRules(t *testing.T) {
	rf := loadAgentsYAML(t)
	validFormats := map[string]bool{"json": true, "yaml": true, "yml": true, "env": true, "toml": true}

	for _, agent := range rf.Agents {
		if agent.Config == nil {
			continue
		}
		cfg := agent.Config

		if !validFormats[cfg.Format] {
			t.Errorf("agent %q: invalid config format %q", agent.Name, cfg.Format)
		}

		if len(cfg.Paths) == 0 {
			t.Errorf("agent %q: config rule has no paths", agent.Name)
		}

		if len(cfg.FieldMap) == 0 {
			t.Errorf("agent %q: config rule has no field_map", agent.Name)
		}
	}
}

// TestAgentsYAML_NoDuplicateNames checks for duplicate agent names.
func TestAgentsYAML_NoDuplicateNames(t *testing.T) {
	rf := loadAgentsYAML(t)
	seen := make(map[string]int) // name → first index

	for i, agent := range rf.Agents {
		if firstIdx, exists := seen[agent.Name]; exists {
			t.Errorf("duplicate agent name %q at index %d (first at %d)", agent.Name, i, firstIdx)
		} else {
			seen[agent.Name] = i
		}
	}
}

func TestAgentsYAML_DeepSeekHarnessCoverage(t *testing.T) {
	rf := loadAgentsYAML(t)
	var found *model.AgentRule
	var workspace *model.AgentRule
	for i := range rf.Agents {
		if rf.Agents[i].Name == "deepseek-harness" {
			found = &rf.Agents[i]
		}
		if rf.Agents[i].Name == "deepseek-harness-workspace" {
			workspace = &rf.Agents[i]
		}
	}
	if found == nil {
		t.Fatal("deepseek-harness rule not found")
	}
	if found.DisplayName != "DeepSeek Harness" || found.Category != "desktop_app" {
		t.Errorf("identity = %q/%q, want DeepSeek Harness/desktop_app", found.DisplayName, found.Category)
	}
	if found.Process == nil {
		t.Fatal("process rule was not normalized")
	}
	processPatterns := make(map[string]bool)
	for _, pattern := range append(found.Process.NamePatterns, found.Process.CmdPatterns...) {
		processPatterns[pattern.Value] = true
	}
	if !processPatterns["DeepSeek Harness"] {
		t.Error("DeepSeek Harness process fingerprint missing")
	}

	paths := make(map[string]bool)
	for _, file := range found.Files {
		paths[file.OS+"|"+file.Path] = true
	}
	for _, path := range []string{
		`windows|%LOCALAPPDATA%/Programs/DeepSeek Harness`,
		`darwin|/Applications/DeepSeek Harness.app`,
		`darwin|~/Library/Application Support/@deepseek-ai/dsh-desktop`,
		`windows|%APPDATA%/@deepseek-ai/dsh-desktop`,
	} {
		if !paths[path] {
			t.Errorf("installation fingerprint %q missing", path)
		}
	}
	if paths[`|~/.dsh`] {
		t.Error("generic ~/.dsh state directory was treated as a desktop installation")
	}
	if found.Config == nil || len(found.Config.Paths) == 0 {
		t.Error("config extraction was not configured")
	}
	if found.Skills == nil || !found.Skills.Enabled {
		t.Error("skill discovery was not enabled")
	}
	if workspace == nil || workspace.Category != "ai_workspace" {
		t.Fatalf("DeepSeek workspace fallback rule missing: %#v", workspace)
	}
	workspaceFiles := make(map[string]model.FileRule)
	for _, file := range workspace.Files {
		workspaceFiles[file.Path] = file
	}
	profileFile, ok := workspaceFiles["~/.dsh/profiles/**/package.json"]
	if !ok || !profileFile.Required || profileFile.Contains != `"dsh"` {
		t.Fatalf("DeepSeek workspace fallback lacks product-specific compound evidence: %#v", workspace.Files)
	}
}

func TestAgentsYAML_ExcludesBrowserLanguageDetectionModelNoise(t *testing.T) {
	rf := loadAgentsYAML(t)
	for _, agent := range rf.Agents {
		if agent.Name != "edge-language-detection-model" {
			continue
		}
		t.Fatalf("non-AI browser language detection component returned to model_runtime inventory: %#v", agent)
	}
}

// TestAgentsYAML_CrossPlatformOSFilters verifies that OS-specific rules are properly tagged.
func TestAgentsYAML_CrossPlatformOSFilters(t *testing.T) {
	rf := loadAgentsYAML(t)

	for _, agent := range rf.Agents {
		for _, fr := range agent.Files {
			if fr.OS != "" && fr.OS != "all" && fr.OS != runtime.GOOS {
				// This rule targets a different OS — on this platform it should be skipped.
				// Verify that there are other detection methods (process/ide) or other
				// files that CAN match on this platform.
				hasOtherFiles := false
				for _, fr2 := range agent.Files {
					if fr2.OS == "" || fr2.OS == "all" || fr2.OS == runtime.GOOS {
						if fr2.Path != fr.Path {
							hasOtherFiles = true
							break
						}
					}
				}
				hasOtherDetection := agent.Process != nil || agent.IDE != nil
				if !hasOtherFiles && !hasOtherDetection {
					t.Logf("agent %q: file rule %q targets %s only, and no other detection methods exist on %s",
						agent.Name, fr.Path, fr.OS, runtime.GOOS)
				}
			}
		}
	}
}

// TestAgentsYAML_RegexPatterns validates all regex patterns compile.
func TestAgentsYAML_RegexPatterns(t *testing.T) {
	rf := loadAgentsYAML(t)

	for _, agent := range rf.Agents {
		if agent.Process != nil {
			pr := agent.Process

			allPatterns := append(pr.NamePatterns, pr.CmdPatterns...)
			allPatterns = append(allPatterns, pr.ExePatterns...)
			allPatterns = append(allPatterns, pr.DirPatterns...)

			for _, p := range allPatterns {
				if p.Type == "regex" && p.Value != "" {
					if err := validateRegex(p.Value); err != nil {
						t.Errorf("agent %q: invalid regex pattern %q: %v", agent.Name, p.Value, err)
					}
				}
			}

			if pr.VersionRegex != "" {
				if err := validateRegex(pr.VersionRegex); err != nil {
					t.Errorf("agent %q: invalid version_regex %q: %v", agent.Name, pr.VersionRegex, err)
				}
			}
		}
	}
}

// TestProcessRules_AndLogicRequiresMultipleFields verifies that "and" logic rules
// have at least two pattern fields (otherwise "and" is equivalent to single-field "or").
func TestProcessRules_AndLogicRequiresMultipleFields(t *testing.T) {
	rf := loadAgentsYAML(t)

	for _, agent := range rf.Agents {
		if agent.Process == nil || agent.Process.MatchLogic != "and" {
			continue
		}
		pr := agent.Process
		fieldCount := 0
		if len(pr.NamePatterns) > 0 {
			fieldCount++
		}
		if len(pr.CmdPatterns) > 0 {
			fieldCount++
		}
		if len(pr.ExePatterns) > 0 {
			fieldCount++
		}
		if len(pr.DirPatterns) > 0 {
			fieldCount++
		}
		if fieldCount < 2 {
			t.Errorf("agent %q: match_logic=and but only %d pattern field(s) defined (need >= 2 for meaningful and)",
				agent.Name, fieldCount)
		}
	}
}

func validateRegex(pattern string) error {
	// Use stdlib regexp (RE2) for validation — this is what the scanner uses.
	// RE2 guarantees linear-time matching and is the engine in Go's regexp package.
	_, err := regexp.Compile(pattern)
	if err != nil {
		return fmt.Errorf("invalid regex: %w", err)
	}
	return nil
}
