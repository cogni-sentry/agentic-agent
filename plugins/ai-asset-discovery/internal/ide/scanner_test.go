package ide

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ai-asset-discovery/internal/config"
	"github.com/ai-asset-discovery/internal/model"
)

// createTestExtension creates a directory with a package.json for testing.
func createTestExtension(t *testing.T, baseDir, publisher, name, displayName string, extra map[string]any, dirs ...string) string {
	t.Helper()
	extDir := filepath.Join(baseDir, name)
	if err := os.MkdirAll(extDir, 0755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	manifest := map[string]any{
		"name":        name,
		"displayName": displayName,
		"version":     "1.0.0",
		"publisher":   publisher,
		"description": "A test extension",
	}
	for k, v := range extra {
		manifest[k] = v
	}

	data, _ := json.Marshal(manifest)
	if err := os.WriteFile(filepath.Join(extDir, "package.json"), data, 0644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	// Create any subdirectories needed
	for _, d := range dirs {
		os.MkdirAll(filepath.Join(extDir, d), 0755)
	}

	return extDir
}

func TestScanner_Scan_NoIDERules(t *testing.T) {
	s := NewScanner()
	rules := []model.AgentRule{
		{Name: "no-ide", DisplayName: "No IDE"},
	}
	results, err := s.Scan(rules)
	if err != nil {
		t.Fatalf("Scan() error: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("expected 0 results, got %d", len(results))
	}
}

func TestScanner_Scan_ExtIDMatch(t *testing.T) {
	s := NewScanner()
	extDir := t.TempDir()
	extIDEDir := filepath.Join(extDir, ".vscode")
	os.MkdirAll(extIDEDir, 0755)
	createTestExtension(t, extIDEDir, "github", "copilot", "GitHub Copilot", nil)
	createTestExtension(t, extIDEDir, "ms", "python", "Python", nil)

	rule := model.AgentRule{
		Name:          "github-copilot",
		DisplayName:   "GitHub Copilot",
		MinConfidence: "possible",
		IDE: &model.IDERule{
			ScanPaths: []model.IDEScanPath{{Path: extIDEDir}},
			ExtIDs:    []string{"github.copilot"},
		},
	}

	results, err := s.Scan([]model.AgentRule{rule})
	if err != nil {
		t.Fatalf("Scan() error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if results[0].Name != "github-copilot" {
		t.Errorf("Name = %q, want github-copilot", results[0].Name)
	}
	if results[0].Extension == nil {
		t.Fatal("Extension is nil")
	}
	if !results[0].Extension.IsAI {
		t.Error("Extension.IsAI should be true")
	}
}

func TestScanner_Scan_ExtIDGlob(t *testing.T) {
	s := NewScanner()
	extDir := t.TempDir()
	extIDEDir := filepath.Join(extDir, ".vscode")
	os.MkdirAll(extIDEDir, 0755)
	createTestExtension(t, extIDEDir, "github", "copilot-chat", "GitHub Copilot Chat", nil)

	rule := model.AgentRule{
		Name:          "copilot-chat",
		DisplayName:   "Copilot Chat",
		MinConfidence: "possible",
		IDE: &model.IDERule{
			ScanPaths: []model.IDEScanPath{{Path: extIDEDir}},
			ExtIDs:    []string{"github.copilot*"},
		},
	}

	results, err := s.Scan([]model.AgentRule{rule})
	if err != nil {
		t.Fatalf("Scan() error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
}

func TestScanner_Scan_ExtIDNoMatch(t *testing.T) {
	s := NewScanner()
	extDir := t.TempDir()
	extIDEDir := filepath.Join(extDir, ".vscode")
	os.MkdirAll(extIDEDir, 0755)
	createTestExtension(t, extIDEDir, "ms", "python", "Python", nil)

	rule := model.AgentRule{
		Name:          "github-copilot",
		DisplayName:   "GitHub Copilot",
		MinConfidence: "possible",
		IDE: &model.IDERule{
			ScanPaths: []model.IDEScanPath{{Path: extIDEDir}},
			ExtIDs:    []string{"github.copilot"},
		},
	}

	results, err := s.Scan([]model.AgentRule{rule})
	if err != nil {
		t.Fatalf("Scan() error: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("expected 0 results, got %d", len(results))
	}
}

func TestScanner_Scan_KeywordMatch(t *testing.T) {
	s := NewScanner()
	extDir := t.TempDir()
	extIDEDir := filepath.Join(extDir, ".vscode")
	os.MkdirAll(extIDEDir, 0755)
	createTestExtension(t, extIDEDir, "someone", "ai-helper", "AI Helper", map[string]any{
		"categories": []string{"Machine Learning", "AI"},
	})

	rule := model.AgentRule{
		Name:          "ai-helper",
		DisplayName:   "AI Helper",
		MinConfidence: "possible",
		IDE: &model.IDERule{
			ScanPaths: []model.IDEScanPath{{Path: extIDEDir}},
			Keywords:  []string{"ai"},
		},
	}

	results, err := s.Scan([]model.AgentRule{rule})
	if err != nil {
		t.Fatalf("Scan() error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
}

func TestScanner_Scan_KeywordInExtensionKeywords(t *testing.T) {
	s := NewScanner()
	extDir := t.TempDir()
	extIDEDir := filepath.Join(extDir, ".vscode")
	os.MkdirAll(extIDEDir, 0755)
	createTestExtension(t, extIDEDir, "someone", "code-assist", "Code Assistant", map[string]any{
		"keywords": []string{"AI", "copilot", "chat"},
	})

	rule := model.AgentRule{
		Name:          "code-assist",
		DisplayName:   "Code Assistant",
		MinConfidence: "possible",
		IDE: &model.IDERule{
			ScanPaths: []model.IDEScanPath{{Path: extIDEDir}},
			Keywords:  []string{"copilot"},
		},
	}

	results, err := s.Scan([]model.AgentRule{rule})
	if err != nil {
		t.Fatalf("Scan() error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
}

func TestScanner_Scan_KeywordInDisplayName(t *testing.T) {
	s := NewScanner()
	extDir := t.TempDir()
	extIDEDir := filepath.Join(extDir, ".vscode")
	os.MkdirAll(extIDEDir, 0755)
	createTestExtension(t, extIDEDir, "someone", "my-ext", "AI Code Assistant", nil)

	rule := model.AgentRule{
		Name:          "ai-ext",
		DisplayName:   "AI Extension",
		MinConfidence: "possible",
		IDE: &model.IDERule{
			ScanPaths: []model.IDEScanPath{{Path: extIDEDir}},
			Keywords:  []string{"ai"},
		},
	}

	results, err := s.Scan([]model.AgentRule{rule})
	if err != nil {
		t.Fatalf("Scan() error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
}

func TestScanner_Scan_KeywordNoMatch(t *testing.T) {
	s := NewScanner()
	extDir := t.TempDir()
	extIDEDir := filepath.Join(extDir, ".vscode")
	os.MkdirAll(extIDEDir, 0755)
	createTestExtension(t, extIDEDir, "someone", "theme-dark", "Dark Theme", map[string]any{
		"categories": []string{"Themes"},
	})

	rule := model.AgentRule{
		Name:          "ai-helper",
		DisplayName:   "AI Helper",
		MinConfidence: "possible",
		IDE: &model.IDERule{
			ScanPaths: []model.IDEScanPath{{Path: extIDEDir}},
			Keywords:  []string{"ai"},
		},
	}

	results, err := s.Scan([]model.AgentRule{rule})
	if err != nil {
		t.Fatalf("Scan() error: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("expected 0 results, got %d", len(results))
	}
}

func TestScanner_Scan_DependencyMatch(t *testing.T) {
	s := NewScanner()
	extDir := t.TempDir()
	extIDEDir := filepath.Join(extDir, ".vscode")
	os.MkdirAll(extIDEDir, 0755)
	createTestExtension(t, extIDEDir, "someone", "chat-ext", "Chat Extension", map[string]any{
		"dependencies": map[string]string{
			"@anthropic/sdk": "^1.0.0",
		},
	})

	rule := model.AgentRule{
		Name:          "claude-ext",
		DisplayName:   "Claude Extension",
		MinConfidence: "possible",
		IDE: &model.IDERule{
			ScanPaths: []model.IDEScanPath{{Path: extIDEDir}},
			Depends:   []string{"anthropic"},
		},
	}

	results, err := s.Scan([]model.AgentRule{rule})
	if err != nil {
		t.Fatalf("Scan() error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
}

func TestScanner_GenericAIDiscoveryUsesManifestWithoutExplicitRule(t *testing.T) {
	s := NewScanner()
	extDir := t.TempDir()
	extIDEDir := filepath.Join(extDir, ".vscode")
	createTestExtension(t, extIDEDir, "acme", "code-helper", "AI Code Helper", map[string]any{
		"description": "An AI assistant for code review",
		"keywords":    []string{"copilot", "coding"},
	})
	createTestExtension(t, extIDEDir, "acme", "theme", "Midnight Theme", map[string]any{
		"categories": []string{"Themes"},
	})

	rule := model.AgentRule{
		Name:          "generic-ai-extension",
		DisplayName:   "AI Extension",
		Category:      "ide_extension",
		MinConfidence: "possible",
		IDE: &model.IDERule{
			ScanPaths:     []model.IDEScanPath{{Path: extIDEDir}},
			DiscoverAllAI: true,
		},
	}

	results, err := s.Scan([]model.AgentRule{rule})
	if err != nil {
		t.Fatalf("Scan() error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 generic AI extension, got %d: %#v", len(results), results)
	}
	if results[0].Name != "acme-code-helper" ||
		results[0].Extension == nil ||
		results[0].Extension.ID != "acme.code-helper" {
		t.Fatalf("unexpected generic extension result: %#v", results[0])
	}
	if results[0].Category != "ide_extension" {
		t.Fatalf("category = %q", results[0].Category)
	}
	if len(results[0].Extension.AgentSignals) == 0 {
		t.Fatal("expected manifest discovery signals")
	}
}

func TestScanner_GenericAIDiscoverySkipsExplicitExtensions(t *testing.T) {
	s := NewScanner()
	extDir := t.TempDir()
	extIDEDir := filepath.Join(extDir, ".vscode")
	createTestExtension(t, extIDEDir, "github", "copilot", "GitHub Copilot", nil)

	rules := []model.AgentRule{
		{
			Name: "github-copilot", DisplayName: "GitHub Copilot", Category: "ide_extension",
			IDE: &model.IDERule{
				ScanPaths: []model.IDEScanPath{{Path: extIDEDir}},
				ExtIDs:    []string{"github.copilot"},
			},
		},
		{
			Name: "generic-ai-extension", DisplayName: "AI Extension", Category: "ide_extension",
			IDE: &model.IDERule{
				ScanPaths:     []model.IDEScanPath{{Path: extIDEDir}},
				DiscoverAllAI: true,
			},
		},
	}
	results, err := s.Scan(rules)
	if err != nil {
		t.Fatalf("Scan() error: %v", err)
	}
	if len(results) != 1 || results[0].Name != "github-copilot" {
		t.Fatalf("expected the explicit rule only, got %#v", results)
	}
}

func TestScanner_GenericAIDiscoveryUsesNewestInstalledVersion(t *testing.T) {
	s := NewScanner()
	extDir := t.TempDir()
	extIDEDir := filepath.Join(extDir, ".vscode")
	createTestExtension(t, extIDEDir, "openai", "codex-audio-1.2.3", "Codex Audio", map[string]any{
		"name":    "codex-audio",
		"version": "1.2.3",
	})
	createTestExtension(t, extIDEDir, "openai", "codex-audio-1.10.0", "Codex Audio", map[string]any{
		"name":    "codex-audio",
		"version": "1.10.0",
	})
	rule := model.AgentRule{
		Name:          "generic-ai-extension",
		DisplayName:   "AI Extension",
		Category:      "ide_extension",
		MinConfidence: "possible",
		IDE: &model.IDERule{
			ScanPaths:     []model.IDEScanPath{{Path: extIDEDir}},
			DiscoverAllAI: true,
		},
	}
	results, err := s.Scan([]model.AgentRule{rule})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Extension == nil {
		t.Fatalf("results = %#v", results)
	}
	if results[0].Version != "1.10.0" ||
		!strings.HasSuffix(results[0].Extension.ExtPath, "codex-audio-1.10.0") {
		t.Fatalf("newest extension version was not selected: %#v", results[0])
	}
}

func TestClassifyAIExtensionTreatsChatParticipantAsPossible(t *testing.T) {
	manifest := map[string]any{
		"name":        "review",
		"displayName": "Review Helper",
		"description": "Adds an AI assistant for code review",
		"contributes": map[string]any{
			"chatParticipants": []any{map[string]any{"id": "reviewer"}},
		},
	}
	ok, confidence, signals := classifyAIExtension(manifest)
	if !ok || confidence != "possible" || len(signals) == 0 {
		t.Fatalf("classification = ok %v confidence %q signals %#v", ok, confidence, signals)
	}
}

func TestClassifyAIExtensionRejectsGenericIntelliSenseMarketing(t *testing.T) {
	for _, manifest := range []map[string]any{
		{
			"name":        "cpptools",
			"displayName": "C/C++",
			"description": "AI-powered IntelliSense for C and C++",
			"categories":  []any{"Programming Languages"},
		},
		{
			"name":        "remote-ssh",
			"displayName": "Remote - SSH",
			"description": "Open remote folders with a chat-ready terminal",
		},
		{
			"publisher":   "CodexBuild",
			"name":        "codex-build",
			"displayName": "Codex",
			"description": "Codex gives new meaning to your codebase",
			"keywords":    []any{"codex", "communication", "multiplayer", "context"},
			"categories":  []any{"Other"},
		},
	} {
		if ok, confidence, signals := classifyAIExtension(manifest); ok {
			t.Fatalf("generic extension was classified as AI: confidence=%s signals=%#v manifest=%#v",
				confidence, signals, manifest)
		}
	}
}

func TestClassifyAIExtensionRejectsRemoteChatParticipant(t *testing.T) {
	manifest := map[string]any{
		"publisher":   "ms-vscode-remote",
		"name":        "remote-ssh",
		"displayName": "Remote - SSH",
		"description": "%description%",
		"keywords":    []any{"remote development", "remote", "ssh"},
		"categories":  []any{"Other"},
		"contributes": map[string]any{
			"chatParticipants": []any{map[string]any{
				"name": "remote-ssh", "fullName": "Remote - SSH",
				"id": "remote-ssh", "description": "%chatParticipants.description%",
			}},
		},
	}
	if ok, confidence, signals := classifyAIExtension(manifest); ok {
		t.Fatalf("remote command participant was classified as AI: confidence=%s signals=%#v",
			confidence, signals)
	}
}

func TestClassifyAIExtensionAcceptsOpenAIPublishedCodex(t *testing.T) {
	manifest := map[string]any{
		"publisher":   "OpenAI",
		"name":        "chatgpt",
		"displayName": "Codex – OpenAI’s coding agent",
		"description": "An AI coding agent.",
		"categories":  []any{"AI", "Chat"},
	}
	ok, confidence, signals := classifyAIExtension(manifest)
	if !ok || confidence != "confirmed" || len(signals) == 0 {
		t.Fatalf("OpenAI Codex classification = ok %v confidence %q signals %#v",
			ok, confidence, signals)
	}
}

func TestClassifyAIExtensionIgnoresChatAgentLanguageActivation(t *testing.T) {
	manifest := map[string]any{
		"name":             "markdown-tools",
		"displayName":      "Markdown Tools",
		"activationEvents": []any{"onLanguage:chatagent", "onLanguage:instructions"},
	}
	if ok, confidence, signals := classifyAIExtension(manifest); ok {
		t.Fatalf("language activation alone classified as AI: confidence=%s signals=%#v",
			confidence, signals)
	}
}

func TestClassifyAIExtensionDetectsAIContributedCommandAsPossible(t *testing.T) {
	manifest := map[string]any{
		"name": "markdown-tools",
		"contributes": map[string]any{
			"commands": []any{map[string]any{
				"command": "markdown-tools.setAiTranslationApiKey",
				"title":   "Set AI Translation API Key",
			}},
		},
	}
	ok, confidence, signals := classifyAIExtension(manifest)
	if !ok || confidence != "possible" || len(signals) == 0 {
		t.Fatalf("AI command classification = ok %v confidence %q signals %#v",
			ok, confidence, signals)
	}
}

func TestClassifyAIExtensionIgnoresModelToolProviderIntegration(t *testing.T) {
	tests := []struct {
		name     string
		manifest map[string]any
	}{
		{
			name: "language model tools",
			manifest: map[string]any{
				"name":        "python",
				"displayName": "Python",
				"description": "Python language support with IntelliSense and debugging.",
				"activationEvents": []any{
					"onLanguageModelTool:get_python_environment_details",
				},
				"contributes": map[string]any{
					"languageModelTools": []any{
						map[string]any{"name": "get_python_environment_details"},
					},
				},
			},
		},
		{
			name: "MCP declaration provider and chat skills",
			manifest: map[string]any{
				"name":        "vscode-pylance",
				"displayName": "Pylance",
				"description": "A feature-rich language server for Python.",
				"contributes": map[string]any{
					"mcpServerDefinitionProviders": []any{
						map[string]any{"id": "pylanceMcp"},
					},
					"chatSkills": []any{
						map[string]any{"path": "./skills/python-type-inference/SKILL.md"},
					},
				},
			},
		},
		{
			name: "Copilot keyword on non-AI extension",
			manifest: map[string]any{
				"name":        "cpp-devtools",
				"displayName": "C/C++ DevTools",
				"description": "Enhanced build and debugging tools for C++.",
				"keywords":    []any{"build", "c++", "copilot"},
				"contributes": map[string]any{
					"languageModelTools": []any{
						map[string]any{
							"name":             "build",
							"modelDescription": "Build a C++ project.",
						},
					},
				},
			},
		},
		{
			name: "Copilot compatibility description on non-AI extension",
			manifest: map[string]any{
				"name":        "build-tools",
				"displayName": "Build Tools",
				"description": "Adds build commands for projects that use GitHub Copilot.",
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if ok, confidence, signals := classifyAIExtension(test.manifest); ok {
				t.Fatalf("tool provider integration was classified as an AI asset: confidence=%s signals=%#v",
					confidence, signals)
			}
		})
	}
}

func TestClassifyAIExtensionKeepsExplicitAISurfaces(t *testing.T) {
	tests := []struct {
		name       string
		manifest   map[string]any
		confidence string
	}{
		{
			name: "AI chat participant is possible",
			manifest: map[string]any{
				"name":        "remote-ssh",
				"displayName": "AI Review Assistant",
				"description": "An AI assistant that reviews code.",
				"contributes": map[string]any{
					"chatParticipants": []any{map[string]any{"id": "remote-ssh"}},
				},
			},
			confidence: "possible",
		},
		{
			name: "chat agent is confirmed",
			manifest: map[string]any{
				"name":        "review-agent",
				"displayName": "Review Agent",
				"description": "Review code changes.",
				"contributes": map[string]any{
					"chatAgents": []any{map[string]any{"id": "reviewer"}},
				},
			},
			confidence: "confirmed",
		},
		{
			name: "AI coding product metadata is strong",
			manifest: map[string]any{
				"name":        "codeium",
				"displayName": "AI Coding Autocomplete and Chat",
				"description": "Free AI code acceleration plugin.",
				"categories":  []any{"AI", "Chat", "Programming Languages"},
			},
			confidence: "confirmed",
		},
		{
			name: "known provider identity is strong",
			manifest: map[string]any{
				"name":        "qwen",
				"displayName": "Qwen",
				"description": "Access Qwen chat and coding assistance in the editor.",
				"categories":  []any{"Other"},
			},
			confidence: "confirmed",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ok, confidence, signals := classifyAIExtension(test.manifest)
			if !ok || confidence != test.confidence || len(signals) == 0 {
				t.Fatalf("classification = ok %v confidence %q signals %#v, want %q",
					ok, confidence, signals, test.confidence)
			}
		})
	}
}

func TestScanner_Scan_DependencyNoMatch(t *testing.T) {
	s := NewScanner()
	extDir := t.TempDir()
	extIDEDir := filepath.Join(extDir, ".vscode")
	os.MkdirAll(extIDEDir, 0755)
	createTestExtension(t, extIDEDir, "someone", "lint-ext", "Lint Extension", map[string]any{
		"dependencies": map[string]string{
			"eslint": "^8.0.0",
		},
	})

	rule := model.AgentRule{
		Name:          "claude-ext",
		DisplayName:   "Claude Extension",
		MinConfidence: "possible",
		IDE: &model.IDERule{
			ScanPaths: []model.IDEScanPath{{Path: extIDEDir}},
			Depends:   []string{"anthropic"},
		},
	}

	results, err := s.Scan([]model.AgentRule{rule})
	if err != nil {
		t.Fatalf("Scan() error: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("expected 0 results, got %d", len(results))
	}
}

func TestScanner_Scan_CheckAgentCapability(t *testing.T) {
	s := NewScanner()
	extDir := t.TempDir()
	extIDEDir := filepath.Join(extDir, ".vscode")
	os.MkdirAll(extIDEDir, 0755)

	createTestExtension(t, extIDEDir, "github", "copilot", "GitHub Copilot", map[string]any{
		"contributes": map[string]any{
			"agent": map[string]any{"type": "chat"},
		},
		"activationEvents": []string{"onChat:agent", "*"},
		"main":             "dist/agent.js",
	}, "dist", "skills")

	// Also write a minimal main file with an agent signal
	os.WriteFile(filepath.Join(extIDEDir, "copilot", "dist/agent.js"), []byte(`module.exports = { activate: function() {} }`), 0644)

	rule := model.AgentRule{
		Name:          "github-copilot",
		DisplayName:   "GitHub Copilot",
		MinConfidence: "possible",
		IDE: &model.IDERule{
			ScanPaths:    []model.IDEScanPath{{Path: extIDEDir}},
			ExtIDs:       []string{"github.copilot"},
			AgentSignals: []string{"activate"},
		},
	}

	results, err := s.Scan([]model.AgentRule{rule})
	if err != nil {
		t.Fatalf("Scan() error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if results[0].Confidence != "confirmed" {
		t.Errorf("Confidence = %q, want confirmed", results[0].Confidence)
	}
	if results[0].Extension == nil {
		t.Fatal("Extension is nil")
	}
	if !results[0].Extension.HasAgent {
		t.Error("HasAgent should be true")
	}
	if len(results[0].Extension.AgentSignals) == 0 {
		t.Error("AgentSignals should not be empty")
	}
}

func TestScanner_Scan_CheckAgentCapability_NoAgent(t *testing.T) {
	s := NewScanner()
	extDir := t.TempDir()
	extIDEDir := filepath.Join(extDir, ".vscode")
	os.MkdirAll(extIDEDir, 0755)
	createTestExtension(t, extIDEDir, "someone", "simple-ext", "Simple Extension", nil)

	rule := model.AgentRule{
		Name:          "simple-ext",
		DisplayName:   "Simple Extension",
		MinConfidence: "possible",
		IDE: &model.IDERule{
			ScanPaths: []model.IDEScanPath{{Path: extIDEDir}},
			ExtIDs:    []string{"someone.simple-ext"},
		},
	}

	results, err := s.Scan([]model.AgentRule{rule})
	if err != nil {
		t.Fatalf("Scan() error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if results[0].Extension.HasAgent {
		t.Error("HasAgent should be false for simple extension")
	}
}

func TestScanner_Scan_ExtractConfigValue(t *testing.T) {
	s := NewScanner()
	extDir := t.TempDir()
	extIDEDir := filepath.Join(extDir, ".vscode")
	os.MkdirAll(extIDEDir, 0755)
	createTestExtension(t, extIDEDir, "github", "copilot", "GitHub Copilot", map[string]any{
		"version": "1.99.0",
	})

	rule := model.AgentRule{
		Name:          "github-copilot",
		DisplayName:   "GitHub Copilot",
		MinConfidence: "possible",
		IDE: &model.IDERule{
			ScanPaths: []model.IDEScanPath{{Path: extIDEDir}},
			ExtIDs:    []string{"github.copilot"},
			ConfigKeys: []model.ConfigExtract{
				{Field: "version", KeyPath: "version"},
			},
		},
	}

	results, err := s.Scan([]model.AgentRule{rule})
	if err != nil {
		t.Fatalf("Scan() error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if results[0].Extension.Config["version"] != "1.99.0" {
		t.Errorf("Config[version] = %q, want 1.99.0", results[0].Extension.Config["version"])
	}
}

func TestScanner_Scan_ExtractConfigValue_Unknown(t *testing.T) {
	s := NewScanner()
	extDir := t.TempDir()
	extIDEDir := filepath.Join(extDir, ".vscode")
	os.MkdirAll(extIDEDir, 0755)
	createTestExtension(t, extIDEDir, "github", "copilot", "GitHub Copilot", nil)

	rule := model.AgentRule{
		Name:          "github-copilot",
		DisplayName:   "GitHub Copilot",
		MinConfidence: "possible",
		IDE: &model.IDERule{
			ScanPaths: []model.IDEScanPath{{Path: extIDEDir}},
			ExtIDs:    []string{"github.copilot"},
			ConfigKeys: []model.ConfigExtract{
				{Field: "nonexistent", KeyPath: "nonexistent.field"},
			},
		},
	}

	results, err := s.Scan([]model.AgentRule{rule})
	if err != nil {
		t.Fatalf("Scan() error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if results[0].Extension.Config["nonexistent"] != nil {
		t.Errorf("Config[nonexistent] should be nil, got %v", results[0].Extension.Config["nonexistent"])
	}
}

func TestScanner_Scan_NonExistentPath(t *testing.T) {
	s := NewScanner()
	rule := model.AgentRule{
		Name:          "test-agent",
		DisplayName:   "Test Agent",
		MinConfidence: "possible",
		IDE: &model.IDERule{
			ScanPaths: []model.IDEScanPath{{Path: "/tmp/nonexistent-path-xyzabc"}},
			ExtIDs:    []string{"test.agent"},
		},
	}

	results, err := s.Scan([]model.AgentRule{rule})
	if err != nil {
		t.Fatalf("Scan() error: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("expected 0 results for nonexistent path, got %d", len(results))
	}
}

func TestScanner_MatchGlob(t *testing.T) {
	tests := []struct {
		input   string
		pattern string
		want    bool
	}{
		{"github.copilot", "github.copilot", true},
		{"github.copilot", "github.copilot*", true},
		{"github.copilot-chat", "github.copilot*", true},
		{"ms.python", "github.*", false},
		{"github.copilot", "*copilot*", true},
		{"test", "*", true},
		{"test.ext", "test.*", true},
		{"GITHUB.COPILOT", "github.copilot", true}, // case insensitive
		{"", "", true},
		{"abc", "a*c", true},
		{"abc", "a*b*c", true},
		{"aXYZbXYZc", "a*b*c", true},
	}

	for _, tt := range tests {
		t.Run(tt.input+"_"+tt.pattern, func(t *testing.T) {
			got := matchGlob(tt.input, tt.pattern)
			if got != tt.want {
				t.Errorf("matchGlob(%q, %q) = %v, want %v", tt.input, tt.pattern, got, tt.want)
			}
		})
	}
}

func TestScanner_ReadManifest(t *testing.T) {
	s := NewScanner()
	dir := t.TempDir()
	pkgPath := filepath.Join(dir, "package.json")
	manifest := map[string]any{
		"name":        "test-ext",
		"displayName": "Test Extension",
		"version":     "2.0.0",
		"publisher":   "testpub",
		"description": "A test",
		"categories":  []any{"AI"},
		"keywords":    []any{"copilot"},
	}
	data, _ := json.Marshal(manifest)
	os.WriteFile(pkgPath, data, 0644)

	m, err := s.readManifest(pkgPath)
	if err != nil {
		t.Fatalf("readManifest() error: %v", err)
	}
	if m["name"] != "test-ext" {
		t.Errorf("Name = %q, want test-ext", m["name"])
	}
	if m["displayName"] != "Test Extension" {
		t.Errorf("DisplayName = %q", m["displayName"])
	}
}

func TestBuildExtensionResolvesPackageNLSPlaceholders(t *testing.T) {
	root := t.TempDir()
	extRoot := filepath.Join(root, "publisher.extension-1.0.0")
	if err := os.MkdirAll(extRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	nls := map[string]string{
		"displayName": "Localized Extension",
		"description": "Localized description",
	}
	data, _ := json.Marshal(nls)
	if err := os.WriteFile(filepath.Join(extRoot, "package.nls.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	ext := buildExtension(map[string]any{
		"publisher":   "publisher",
		"name":        "extension",
		"displayName": "%displayName%",
		"description": "%description%",
	}, root, filepath.Base(extRoot))
	if ext.Name != "Localized Extension" || ext.Description != "Localized description" {
		t.Fatalf("localized extension = %#v", ext)
	}
}

func TestScanner_ReadManifest_Invalid(t *testing.T) {
	s := NewScanner()
	dir := t.TempDir()
	pkgPath := filepath.Join(dir, "package.json")
	os.WriteFile(pkgPath, []byte("not json"), 0644)

	_, err := s.readManifest(pkgPath)
	if err == nil {
		t.Error("expected error for invalid JSON")
	}
}

func TestScanner_ReadManifest_NotFound(t *testing.T) {
	s := NewScanner()
	_, err := s.readManifest("/tmp/nonexistent-package-json")
	if err == nil {
		t.Error("expected error for missing file")
	}
}

func TestScanner_Scan_KeywordOverExtIDPriority(t *testing.T) {
	// When ExtIDs are specified, keywords should NOT cause unintended matches
	s := NewScanner()
	extDir := t.TempDir()
	extIDEDir := filepath.Join(extDir, ".vscode")
	os.MkdirAll(extIDEDir, 0755)

	// Create an extension that has keyword "AI" but is NOT copilot
	createTestExtension(t, extIDEDir, "someone", "continue", "Continue", map[string]any{
		"categories": []string{"AI"},
	})

	rule := model.AgentRule{
		Name:          "github-copilot",
		DisplayName:   "GitHub Copilot",
		MinConfidence: "possible",
		IDE: &model.IDERule{
			ScanPaths: []model.IDEScanPath{{Path: extIDEDir}},
			ExtIDs:    []string{"github.copilot"}, // only match copilot
		},
	}

	results, err := s.Scan([]model.AgentRule{rule})
	if err != nil {
		t.Fatalf("Scan() error: %v", err)
	}
	// Continue should NOT match even though it has AI keyword
	if len(results) != 0 {
		t.Errorf("expected 0 results (keyword should not override ExtID priority), got %d", len(results))
	}
}

func TestScanner_Scan_MultipleExtensions(t *testing.T) {
	s := NewScanner()
	extDir := t.TempDir()
	extIDEDir := filepath.Join(extDir, ".vscode")
	os.MkdirAll(extIDEDir, 0755)

	createTestExtension(t, extIDEDir, "github", "copilot", "GitHub Copilot", nil)
	createTestExtension(t, extIDEDir, "github", "copilot-chat", "GitHub Copilot Chat", nil)
	createTestExtension(t, extIDEDir, "ms", "python", "Python", nil)

	rule := model.AgentRule{
		Name:          "copilot",
		DisplayName:   "Copilot",
		MinConfidence: "possible",
		IDE: &model.IDERule{
			ScanPaths: []model.IDEScanPath{{Path: extIDEDir}},
			ExtIDs:    []string{"github.copilot", "github.copilot-chat"},
		},
	}

	results, err := s.Scan([]model.AgentRule{rule})
	if err != nil {
		t.Fatalf("Scan() error: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}
}

func TestScanner_Scan_EmptyExtensionsDir(t *testing.T) {
	s := NewScanner()
	extDir := t.TempDir()
	extIDEDir := filepath.Join(extDir, ".vscode")
	os.MkdirAll(extIDEDir, 0755)
	// No extensions in the directory

	rule := model.AgentRule{
		Name:          "test-agent",
		DisplayName:   "Test Agent",
		MinConfidence: "possible",
		IDE: &model.IDERule{
			ScanPaths: []model.IDEScanPath{{Path: extIDEDir}},
			Keywords:  []string{"ai"},
		},
	}

	results, err := s.Scan([]model.AgentRule{rule})
	if err != nil {
		t.Fatalf("Scan() error: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("expected 0 results for empty dir, got %d", len(results))
	}
}

func TestScanner_Scan_DirWithNoPackageJSON(t *testing.T) {
	s := NewScanner()
	extDir := t.TempDir()
	extIDEDir := filepath.Join(extDir, ".vscode")
	os.MkdirAll(extIDEDir, 0755)
	// Create a directory without package.json
	os.MkdirAll(filepath.Join(extIDEDir, "broken-ext"), 0755)

	rule := model.AgentRule{
		Name:          "test-agent",
		DisplayName:   "Test Agent",
		MinConfidence: "possible",
		IDE: &model.IDERule{
			ScanPaths: []model.IDEScanPath{{Path: extIDEDir}},
			Keywords:  []string{"ai"},
		},
	}

	results, err := s.Scan([]model.AgentRule{rule})
	if err != nil {
		t.Fatalf("Scan() error: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("expected 0 results, got %d", len(results))
	}
}

func TestScanner_ResolveScanPaths_ScanPathsVSCode(t *testing.T) {
	s := NewScanner()
	ideRule := &model.IDERule{
		ScanPaths: []model.IDEScanPath{
			{Path: "~/.vscode/extensions", Label: "VS Code"},
		},
	}
	paths := s.resolveScanPaths(ideRule)
	if len(paths) == 0 {
		t.Fatal("expected non-empty paths for vscode scan_paths")
	}
	for _, p := range paths {
		absPath, _ := config.ExpandPath(p.Path)
		if !filepath.IsAbs(absPath) {
			t.Errorf("path %q is not absolute", p.Path)
		}
	}
	if len(paths) != 1 {
		t.Fatalf("expected 1 path, got %d", len(paths))
	}
}

func TestScanner_ResolveScanPaths_CustomPaths(t *testing.T) {
	s := NewScanner()
	ideRule := &model.IDERule{
		ScanPaths: []model.IDEScanPath{{Path: "~/my-custom-extensions", Label: "Custom"}},
	}
	paths := s.resolveScanPaths(ideRule)
	if len(paths) == 0 {
		t.Fatal("expected non-empty paths")
	}
	foundCustom := false
	for _, p := range paths {
		if strings.Contains(p.Path, "my-custom-extensions") {
			foundCustom = true
			break
		}
	}
	if !foundCustom {
		t.Errorf("expected custom path in results, got %v", paths)
	}
}

func TestScanner_ResolveScanPaths_ExplicitScanPaths(t *testing.T) {
	s := NewScanner()
	ideRule := &model.IDERule{
		ScanPaths: []model.IDEScanPath{{Path: "/tmp/test-extensions"}},
	}
	paths := s.resolveScanPaths(ideRule)
	if len(paths) != 1 {
		t.Fatalf("expected exactly 1 path, got %d: %v", len(paths), paths)
	}
	if paths[0].Path != "/tmp/test-extensions" {
		t.Errorf("path = %q, want /tmp/test-extensions", paths[0].Path)
	}
}

func TestScanner_Scan_WithScanPaths(t *testing.T) {
	s := NewScanner()
	extDir := t.TempDir()
	extIDEDir := filepath.Join(extDir, ".vscode", "extensions")
	os.MkdirAll(extIDEDir, 0755)
	createTestExtension(t, extIDEDir, "github", "copilot", "GitHub Copilot", nil)

	rule := model.AgentRule{
		Name:          "github-copilot",
		DisplayName:   "GitHub Copilot",
		MinConfidence: "possible",
		IDE: &model.IDERule{
			ScanPaths: []model.IDEScanPath{{Path: extIDEDir}},
			ExtIDs:    []string{"github.copilot"},
		},
	}

	results, err := s.Scan([]model.AgentRule{rule})
	if err != nil {
		t.Fatalf("Scan() error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if results[0].Name != "github-copilot" {
		t.Errorf("Name = %q, want github-copilot", results[0].Name)
	}
}

func TestScanner_Scan_WithScanPathsCursor(t *testing.T) {
	s := NewScanner()
	extDir := t.TempDir()
	cursorExtDir := filepath.Join(extDir, ".cursor", "extensions")
	os.MkdirAll(cursorExtDir, 0755)
	createTestExtension(t, cursorExtDir, "github", "copilot-chat", "GitHub Copilot Chat", nil)

	rule := model.AgentRule{
		Name:          "cursor-composer",
		DisplayName:   "Cursor Composer",
		MinConfidence: "possible",
		IDE: &model.IDERule{
			ScanPaths: []model.IDEScanPath{{Path: cursorExtDir, Label: "Cursor"}},
			ExtIDs:    []string{"github.copilot-chat"},
		},
	}

	results, err := s.Scan([]model.AgentRule{rule})
	if err != nil {
		t.Fatalf("Scan() error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if results[0].Extension.IDEPath != cursorExtDir {
		t.Errorf("IDEPath = %q, want %q", results[0].Extension.IDEPath, cursorExtDir)
	}
}

func TestScanner_Scan_ScanPathFallbackExplicitDir(t *testing.T) {
	s := NewScanner()
	extDir := t.TempDir()
	fallbackDir := filepath.Join(extDir, "fallback-ext")
	os.MkdirAll(fallbackDir, 0755)
	createTestExtension(t, fallbackDir, "github", "copilot", "GitHub Copilot", nil)

	rule := model.AgentRule{
		Name:          "github-copilot",
		DisplayName:   "GitHub Copilot",
		MinConfidence: "possible",
		IDE: &model.IDERule{
			ScanPaths: []model.IDEScanPath{{Path: fallbackDir}},
			ExtIDs:    []string{"github.copilot"},
		},
	}

	results, err := s.Scan([]model.AgentRule{rule})
	if err != nil {
		t.Fatalf("Scan() error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result from fallback, got %d", len(results))
	}
}

func TestScanner_ResolveScanPaths_WindsurfScanPaths(t *testing.T) {
	s := NewScanner()
	ideRule := &model.IDERule{
		ScanPaths: []model.IDEScanPath{
			{Path: "~/.windsurf/extensions", Label: "Windsurf"},
		},
	}
	paths := s.resolveScanPaths(ideRule)
	if len(paths) != 1 {
		t.Fatalf("expected 1 windsurf path, got %d: %v", len(paths), paths)
	}
	if paths[0].Path != "~/.windsurf/extensions" {
		t.Errorf("path = %q, want ~/.windsurf/extensions", paths[0].Path)
	}
}

func TestScanner_ResolveScanPaths_NoScanPaths(t *testing.T) {
	s := NewScanner()
	ideRule := &model.IDERule{}
	paths := s.resolveScanPaths(ideRule)
	if len(paths) != 0 {
		t.Errorf("expected empty paths, got %v", paths)
	}
}

func TestScanner_Scan_ScanPathExpansion(t *testing.T) {
	s := NewScanner()
	extDir := t.TempDir()
	vscDir := filepath.Join(extDir, ".vscode", "extensions")
	os.MkdirAll(vscDir, 0755)
	createTestExtension(t, vscDir, "github", "copilot", "GitHub Copilot", nil)

	origHome := os.Getenv("HOME")
	os.Setenv("HOME", extDir)
	defer os.Setenv("HOME", origHome)

	rule := model.AgentRule{
		Name:          "github-copilot",
		DisplayName:   "GitHub Copilot",
		MinConfidence: "possible",
		IDE: &model.IDERule{
			ScanPaths: []model.IDEScanPath{{Path: "~/.my-backup-extensions"}},
			ExtIDs:    []string{"github.copilot"},
		},
	}

	results, err := s.Scan([]model.AgentRule{rule})
	if err != nil {
		t.Fatalf("Scan() error: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 results (non-existent backup dir), got %d", len(results))
	}
}

func TestScanner_ResolveConfigPaths_ExpandPathCalled(t *testing.T) {
	s := NewScanner()
	paths := s.resolveScanPaths(&model.IDERule{
		ScanPaths: []model.IDEScanPath{
			{Path: "~/.vscode/extensions", Label: "VS Code"},
		},
	})
	for _, p := range paths {
		expanded, err := config.ExpandPath(p.Path)
		if err != nil {
			t.Errorf("ExpandPath(%q) error: %v", p.Path, err)
			continue
		}
		if !filepath.IsAbs(expanded) {
			t.Errorf("ExpandPath(%q) = %q, not absolute", p.Path, expanded)
		}
	}
}
