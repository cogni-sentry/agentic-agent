package discovery

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/ai-asset-discovery/internal/config"
	"github.com/ai-asset-discovery/internal/model"
	"github.com/ai-asset-discovery/internal/scanner"
)

func TestCPUPacerWaitsForLowImpactBudget(t *testing.T) {
	now := time.Now()
	cpu := 10.2
	var delay time.Duration
	pacer := &cpuPacer{
		readCPU:            func() (float64, error) { return cpu, nil },
		now:                func() time.Time { return now },
		started:            now.Add(-time.Second),
		baselineCPU:        10,
		target:             5,
		resetAfterCooldown: true,
		waitForTimer: func(_ context.Context, duration time.Duration) {
			delay = duration
		},
	}
	pacer.pace(context.Background(), time.Second)
	if delay < 2999*time.Millisecond || delay > 3001*time.Millisecond {
		t.Fatalf("low-impact delay = %s, want about 3s", delay)
	}
}

func TestCPUPacerUsesBoundedConfiguredBudget(t *testing.T) {
	pacer := newCPUPacer(true, false, 3)
	if pacer.target != 3 {
		t.Fatalf("configured pacer target = %.1f, want 3", pacer.target)
	}
	capped := newCPUPacer(true, false, 25)
	if capped.target != maximumCPUBudgetPercent {
		t.Fatalf("capped pacer target = %.1f, want %.1f", capped.target, maximumCPUBudgetPercent)
	}
	if newCPUPacer(false, false, 3) != nil {
		t.Fatal("disabled pacer must be nil")
	}
}

func TestCPUPacingCanBeDisabledWithoutDisablingLowImpactMode(t *testing.T) {
	engine := NewEngine()
	engine.SetLowImpact(true)
	engine.SetCPUPacingDisabled(true)
	if engine.cpuPacer() != nil {
		t.Fatal("disabled CPU pacing returned a pacer")
	}
	engine.SetCPUPacingDisabled(false)
	if engine.cpuPacer() == nil {
		t.Fatal("low-impact engine lost its default CPU pacing")
	}
}

func TestCPUPacerResetsBudgetAfterCooldown(t *testing.T) {
	now := time.Now()
	cpu := 10.2
	waitCalls := 0
	pacer := &cpuPacer{
		readCPU:            func() (float64, error) { return cpu, nil },
		now:                func() time.Time { return now },
		started:            now.Add(-time.Second),
		baselineCPU:        10,
		target:             5,
		resetAfterCooldown: true,
		waitForTimer: func(_ context.Context, duration time.Duration) {
			waitCalls++
			now = now.Add(duration)
			cpu = 10.25
		},
	}
	pacer.pace(context.Background(), time.Second)
	if waitCalls != 1 {
		t.Fatalf("first cooldown calls = %d, want 1", waitCalls)
	}

	// The next phase starts from a fresh baseline. Ambient CPU consumed before
	// the first cooldown must not compound into another multi-second pause.
	now = now.Add(time.Second)
	cpu = 10.3
	pacer.pace(context.Background(), time.Second)
	if waitCalls != 1 {
		t.Fatalf("cooldown calls after reset = %d, want 1", waitCalls)
	}
}

func TestDedicatedCPUPacerKeepsCumulativeBudget(t *testing.T) {
	now := time.Now()
	cpu := 10.2
	var delays []time.Duration
	pacer := &cpuPacer{
		readCPU:            func() (float64, error) { return cpu, nil },
		now:                func() time.Time { return now },
		started:            now.Add(-time.Second),
		baselineCPU:        10,
		target:             5,
		resetAfterCooldown: false,
		waitForTimer: func(_ context.Context, duration time.Duration) {
			delays = append(delays, duration)
			now = now.Add(duration)
		},
	}
	pacer.pace(context.Background(), time.Second)
	now = now.Add(time.Second)
	cpu = 10.3
	pacer.pace(context.Background(), time.Second)
	if len(delays) != 2 ||
		delays[0] < 2999*time.Millisecond || delays[0] > 3001*time.Millisecond ||
		delays[1] < 999*time.Millisecond || delays[1] > 1001*time.Millisecond {
		t.Fatalf("dedicated pacer delays = %v, want [3s 1s]", delays)
	}
}

func TestEngine_LoadRulesFromBytes(t *testing.T) {
	engine := NewEngine()

	yamlData := []byte(`
version: "1.0"
agents:
  - name: test-agent
    display_name: "Test Agent"
    description: "For testing"
    category: "test"
`)

	err := engine.LoadRulesFromBytes(yamlData)
	if err != nil {
		t.Fatalf("LoadRulesFromBytes() error: %v", err)
	}

	if engine.rules == nil {
		t.Fatal("rules is nil after loading")
	}
	if len(engine.rules.Agents) != 1 {
		t.Errorf("len(Agents) = %d, want 1", len(engine.rules.Agents))
	}
}

func TestEngine_Run_NoRules(t *testing.T) {
	engine := NewEngine()
	_, err := engine.Run()
	if err == nil {
		t.Error("expected error when no rules loaded")
	}
}

func TestRunAttributesCodexAppServerToCodexOnly(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".codex"), 0o700); err != nil {
		t.Fatal(err)
	}
	restoreHome := config.SetHomeDirectory(home)
	t.Cleanup(restoreHome)

	engine := NewEngine()
	rules, err := os.ReadFile(filepath.Join("..", "..", "rules", "agents.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.LoadRulesFromBytes(rules); err != nil {
		t.Fatal(err)
	}
	engine.SetOffline(true)
	engine.SetProcessSnapshot([]model.ProcessInfo{
		{
			PID: 42757, Name: "/Applications/Ch",
			Executable: "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT",
			CmdLine:    "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT",
		},
		{
			PID: 43318, Name: "/Applications/Ch",
			Executable: "/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex",
			CmdLine:    "/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex app-server",
		},
	})
	result, err := engine.RunContext(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var chatgpt, codex []model.DiscoveredAgent
	for _, agent := range result.Agents {
		switch agent.Name {
		case "chatgpt-desktop":
			chatgpt = append(chatgpt, agent)
		case "codex-cli":
			codex = append(codex, agent)
		}
	}
	if len(chatgpt) != 1 || chatgpt[0].Process == nil || chatgpt[0].Process.PID != 42757 {
		t.Fatalf("ChatGPT process attribution = %#v", chatgpt)
	}
	if len(codex) != 1 || codex[0].Process == nil || codex[0].Process.PID != 43318 {
		t.Fatalf("Codex process attribution = %#v", codex)
	}
}

func TestEngine_RunProcessOnlyPreservesFullCatalog(t *testing.T) {
	engine := NewEngine()
	rules := []byte(`
version: "1.0"
agents:
  - name: impossible-process
    display_name: Impossible Process
    category: cli_agent
    min_confidence: possible
    features:
      processes:
        - guard-cpu-test-process-does-not-exist
`)
	if err := engine.LoadRulesFromBytes(rules); err != nil {
		t.Fatal(err)
	}
	base := &Result{
		Version: "1.0",
		Agents: []model.DiscoveredAgent{{
			Name:        "catalog-agent",
			DisplayName: "Catalog Agent",
			Confidence:  model.ConfidenceConfirmed,
			AssetType:   model.AssetTypeFile,
			Version:     "1.2.3",
			Files:       []model.FileEvidence{{Path: "/tmp/catalog-agent"}},
			Skills:      []model.Skill{{Name: "catalog-skill", FilePath: "/tmp/SKILL.md"}},
		}},
	}

	result, err := engine.RunProcessOnly(base)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Agents) != 1 {
		t.Fatalf("agents = %#v", result.Agents)
	}
	agent := result.Agents[0]
	if agent.Name != "catalog-agent" ||
		agent.AssetType != model.AssetTypeFile ||
		agent.Version != "1.2.3" ||
		len(agent.Files) != 1 ||
		len(agent.Skills) != 1 ||
		agent.Process != nil {
		t.Fatalf("full catalog metadata was not preserved: %#v", agent)
	}
	if result.Summary.TotalAgents != 1 || result.Summary.ByType["file"] != 1 {
		t.Fatalf("summary = %#v", result.Summary)
	}
}

func TestEngine_Run_WithFileScan(t *testing.T) {
	engine := NewEngine()

	// Create a temp dir with a file that can be detected
	tmpDir := t.TempDir()
	testFile := filepath.Join(tmpDir, ".test-agent-config")
	os.WriteFile(testFile, []byte("test content"), 0644)

	yamlData := []byte(`
version: "1.0"
agents:
  - name: file-test-agent
    display_name: "File Test Agent"
    description: "Test file-based detection"
    category: "test"
    min_confidence: possible
    files:
      - path: ` + testFile + `
        file_type: file
        required: true
`)

	err := engine.LoadRulesFromBytes(yamlData)
	if err != nil {
		t.Fatalf("LoadRulesFromBytes() error: %v", err)
	}

	result, err := engine.Run()
	if err != nil {
		t.Fatalf("Run() error: %v", err)
	}

	if result.Version != "1.0" {
		t.Errorf("Version = %q, want 1.0", result.Version)
	}

	// Should find at least the file-based agent
	found := false
	for _, a := range result.Agents {
		if a.Name == "file-test-agent" {
			found = true
			if a.Confidence != "possible" {
				t.Errorf("Confidence = %q, want possible", a.Confidence)
			}
			break
		}
	}
	if !found {
		t.Error("file-test-agent not found in results")
	}
}

func TestEngine_Run_WithSkills(t *testing.T) {
	engine := NewEngine()

	// Create temp skill files
	tmpDir := t.TempDir()
	skillDir := filepath.Join(tmpDir, "skills")
	os.MkdirAll(skillDir, 0755)
	// Skill file must exceed 1KB minimum size
	os.WriteFile(filepath.Join(skillDir, "SKILL.md"),
		[]byte("---\nname: test-skill\ndescription: Test skill with padding to meet minimum size requirement\n---\n# Test\n"+
			"This is a skill for testing purposes.\n"+
			"It contains enough content to exceed the 1KB minimum file size filter.\n"+
			strings.Repeat("This is padding to reach the required minimum file size for skill detection.\n", 20)), 0644)

	yamlData := []byte(`
version: "1.0"
agents:
  - name: skill-agent
    display_name: "Skill Agent"
    description: "Agent with skills"
    category: "test"
    min_confidence: possible
    files:
      - path: ` + skillDir + `
        file_type: directory
        required: true
    skills:
      enabled: true
      scan_paths:
        - ` + skillDir + `
`)

	err := engine.LoadRulesFromBytes(yamlData)
	if err != nil {
		t.Fatalf("LoadRulesFromBytes() error: %v", err)
	}

	result, err := engine.Run()
	if err != nil {
		t.Fatalf("Run() error: %v", err)
	}

	// Find the skill agent
	var skillAgent *model.DiscoveredAgent
	for i := range result.Agents {
		if result.Agents[i].Name == "skill-agent" {
			skillAgent = &result.Agents[i]
			break
		}
	}

	if skillAgent == nil {
		t.Fatal("skill-agent not found")
	}

	if len(skillAgent.Skills) < 1 {
		t.Errorf("expected at least 1 skill, got %d", len(skillAgent.Skills))
	}
}

func TestEngine_Run_ConfigExtraction(t *testing.T) {
	engine := NewEngine()

	// Create temp config file
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "config.json")
	configData := map[string]any{
		"llm": map[string]any{
			"model":    "gpt-4",
			"api_base": "https://api.openai.com",
		},
		"version": "1.5.0",
	}
	configBytes, _ := json.Marshal(configData)
	os.WriteFile(configPath, configBytes, 0644)

	yamlData := []byte(`
version: "1.0"
agents:
  - name: config-test-agent
    display_name: "Config Test"
    description: "Test config extraction"
    category: "test"
    min_confidence: possible
    files:
      - path: ` + configPath + `
        file_type: file
        required: true
    config:
      format: json
      paths:
        - ` + configPath + `
      field_map:
        model: "llm.model"
        api_url: "llm.api_base"
        version: "version"
`)

	err := engine.LoadRulesFromBytes(yamlData)
	if err != nil {
		t.Fatalf("LoadRulesFromBytes() error: %v", err)
	}

	result, err := engine.Run()
	if err != nil {
		t.Fatalf("Run() error: %v", err)
	}

	// Find config agent
	var found *model.DiscoveredAgent
	for i := range result.Agents {
		if result.Agents[i].Name == "config-test-agent" {
			found = &result.Agents[i]
			break
		}
	}

	if found == nil {
		t.Fatal("config-test-agent not found")
	}

	if found.Config == nil {
		t.Fatal("Config is nil")
	}

	if model, ok := found.Config["model"]; !ok || model != "gpt-4" {
		t.Errorf("Config[model] = %v, want gpt-4", found.Config["model"])
	}
	if apiURL, ok := found.Config["api_url"]; !ok || apiURL != "https://api.openai.com" {
		t.Errorf("Config[api_url] = %v", found.Config["api_url"])
	}
	if found.Version != "1.5.0" {
		t.Errorf("Version = %q, want 1.5.0", found.Version)
	}
}

func TestDeduplicateAgents(t *testing.T) {
	agents := []model.DiscoveredAgent{
		{Name: "agent-a", AssetType: "file", Confidence: "possible"},
		{Name: "agent-a", AssetType: "file", Confidence: "confirmed"}, // higher confidence
		{Name: "agent-b", AssetType: "process", Confidence: "possible"},
		{Name: "agent-a", AssetType: "process", Confidence: "ghost"}, // different type
	}

	result := deduplicateAgents(agents)

	// Should have 3 unique name:type combinations
	if len(result) != 3 {
		t.Fatalf("len(result) = %d, want 3", len(result))
	}

	// agent-a:file should have "confirmed" confidence
	for _, a := range result {
		if a.Name == "agent-a" && a.AssetType == "file" {
			if a.Confidence != "confirmed" {
				t.Errorf("agent-a file confidence = %q, want confirmed", a.Confidence)
			}
		}
	}
}

func TestAgentMergeKeySeparatesSameNameDifferentInstallations(t *testing.T) {
	agents := []model.DiscoveredAgent{
		{
			Name: "codex", AssetType: model.AssetTypeProcess, Confidence: model.ConfidenceConfirmed,
			Identity: "/opt/acme/codex", Process: &model.ProcessInfo{PID: 10, Executable: "/opt/acme/codex"},
		},
		{
			Name: "codex", AssetType: model.AssetTypeProcess, Confidence: model.ConfidenceConfirmed,
			Identity: "/opt/other/codex", Process: &model.ProcessInfo{PID: 11, Executable: "/opt/other/codex"},
		},
	}
	result := mergeCrossType(deduplicateAgents(agents))
	if len(result) != 2 {
		t.Fatalf("same-name installations merged into %d assets: %#v", len(result), result)
	}
}

func TestMergeCrossTypeJoinsPackageAndConfigEvidence(t *testing.T) {
	configAsset := model.DiscoveredAgent{
		Name: "codex-cli", AssetType: model.AssetTypeFile, Confidence: model.ConfidencePossible,
		Files:    []model.FileEvidence{{Path: "/home/user/.codex"}},
		SkillDir: "/home/user/.codex/skills",
		Skills: []model.Skill{{
			Name: "demo", FilePath: "/home/user/.codex/skills/demo/SKILL.md",
		}},
	}
	packageAsset := model.DiscoveredAgent{
		Name: "codex-cli", AssetType: model.AssetTypePackage, Confidence: model.ConfidencePossible,
		Package: &model.PackageInfo{Name: "@openai/codex", Manager: "npm", Scope: "global"},
	}
	result := mergeCrossType(deduplicateAgents([]model.DiscoveredAgent{configAsset, packageAsset}))
	if len(result) != 1 {
		t.Fatalf("package and config evidence split into %d assets: %#v", len(result), result)
	}
	merged := result[0]
	if merged.Package == nil || len(merged.Files) != 1 || len(merged.Skills) != 1 ||
		merged.Skills[0].Name != "demo" {
		t.Fatalf("merged package/config evidence = %#v", merged)
	}
}

func TestMergeCrossTypeKeepsSeparatePackageAndInstalledBinary(t *testing.T) {
	binaryAsset := model.DiscoveredAgent{
		Name: "codex-cli", AssetType: model.AssetTypeBinary, Confidence: model.ConfidencePossible,
		Binary: &model.BinaryInfo{Name: "codex", Path: "/opt/acme/bin/codex"},
	}
	packageAsset := model.DiscoveredAgent{
		Name: "codex-cli", AssetType: model.AssetTypePackage, Confidence: model.ConfidencePossible,
		Package: &model.PackageInfo{Name: "@openai/codex", Manager: "npm", Scope: "global"},
	}
	result := mergeCrossType(deduplicateAgents([]model.DiscoveredAgent{binaryAsset, packageAsset}))
	if len(result) != 2 {
		t.Fatalf("separate installation merged into a package: %#v", result)
	}
}

func TestMergeCrossTypeJoinsWeakNameToSingleInstallation(t *testing.T) {
	agents := []model.DiscoveredAgent{
		{
			Name: "codex", AssetType: model.AssetTypeProcess, Confidence: model.ConfidenceConfirmed,
			Identity: "/opt/codex", Process: &model.ProcessInfo{PID: 42, Executable: "/opt/codex"},
		},
		{
			Name: "codex", AssetType: model.AssetTypeFile, Confidence: model.ConfidencePossible,
			Files: []model.FileEvidence{{Path: "/home/user/.codex"}},
		},
	}
	result := mergeCrossType(deduplicateAgents(agents))
	if len(result) != 1 {
		t.Fatalf("weak name evidence was not joined to the installation: %#v", result)
	}
	if result[0].Process == nil || len(result[0].Files) == 0 {
		t.Fatalf("merged evidence = %#v", result[0])
	}
}

func TestMergeCrossTypeJoinsCodexConfigWithRunningProcess(t *testing.T) {
	agents := []model.DiscoveredAgent{
		{
			Name: "codex-cli", DisplayName: "OpenAI Codex CLI", Category: "cli_agent",
			AssetType: model.AssetTypeFile, Identity: "codex-cli", Liveness: "declared_only",
			Files:    []model.FileEvidence{{Path: "/home/user/.codex"}},
			SkillDir: "/home/user/.codex/skills",
		},
		{
			Name: "codex-cli", DisplayName: "OpenAI Codex CLI", Category: "cli_agent",
			AssetType: model.AssetTypeProcess, Liveness: "running",
			Identity: "/applications/chatgpt.app/contents/resources/codex-cli/codexcli.app/contents/macos/codex",
			SkillDir: "/home/user/.codex/skills",
			Process: &model.ProcessInfo{
				PID:        43318,
				Executable: "/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex",
			},
		},
	}
	got := mergeCrossType(deduplicateAgents(agents))
	if len(got) != 1 || got[0].Process == nil || got[0].Process.PID != 43318 ||
		len(got[0].Files) != 1 {
		t.Fatalf("merged Codex evidence = %#v", got)
	}
}

func TestMergeCrossTypeJoinsInstalledApplicationWithRunningProcess(t *testing.T) {
	agents := []model.DiscoveredAgent{
		{
			Name: "chatgpt-desktop", DisplayName: "ChatGPT Desktop", Category: "desktop_app",
			AssetType: model.AssetTypeProcess, Confidence: model.ConfidenceConfirmed,
			Identity: "runtime-process-path",
			Process: &model.ProcessInfo{
				PID: 42, Executable: "/private/var/tmp/code_sign_clone/ChatGPT.app/Contents/MacOS/ChatGPT",
			},
		},
		{
			Name: "chatgpt-desktop", DisplayName: "ChatGPT Desktop", Category: "desktop_app",
			Version: "1.2026.1", AssetType: model.AssetTypeApplication,
			Confidence: model.ConfidencePossible, Identity: "application:macos_application|com.openai.codex",
			InstallPath: "/Applications/ChatGPT.app",
			Application: &model.ApplicationInfo{
				ID: "com.openai.codex", Version: "1.2026.1",
				InstallPath: "/Applications/ChatGPT.app",
				Executable:  "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT",
				Source:      "macos_application",
			},
		},
	}
	got := mergeCrossType(deduplicateAgents(agents))
	if len(got) != 1 || got[0].Process == nil || got[0].Application == nil ||
		got[0].Version != "1.2026.1" ||
		got[0].InstallPath != "/Applications/ChatGPT.app" {
		t.Fatalf("merged installed application = %#v", got)
	}
}

func TestMergeCrossTypeJoinsInstalledApplicationWithConfigTrace(t *testing.T) {
	agents := []model.DiscoveredAgent{
		{
			Name: "workbuddy", Category: "desktop_assistant",
			AssetType: model.AssetTypeApplication, Confidence: model.ConfidenceConfirmed,
			Identity:    "application:macos_application|com.tencent.workbuddy.mac",
			InstallPath: "/Applications/WorkBuddy.app",
			Process: &model.ProcessInfo{
				PID: 3346, Name: "Electron",
				Executable: "/Applications/WorkBuddy.app/Contents/MacOS/Electron",
			},
			Application: &model.ApplicationInfo{
				ID: "com.tencent.workbuddy.mac", InstallPath: "/Applications/WorkBuddy.app",
				Executable: "/Applications/WorkBuddy.app/Contents/MacOS/Electron",
				Source:     "macos_application",
			},
		},
		{
			Name: "workbuddy", Category: "desktop_assistant",
			AssetType: model.AssetTypeFile, Confidence: model.ConfidencePossible,
			Identity: "workbuddy",
			Files:    []model.FileEvidence{{Path: "/Users/example/.workbuddy"}},
		},
	}
	result := mergeCrossType(deduplicateAgents(agents))
	if len(result) != 1 || result[0].Application == nil || len(result[0].Files) != 1 {
		t.Fatalf("installed application/config evidence = %#v", result)
	}
}

func TestMergeCrossTypeJoinsNativeApplicationAndPackageEvidence(t *testing.T) {
	agents := []model.DiscoveredAgent{
		{
			Name: "future-agent", Category: "desktop_assistant",
			AssetType: model.AssetTypeApplication, Confidence: model.ConfidencePossible,
			InstallPath: "/usr/bin/future-agent",
			Application: &model.ApplicationInfo{
				ID: "future-agent", Name: "Future Agent",
				InstallPath: "/usr/bin/future-agent", Executable: "/usr/bin/future-agent",
				Source: "linux_desktop_entry", Aliases: []string{"future-agent"},
			},
		},
		{
			Name: "future-agent", Category: "desktop_assistant",
			AssetType: model.AssetTypePackage, Confidence: model.ConfidencePossible,
			Package: &model.PackageInfo{Name: "future-agent", Version: "4.0.0", Manager: "dpkg-query"},
		},
	}
	got := mergeCrossType(deduplicateAgents(agents))
	if len(got) != 1 || got[0].Application == nil || got[0].Package == nil ||
		got[0].Version != "4.0.0" {
		t.Fatalf("merged application/package evidence = %#v", got)
	}
}

func TestMarkInstalledApplicationsRunningUsesExecutablePathAndUniqueBasename(t *testing.T) {
	agents := []model.DiscoveredAgent{
		{
			Name: "workbuddy", AssetType: model.AssetTypeApplication,
			Application: &model.ApplicationInfo{
				ID: "com.tencent.workbuddy.mac", Name: "WorkBuddy",
				InstallPath: "/Applications/WorkBuddy.app",
				Executable:  "/Applications/WorkBuddy.app/Contents/MacOS/Electron",
			},
		},
		{
			Name: "qclaw", AssetType: model.AssetTypeApplication,
			Application: &model.ApplicationInfo{
				ID: "com.tencent.qclaw", Name: "QClaw",
				InstallPath: "/Applications/QClaw.app",
				Executable:  "/Applications/QClaw.app/Wrapper/QClaw.app/QClaw",
			},
		},
	}
	table := &scanner.ProcessTable{Paths: map[int]string{
		10: "/Applications/Other.app/Contents/MacOS/Electron",
		20: "/Applications/WorkBuddy.app/Contents/MacOS/Electron",
		30: "/private/var/tmp/Wrapper/QClaw.app/QClaw",
	}}
	markInstalledApplicationsRunning(agents, table)
	if agents[0].Process == nil || agents[0].Process.PID != 20 || agents[0].Liveness != "running" {
		t.Fatalf("WorkBuddy process binding = %#v", agents[0])
	}
	if agents[1].Process == nil || agents[1].Process.PID != 30 || agents[1].Liveness != "running" {
		t.Fatalf("QClaw basename binding = %#v", agents[1])
	}
}

func TestMergeCrossTypeDoesNotJoinShellProcessMentionToConfig(t *testing.T) {
	agents := []model.DiscoveredAgent{
		{
			Name: "claude-code", AssetType: model.AssetTypeProcess, Confidence: model.ConfidencePossible,
			Identity: `C:\Windows\System32\bash.exe`,
			Process: &model.ProcessInfo{
				PID: 42, Name: "bash", Executable: `C:\Windows\System32\bash.exe`,
				CmdLine: `bash -lc "claude --version"`,
			},
		},
		{
			Name: "claude-code", AssetType: model.AssetTypeFile, Confidence: model.ConfidencePossible,
			Files: []model.FileEvidence{{Path: `/home/user/.claude`}},
		},
	}
	result := mergeCrossType(deduplicateAgents(agents))
	if len(result) != 2 {
		t.Fatalf("shell mention merged into config asset: %#v", result)
	}
}

func TestNormalizeConfidenceTreatsInstructionAndSecretArtifactsAsConfirmed(t *testing.T) {
	for _, category := range []string{"ai_instruction", "ai_secret_exposure"} {
		agent := &model.DiscoveredAgent{
			Name: category, Category: category, AssetType: model.AssetTypeArtifact,
			Confidence: model.ConfidenceGhost,
			Evidence: []model.Evidence{{
				Channel: model.EvidenceFilesystem, Path: "/tmp/artifact",
			}},
		}
		normalizeConfidence(agent)
		if agent.Confidence != model.ConfidenceConfirmed {
			t.Errorf("%s confidence = %q, want confirmed", category, agent.Confidence)
		}
	}
}

func TestAgentMergeKeyJoinsStrongIdentityAcrossScanners(t *testing.T) {
	agents := []model.DiscoveredAgent{
		{
			Name: "codex", AssetType: model.AssetTypeProcess, Confidence: model.ConfidenceConfirmed,
			Identity: "/usr/local/bin/codex", Process: &model.ProcessInfo{PID: 42, Executable: "/usr/local/bin/codex"},
		},
		{
			Name: "codex", AssetType: model.AssetTypeBinary, Confidence: model.ConfidencePossible,
			Binary: &model.BinaryInfo{Name: "codex", Path: "/usr/local/bin/codex"},
		},
		{
			Name: "codex", AssetType: model.AssetTypePackage, Confidence: model.ConfidencePossible,
			Package: &model.PackageInfo{Name: "@openai/codex", Manager: "npm", Scope: "global"},
		},
	}
	result := mergeCrossType(deduplicateAgents(agents))
	if len(result) != 2 {
		t.Fatalf("merges = %d, want process/binary plus package: %#v", len(result), result)
	}
	var processMerged bool
	for _, agent := range result {
		if agent.Process != nil && agent.Binary != nil {
			processMerged = true
		}
	}
	if !processMerged {
		t.Fatalf("process and binary evidence did not merge: %#v", result)
	}
}

func TestAgentMergeKeyPreservesNameFallbackForLegacyScanners(t *testing.T) {
	agents := []model.DiscoveredAgent{
		{Name: "legacy-agent", AssetType: model.AssetTypeFile, Confidence: model.ConfidencePossible},
		{Name: "legacy-agent", AssetType: model.AssetTypeFile, Confidence: model.ConfidenceGhost},
	}
	result := deduplicateAgents(agents)
	if len(result) != 1 || result[0].Confidence != model.ConfidencePossible {
		t.Fatalf("legacy name deduplication = %#v", result)
	}
}

func TestMergeCrossTypeKeepsConflictingQwenPackageSeparateFromBinaryAndProbe(t *testing.T) {
	agents := []model.DiscoveredAgent{
		{
			Name: "qwen-code", AssetType: model.AssetTypeBinary, Confidence: model.ConfidencePossible,
			Version: "0.11.1", Binary: &model.BinaryInfo{Name: "qwen", Path: "/opt/homebrew/bin/qwen", Version: "0.11.1"},
		},
		{
			Name: "qwen-code", AssetType: model.AssetTypeProbe, Confidence: model.ConfidenceConfirmed,
			Version: "0.11.1", Probe: &model.ProbeInfo{Command: "qwen --version", Matched: true},
		},
		{
			Name: "qwen-code", AssetType: model.AssetTypePackage, Confidence: model.ConfidencePossible,
			Version: "0.13.1", Package: &model.PackageInfo{
				Name: "@qwen-code/qwen-code", Version: "0.13.1", Manager: "npm", Scope: "global",
			},
		},
	}
	result := mergeCrossType(deduplicateAgents(agents))
	if len(result) != 2 {
		t.Fatalf("conflicting Qwen package merged into executable: %#v", result)
	}
	var executableFound, packageFound bool
	for _, item := range result {
		if item.Binary != nil && item.Probe != nil && item.Package == nil {
			executableFound = true
		}
		if item.Package != nil && item.Binary == nil && item.Version == "0.13.1" {
			packageFound = true
		}
	}
	if !executableFound || !packageFound {
		t.Fatalf("Qwen evidence classification = %#v", result)
	}
}

func TestNameOnlyProcessDoesNotAcquirePathIdentity(t *testing.T) {
	agents := []model.DiscoveredAgent{{
		Name: "codex", AssetType: model.AssetTypeProcess,
		Confidence: model.ConfidencePossible,
		Process: &model.ProcessInfo{
			PID: 7, Name: "codex.exe", EvidenceQuality: model.ProcessEvidenceNameOnly,
		},
	}}
	if key := agentMergeKey(agents[0], true); strings.Contains(key, "identity") {
		t.Fatalf("name-only process fabricated a durable identity: %q", key)
	}
}

func TestSkillAssetsIgnoreA2ACardCapabilities(t *testing.T) {
	cardPath := filepath.Join(t.TempDir(), "agent-card.json")
	agents := appendSkillAssets([]model.DiscoveredAgent{{
		Name: "a2a-agent:example", DisplayName: "Remote Agent",
		AssetType: model.AssetTypeAgentCard, Category: "a2a_agent",
		Skills: []model.Skill{{
			Name: "Remote research", FilePath: cardPath, Format: "a2a",
		}},
	}})
	if len(agents) != 1 {
		t.Fatalf("A2A card produced standalone skill assets: %#v", agents)
	}
	for _, agent := range agents {
		if agent.AssetType == model.AssetTypeSkill || strings.HasPrefix(agent.Name, "skill:") {
			t.Fatalf("A2A capability was materialized as a skill: %#v", agent)
		}
	}
}

func TestAppendSkillAssetsDemotesSkillOnlyHostToWorkspace(t *testing.T) {
	skillPath := filepath.Join(t.TempDir(), ".cursor", "skills", "review", "SKILL.md")
	agents := appendSkillAssets([]model.DiscoveredAgent{{
		Name: "cursor", DisplayName: "Cursor",
		AssetType: model.AssetTypeFile, Category: "desktop_app",
		Confidence: model.ConfidencePossible,
		Skills: []model.Skill{{
			Name: "review", FilePath: skillPath, Format: "markdown",
		}},
	}})
	if len(agents) != 2 {
		t.Fatalf("skill-only host evidence was discarded: %#v", agents)
	}
	foundWorkspace, foundSkill := false, false
	for _, agent := range agents {
		if agent.Name == "cursor-workspace" &&
			agent.Category == "ai_workspace" &&
			agent.AssetType == model.AssetTypeArtifact {
			foundWorkspace = true
		}
		if agent.AssetType == model.AssetTypeSkill {
			foundSkill = true
		}
		if agent.Name == "cursor" && agent.Category == "desktop_app" {
			t.Fatalf("skill-only host remained an installed desktop Agent: %#v", agent)
		}
	}
	if !foundWorkspace || !foundSkill {
		t.Fatalf("workspace or skill asset missing: %#v", agents)
	}
	reviews := workspaceReviewCandidates(agents)
	if len(reviews) != 1 || reviews[0].Path != skillPath {
		t.Fatalf("demoted workspace was not reviewable: %#v", reviews)
	}
}

func TestWorkspaceOnlySkillHostEntersReviewQueue(t *testing.T) {
	skillPath := filepath.Join(t.TempDir(), ".dsh", "skills", "review", "SKILL.md")
	candidates := workspaceReviewCandidates([]model.DiscoveredAgent{{
		Name: "deepseek-harness-workspace", DisplayName: "DeepSeek Harness Workspace",
		AssetType: model.AssetTypeArtifact, Category: "ai_workspace",
		Confidence: model.ConfidencePossible, Liveness: "declared_only",
		Metadata: map[string]any{"detection_tier": "workspace"},
		Skills:   []model.Skill{{Name: "review", FilePath: skillPath}},
	}})
	if len(candidates) != 1 || candidates[0].Name != "DeepSeek Harness Workspace" ||
		candidates[0].Path != skillPath || len(candidates[0].Signals) == 0 {
		t.Fatalf("workspace review candidates = %#v", candidates)
	}
}

func TestAppendSkillAssetsKeepsInstalledHost(t *testing.T) {
	skillPath := filepath.Join(t.TempDir(), ".claude", "skills", "review", "SKILL.md")
	agents := appendSkillAssets([]model.DiscoveredAgent{{
		Name: "claude-code", DisplayName: "Claude Code",
		AssetType: model.AssetTypeBinary, Category: "cli_agent",
		Confidence: model.ConfidencePossible,
		Binary:     &model.BinaryInfo{Name: "claude", Path: "/root/.local/bin/claude"},
		Skills: []model.Skill{{
			Name: "review", FilePath: skillPath, Format: "markdown",
		}},
	}})
	if len(agents) != 2 {
		t.Fatalf("installed host or standalone skill missing: %#v", agents)
	}
	foundHost := false
	for _, agent := range agents {
		if agent.Name == "claude-code" && agent.Binary != nil {
			foundHost = true
		}
	}
	if !foundHost {
		t.Fatalf("installed host was dropped: %#v", agents)
	}
}

func TestConfidenceRank(t *testing.T) {
	tests := []struct {
		c    model.Confidence
		want int
	}{
		{"confirmed", 3},
		{"possible", 2},
		{"ghost", 1},
		{"unknown", 0},
	}

	for _, tt := range tests {
		got := confidenceRank(tt.c)
		if got != tt.want {
			t.Errorf("confidenceRank(%q) = %d, want %d", tt.c, got, tt.want)
		}
	}
}

func TestGetNestedValue(t *testing.T) {
	data := map[string]any{
		"llm": map[string]any{
			"model": "gpt-4",
		},
		"name": "test",
	}

	tests := []struct {
		path string
		want any
	}{
		{"llm.model", "gpt-4"},
		{"name", "test"},
		{"llm.provider", nil},
		{"nonexistent.path", nil},
	}

	for _, tt := range tests {
		got := getNestedValue(data, tt.path)
		if got != tt.want {
			t.Errorf("getNestedValue(%q) = %v, want %v", tt.path, got, tt.want)
		}
	}
}

func TestSummaryPopulation(t *testing.T) {
	engine := NewEngine()

	result := &Result{
		Version: "1.0",
		Summary: Summary{
			ByType: make(map[string]int),
		},
		Agents: []model.DiscoveredAgent{
			{Name: "a", Confidence: "confirmed", AssetType: "file", Skills: []model.Skill{
				{Name: "s1", FilePath: "/skills/one/SKILL.md"},
				{Name: "s2", FilePath: "/skills/two/SKILL.md"},
			}},
			{Name: "b", Confidence: "possible", AssetType: "process", Skills: []model.Skill{
				{Name: "s3", FilePath: "/skills/three/SKILL.md"},
			}},
			{Name: "c", Confidence: "ghost", AssetType: "file"},
			{Name: "standalone", Confidence: "confirmed", AssetType: "skill", Category: "skill",
				Skills: []model.Skill{{Name: "s1", FilePath: "/skills/one/SKILL.md"}}},
		},
	}

	engine.populateSummary(result, nil)

	s := result.Summary
	if s.TotalAgents != 4 {
		t.Errorf("TotalAgents = %d, want 4", s.TotalAgents)
	}
	if s.ConfirmedAgents != 2 {
		t.Errorf("ConfirmedAgents = %d, want 2", s.ConfirmedAgents)
	}
	if s.PossibleAgents != 1 {
		t.Errorf("PossibleAgents = %d, want 1", s.PossibleAgents)
	}
	if s.GhostAgents != 1 {
		t.Errorf("GhostAgents = %d, want 1", s.GhostAgents)
	}
	if s.TotalSkills != 3 {
		t.Errorf("TotalSkills = %d, want 3", s.TotalSkills)
	}
	if s.ByType["file"] != 2 {
		t.Errorf("ByType[file] = %d, want 2", s.ByType["file"])
	}
	if s.ByType["process"] != 1 {
		t.Errorf("ByType[process] = %d, want 1", s.ByType["process"])
	}
}

func TestParseSimpleTOML(t *testing.T) {
	content := `
# Comment line
title = "My Config"

[server]
port = "8080"
host = "localhost"

[db]
url = "postgres://localhost"
`
	result := parseSimpleTOML(content)

	if result["title"] != "My Config" {
		t.Errorf("title = %q, want My Config", result["title"])
	}

	server, ok := result["server"].(map[string]any)
	if !ok {
		t.Fatal("server section not found")
	}
	if server["port"] != "8080" {
		t.Errorf("server.port = %q, want 8080", server["port"])
	}
	if server["host"] != "localhost" {
		t.Errorf("server.host = %q, want localhost", server["host"])
	}

	db, ok := result["db"].(map[string]any)
	if !ok {
		t.Fatal("db section not found")
	}
	if db["url"] != "postgres://localhost" {
		t.Errorf("db.url = %q, want postgres://localhost", db["url"])
	}
}

func TestParseSimpleTOML_Empty(t *testing.T) {
	result := parseSimpleTOML("")
	if len(result) != 0 {
		t.Errorf("expected empty map, got %d entries", len(result))
	}
}

func TestParseEnvContent(t *testing.T) {
	content := `
# Comment
API_KEY=sk-1234
API_BASE=https://api.openai.com
MODEL=gpt-4
`
	result := parseEnvContent(content)
	if len(result) != 3 {
		t.Fatalf("len(result) = %d, want 3", len(result))
	}
	if result["API_KEY"] != "sk-1234" {
		t.Errorf("API_KEY = %q, want sk-1234", result["API_KEY"])
	}
	if result["API_BASE"] != "https://api.openai.com" {
		t.Errorf("API_BASE = %q", result["API_BASE"])
	}
	if result["MODEL"] != "gpt-4" {
		t.Errorf("MODEL = %q, want gpt-4", result["MODEL"])
	}
}

func TestParseEnvContent_Empty(t *testing.T) {
	result := parseEnvContent("")
	if len(result) != 0 {
		t.Errorf("expected empty map, got %d entries", len(result))
	}
}

func TestParseConfigFormat(t *testing.T) {
	tests := []struct {
		name    string
		data    string
		format  string
		wantKey string
		wantVal string
	}{
		{"json", `{"name": "test"}`, "json", "name", "test"},
		{"yaml", "name: test", "yaml", "name", "test"},
		{"yml", "name: test", "yml", "name", "test"},
		{"toml", "name = \"test\"", "toml", "name", "test"},
		{"env", "NAME=test", "env", "NAME", "test"},
		{"unknown", "whatever", "unknown", "", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := parseConfigFormat([]byte(tt.data), tt.format)
			if tt.wantKey == "" {
				if len(result) != 0 {
					t.Errorf("expected empty result, got %d entries", len(result))
				}
				return
			}
			if result[tt.wantKey] != tt.wantVal {
				t.Errorf("result[%q] = %v, want %v", tt.wantKey, result[tt.wantKey], tt.wantVal)
			}
		})
	}
}

func TestDeduplicateAgents_SkillsMerge(t *testing.T) {
	agents := []model.DiscoveredAgent{
		{
			Name: "agent-a", AssetType: "process", Confidence: "possible",
			Skills: []model.Skill{{Name: "s1"}},
		},
		{
			Name: "agent-a", AssetType: "process", Confidence: "ghost",
			Skills: []model.Skill{{Name: "s2"}},
		},
	}

	result := deduplicateAgents(agents)

	if len(result) != 1 {
		t.Fatalf("len(result) = %d, want 1", len(result))
	}
	// Skills from the lower-confidence entry should be merged into the higher one
	if len(result[0].Skills) != 2 {
		t.Errorf("len(Skills) = %d, want 2 (merged)", len(result[0].Skills))
	}
}

func TestGetNestedValue_Nil(t *testing.T) {
	got := getNestedValue(nil, "any.path")
	if got != nil {
		t.Errorf("getNestedValue(nil) = %v, want nil", got)
	}
}

// =========================================================================
// End-to-End Integration Tests (Engine Level)
// =========================================================================

// TestE2E_FileEvidenceProducesResult tests that a file-evidenced agent
// is discovered even when no matching process is running.
func TestE2E_FileEvidenceProducesResult(t *testing.T) {
	engine := NewEngine()

	tmpDir := t.TempDir()
	configFile := filepath.Join(tmpDir, ".test-agent-config")
	os.WriteFile(configFile, []byte("config-data"), 0644)

	rulesYAML := []byte(`
version: "1.0"
agents:
  - name: test-cli-agent
    display_name: "Test CLI Agent"
    description: "A test CLI-based AI agent"
    category: "cli_agent"
    min_confidence: possible
    files:
      - path: ` + configFile + `
        file_type: file
        required: false
`)

	if err := engine.LoadRulesFromBytes(rulesYAML); err != nil {
		t.Fatalf("LoadRulesFromBytes() error: %v", err)
	}

	result, err := engine.Run()
	if err != nil {
		t.Fatalf("Run() error: %v", err)
	}

	found := false
	for _, a := range result.Agents {
		if a.Name == "test-cli-agent" {
			found = true
			if a.AssetType != model.AssetTypeFile {
				t.Errorf("AssetType = %q, want file (from file evidence)", a.AssetType)
			}
			if len(a.Files) < 1 {
				t.Error("expected at least 1 file evidence")
			}
			if a.Files[0].Path != configFile {
				t.Errorf("File path = %q, want %q", a.Files[0].Path, configFile)
			}
			break
		}
	}
	if !found {
		t.Error("test-cli-agent not found in results")
	}
}

// TestE2E_IDEExtensionAgentDetection tests IDE extension scanning
// with agent capability detection — verifying that plugin-type agents
// are correctly detected and their agent capabilities recognized.
func TestE2E_IDEExtensionAgentDetection(t *testing.T) {
	engine := NewEngine()

	extDir := t.TempDir()
	copilotDir := filepath.Join(extDir, "github.copilot-1.0.0")
	os.MkdirAll(copilotDir, 0755)

	manifest := map[string]any{
		"name":        "copilot",
		"displayName": "GitHub Copilot",
		"version":     "1.0.0",
		"publisher":   "github",
		"description": "AI pair programmer",
		"categories":  []string{"Machine Learning", "AI"},
		"keywords":    []string{"copilot", "ai", "autocomplete", "agent"},
		"contributes": map[string]any{
			"agent": map[string]any{"type": "chat"},
		},
		"activationEvents": []string{"onChat:agent", "*"},
		"main":             "dist/agent.js",
	}
	data, _ := json.Marshal(manifest)
	os.WriteFile(filepath.Join(copilotDir, "package.json"), data, 0644)
	os.MkdirAll(filepath.Join(copilotDir, "dist"), 0755)
	os.WriteFile(filepath.Join(copilotDir, "dist/agent.js"),
		[]byte(`module.exports = { createAgent: function() {} }`), 0644)

	rulesYAML := []byte(`
version: "1.0"
agents:
  - name: github-copilot
    display_name: "GitHub Copilot"
    description: "GitHub Copilot AI coding assistant"
    category: "ide_extension"
    min_confidence: possible
    ide:
      scan_paths:
        - path: "` + filepath.ToSlash(extDir) + `"
      ext_ids:
        - "github.copilot"

  - name: github-copilot-agent
    display_name: "GitHub Copilot Agent"
    description: "GitHub Copilot with agent mode enabled"
    category: "ide_extension"
    min_confidence: confirmed
    ide:
      scan_paths:
        - path: "` + filepath.ToSlash(extDir) + `"
      ext_ids:
        - "github.copilot"
      agent_signals:
        - "createAgent"
        - "agent"
`)

	if err := engine.LoadRulesFromBytes(rulesYAML); err != nil {
		t.Fatalf("LoadRulesFromBytes() error: %v", err)
	}

	result, err := engine.Run()
	if err != nil {
		t.Fatalf("Run() error: %v", err)
	}

	copilotFound := false
	copilotAgentFound := false
	for _, a := range result.Agents {
		if a.Name == "github-copilot" {
			copilotFound = true
			if a.AssetType != model.AssetTypeIDEExtension {
				t.Errorf("github-copilot AssetType = %q, want ide_extension", a.AssetType)
			}
		}
		if a.Name == "github-copilot-agent" {
			copilotAgentFound = true
			if a.AssetType != model.AssetTypeIDEExtension {
				t.Errorf("github-copilot-agent AssetType = %q, want ide_extension", a.AssetType)
			}
			if a.Confidence != model.ConfidenceConfirmed {
				t.Errorf("github-copilot-agent Confidence = %q, want confirmed (signals: %v)",
					a.Confidence, a.Extension.AgentSignals)
			}
			if a.Extension == nil {
				t.Fatal("Extension is nil")
			}
			if !a.Extension.HasAgent {
				t.Error("HasAgent should be true")
			}
			if len(a.Extension.AgentSignals) == 0 {
				t.Error("AgentSignals should not be empty")
			}
		}
	}
	if !copilotFound {
		t.Error("github-copilot not found")
	}
	if !copilotAgentFound {
		t.Error("github-copilot-agent not found (plugin-type agent detection)")
	}
}

// TestE2E_OSFilteredFileRules tests that OS:all file rules work on any platform.
func TestE2E_OSFilteredFileRules(t *testing.T) {
	engine := NewEngine()

	tmpDir := t.TempDir()
	allFile := filepath.Join(tmpDir, "all-config.json")
	os.WriteFile(allFile, []byte(`{}`), 0644)

	rulesYAML := []byte(`
version: "1.0"
agents:
  - name: cross-platform-agent
    display_name: "Cross Platform"
    description: "Detectable on all OSes"
    category: "cli_agent"
    min_confidence: possible
    files:
      - path: ` + allFile + `
        file_type: file
        required: true
        os: all
`)

	if err := engine.LoadRulesFromBytes(rulesYAML); err != nil {
		t.Fatalf("LoadRulesFromBytes() error: %v", err)
	}

	result, err := engine.Run()
	if err != nil {
		t.Fatalf("Run() error: %v", err)
	}

	found := false
	for _, a := range result.Agents {
		if a.Name == "cross-platform-agent" {
			found = true
			break
		}
	}
	if !found {
		t.Error("cross-platform-agent should be found (os: all)")
	}
}

// TestE2E_ProcessAndFileDedup verifies merging of same agent from
// process + file scanning paths.
func TestE2E_ProcessAndFileDedup(t *testing.T) {
	engine := NewEngine()

	tmpDir := t.TempDir()
	evidenceDir := filepath.Join(tmpDir, ".myagent")
	os.MkdirAll(evidenceDir, 0755)

	rulesYAML := []byte(`
version: "1.0"
agents:
  - name: my-agent
    display_name: "My Agent"
    description: "Test agent"
    category: "cli_agent"
    min_confidence: possible
    process:
      match_logic: or
      name_patterns:
        - type: contains
          value: "my-agent"
          weight: 10
    files:
      - path: ` + evidenceDir + `
        file_type: directory
        required: false
`)

	if err := engine.LoadRulesFromBytes(rulesYAML); err != nil {
		t.Fatalf("LoadRulesFromBytes() error: %v", err)
	}

	result, err := engine.Run()
	if err != nil {
		t.Fatalf("Run() error: %v", err)
	}

	count := 0
	for _, a := range result.Agents {
		if a.Name == "my-agent" {
			count++
		}
	}
	if count > 1 {
		t.Errorf("expected ≤1 my-agent entries after dedup, got %d", count)
	}
}

// TestE2E_NonAIExtensionNotMatched verifies a non-AI extension
// (like ms.python) is NOT matched when ExtIDs filter is active.
func TestE2E_NonAIExtensionNotMatched(t *testing.T) {
	engine := NewEngine()

	extDir := t.TempDir()
	pythonDir := filepath.Join(extDir, "ms.python-1.0.0")
	os.MkdirAll(pythonDir, 0755)
	pythonManifest := map[string]any{
		"name":        "python",
		"displayName": "Python",
		"version":     "1.0.0",
		"publisher":   "ms",
		"description": "Python language support",
	}
	pythonData, _ := json.Marshal(pythonManifest)
	os.WriteFile(filepath.Join(pythonDir, "package.json"), pythonData, 0644)

	rulesYAML := []byte(`
version: "1.0"
agents:
  - name: github-copilot
    display_name: "GitHub Copilot"
    min_confidence: possible
    ide:
      scan_paths:
        - path: ` + extDir + `
      ext_ids:
        - "github.copilot"
`)

	if err := engine.LoadRulesFromBytes(rulesYAML); err != nil {
		t.Fatalf("LoadRulesFromBytes() error: %v", err)
	}

	result, err := engine.Run()
	if err != nil {
		t.Fatalf("Run() error: %v", err)
	}

	for _, a := range result.Agents {
		if a.Name == "github-copilot" {
			t.Error("github-copilot should NOT match ms.python extension (ExtIDs filter)")
		}
	}
}

// TestE2E_RequiredFileMissingBlocksDetection verifies that a required
// file being absent blocks the entire agent detection.
func TestE2E_RequiredFileMissingBlocksDetection(t *testing.T) {
	engine := NewEngine()

	tmpDir := t.TempDir()
	existingFile := filepath.Join(tmpDir, "exists.json")
	os.WriteFile(existingFile, []byte("ok"), 0644)
	missingFile := filepath.Join(tmpDir, "does-not-exist.json")

	rulesYAML := []byte(`
version: "1.0"
agents:
  - name: partial-evidence-agent
    display_name: "Partial Evidence"
    min_confidence: possible
    files:
      - path: ` + existingFile + `
        file_type: file
        required: false
      - path: ` + missingFile + `
        file_type: file
        required: true
`)

	if err := engine.LoadRulesFromBytes(rulesYAML); err != nil {
		t.Fatalf("LoadRulesFromBytes() error: %v", err)
	}

	result, err := engine.Run()
	if err != nil {
		t.Fatalf("Run() error: %v", err)
	}

	for _, a := range result.Agents {
		if a.Name == "partial-evidence-agent" {
			t.Error("partial-evidence-agent should not be detected (required file missing)")
		}
	}
}

// TestE2E_ExplicitPathsIDEScan verifies IDE scanning via explicit paths.
func TestE2E_ExplicitPathsIDEScan(t *testing.T) {
	engine := NewEngine()

	extDir := t.TempDir()
	copilotDir := filepath.Join(extDir, "github.copilot-1.0.0")
	os.MkdirAll(copilotDir, 0755)

	manifest := map[string]any{
		"name":        "copilot",
		"displayName": "GitHub Copilot",
		"version":     "1.0.0",
		"publisher":   "github",
		"description": "AI coding assistant",
	}
	data, _ := json.Marshal(manifest)
	os.WriteFile(filepath.Join(copilotDir, "package.json"), data, 0644)

	rulesYAML := []byte(`
version: "1.0"
agents:
  - name: copilot-ext
    display_name: "Copilot Ext"
    min_confidence: possible
    ide:
      scan_paths:
        - path: ` + extDir + `
      ext_ids:
        - "github.copilot"
`)

	if err := engine.LoadRulesFromBytes(rulesYAML); err != nil {
		t.Fatalf("LoadRulesFromBytes() error: %v", err)
	}

	result, err := engine.Run()
	if err != nil {
		t.Fatalf("Run() error: %v", err)
	}

	found := false
	for _, a := range result.Agents {
		if a.Name == "copilot-ext" {
			found = true
			if a.Extension == nil {
				t.Fatal("Extension is nil")
			}
			if a.Extension.ID != "github.copilot" {
				t.Errorf("Extension ID = %q, want github.copilot", a.Extension.ID)
			}
		}
	}
	if !found {
		t.Error("copilot-ext not found")
	}
}

// TestEngine_Run_WithAutoProbeSkills verifies that when an agent rule has
// skills.enabled:true but NO scan_paths, auto_discover (default=true) probes
// file-evidence directories for skill subdirs and discovers skills there.
func TestEngine_Run_WithAutoProbeSkills(t *testing.T) {
	engine := NewEngine()

	// Create an agent file-evidence directory with a "skills" subdirectory
	agentDir := t.TempDir()
	skillDir := filepath.Join(agentDir, "skills")
	os.MkdirAll(skillDir, 0755)
	os.WriteFile(filepath.Join(skillDir, "SKILL.md"),
		[]byte("---\nname: autoprobe-skill\ndescription: Skill found by auto-probe\n---\n# Auto Probe\n"+
			strings.Repeat("This is padding to reach the required minimum file size for skill detection.\n", 20)), 0644)

	// Rule with skills.enabled but NO scan_paths — relies on auto_discover default
	yamlData := []byte(`
version: "1.0"
agents:
  - name: auto-agent
    display_name: "Auto Agent"
    description: "Agent detected via path, skills via auto-probe"
    category: "test"
    min_confidence: possible
    paths:
      - path: ` + agentDir + `
    features:
      processes:
        - auto-agent
    skills:
      enabled: true
`)

	err := engine.LoadRulesFromBytes(yamlData)
	if err != nil {
		t.Fatalf("LoadRulesFromBytes() error: %v", err)
	}

	result, err := engine.Run()
	if err != nil {
		t.Fatalf("Run() error: %v", err)
	}

	var autoAgent *model.DiscoveredAgent
	for i := range result.Agents {
		if result.Agents[i].Name == "auto-agent" {
			autoAgent = &result.Agents[i]
			break
		}
	}

	if autoAgent == nil {
		t.Fatal("auto-agent not found")
	}

	if len(autoAgent.Skills) < 1 {
		t.Errorf("auto_discover should have found at least 1 skill via auto-probe; got %d", len(autoAgent.Skills))
	} else {
		if autoAgent.Skills[0].Name != "autoprobe-skill" {
			t.Errorf("expected skill name 'autoprobe-skill', got %q", autoAgent.Skills[0].Name)
		}
	}
}

// TestEngine_Run_WithAutoDiscoverDisabled verifies that when auto_discover is
// explicitly set to false AND no scan_paths are given, no skills are discovered.
func TestEngine_Run_WithAutoDiscoverDisabled(t *testing.T) {
	engine := NewEngine()

	agentDir := t.TempDir()
	skillDir := filepath.Join(agentDir, "skills")
	os.MkdirAll(skillDir, 0755)
	os.WriteFile(filepath.Join(skillDir, "SKILL.md"),
		[]byte("---\nname: hidden-skill\ndescription: Should not be discovered\n---\n# Hidden\n"+
			strings.Repeat("padding for minimum file size requirement.\n", 20)), 0644)

	yamlData := []byte(`
version: "1.0"
agents:
  - name: no-auto-agent
    display_name: "No Auto Agent"
    description: "Agent with auto_discover explicitly false"
    category: "test"
    min_confidence: possible
    paths:
      - path: ` + agentDir + `
    features:
      processes:
        - no-auto-agent
    skills:
      enabled: true
      auto_discover: false
`)

	err := engine.LoadRulesFromBytes(yamlData)
	if err != nil {
		t.Fatalf("LoadRulesFromBytes() error: %v", err)
	}

	result, err := engine.Run()
	if err != nil {
		t.Fatalf("Run() error: %v", err)
	}

	var noAutoAgent *model.DiscoveredAgent
	for i := range result.Agents {
		if result.Agents[i].Name == "no-auto-agent" {
			noAutoAgent = &result.Agents[i]
			break
		}
	}

	if noAutoAgent == nil {
		t.Fatal("no-auto-agent not found")
	}

	if len(noAutoAgent.Skills) != 0 {
		t.Errorf("auto_discover=false should NOT find any skills; got %d", len(noAutoAgent.Skills))
	}
}

// TestEngine_Run_AllAgentsHaveSkillConfig verifies that every agent rule in
// agents.yaml has a skills config block (enabled or disabled).
func TestEngine_Run_AllAgentsHaveSkillConfig(t *testing.T) {
	projectRoot := filepath.Join("..", "..")
	yamlPath := filepath.Join(projectRoot, "rules", "agents.yaml")
	data, err := os.ReadFile(yamlPath)
	if err != nil {
		t.Fatalf("read agents.yaml: %v", err)
	}
	var rf model.RulesFile
	if err := yaml.Unmarshal(data, &rf); err != nil {
		t.Fatalf("parse agents.yaml: %v", err)
	}

	agentsWithoutSkills := make([]string, 0)
	for _, agent := range rf.Agents {
		if agent.Skills == nil {
			agentsWithoutSkills = append(agentsWithoutSkills, agent.Name)
		}
	}

	// Package-only component rules have nowhere to probe for skills and are
	// allowed to omit the block. Derive this from the rule shape instead of a
	// name allowlist so new package-backed component rules remain valid.
	for _, name := range agentsWithoutSkills {
		var agent model.AgentRule
		for _, candidate := range rf.Agents {
			if candidate.Name == name {
				agent = candidate
				break
			}
		}
		packageOnly := name == "llm-sdk-detected" || (len(agent.Paths) == 0 && len(agent.Files) == 0 &&
			agent.Process == nil && agent.IDE == nil && agent.Probe == nil &&
			agent.Binary == nil && agent.MCP == nil && agent.A2A == nil && agent.Browser == nil)
		if !packageOnly {
			t.Errorf("agent %q has no skills block; all agents with file-evidence paths should have skills.enabled", name)
		}
	}
}

func TestEngineADRParityInventoryArtifactsEvidenceAndSkillHash(t *testing.T) {
	home := t.TempDir()
	restore := config.SetHomeDirectory(home)
	defer restore()
	appDir := filepath.Join(home, ".demo-agent")
	skillDir := filepath.Join(appDir, "skills", "review")
	for path, body := range map[string]string{
		filepath.Join(skillDir, "SKILL.md"):                   "---\nname: review\ndescription: review code\n---\nUse this.\n",
		filepath.Join(skillDir, "scripts", "run.py"):          "print('review')\n",
		filepath.Join(home, ".claude", "commands", "ship.md"): "# ship\n",
		filepath.Join(home, ".codex", "AGENTS.md"):            "instructions body must not be uploaded",
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	engine := NewEngine()
	if err := engine.LoadRulesFromBytes([]byte(`
version: "1.0"
agents:
  - name: demo-agent
    display_name: Demo Agent
    category: cli_agent
    min_confidence: confirmed
    paths:
      - path: ~/.demo-agent
        required: true
    skills:
      enabled: true
      scan_paths: ["~/.demo-agent/skills"]
  - name: surfaces
    display_name: Surfaces
    category: ai_artifact
    min_confidence: confirmed
    skills: { enabled: false }
    artifacts:
      paths:
        - { path: "~/.claude/commands/*.md", kind: command, category: ai_command }
        - { path: "~/.codex/AGENTS.md", kind: instructions, category: ai_instruction }
`)); err != nil {
		t.Fatal(err)
	}
	result, err := engine.Run()
	if err != nil {
		t.Fatal(err)
	}
	byCategory := make(map[string]model.DiscoveredAgent)
	for _, asset := range result.Agents {
		byCategory[asset.Category] = asset
	}
	agent, ok := byCategory["cli_agent"]
	if !ok || len(agent.Evidence) == 0 || agent.Identity == "" || agent.Liveness == "" {
		t.Fatalf("agent evidence = %#v", agent)
	}
	if len(agent.Skills) != 1 || agent.Skills[0].ContentHash == "" {
		t.Fatalf("skill hash = %#v, agents = %#v", agent.Skills, result.Agents)
	}
	if _, ok := byCategory["ai_command"]; !ok {
		t.Fatalf("command artifact missing: %#v", byCategory)
	}
	if _, ok := byCategory["ai_instruction"]; !ok {
		t.Fatalf("instruction artifact missing: %#v", byCategory)
	}
	if !result.Coverage.Complete {
		t.Fatalf("coverage = %#v", result.Coverage)
	}
}

func TestEngineCoverageDistinguishesMalformedMCPFromMissing(t *testing.T) {
	home := t.TempDir()
	restore := config.SetHomeDirectory(home)
	defer restore()
	configPath := filepath.Join(home, ".claude.json")
	if err := os.WriteFile(configPath, []byte(`{"mcpServers":{
		"good":{"command":"node","args":["server.js"]},
		"bad":{"args":"--port 9"}
	}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	engine := NewEngine()
	if err := engine.LoadRulesFromBytes([]byte(`
version: "1.0"
discovery:
  mcp:
    server_keys: [mcpservers, mcp_servers, servers, context_servers, mcp]
agents:
  - name: mcp
    display_name: MCP
    category: mcp_server
    min_confidence: confirmed
    skills: { enabled: false }
    mcp:
      config_paths:
        - path: ~/.claude.json
        - path: ~/.missing-mcp.json
`)); err != nil {
		t.Fatal(err)
	}
	result, err := engine.Run()
	if err != nil {
		t.Fatal(err)
	}
	if result.Coverage.Complete {
		t.Fatal("partial MCP parse must not read as complete coverage")
	}
	if len(result.Coverage.Issues) != 1 ||
		result.Coverage.Issues[0].Surface != "mcp_config" ||
		result.Coverage.Issues[0].Status != "degraded" {
		t.Fatalf("coverage = %#v", result.Coverage)
	}
	if len(result.Agents) != 1 || result.Agents[0].DisplayName != "good" {
		t.Fatalf("valid sibling was lost: %#v", result.Agents)
	}
}

func TestAttachEvidenceReplacesStaleRuntimeStateWithDeclarativeLiveness(t *testing.T) {
	agents := []model.DiscoveredAgent{{
		Name: "installed-agent", AssetType: model.AssetTypeFile,
		Liveness: "running", Files: []model.FileEvidence{{Path: "/opt/agent"}},
		Evidence: []model.Evidence{{
			Channel: model.EvidenceRuntime, Source: "process",
			Path: "/opt/agent", Proof: "old process observation",
		}},
	}}
	attachEvidence(agents)
	if agents[0].Liveness != "declared_only" {
		t.Fatalf("liveness = %q, want declared_only", agents[0].Liveness)
	}
	for _, evidence := range agents[0].Evidence {
		if evidence.Channel == model.EvidenceRuntime {
			t.Fatalf("stale runtime evidence survived: %#v", agents[0].Evidence)
		}
	}
}

func TestAttachEvidencePromotesConcreteInstallEvidence(t *testing.T) {
	agents := []model.DiscoveredAgent{{
		Name: "binary-agent", AssetType: model.AssetTypeBinary, Category: "cli_agent",
		Binary: &model.BinaryInfo{Path: "/usr/local/bin/agent"},
	}, {
		Name: "configured-agent", AssetType: model.AssetTypeFile, Category: "desktop_app",
		Files: []model.FileEvidence{{Path: "/home/user/.configured-agent"}},
	}}
	attachEvidence(agents)
	if agents[0].Liveness != "installed" {
		t.Fatalf("binary liveness = %q, want installed", agents[0].Liveness)
	}
	if agents[1].Liveness != "declared_only" {
		t.Fatalf("config-only liveness = %q, want declared_only", agents[1].Liveness)
	}
}

func TestAttachEvidenceSynchronizesEvidenceConfidenceWithNormalizedAsset(t *testing.T) {
	agents := []model.DiscoveredAgent{{
		Name:       "chat-participant",
		AssetType:  model.AssetTypeIDEExtension,
		Category:   "ide_extension",
		Confidence: model.ConfidenceConfirmed,
		Extension: &model.IDEExtension{
			ID:       "acme.chat-participant",
			IsAI:     true,
			HasAgent: false,
			ExtPath:  "/home/user/.vscode/extensions/acme.chat-participant-1.0.0",
		},
	}}
	attachEvidence(agents)
	if agents[0].Confidence != model.ConfidencePossible {
		t.Fatalf("asset confidence = %q, want possible", agents[0].Confidence)
	}
	for _, evidence := range agents[0].Evidence {
		if evidence.Confidence != agents[0].Confidence {
			t.Fatalf("evidence confidence = %q, asset confidence = %q: %#v",
				evidence.Confidence, agents[0].Confidence, evidence)
		}
	}
}

func TestNameOnlyProcessEvidenceIsDowngradedAndScored(t *testing.T) {
	agents := []model.DiscoveredAgent{{
		Name: "fallback-agent", AssetType: model.AssetTypeProcess,
		Liveness: "running",
		Process: &model.ProcessInfo{
			PID: 4242, Name: "fallback-agent", EvidenceQuality: model.ProcessEvidenceNameOnly,
		},
		Category: "cli_agent",
	}, {
		Name: "native-agent", AssetType: model.AssetTypeProcess,
		Liveness: "running",
		Process: &model.ProcessInfo{
			PID: 4243, Name: "native-agent", Executable: "/opt/native-agent",
		},
		Category: "cli_agent",
	}}
	attachEvidence(agents)
	if agents[0].Confidence != model.ConfidencePossible || agents[0].ConfidenceScore >= 70 {
		t.Fatalf("name-only process was not downgraded: %#v", agents[0])
	}
	if agents[1].Confidence != model.ConfidenceConfirmed || agents[1].ConfidenceScore < 70 {
		t.Fatalf("native process score = %#v", agents[1])
	}
}

func TestRunProcessOnlyRemovesStaleRuntimeAssetsAndCoverage(t *testing.T) {
	engine := NewEngine()
	if err := engine.LoadRulesFromBytes([]byte(`
version: "1.0"
agents:
  - name: declared
    display_name: Declared Server
    category: mcp_server
    skills: { enabled: false }
`)); err != nil {
		t.Fatal(err)
	}
	base := &Result{
		Version: "1.0",
		Summary: Summary{ByType: map[string]int{}},
		Agents: []model.DiscoveredAgent{
			{
				Name: "declared", DisplayName: "Declared Server",
				AssetType: model.AssetTypeConfig, Category: "mcp_server",
				Liveness: "declared_only",
				Files:    []model.FileEvidence{{Path: "/home/a/.mcp.json", MatchType: "mcp_config"}},
			},
			{
				Name: "stale-process", DisplayName: "Stale Process",
				AssetType: model.AssetTypeProcess, Category: "cli_agent",
				Liveness: "running",
				Evidence: []model.Evidence{{
					Channel: model.EvidenceRuntime, Source: "process", Path: "/tmp/stale",
				}},
			},
		},
		Coverage: model.ScanCoverage{
			Complete: false,
			Issues: []model.ScanIssue{
				{Surface: "processes", Status: "unavailable", Reason: "transient process table error"},
				{Surface: "skill_hash", Status: "degraded", Reason: "old skill error"},
			},
		},
	}
	result, err := engine.RunProcessOnly(base)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Agents) != 2 {
		t.Fatalf("process-only asset was not retained: %#v", result.Agents)
	}
	foundDeclared, foundInactive := false, false
	for _, agent := range result.Agents {
		if agent.Name == "declared" && agent.Liveness == "declared_only" {
			foundDeclared = true
		}
		if agent.Name == "stale-process" && agent.Liveness == "inactive" && agent.Process == nil {
			foundInactive = true
		}
		for _, evidence := range agent.Evidence {
			if evidence.Channel == model.EvidenceRuntime {
				t.Fatalf("stale runtime evidence survived: %#v", agent)
			}
		}
	}
	if !foundDeclared || !foundInactive {
		t.Fatalf("inventory lifecycle = %#v", result.Agents)
	}
	if !result.Coverage.Complete || len(result.Coverage.Issues) != 0 {
		t.Fatalf("transient coverage errors survived recovery: %#v", result.Coverage)
	}
}

func TestDiscoveryLimitsProduceExplicitTruncationCoverage(t *testing.T) {
	result := &Result{
		Agents: []model.DiscoveredAgent{{Name: "a"}, {Name: "b"}},
		Review: []model.ReviewItem{{Name: "r1"}, {Name: "r2"}},
		Coverage: model.ScanCoverage{
			Complete: true,
			Issues: []model.ScanIssue{
				{Surface: "one"}, {Surface: "two"},
			},
		},
	}
	applyDiscoveryLimits(result, model.DiscoveryLimits{
		MaxAssets: 1, MaxReviewItems: 1, MaxCoverageIssues: 1,
	})
	if len(result.Agents) != 1 || len(result.Review) != 1 {
		t.Fatalf("limited result = %#v", result)
	}
	if len(result.Coverage.Issues) != 1 ||
		result.Coverage.Issues[0].Status != "truncated" ||
		result.Coverage.Complete {
		t.Fatalf("truncation coverage = %#v", result.Coverage)
	}
}
