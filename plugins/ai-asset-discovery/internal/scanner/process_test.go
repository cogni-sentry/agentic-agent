package scanner

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ai-asset-discovery/internal/model"
	"github.com/ai-asset-discovery/internal/rule"
)

func TestProcessScannerPacesEnumeration(t *testing.T) {
	ps := NewProcessScanner()
	calls := 0
	ps.paceInterval = 2
	ps.SetCPUPacer(func(context.Context) { calls++ })
	ps.paceScan(context.Background())
	ps.paceScan(context.Background())
	if calls != 1 {
		t.Fatalf("pace calls = %d, want 1", calls)
	}
}

func TestProcessScanner_MatchPattern(t *testing.T) {
	ps := NewProcessScanner()

	tests := []struct {
		name    string
		pattern model.PatternRule
		value   string
		want    bool
	}{
		{
			name:    "exact match",
			pattern: model.PatternRule{Type: "exact", Value: "claude", Weight: 10},
			value:   "claude",
			want:    true,
		},
		{
			name:    "exact no match",
			pattern: model.PatternRule{Type: "exact", Value: "claude", Weight: 10},
			value:   "claude-desktop",
			want:    false,
		},
		{
			name:    "contains match",
			pattern: model.PatternRule{Type: "contains", Value: "claude", Weight: 8},
			value:   "/usr/bin/claude-desktop",
			want:    true,
		},
		{
			name:    "contains no match",
			pattern: model.PatternRule{Type: "contains", Value: "claude", Weight: 8},
			value:   "chatgpt",
			want:    false,
		},
		{
			name:    "regex match",
			pattern: model.PatternRule{Type: "regex", Value: "python.*aider", Weight: 5},
			value:   "python -m aider --model gpt-4",
			want:    true,
		},
		{
			name:    "regex no match",
			pattern: model.PatternRule{Type: "regex", Value: "python.*aider", Weight: 5},
			value:   "node server.js",
			want:    false,
		},
		{
			name:    "default (contains)",
			pattern: model.PatternRule{Type: "", Value: "test", Weight: 1},
			value:   "this is a test",
			want:    true,
		},
		{
			name:    "word match standalone",
			pattern: model.PatternRule{Type: "word", Value: "omp", Weight: 5},
			value:   "omp",
			want:    true,
		},
		{
			name:    "word match with boundaries",
			pattern: model.PatternRule{Type: "word", Value: "omp", Weight: 5},
			value:   "/usr/bin/omp --version",
			want:    true,
		},
		{
			name:    "word no match (substring of longer word)",
			pattern: model.PatternRule{Type: "word", Value: "omp", Weight: 5},
			value:   "WUDFCompanionHost",
			want:    false,
		},
		{
			name:    "word match (CamelCase boundary)",
			pattern: model.PatternRule{Type: "word", Value: "Claw", Weight: 5},
			value:   "openClaw",
			want:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ps.matchPattern(tt.pattern, tt.value)
			if got != tt.want {
				t.Errorf("matchPattern() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestProcessScannerCachesCompiledRegex(t *testing.T) {
	scanner := NewProcessScanner()
	pattern := model.PatternRule{Type: "regex", Value: `(?i)^codex(?:\.exe)?$`}
	if !scanner.matchPattern(pattern, "codex.exe") || !scanner.matchPattern(pattern, "Codex") {
		t.Fatal("regex pattern did not match expected names")
	}
	if _, ok := scanner.regexCache.Load(pattern.Value); !ok {
		t.Fatal("compiled regex was not cached")
	}
}

func TestProcessScanner_EvaluateProcess_Or(t *testing.T) {
	ps := NewProcessScanner()

	pr := &model.ProcessRule{
		MatchLogic: "or",
		NamePatterns: []model.PatternRule{
			{Type: "exact", Value: "claude", Weight: 10},
		},
		CmdPatterns: []model.PatternRule{
			{Type: "contains", Value: "aider", Weight: 8},
		},
	}

	// Should match via cmdline
	proc := model.ProcessInfo{
		PID:     1234,
		Name:    "python",
		CmdLine: "python -m aider --model gpt-4",
	}

	matches := ps.evaluateProcess(pr, proc)
	if len(matches) == 0 {
		t.Error("expected match via cmdline (or logic)")
	}

	// Should match via name
	proc2 := model.ProcessInfo{
		PID:     5678,
		Name:    "claude",
		CmdLine: "/usr/bin/claude",
	}

	matches2 := ps.evaluateProcess(pr, proc2)
	if len(matches2) == 0 {
		t.Error("expected match via name (or logic)")
	}

	// Should NOT match
	proc3 := model.ProcessInfo{
		PID:     9999,
		Name:    "bash",
		CmdLine: "/bin/bash",
	}

	matches3 := ps.evaluateProcess(pr, proc3)
	if len(matches3) > 0 {
		t.Error("expected no match")
	}
}

func TestProcessScanner_EvaluateProcess_And(t *testing.T) {
	ps := NewProcessScanner()

	pr := &model.ProcessRule{
		MatchLogic: "and",
		NamePatterns: []model.PatternRule{
			{Type: "exact", Value: "claude", Weight: 10},
		},
		CmdPatterns: []model.PatternRule{
			{Type: "contains", Value: "--serve", Weight: 8},
		},
	}

	// Both match -> should pass
	proc := model.ProcessInfo{
		PID:     1234,
		Name:    "claude",
		CmdLine: "claude --serve --port 8080",
	}
	matches := ps.evaluateProcess(pr, proc)
	if len(matches) == 0 {
		t.Error("expected match when both name and cmd match")
	}

	// Only name matches -> should fail
	proc2 := model.ProcessInfo{
		PID:     5678,
		Name:    "claude",
		CmdLine: "claude --help",
	}
	matches2 := ps.evaluateProcess(pr, proc2)
	if len(matches2) > 0 {
		t.Error("expected no match when only name matches (and logic)")
	}
}

func TestPrimaryCommandPatternsIgnoreShellMentionsAndKeepRuntimeTargets(t *testing.T) {
	ps := NewProcessScanner()
	rule := &model.ProcessRule{
		MatchLogic: "or",
		NamePatterns: []model.PatternRule{
			{Type: "word", Value: "hermes"},
		},
		CmdPatterns: []model.PatternRule{{
			Type:    "regex",
			Value:   `(?i)(?:^|[/\\])hermes(?:\.exe)?["']?(?:\s|$)`,
			Primary: true,
		}},
	}

	shellMention := model.ProcessInfo{
		PID:     4101,
		Name:    "pwsh",
		CmdLine: `pwsh -Command Get-Item "C:\Users\example\.cache\hermes.exe"`,
	}
	if matches := ps.evaluateProcess(rule, shellMention); len(matches) != 0 {
		t.Fatalf("shell command mention produced asset evidence: %#v", matches)
	}

	shellQuotedMention := model.ProcessInfo{
		PID:     4102,
		Name:    "pwsh",
		CmdLine: `pwsh -Command "Get-Item 'C:\Users\example\.cache\hermes.exe'"`,
	}
	if matches := ps.evaluateProcess(rule, shellQuotedMention); len(matches) != 0 {
		t.Fatalf("quoted shell mention produced asset evidence: %#v", matches)
	}

	runtimeLauncher := model.ProcessInfo{
		PID:        4103,
		Name:       "python",
		CmdLine:    `"C:\Python\python.exe" "C:\Users\example\AppData\Local\hermes\hermes.exe" --version`,
		Executable: `C:\Python\python.exe`,
	}
	if matches := ps.evaluateProcess(rule, runtimeLauncher); len(matches) == 0 {
		t.Fatal("Hermes launched through Python was not identified")
	}
	if !matchesPrimaryExecutable(ps, rule, runtimeLauncher) {
		t.Fatal("runtime launcher target was not treated as primary executable evidence")
	}
}

func TestRuntimeProcessUsesMatchedCLIScriptAsEffectiveExecutable(t *testing.T) {
	proc := model.ProcessInfo{
		PID:        42,
		Name:       "node",
		Executable: "/Users/example/.nvm/versions/node/v25.8.0/bin/node",
		CmdLine: "/Users/example/.nvm/versions/node/v25.8.0/bin/node " +
			"/Users/example/.nvm/versions/node/v25.8.0/bin/qwen --prompt hello",
	}
	rule := &model.ProcessRule{
		NamePatterns: []model.PatternRule{{Type: "exact", Value: "qwen"}},
		CmdPatterns: []model.PatternRule{{
			Type: "regex", Value: `(?:^|[\s/])qwen(?:-code)?(?:\s|$)`, Primary: true,
		}},
	}
	got := NewProcessScanner().effectiveProcessExecutable(rule, proc)
	if got.Executable != "/Users/example/.nvm/versions/node/v25.8.0/bin/qwen" ||
		got.Name != "qwen" {
		t.Fatalf("effective runtime process = %#v", got)
	}
}

func TestProcessScanner_ExtractVersion(t *testing.T) {
	ps := NewProcessScanner()

	proc := model.ProcessInfo{
		Name:    "aider",
		CmdLine: "aider v0.50.1 --model gpt-4",
	}

	ver := ps.extractVersion(proc, `aider.*v?([0-9]+\.[0-9]+\.[0-9]+)`)
	if ver != "0.50.1" {
		t.Errorf("extractVersion() = %q, want %q", ver, "0.50.1")
	}

	ver2 := ps.extractVersion(proc, `nomatch`)
	if ver2 != "" {
		t.Errorf("extractVersion() = %q, want empty", ver2)
	}
}

func TestProcessScanner_ListProcesses(t *testing.T) {
	ps := NewProcessScanner()
	procs, err := ps.listProcesses(context.Background())
	if err != nil {
		// On systems without /proc (macOS), this is expected to fail
		if _, statErr := os.Stat("/proc"); statErr != nil {
			t.Skipf("/proc not available: %v", err)
		}
		t.Fatalf("listProcesses() error: %v", err)
	}

	if len(procs) == 0 {
		t.Error("expected at least some processes")
	}

	// Check that we got the current process (this test)
	found := false
	for _, p := range procs {
		if p.PID == os.Getpid() {
			found = true
			if p.Name == "" {
				t.Error("process name should not be empty")
			}
			break
		}
	}
	if !found {
		t.Error("current process not found in process list")
	}
}

func TestProcessScanner_SelectsOnlyPotentialCandidatesForEnrichment(t *testing.T) {
	ps := NewProcessScanner()
	rules := []model.AgentRule{{
		Name: "demo",
		Process: &model.ProcessRule{
			MatchLogic: "or",
			NamePatterns: []model.PatternRule{
				{Type: "contains", Value: "demo-agent"},
			},
			CmdPatterns: []model.PatternRule{
				{Type: "contains", Value: "demo-agent"},
			},
		},
	}}
	procs := []model.ProcessInfo{
		{PID: 101, Name: "demo-agent", CmdLine: "/usr/bin/demo-agent"},
		{PID: 102, Name: "unrelated", CmdLine: "/usr/bin/unrelated"},
		{PID: 103, Name: "node", CmdLine: "node demo-agent.js"},
	}

	candidates := ps.processCandidates(rules, procs)
	if len(candidates) != 2 {
		t.Fatalf("candidates = %#v, want PIDs 101 and 103", candidates)
	}
	for _, pid := range []int{101, 103} {
		if _, ok := candidates[pid]; !ok {
			t.Errorf("PID %d was not selected", pid)
		}
	}
	if _, ok := candidates[102]; ok {
		t.Error("unrelated process was selected for enrichment")
	}
}

func TestReviewCandidatesUsesBehaviorAndNegativeControls(t *testing.T) {
	candidates := reviewCandidatesForProcesses([]model.ProcessInfo{
		{
			PID: 1, Name: "ask-corp-llm.sh",
			CmdLine:    "/home/a/bin/ask-corp-llm.sh --model internal",
			Executable: "/home/a/bin/ask-corp-llm.sh",
		},
		{
			PID: 2, Name: "mcp-backup.sh",
			CmdLine:    "/home/a/bin/mcp-backup.sh",
			Executable: "/home/a/bin/mcp-backup.sh",
		},
		{
			PID: 3, Name: "docker",
			CmdLine:    "docker ps",
			Executable: "/usr/bin/docker",
		},
		{
			PID: 4, Name: "openai-internal-runner",
			CmdLine:    "openai-internal-runner --provider openai",
			Executable: "/home/a/bin/openai-internal-runner",
		},
	}, model.ReviewDiscoveryConfig{
		MinimumScore: 3,
		Signals: []model.ReviewSignal{
			{Value: "openai", Weight: 2, Match: "substring"},
			{Value: "llm", Weight: 3, Match: "delimited"},
		},
	})
	if len(candidates) != 1 {
		t.Fatalf("review candidates = %#v", candidates)
	}
	names := map[string]bool{}
	for _, candidate := range candidates {
		names[candidate.Name] = true
		if candidate.Score < 3 || len(candidate.Signals) == 0 {
			t.Fatalf("review candidate = %#v", candidate)
		}
	}
	if !names["ask-corp-llm.sh"] {
		t.Fatalf("review names = %#v", names)
	}
	if names["mcp-backup.sh"] || names["docker"] {
		t.Fatalf("negative control entered review queue: %#v", names)
	}
}

func TestProcessFilterHandlesAbsoluteShellPathsAndSSHTransportWrappers(t *testing.T) {
	ps := newTestProcessScanner()
	processes := []model.ProcessInfo{
		{
			PID:     1001,
			Name:    "/bin/zsh",
			CmdLine: "/bin/zsh -lc go run ./cmd/discovery -rules rules.yaml",
		},
		{
			PID:     1002,
			Name:    "/usr/bin/ssh",
			CmdLine: "/usr/bin/ssh develop exec codex app-server proxy",
		},
		{
			PID:     1004,
			Name:    "/Applications/Ch",
			CmdLine: "/Applications/ChatGPT.app/Contents/Frameworks/Codex Framework.framework/Versions/1/Helpers/browser_crashpad_handler",
		},
		{
			PID:     1005,
			Name:    "/Applications/Ch",
			CmdLine: "/Applications/ChatGPT.app/Contents/Frameworks/Codex Framework.framework/Versions/1/Helpers/Codex (Service).app/Contents/MacOS/Codex (Service) --type=renderer",
		},
		{
			PID:     1003,
			Name:    "codex",
			CmdLine: "/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex app-server",
		},
	}
	filtered := ps.filterProcesses(processes)
	if len(filtered) != 1 || filtered[0].PID != 1003 {
		t.Fatalf("filtered processes = %#v, want local codex PID 1003", filtered)
	}

	rule := model.AgentRule{
		Name:          "codex-cli",
		DisplayName:   "OpenAI Codex CLI",
		MinConfidence: "possible",
		Process: &model.ProcessRule{
			MatchLogic: "or",
			NamePatterns: []model.PatternRule{
				{Type: "word", Value: "codex"},
			},
			CmdPatterns: []model.PatternRule{
				{Type: "word", Value: "codex"},
			},
		},
	}
	results := ps.matchProcesses(rule, filtered)
	if len(results) != 1 || results[0].Process == nil || results[0].Process.PID != 1003 {
		t.Fatalf("codex matches = %#v, want local codex PID 1003", results)
	}
}

func TestProcessFilterKeepsNamedAgentRuntimeUnderAppResources(t *testing.T) {
	ps := newTestProcessScanner()
	ps.config.Process.HelperPathMarkers = append(
		ps.config.Process.HelperPathMarkers,
		"/contents/resources/",
	)
	processes := []model.ProcessInfo{
		{
			PID:        2001,
			Name:       "codex",
			CmdLine:    "/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex app-server",
			Executable: "/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex",
		},
		{
			PID:        2002,
			Name:       "node",
			CmdLine:    "/Applications/ChatGPT.app/Contents/Resources/cua_node/bin/node ./server.mjs",
			Executable: "/Applications/ChatGPT.app/Contents/Resources/cua_node/bin/node",
		},
		{
			PID:        2003,
			Name:       "codex",
			CmdLine:    "/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex --type=renderer",
			Executable: "/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex",
		},
	}
	filtered := ps.filterProcesses(processes)
	if len(filtered) != 1 || filtered[0].PID != 2001 {
		t.Fatalf("filtered processes = %#v, want Codex app-server only", filtered)
	}
}

func TestCodexPrimaryExecutableOutranksCommandLineMention(t *testing.T) {
	ps := NewProcessScanner()
	rule := model.AgentRule{
		Name:          "codex-cli",
		MinConfidence: "possible",
		Process: &model.ProcessRule{
			MatchLogic: "or",
			NamePatterns: []model.PatternRule{
				{Type: "word", Value: "codex"},
			},
			CmdPatterns: []model.PatternRule{
				{Type: "word", Value: "codex"},
			},
		},
	}
	processes := []model.ProcessInfo{
		{
			PID:        1001,
			Name:       "/bin/zsh",
			CmdLine:    `/bin/zsh -lc 'printf codex'`,
			Executable: "/bin/zsh",
		},
		{
			PID:        1002,
			Name:       "/Applications/Ch",
			CmdLine:    `/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex app-server`,
			Executable: `/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex`,
		},
	}
	results := ps.matchProcesses(rule, processes)
	if len(results) != 2 {
		t.Fatalf("codex matches = %#v, want 2 candidates", results)
	}
	if results[0].Process.PID != 1001 || results[0].Confidence != model.ConfidencePossible {
		t.Fatalf("shell candidate = %#v", results[0])
	}
	if results[1].Process.PID != 1002 || results[1].Confidence != model.ConfidenceConfirmed {
		t.Fatalf("primary codex candidate = %#v", results[1])
	}
}

func TestProcessScanner_Scan(t *testing.T) {
	// This test uses the actual running process list, so we check that
	// no rules with impossible patterns match unexpectedly.
	ps := NewProcessScanner()

	rules := []model.AgentRule{
		{
			Name: "nothing-matches",
			Process: &model.ProcessRule{
				MatchLogic: "and",
				NamePatterns: []model.PatternRule{
					{Type: "exact", Value: "this-process-does-not-exist-xyz123", Weight: 10},
				},
			},
		},
	}

	results, err := ps.Scan(rules)
	if err != nil {
		if _, statErr := os.Stat("/proc"); statErr != nil {
			t.Skipf("/proc not available: %v", err)
		}
		t.Fatalf("Scan() error: %v", err)
	}

	if len(results) > 0 {
		t.Errorf("expected no matches, got %d: %v", len(results), results)
	}
}

// =========================================================================
// End-to-End Process Scanner Tests (scanner package — can access unexported)
// =========================================================================

// TestE2E_ConfidenceBumpGhostToPossible tests that ghost-level agents
// get bumped to "possible" when ≥2 patterns match.
func TestE2E_ConfidenceBumpGhostToPossible(t *testing.T) {
	ps := NewProcessScanner()

	rule := model.AgentRule{
		Name:          "ghost-agent",
		MinConfidence: "ghost",
		Process: &model.ProcessRule{
			MatchLogic: "or",
			NamePatterns: []model.PatternRule{
				{Type: "contains", Value: "ghost", Weight: 5},
			},
			CmdPatterns: []model.PatternRule{
				{Type: "contains", Value: "ghost-arg", Weight: 3},
			},
		},
	}

	// Process that matches BOTH name and cmd patterns
	procs := []model.ProcessInfo{
		{
			PID:     1234,
			Name:    "ghost-process",
			CmdLine: "ghost-process --ghost-arg --more",
		},
	}

	results := ps.matchProcesses(rule, procs)
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if results[0].Confidence != model.ConfidencePossible {
		t.Errorf("Confidence = %q, want possible (bumped from ghost with ≥2 matches)",
			results[0].Confidence)
	}
}

// TestE2E_ConfidenceBumpToConfirmed tests that non-ghost rules with
// ≥2 pattern matches get bumped to "confirmed".
func TestE2E_ConfidenceBumpToConfirmed(t *testing.T) {
	ps := NewProcessScanner()

	rule := model.AgentRule{
		Name:          "test-agent",
		MinConfidence: "possible",
		Process: &model.ProcessRule{
			MatchLogic: "or",
			NamePatterns: []model.PatternRule{
				{Type: "contains", Value: "myagent", Weight: 10},
			},
			CmdPatterns: []model.PatternRule{
				{Type: "contains", Value: "--server", Weight: 8},
			},
			DirPatterns: []model.PatternRule{
				{Type: "contains", Value: "/opt/myagent", Weight: 5},
			},
		},
	}

	procs := []model.ProcessInfo{
		{
			PID:     1234,
			Name:    "myagent",
			CmdLine: "myagent --server --port 8080",
			CWD:     "/opt/myagent",
		},
	}

	results := ps.matchProcesses(rule, procs)
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if results[0].Confidence != model.ConfidenceConfirmed {
		t.Errorf("Confidence = %q, want confirmed (≥2 matches with non-ghost base)",
			results[0].Confidence)
	}
}

// TestE2E_VersionExtraction verifies version regex extraction works.
func TestE2E_VersionExtraction(t *testing.T) {
	ps := NewProcessScanner()

	rule := model.AgentRule{
		Name:          "versioned-agent",
		MinConfidence: "possible",
		Process: &model.ProcessRule{
			MatchLogic:   "or",
			VersionRegex: `versioned-agent.*v?([0-9]+\.[0-9]+\.[0-9]+)`,
			CmdPatterns: []model.PatternRule{
				{Type: "contains", Value: "versioned-agent", Weight: 10},
			},
		},
	}

	procs := []model.ProcessInfo{
		{
			PID:     1234,
			Name:    "versioned-agent",
			CmdLine: "versioned-agent v2.3.4 --model gpt-4",
		},
	}

	results := ps.matchProcesses(rule, procs)
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if results[0].Version != "2.3.4" {
		t.Errorf("Version = %q, want 2.3.4", results[0].Version)
	}
}

// TestE2E_MatchLogicAndAllFields tests AND logic with all fields matching.
func TestE2E_MatchLogicAndAllFields(t *testing.T) {
	ps := NewProcessScanner()

	pr := &model.ProcessRule{
		MatchLogic: "and",
		NamePatterns: []model.PatternRule{
			{Type: "exact", Value: "myapp", Weight: 10},
		},
		CmdPatterns: []model.PatternRule{
			{Type: "contains", Value: "--serve", Weight: 8},
		},
		ExePatterns: []model.PatternRule{
			{Type: "contains", Value: "/usr/bin/myapp", Weight: 5},
		},
		DirPatterns: []model.PatternRule{
			{Type: "contains", Value: "/opt/myapp", Weight: 5},
		},
	}

	// All fields match
	proc := model.ProcessInfo{
		PID:        1234,
		Name:       "myapp",
		CmdLine:    "myapp --serve --port 8080",
		CWD:        "/opt/myapp/workspace",
		Executable: "/usr/bin/myapp",
	}
	matches := ps.evaluateProcess(pr, proc)
	if len(matches) == 0 {
		t.Error("expected match when ALL fields match (and logic)")
	}

	// Only two fields match -> should fail
	proc2 := model.ProcessInfo{
		PID:        5678,
		Name:       "myapp",
		CmdLine:    "myapp --serve",
		CWD:        "/tmp/elsewhere",
		Executable: "/usr/bin/other",
	}
	matches2 := ps.evaluateProcess(pr, proc2)
	if len(matches2) > 0 {
		t.Error("expected no match when not all fields match (and logic)")
	}
}

// TestE2E_MatchLogicAndEmptyGroups tests AND logic where empty groups
// default to "hit" (so only non-empty groups need to match).
func TestE2E_MatchLogicAndEmptyGroups(t *testing.T) {
	ps := NewProcessScanner()

	pr := &model.ProcessRule{
		MatchLogic: "and",
		NamePatterns: []model.PatternRule{
			{Type: "contains", Value: "myapp", Weight: 10},
		},
		CmdPatterns: []model.PatternRule{
			{Type: "contains", Value: "--serve", Weight: 8},
		},
		// ExePatterns and DirPatterns are EMPTY — should default to "hit" (true)
	}

	// Name and cmd match, exe/dir are empty -> should pass AND
	proc := model.ProcessInfo{
		PID:     1234,
		Name:    "myapp",
		CmdLine: "myapp --serve",
	}
	matches := ps.evaluateProcess(pr, proc)
	if len(matches) == 0 {
		t.Error("expected match when name+cmd match and exe/dir groups are empty (and)")
	}
}

// TestE2E_CrossPlatformEmptyFields tests that processes with empty
// Executable/CWD/User (as on macOS/Windows) still match correctly.
func TestE2E_CrossPlatformEmptyFields(t *testing.T) {
	ps := NewProcessScanner()

	pr := &model.ProcessRule{
		MatchLogic: "and",
		NamePatterns: []model.PatternRule{
			{Type: "exact", Value: "test-agent", Weight: 10},
		},
		CmdPatterns: []model.PatternRule{
			{Type: "contains", Value: "test-arg", Weight: 8},
		},
	}

	// macOS/Windows: CWD and Executable are empty strings
	proc := model.ProcessInfo{
		PID:        12345,
		Name:       "test-agent",
		CmdLine:    "test-agent --test-arg --verbose",
		CWD:        "",
		Executable: "",
		User:       "",
	}
	matches := ps.evaluateProcess(pr, proc)
	if len(matches) == 0 {
		t.Error("expected match with empty CWD/Executable/User (cross-platform)")
	}
}

// TestE2E_MultipleProcessMatchesSameRule tests that processes without native
// executable metadata remain individually reviewable.
func TestE2E_MultipleProcessMatchesSameRule(t *testing.T) {
	ps := NewProcessScanner()

	rule := model.AgentRule{
		Name:          "multi-instance",
		MinConfidence: "possible",
		Process: &model.ProcessRule{
			MatchLogic: "and",
			NamePatterns: []model.PatternRule{
				{Type: "exact", Value: "node", Weight: 5},
			},
			CmdPatterns: []model.PatternRule{
				{Type: "contains", Value: "ai-worker", Weight: 10},
			},
		},
	}

	// Multiple matching processes
	procs := []model.ProcessInfo{
		{PID: 1001, Name: "node", CmdLine: "node ai-worker --port 3001"},
		{PID: 1002, Name: "node", CmdLine: "node ai-worker --port 3002"},
		{PID: 1003, Name: "node", CmdLine: "node regular-server"},
	}

	results := ps.matchProcesses(rule, procs)
	// First two match (name=node AND cmd contains ai-worker); third fails AND
	if len(results) != 2 {
		t.Fatalf("expected 2 matching processes, got %d", len(results))
	}
	for _, a := range results {
		if !strings.HasPrefix(a.Name, "multi-instance:pid:") {
			t.Errorf("Name = %q, want a PID-scoped multi-instance identity", a.Name)
		}
		if a.Process == nil {
			t.Fatal("Process is nil")
		}
		if !strings.Contains(a.Process.CmdLine, "ai-worker") {
			t.Errorf("Process %d should contain ai-worker in cmdline", a.Process.PID)
		}
	}
}

func TestProcessRuleKeepsNativeChildInsteadOfLauncher(t *testing.T) {
	ps := NewProcessScanner()
	rule := model.AgentRule{
		Name:          "codex-cli",
		MinConfidence: "possible",
		Process: &model.ProcessRule{
			MatchLogic: "or",
			CmdPatterns: []model.PatternRule{{
				Type: "regex", Value: `(?:^|[\s/])codex(?:\s|$)`, Weight: 12,
			}},
		},
	}
	results := ps.matchProcesses(rule, []model.ProcessInfo{
		{
			PID: 100, PPID: 1, Name: "node", Executable: "/usr/local/bin/node",
			CmdLine: "node /usr/local/bin/codex app-server",
		},
		{
			PID: 101, PPID: 100, Name: "codex",
			Executable: "/opt/@openai/codex/bin/codex",
			CmdLine:    "/opt/@openai/codex/bin/codex app-server",
		},
	})
	if len(results) != 1 || results[0].Process == nil || results[0].Process.PID != 101 {
		t.Fatalf("launcher/child result = %#v, want native child PID 101", results)
	}
}

func TestProcessRuleKeepsLauncherWhenNoChildMatches(t *testing.T) {
	ps := NewProcessScanner()
	rule := model.AgentRule{
		Name:          "codex-cli",
		MinConfidence: "possible",
		Process: &model.ProcessRule{
			MatchLogic: "or",
			CmdPatterns: []model.PatternRule{{
				Type: "regex", Value: `(?:^|[\s/])codex(?:\s|$)`, Weight: 12,
			}},
		},
	}
	results := ps.matchProcesses(rule, []model.ProcessInfo{{
		PID: 100, PPID: 1, Name: "node", Executable: "/usr/local/bin/node",
		CmdLine: "node /usr/local/bin/codex app-server",
	}})
	if len(results) != 1 || results[0].Process == nil || results[0].Process.PID != 100 {
		t.Fatalf("launcher result = %#v, want PID 100", results)
	}
}

func TestProcessRuleKeepsIndependentMatchedParentAndChild(t *testing.T) {
	ps := NewProcessScanner()
	rule := model.AgentRule{
		Name:          "codex-cli",
		MinConfidence: "possible",
		Process: &model.ProcessRule{
			MatchLogic: "or",
			CmdPatterns: []model.PatternRule{{
				Type: "regex", Value: `(?:^|[\s/])codex(?:\s|$)`, Weight: 12,
			}},
		},
	}
	results := ps.matchProcesses(rule, []model.ProcessInfo{
		{
			PID: 100, PPID: 1, Name: "codex",
			Executable: "/opt/parent/codex", CmdLine: "/opt/parent/codex serve",
		},
		{
			PID: 101, PPID: 100, Name: "codex",
			Executable: "/opt/child/codex", CmdLine: "/opt/child/codex worker",
		},
	})
	if len(results) != 2 {
		t.Fatalf("independent parent/child results = %#v, want 2 installations", results)
	}
}

func TestE2E_SingleProcessMatchKeepsStableIdentity(t *testing.T) {
	ps := NewProcessScanner()
	rule := model.AgentRule{
		Name: "single-instance", MinConfidence: "possible",
		Process: &model.ProcessRule{
			MatchLogic:   "and",
			NamePatterns: []model.PatternRule{{Type: "exact", Value: "node", Weight: 5}},
			CmdPatterns:  []model.PatternRule{{Type: "contains", Value: "ai-worker", Weight: 10}},
		},
	}
	results := ps.matchProcesses(rule, []model.ProcessInfo{
		{PID: 2001, Name: "node", CmdLine: "node ai-worker --port 3001"},
		{PID: 2002, Name: "node", CmdLine: "node regular-server"},
	})
	if len(results) != 1 || results[0].Name != "single-instance" {
		t.Fatalf("single process identity = %#v", results)
	}
}

func TestDeepSeekHarnessProcessRecognition(t *testing.T) {
	rules := loadAgentsRules(t)
	var rule *model.AgentRule
	for i := range rules.Agents {
		if rules.Agents[i].Name == "deepseek-harness" {
			rule = &rules.Agents[i]
			break
		}
	}
	if rule == nil {
		t.Fatal("deepseek-harness rule not found")
	}

	ps := NewProcessScanner()
	processes := []model.ProcessInfo{
		{
			PID:        1001,
			Name:       "DeepSeek Harness",
			CmdLine:    `"C:\Users\alice\AppData\Local\Programs\DeepSeek Harness\DeepSeek Harness.exe"`,
			Executable: `C:\Users\alice\AppData\Local\Programs\DeepSeek Harness\DeepSeek Harness.exe`,
		},
		{
			PID:        1002,
			Name:       "DeepSeek Harness",
			CmdLine:    `/Applications/DeepSeek Harness.app/Contents/MacOS/DeepSeek Harness`,
			Executable: `/Applications/DeepSeek Harness.app/Contents/MacOS/DeepSeek Harness`,
		},
		{
			PID:        1003,
			Name:       "DeepSeek Harness",
			CmdLine:    `DeepSeek Harness --expose-internals @deepseek-ai/dsh-desktop-host`,
			Executable: `/Applications/DeepSeek Harness.app/Contents/MacOS/DeepSeek Harness`,
		},
		{
			PID:     1004,
			Name:    "unrelated-agent",
			CmdLine: `/usr/local/bin/unrelated-agent`,
		},
		{
			PID:     1005,
			Name:    "pwsh",
			CmdLine: `pwsh -Command Get-Item "D:\Program Files\DeepSeek Harness\DeepSeek Harness.exe"`,
		},
	}

	results := ps.matchProcesses(*rule, processes)
	if len(results) != 2 {
		t.Fatalf("matched %d DeepSeek Harness assets, want 2 executable identities", len(results))
	}
	for _, result := range results {
		if result.Name != "deepseek-harness" || result.DisplayName != "DeepSeek Harness" {
			t.Errorf("unexpected asset identity: %#v", result)
		}
		if result.Confidence != model.ConfidenceConfirmed {
			t.Errorf("confidence = %q, want confirmed", result.Confidence)
		}
	}
}

func TestCommandLineOnlyMatchDoesNotConfirm(t *testing.T) {
	ps := NewProcessScanner()
	rule := model.AgentRule{
		Name:          "microsoft-edge",
		MinConfidence: "possible",
		Process: &model.ProcessRule{
			MatchLogic: "or",
			NamePatterns: []model.PatternRule{
				{Type: "word", Value: "msedge", Weight: 8},
			},
			CmdPatterns: []model.PatternRule{
				{Type: "word", Value: "Microsoft", Weight: 8},
				{Type: "word", Value: "Edge", Weight: 8},
			},
		},
	}
	results := ps.matchProcesses(rule, []model.ProcessInfo{{
		PID:        51072,
		Name:       "guard",
		CmdLine:    `guard steer --app "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"`,
		Executable: `C:\ProgramData\AgenticGuard\guard.exe`,
	}})
	if len(results) != 1 {
		t.Fatalf("matched %d assets, want 1 possible candidate", len(results))
	}
	if results[0].Confidence != model.ConfidencePossible {
		t.Fatalf("command-line-only confidence = %q, want possible", results[0].Confidence)
	}
}

func TestSameExecutableInstanceAggregatesPIDs(t *testing.T) {
	ps := NewProcessScanner()
	rule := model.AgentRule{
		Name:          "browser",
		MinConfidence: "possible",
		Process: &model.ProcessRule{
			MatchLogic:   "or",
			NamePatterns: []model.PatternRule{{Type: "exact", Value: "msedge", Weight: 8}},
		},
	}
	results := ps.matchProcesses(rule, []model.ProcessInfo{
		{PID: 10, Name: "msedge", Executable: `C:\Edge\msedge.exe`},
		{PID: 11, Name: "msedge", Executable: `C:\Edge\msedge.exe`},
		{PID: 12, Name: "msedge", Executable: `C:\Edge\msedge.exe`},
	})
	if len(results) != 1 {
		t.Fatalf("same executable produced %d assets, want 1", len(results))
	}
	if results[0].Name != "browser" || results[0].Identity != `c:\edge\msedge.exe` {
		t.Fatalf("aggregated asset = %#v", results[0])
	}
}

// TestE2E_SelfProcessExclusion verifies that matchProcesses has no
// PID-based filtering (that's done at the Scan level).
func TestE2E_SelfProcessExclusion(t *testing.T) {
	ps := NewProcessScanner()
	selfPID := os.Getpid()

	rule := model.AgentRule{
		Name:          "self-detect-test",
		MinConfidence: "possible",
		Process: &model.ProcessRule{
			MatchLogic: "or",
			NamePatterns: []model.PatternRule{
				{Type: "exact", Value: "discovery.test", Weight: 10},
			},
		},
	}

	procs := []model.ProcessInfo{
		{PID: selfPID, Name: "discovery.test", CmdLine: "discovery.test"},
		{PID: selfPID + 1, Name: "other", CmdLine: "other"},
	}

	// matchProcesses does NOT filter selfPID — that's done in Scan()
	// Only the first process should match (exact match on "discovery.test")
	results := ps.matchProcesses(rule, procs)
	if len(results) != 1 {
		t.Fatalf("matchProcesses should match 1 (exact name), got %d", len(results))
	}
	if results[0].Process != nil && results[0].Process.PID == selfPID {
		t.Logf("self PID %d was matched by matchProcesses (expected, Scan filters it)", selfPID)
	}
}

func TestProcessRulesDoNotTreatModelNameAsAgentCLI(t *testing.T) {
	ps := NewProcessScanner()
	rule := model.AgentRule{
		Name:          "qwen-code",
		MinConfidence: "possible",
		Process: &model.ProcessRule{
			MatchLogic: "or",
			NamePatterns: []model.PatternRule{
				{Type: "exact", Value: "qwen-code"},
				{Type: "exact", Value: "qwen"},
			},
			CmdPatterns: []model.PatternRule{
				{Type: "regex", Value: `(?:^|[\s/])qwen(?:-code)?(?:\s|$)`},
			},
		},
	}
	procs := []model.ProcessInfo{
		{PID: 1, Name: "vllm", CmdLine: "vllm serve Qwen/Qwen2.5-7B-Instruct"},
		{PID: 2, Name: "qwen", CmdLine: "qwen --model Qwen/Qwen2.5"},
	}
	results := ps.matchProcesses(rule, procs)
	if len(results) != 1 || results[0].Process == nil || results[0].Process.PID != 2 {
		t.Fatalf("Qwen CLI matches = %#v, want only PID 2", results)
	}
}

func TestIDEHelperGuardLeavesCopilotCLIMatchable(t *testing.T) {
	ps := NewProcessScanner()
	ps.Configure(model.DiscoveryConfig{Process: model.ProcessFilterConfig{
		IDEExtensionMarkers: []string{"/extensions/", "/.vscode/", "/.cursor/"},
	}})
	procs := []model.ProcessInfo{
		{
			PID: 1, Name: "node",
			CmdLine:    "node /usr/local/lib/node_modules/@github/copilot/index.js --allow-all-tools",
			Executable: "/usr/local/lib/node_modules/@github/copilot/index.js",
		},
		{
			PID: 2, Name: "node",
			CmdLine:    "node /home/user/.vscode/extensions/github.copilot/dist/index.js",
			Executable: "/home/user/.vscode/extensions/github.copilot/dist/index.js",
		},
	}
	rule := model.AgentRule{
		Name: "github-copilot-cli", Category: "cli_agent", MinConfidence: "possible",
		Process: &model.ProcessRule{
			MatchLogic: "or",
			CmdPatterns: []model.PatternRule{{
				Type:  "regex",
				Value: `(?:^|/)(?:node_modules|\.npm|nvm/versions/node/[^/]+/lib/node_modules)/(?:@github/copilot|@github/copilot-[a-z0-9-]+)/(?:index|dist/index)\.js(?:\s|$)`,
			}},
		},
	}
	results := ps.matchProcesses(rule, procs)
	if len(results) != 1 || results[0].Category != "cli_agent" {
		t.Fatalf("Copilot CLI matches = %#v", results)
	}
}

func TestProcessFilterDropsBrowserHelpersAndKeepsPrimaryApps(t *testing.T) {
	ps := NewProcessScanner()
	ps.Configure(model.DiscoveryConfig{Process: model.ProcessFilterConfig{
		HelperPathMarkers: []string{
			"/contents/frameworks/",
			"/contents/resources/",
			"/contents/xpcservices/",
			"/updater.app/contents/macos/updater",
			"/extension-host/",
			"/usr/libexec/com.apple.safari.",
			"/safarishared.framework/",
			"/safarisafebrowsing.framework/",
		},
	}})
	procs := []model.ProcessInfo{
		{
			PID: 1, Name: "Google Chrome",
			CmdLine:    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			Executable: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		},
		{
			PID: 2, Name: "Google Chrome Helper",
			CmdLine:    "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper --type=renderer",
			Executable: "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper",
		},
		{
			PID: 3, Name: "Safari",
			CmdLine:    "/Applications/Safari.app/Contents/MacOS/Safari",
			Executable: "/Applications/Safari.app/Contents/MacOS/Safari",
		},
		{
			PID: 4, Name: "com.apple.Safari.SearchHelper",
			CmdLine:    "/System/Library/PrivateFrameworks/SafariShared.framework/Versions/A/XPCServices/com.apple.Safari.SearchHelper.xpc/Contents/MacOS/com.apple.Safari.SearchHelper",
			Executable: "/System/Library/PrivateFrameworks/SafariShared.framework/Versions/A/XPCServices/com.apple.Safari.SearchHelper.xpc/Contents/MacOS/com.apple.Safari.SearchHelper",
		},
		{
			PID: 5, Name: "com.apple.Safari.SafeBrowsing.Service",
			CmdLine:    "/System/Library/PrivateFrameworks/SafariSafeBrowsing.framework/Versions/A/com.apple.Safari.SafeBrowsing.Service",
			Executable: "/System/Library/PrivateFrameworks/SafariSafeBrowsing.framework/Versions/A/com.apple.Safari.SafeBrowsing.Service",
		},
		{
			PID: 6, Name: "node",
			CmdLine:    "/Applications/ChatGPT.app/Contents/Resources/cua_node/bin/node",
			Executable: "/Applications/ChatGPT.app/Contents/Resources/cua_node/bin/node",
		},
		{
			PID: 7, Name: "Updater",
			CmdLine:    "/Users/example/Library/Caches/com.openai.codex/org.sparkle-project.Sparkle/Launcher/cache/Updater.app/Contents/MacOS/Updater",
			Executable: "/Users/example/Library/Caches/com.openai.codex/org.sparkle-project.Sparkle/Launcher/cache/Updater.app/Contents/MacOS/Updater",
		},
		{
			PID: 8, Name: "ChatGPT for Chrome",
			CmdLine:    "/Users/example/.codex/plugins/cache/openai-bundled/chrome/latest/extension-host/macos/arm64/ChatGPT for Chrome",
			Executable: "/Users/example/.codex/plugins/cache/openai-bundled/chrome/latest/extension-host/macos/arm64/ChatGPT for Chrome",
		},
	}
	filtered := ps.filterProcesses(procs)
	if len(filtered) != 2 || filtered[0].Name != "Google Chrome" || filtered[1].Name != "Safari" {
		t.Fatalf("filtered browser processes = %#v", filtered)
	}
}

func TestGoogleChromeRuleDoesNotMatchGenericChromiumRuntimes(t *testing.T) {
	rules, err := rule.NewLoader().LoadFile(filepath.Join("..", "..", "rules", "agents.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	scanner := NewProcessScanner()
	scanner.SetSnapshot([]model.ProcessInfo{
		{
			PID:        101,
			Name:       "chrome-headless-shell",
			CmdLine:    "/root/.cache/puppeteer/chrome-headless-shell/chrome-headless-shell --headless",
			Executable: "/root/.cache/puppeteer/chrome-headless-shell/chrome-headless-shell",
		},
		{
			PID:        102,
			Name:       "chrome",
			CmdLine:    "/root/.cache/ms-playwright/chromium-1260/chrome-linux64/chrome --headless",
			Executable: "/root/.cache/ms-playwright/chromium-1260/chrome-linux64/chrome",
		},
		{
			PID:        103,
			Name:       "chrome",
			CmdLine:    "/opt/google/chrome/chrome",
			Executable: "/opt/google/chrome/chrome",
		},
	})
	agents, err := scanner.ScanSnapshot(rules.Agents)
	if err != nil {
		t.Fatal(err)
	}
	var chrome []model.DiscoveredAgent
	for _, agent := range agents {
		if agent.Name == "google-chrome" {
			chrome = append(chrome, agent)
		}
	}
	if len(chrome) != 1 || chrome[0].Process == nil ||
		chrome[0].Process.Executable != "/opt/google/chrome/chrome" {
		t.Fatalf("Google Chrome matches = %#v", chrome)
	}
}
