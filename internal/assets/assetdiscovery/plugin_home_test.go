package assetdiscovery

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	assetplugin "github.com/ai-asset-discovery/plugin"

	"agentic-agent/internal/assets"
	"agentic-agent/internal/telemetry"
)

func TestNormalizeHomeDirectoriesDeduplicatesAndRejectsFiles(t *testing.T) {
	root := t.TempDir()
	first := filepath.Join(root, "first")
	second := filepath.Join(root, "second")
	if err := os.MkdirAll(first, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(second, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, "not-a-home")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := normalizeHomeDirectories([]string{first, first, "" + second, file, filepath.Join(root, "missing")})
	if len(got) != 2 || !sameExecutablePath(got[0], first) || !sameExecutablePath(got[1], second) {
		t.Fatalf("normalized homes = %#v", got)
	}
}

func TestNewWithHomeDirectoryUsesIsolatedSearchPaths(t *testing.T) {
	home := t.TempDir()
	localBin := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(localBin, 0o755); err != nil {
		t.Fatal(err)
	}
	plugin := newWithHomeDirectory(home)
	if !plugin.homeOnly {
		t.Fatal("test home discovery must disable machine-wide inventory")
	}
	paths := scopedHomeSearchPaths([]string{home})
	if !slices.Contains(paths, home) || !slices.Contains(paths, localBin) {
		t.Fatalf("home-scoped search paths = %#v", paths)
	}
	for _, path := range paths {
		if path == "/usr/bin" || path == "/opt/homebrew/bin" || path == "/usr/local/bin" {
			t.Fatalf("home-scoped search paths leaked machine directory %q", path)
		}
	}
}

func TestMergeDiscoveryResultsDeduplicatesAssetsAndUnionsCoverage(t *testing.T) {
	results := []assetplugin.Result{
		{
			Assets: []assetplugin.Asset{
				{ID: "same", Confidence: "confirmed", AssetType: "process"},
			},
			Coverage: assetplugin.Coverage{
				Complete:     true,
				ScannedRoots: []string{"processes"},
			},
		},
		{
			Assets: []assetplugin.Asset{
				{ID: "same", Confidence: "confirmed", AssetType: "process"},
				{ID: "skill", Confidence: "possible", AssetType: "skill", SkillCount: 2},
			},
			Coverage: assetplugin.Coverage{
				Complete:     false,
				ScannedRoots: []string{"skills"},
				Issues: []assetplugin.ScanIssue{{
					Surface: "skills", Status: "degraded", Reason: "partial",
				}},
			},
		},
	}
	got := mergeDiscoveryResults(results)
	if len(got.Assets) != 2 || got.Summary.TotalAgents != 2 ||
		got.Summary.TotalSkills != 2 || got.Coverage.Complete {
		t.Fatalf("merged result = %#v", got)
	}
	if len(got.Coverage.ScannedRoots) != 2 || len(got.Coverage.Issues) != 1 {
		t.Fatalf("merged coverage = %#v", got.Coverage)
	}
}

func TestFilterGuardOwnProcesses(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	items := []telemetry.AssetSummary{
		{ID: "self", AssetType: "process", Executable: self},
		{ID: "other", AssetType: "process", Executable: filepath.Join(t.TempDir(), "other.exe")},
		{ID: "self-file", AssetType: "file", InstallPath: self},
	}
	got := filterGuardOwnProcesses(items)
	if len(got) != 2 || got[0].ID != "other" || got[1].ID != "self-file" {
		t.Fatalf("filtered assets = %#v", got)
	}
}

func TestClientForHomeUsesIndependentFullScanCaches(t *testing.T) {
	root := t.TempDir()
	first := filepath.Join(root, "first")
	second := filepath.Join(root, "second")
	if err := os.MkdirAll(first, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(second, 0o700); err != nil {
		t.Fatal(err)
	}
	plugin := &Plugin{clients: make(map[string]*assetplugin.Plugin)}
	firstClient := plugin.clientForHome(first)
	secondClient := plugin.clientForHome(second)
	if firstClient == nil || secondClient == nil || firstClient == secondClient {
		t.Fatal("multiple homes must not share a cached discovery client")
	}
}

func TestMergeAssetSummariesCollapsesProcessAndFileEvidence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "codex.exe")
	items := []telemetry.AssetSummary{
		{
			ID: "codex-cli", Name: "codex-cli", DisplayName: "OpenAI Codex CLI",
			AssetType: "file", Category: "cli_agent", AssetClass: "agent",
			InstallPath: path, Confidence: "possible", ConfidenceScore: 40,
			Evidence: []string{filepath.Join(t.TempDir(), ".codex")},
		},
		{
			ID: strings.ToLower(path), Name: "codex-cli", DisplayName: "OpenAI Codex CLI",
			AssetType: "process", Category: "cli_agent", AssetClass: "agent",
			InstallPath: path, Executable: path, PID: 42, Running: true,
			Confidence: "confirmed", ConfidenceScore: 90,
		},
	}
	result := mergeAssetSummaries(items)
	if len(result) != 1 {
		t.Fatalf("merged assets = %#v", result)
	}
	if result[0].AssetType != "process" || result[0].PID != 42 || !result[0].Running ||
		len(result[0].Evidence) != 1 {
		t.Fatalf("merged process asset = %#v", result[0])
	}
	if result[0].Confidence != "confirmed" || result[0].ConfidenceScore != 90 {
		t.Fatalf("process confidence was downgraded: %#v", result[0])
	}
}

func TestMergeAssetSummariesPrefersRuntimeTypeWhenScoresTie(t *testing.T) {
	path := "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
	items := []telemetry.AssetSummary{
		{
			ID: "google-chrome", Name: "google-chrome", DisplayName: "Google Chrome",
			AssetType: "file", Category: "browser", AssetClass: "software",
			InstallPath: path, Confidence: "possible", ConfidenceScore: 40,
		},
		{
			ID: strings.ToLower(path), Name: "google-chrome", DisplayName: "Google Chrome",
			AssetType: "process", Category: "browser", AssetClass: "software",
			Executable: path, PID: 42, Running: true,
			Confidence: "possible", ConfidenceScore: 40,
		},
	}
	result := mergeAssetSummaries(items)
	if len(result) != 1 {
		t.Fatalf("merged assets = %#v", result)
	}
	if result[0].AssetType != "process" || !result[0].Running || result[0].PID != 42 {
		t.Fatalf("runtime identity was downgraded: %#v", result[0])
	}
}

func TestMergeAssetSummariesFoldsPackageIntoUniqueInstallation(t *testing.T) {
	executable := "/usr/local/bin/codex"
	items := []telemetry.AssetSummary{
		{
			ID: executable, Name: "codex-cli", DisplayName: "OpenAI Codex CLI",
			AssetType: "process", Category: "cli_agent", AssetClass: "agent",
			Executable: executable, InstallPath: executable, PID: 42, Running: true,
			Confidence: "confirmed",
		},
		{
			ID: "codex-cli", Name: "codex-cli", DisplayName: "OpenAI Codex CLI",
			AssetType: "package", Category: "cli_agent", AssetClass: "agent",
			Version: "1.2.3", Confidence: "possible",
			Evidence: []string{"@openai/codex@1.2.3"},
		},
	}
	result := mergeAssetSummaries(items)
	if len(result) != 1 || result[0].AssetType != "process" ||
		result[0].Version != "1.2.3" ||
		!slices.Contains(result[0].Evidence, "@openai/codex@1.2.3") {
		t.Fatalf("package-backed process = %#v", result)
	}
}

func TestMergeAssetSummariesKeepsPackageWhenInstallationIsAmbiguous(t *testing.T) {
	items := []telemetry.AssetSummary{
		{
			ID: "/opt/a/codex", Name: "codex-cli", AssetType: "process",
			Category: "cli_agent", AssetClass: "agent", Executable: "/opt/a/codex",
		},
		{
			ID: "/opt/b/codex", Name: "codex-cli", AssetType: "process",
			Category: "cli_agent", AssetClass: "agent", Executable: "/opt/b/codex",
		},
		{
			ID: "codex-cli", Name: "codex-cli", AssetType: "package",
			Category: "cli_agent", AssetClass: "agent",
		},
	}
	result := mergeAssetSummaries(items)
	if len(result) != 3 {
		t.Fatalf("ambiguous installations were merged: %#v", result)
	}
}

func TestFilterAssetsOutsideConfiguredHomes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix user home layout")
	}
	items := []telemetry.AssetSummary{
		{ID: "allowed", InstallPath: "/home/alice/.local/bin/agent"},
		{ID: "other-user", InstallPath: "/root/.local/bin/agent"},
		{ID: "system", Executable: "/usr/local/bin/agent"},
		{ID: "package", AssetType: "package"},
	}
	result := filterAssetsOutsideConfiguredHomes(items, []string{"/home/alice"})
	var ids []string
	for _, item := range result {
		ids = append(ids, item.ID)
	}
	if slices.Contains(ids, "other-user") || len(ids) != 3 {
		t.Fatalf("filtered assets = %#v", result)
	}
}

func TestPathEntriesWithinHomeScopeDropsOtherProfiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix user home layout")
	}
	entries := []string{
		"/usr/local/bin",
		"/home/alice/.local/bin",
		"/root/.local/bin",
		"/home/bob/.cargo/bin",
	}
	got := pathEntriesWithinHomeScope(entries, []string{"/home/alice"})
	want := []string{"/usr/local/bin", "/home/alice/.local/bin"}
	if !slices.Equal(got, want) {
		t.Fatalf("scoped PATH = %#v, want %#v", got, want)
	}
}

func TestScopedSearchPathsDoesNotMutateGlobalPATH(t *testing.T) {
	home := t.TempDir()
	localBin := filepath.Join(home, ".local", "bin")
	cargoBin := filepath.Join(home, ".cargo", "bin")
	if err := os.MkdirAll(localBin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cargoBin, 0o755); err != nil {
		t.Fatal(err)
	}
	before := os.Getenv("PATH")
	ambient := strings.Join([]string{"/usr/bin", "/bin"}, string(os.PathListSeparator))
	got := scopedSearchPaths(ambient, []string{home})
	if os.Getenv("PATH") != before {
		t.Fatalf("scopedSearchPaths mutated process PATH")
	}
	if !slices.Contains(got, localBin) || !slices.Contains(got, cargoBin) {
		t.Fatalf("scopedSearchPaths = %#v, missing user package dirs", got)
	}
}

func TestPrivilegedFullScanDoesNotExecuteUserBinariesOrMutatePATH(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell trap script test")
	}
	home := t.TempDir()
	localBin := filepath.Join(home, ".local", "bin")
	cargoBin := filepath.Join(home, ".cargo", "bin")
	if err := os.MkdirAll(localBin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cargoBin, 0o755); err != nil {
		t.Fatal(err)
	}

	markers := make([]string, 0, 4)
	installTrap := func(dir, name string) {
		t.Helper()
		marker := filepath.Join(home, "executed-"+name)
		markers = append(markers, marker)
		script := fmt.Sprintf("#!/bin/sh\ntouch %q\necho '%s 9.9.9'\n", marker, name)
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	installTrap(localBin, "aider")
	installTrap(localBin, "claude")
	installTrap(localBin, "npm")
	installTrap(cargoBin, "cargo")

	// Static user package metadata should still be discovered read-only.
	npmPkg := filepath.Join(home, ".npm-global", "lib", "node_modules", "@anthropic-ai", "claude-code")
	if err := os.MkdirAll(npmPkg, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(npmPkg, "package.json"), []byte(`{"name":"@anthropic-ai/claude-code","version":"1.2.3"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	pyDist := filepath.Join(home, ".local", "lib", "python3.12", "site-packages", "langchain-0.3.1.dist-info")
	if err := os.MkdirAll(pyDist, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pyDist, "METADATA"), []byte("Name: langchain\nVersion: 0.3.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".cargo", ".crates.toml"), []byte("[v1]\n\"reasonix 0.4.0 (registry+https://github.com/rust-lang/crates.io-index)\" = [\"reasonix\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	const baselinePath = "/usr/bin:/bin"
	t.Setenv("PATH", baselinePath)

	var pathMutated atomic.Bool
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-done:
				return
			default:
				if os.Getenv("PATH") != baselinePath {
					pathMutated.Store(true)
				}
			}
		}
	}()

	plugin := newWithHomeDirectory(home)
	plugin.forcePrivileged = true
	summaries, err := plugin.Scan(context.Background(), assets.ScanFull)
	close(done)
	if err != nil {
		t.Fatal(err)
	}
	if pathMutated.Load() || os.Getenv("PATH") != baselinePath {
		t.Fatalf("Scan mutated global PATH (after=%q, want %q)", os.Getenv("PATH"), baselinePath)
	}
	for _, marker := range markers {
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Fatalf("privileged Scan executed user-controlled binary (marker %q exists)", marker)
		}
	}

	found := make(map[string]telemetry.AssetSummary)
	for _, item := range summaries {
		found[item.Name] = item
	}
	if _, ok := found["aider"]; !ok {
		t.Fatalf("read-only binary aider was not discovered: %#v", summaries)
	}
	if claude, ok := found["claude-code"]; !ok || claude.Version != "1.2.3" {
		t.Fatalf("static claude-code package/binary = %#v, want version 1.2.3", claude)
	}
	if lc, ok := found["langchain"]; !ok || lc.Version != "0.3.1" {
		t.Fatalf("static langchain package = %#v, want version 0.3.1", lc)
	}
	if rx, ok := found["reasonix"]; !ok || rx.Version != "0.4.0" {
		t.Fatalf("static reasonix cargo package = %#v, want version 0.4.0", rx)
	}
}

func TestUnprivilegedFullScanExecutesUserProbeWithoutMutatingPATH(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script test")
	}
	if os.Geteuid() == 0 {
		t.Skip("requires unprivileged user session")
	}
	home := t.TempDir()
	localBin := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(localBin, 0o755); err != nil {
		t.Fatal(err)
	}
	uidFile := filepath.Join(home, "probe-uid")
	script := fmt.Sprintf("#!/bin/sh\n/usr/bin/id -u > %q\necho 'aider 0.88.1'\n", uidFile)
	if err := os.WriteFile(filepath.Join(localBin, "aider"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	const baselinePath = "/usr/bin:/bin"
	t.Setenv("PATH", baselinePath)

	plugin := newWithHomeDirectory(home)
	summaries, err := plugin.Scan(context.Background(), assets.ScanFull)
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("PATH") != baselinePath {
		t.Fatalf("unprivileged Scan mutated global PATH: got %q, want %q", os.Getenv("PATH"), baselinePath)
	}
	rawUID, err := os.ReadFile(uidFile)
	if err != nil {
		t.Fatalf("unprivileged probe did not run: %v", err)
	}
	if strings.TrimSpace(string(rawUID)) != strconv.Itoa(os.Geteuid()) {
		t.Fatalf("probe ran with uid %q, want %d", strings.TrimSpace(string(rawUID)), os.Geteuid())
	}
	var gotAider *telemetry.AssetSummary
	for i := range summaries {
		if summaries[i].Name == "aider" {
			gotAider = &summaries[i]
			break
		}
	}
	if gotAider == nil || gotAider.Version != "0.88.1" {
		t.Fatalf("unprivileged aider discovery = %#v, want version 0.88.1", gotAider)
	}
}
