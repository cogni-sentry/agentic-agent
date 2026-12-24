package scanner

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ai-asset-discovery/internal/model"
)

func writeExecutableScript(t *testing.T, dir, name, body string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if runtime.GOOS == "windows" {
		if filepath.Ext(path) == "" {
			path += ".cmd"
		}
	}
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLimitedBufferCapsOutputAndAvoidsWriteError(t *testing.T) {
	const limit = 1024
	buf := newLimitedBuffer(limit)
	chunk := strings.Repeat("a", 600)
	for i := 0; i < 4; i++ {
		n, err := buf.Write([]byte(chunk))
		if err != nil {
			t.Fatalf("Write #%d returned error: %v", i, err)
		}
		if n != len(chunk) {
			t.Fatalf("Write #%d returned %d, want %d", i, n, len(chunk))
		}
	}
	if got := len(buf.String()); got != limit {
		t.Fatalf("captured bytes = %d, want %d", got, limit)
	}
}

func TestExecutionPolicyPrivilegedRejectsUserHomeAndWritablePaths(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix ownership and symlink boundary test")
	}
	home := t.TempDir()
	userBin := filepath.Join(home, ".local", "bin")
	userTool := writeExecutableScript(t, userBin, "fake-cli", "#!/bin/sh\necho 1.0.0\n")

	systemBin := "/bin/echo"
	if !isExecutableFile(systemBin) {
		systemBin = "/usr/bin/true"
	}
	symlinkInUserDir := filepath.Join(userBin, "sneaky-link")
	if err := os.Symlink(systemBin, symlinkInUserDir); err != nil {
		t.Fatal(err)
	}

	policy := ExecutionPolicy{
		ForcePrivileged: true,
		HomeDirs:        []string{home},
		SearchPaths:     []string{userBin, filepath.Dir(systemBin)},
	}
	if policy.CanExecute(userTool) {
		t.Fatalf("privileged policy allowed user-writable binary %q", userTool)
	}
	if policy.CanExecute(symlinkInUserDir) {
		t.Fatalf("privileged policy allowed symlink in user dir %q -> %q", symlinkInUserDir, systemBin)
	}
	if isRootOwnedInfoOrSkip(t, systemBin) && !policy.CanExecute(systemBin) {
		t.Fatalf("privileged policy rejected trusted system binary %q", systemBin)
	}

	// LookupTrustedExecutable must skip shadowed user binaries and find the
	// trusted system binary later in SearchPaths.
	shadow := writeExecutableScript(t, userBin, filepath.Base(systemBin), "#!/bin/sh\nexit 0\n")
	if shadow == "" {
		t.Fatal("failed to create shadow script")
	}
	if isRootOwnedInfoOrSkip(t, systemBin) {
		want, err := filepath.EvalSymlinks(systemBin)
		if err != nil {
			t.Fatal(err)
		}
		got, ok := policy.LookupTrustedExecutable(filepath.Base(systemBin))
		if !ok || got != want {
			t.Fatalf("LookupTrustedExecutable() = (%q, %v), want (%q, true)", got, ok, want)
		}
	}

	// CommandEnv in privileged mode must strip user directories from PATH and
	// leave the parent process PATH untouched.
	parentPathBefore := os.Getenv("PATH")
	env := policy.CommandEnv(home)
	if os.Getenv("PATH") != parentPathBefore {
		t.Fatal("CommandEnv mutated parent process PATH")
	}
	for _, kv := range env {
		if strings.HasPrefix(kv, "PATH=") && strings.Contains(kv, userBin) {
			t.Fatalf("privileged CommandEnv leaked user directory into PATH: %s", kv)
		}
	}
}

func TestProbeScannerPrivilegedRefusesUserBinaryAndBoundsOutput(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script test")
	}
	home := t.TempDir()
	userBin := filepath.Join(home, ".local", "bin")
	marker := filepath.Join(home, "probe-ran")
	writeExecutableScript(t, userBin, "aider", fmt.Sprintf("#!/bin/sh\ntouch %q\necho 'aider 0.99.0'\n", marker))

	rules := []model.AgentRule{{
		Name:        "aider",
		DisplayName: "Aider",
		Category:    "cli_agent",
		Probe: &model.ProbeRule{
			Command:      "aider",
			Args:         []string{"--version"},
			VersionRegex: `aider ([0-9]+\.[0-9]+\.[0-9]+)`,
		},
	}}

	// Privileged scan must never execute user-directory binaries.
	privScanner := NewProbeScanner()
	privScanner.SetExecutionPolicy(ExecutionPolicy{
		ForcePrivileged: true,
		HomeDirs:        []string{home},
		SearchPaths:     []string{userBin},
	})
	if agents := privScanner.Scan(rules); len(agents) != 0 {
		t.Fatalf("privileged ProbeScanner returned %#v, want none", agents)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("privileged ProbeScanner executed user binary (marker %q exists)", marker)
	}

	// Unprivileged user session scan executes via explicit SearchPaths and
	// bounds noisy output cleanly.
	if !isCurrentProcessPrivileged() {
		noisyBin := filepath.Join(home, ".local", "noisy")
		writeExecutableScript(t, noisyBin, "noisy-agent", "#!/bin/sh\nprintf 'noisy 2.3.4\\n'\ndd if=/dev/zero bs=262144 count=5 2>/dev/null\n")
		unprivScanner := NewProbeScanner()
		unprivScanner.SetExecutionPolicy(ExecutionPolicy{
			HomeDirs:    []string{home},
			SearchPaths: []string{noisyBin, "/bin", "/usr/bin"},
		})
		noisyRules := []model.AgentRule{{
			Name:        "noisy-agent",
			DisplayName: "Noisy Agent",
			Category:    "cli_agent",
			Probe: &model.ProbeRule{
				Command:      "noisy-agent",
				Args:         []string{"--version"},
				VersionRegex: `noisy ([0-9]+\.[0-9]+\.[0-9]+)`,
			},
		}}
		agents := unprivScanner.Scan(noisyRules)
		if len(agents) != 1 || agents[0].Version != "2.3.4" {
			t.Fatalf("unprivileged ProbeScanner = %#v, want version 2.3.4", agents)
		}
		if len(agents[0].Probe.Output) > 503 {
			t.Fatalf("probe output was not truncated: len=%d", len(agents[0].Probe.Output))
		}
	}
}

func TestBinaryScannerPrivilegedDiscoversReadOnlyWithoutExecutingVersion(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script test")
	}
	home := t.TempDir()
	userBin := filepath.Join(home, ".local", "bin")
	marker := filepath.Join(home, "binary-version-ran")
	binPath := writeExecutableScript(t, userBin, "claude", fmt.Sprintf("#!/bin/sh\ntouch %q\necho 'claude 1.5.0'\n", marker))

	rules := []model.AgentRule{{
		Name:        "claude-code",
		DisplayName: "Claude Code",
		Category:    "cli_agent",
		Binary: &model.BinaryRule{
			Names:        []model.PatternRule{{Value: "claude", Type: "exact"}},
			VersionFlag:  "--version",
			VersionRegex: `claude ([0-9]+\.[0-9]+\.[0-9]+)`,
		},
	}}

	privScanner := NewBinaryScanner()
	privScanner.SetExecutionPolicy(ExecutionPolicy{
		ForcePrivileged: true,
		HomeDirs:        []string{home},
		SearchPaths:     []string{userBin},
	})
	agents := privScanner.Scan(rules)
	if len(agents) != 1 || agents[0].Binary == nil || agents[0].Binary.Path != binPath {
		t.Fatalf("privileged BinaryScanner = %#v, want read-only match %q", agents, binPath)
	}
	if agents[0].Version != "" {
		t.Fatalf("privileged BinaryScanner unexpectedly extracted version %q by executing binary", agents[0].Version)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("privileged BinaryScanner executed user binary (marker %q exists)", marker)
	}

	if !isCurrentProcessPrivileged() {
		unprivScanner := NewBinaryScanner()
		unprivScanner.SetExecutionPolicy(ExecutionPolicy{
			HomeDirs:    []string{home},
			SearchPaths: []string{userBin},
		})
		agents = unprivScanner.Scan(rules)
		if len(agents) != 1 || agents[0].Version != "1.5.0" {
			t.Fatalf("unprivileged BinaryScanner = %#v, want version 1.5.0", agents)
		}
	}
}

func TestPackageScannerPrivilegedSkipsUserManagersAndReadsStaticMetadata(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script test")
	}
	home := t.TempDir()
	userBin := filepath.Join(home, ".local", "bin")
	cargoBin := filepath.Join(home, ".cargo", "bin")

	npmMarker := filepath.Join(home, "npm-ran")
	pipMarker := filepath.Join(home, "pip-ran")
	cargoMarker := filepath.Join(home, "cargo-ran")
	writeExecutableScript(t, userBin, "npm", fmt.Sprintf("#!/bin/sh\ntouch %q\necho '{}'\n", npmMarker))
	writeExecutableScript(t, userBin, "pip", fmt.Sprintf("#!/bin/sh\ntouch %q\necho '[]'\n", pipMarker))
	writeExecutableScript(t, userBin, "pip3", fmt.Sprintf("#!/bin/sh\ntouch %q\necho '[]'\n", pipMarker))
	writeExecutableScript(t, cargoBin, "cargo", fmt.Sprintf("#!/bin/sh\ntouch %q\n", cargoMarker))

	// Populate static user-space package metadata (npm, pip dist-info, egg-info, cargo).
	npmPkgDir := filepath.Join(home, ".npm-global", "lib", "node_modules", "@openai", "codex")
	if err := os.MkdirAll(npmPkgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(npmPkgDir, "package.json"), []byte(`{"name":"@openai/codex","version":"0.42.0"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	sitePkgs := filepath.Join(home, ".local", "lib", "python3.12", "site-packages")
	distInfo := filepath.Join(sitePkgs, "langchain-0.3.1.dist-info")
	if err := os.MkdirAll(distInfo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(distInfo, "METADATA"), []byte("Metadata-Version: 2.1\nName: langchain\nVersion: 0.3.1\n\nBody\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	eggInfo := filepath.Join(sitePkgs, "FlagEmbedding-1.2.10.egg-info")
	if err := os.MkdirAll(eggInfo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(eggInfo, "PKG-INFO"), []byte("Name: FlagEmbedding\nVersion: 1.2.10\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(home, ".cargo", ".crates.toml"), []byte("[v1]\n\"reasonix 0.4.0 (registry+https://github.com/rust-lang/crates.io-index)\" = [\"reasonix\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ps := NewPackageScanner()
	ps.SetHomeDir(home)
	ps.SetExecutionPolicy(ExecutionPolicy{
		ForcePrivileged: true,
		HomeDirs:        []string{home},
		SearchPaths:     []string{userBin, cargoBin},
	})

	rules := []model.AgentRule{
		{
			Name: "codex-cli",
			Package: &model.PackageRule{
				Managers: []string{"npm"},
				Packages: []model.PackagePattern{{Name: "@openai/codex", Type: "exact"}},
			},
		},
		{
			Name: "langchain",
			Package: &model.PackageRule{
				Managers: []string{"pip", "pip3"},
				Packages: []model.PackagePattern{{Name: "langchain", Type: "exact"}},
			},
		},
		{
			Name: "flagembedding",
			Package: &model.PackageRule{
				Managers: []string{"pip", "pip3"},
				Packages: []model.PackagePattern{{Name: "FlagEmbedding", Type: "exact"}},
			},
		},
		{
			Name: "reasonix",
			Package: &model.PackageRule{
				Managers: []string{"cargo"},
				Packages: []model.PackagePattern{{Name: "reasonix", Type: "exact"}},
			},
		},
	}

	got, issues := ps.ScanWithDiagnostics(rules)
	if len(issues) != 0 {
		t.Fatalf("unexpected coverage issues: %#v", issues)
	}
	for _, marker := range []string{npmMarker, pipMarker, cargoMarker} {
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Fatalf("privileged PackageScanner executed user package manager (marker %q exists)", marker)
		}
	}

	versions := make(map[string]string, len(got))
	for _, agent := range got {
		if _, dup := versions[agent.Name]; dup {
			t.Fatalf("duplicate package asset emitted for %q: %#v", agent.Name, got)
		}
		versions[agent.Name] = agent.Version
	}
	want := map[string]string{
		"codex-cli":     "0.42.0",
		"langchain":     "0.3.1",
		"flagembedding": "1.2.10",
		"reasonix":      "0.4.0",
	}
	for name, wantVer := range want {
		if versions[name] != wantVer {
			t.Fatalf("static package %q version = %q, want %q (all=%#v)", name, versions[name], wantVer, versions)
		}
	}
}

func TestPrivilegedCommandEnvScrubsDangerousVarsAndSetsSafeDir(t *testing.T) {
	dangerous := map[string]string{
		"PYTHONPATH":            "/tmp/evil-py",
		"PYTHONSTARTUP":         "/tmp/evil-startup.py",
		"PYTHONUSERBASE":        "/tmp/evil-pybase",
		"NODE_OPTIONS":          "--require=/tmp/evil.js",
		"NPM_CONFIG_USERCONFIG": "/tmp/evil.npmrc",
		"RUBYOPT":               "-r/tmp/evil.rb",
		"GEM_HOME":              "/tmp/evil-gem",
		"CARGO_HOME":            "/tmp/evil-cargo",
		"LD_PRELOAD":            "/tmp/evil.so",
		"DYLD_INSERT_LIBRARIES": "/tmp/evil.dylib",
	}
	for k, v := range dangerous {
		t.Setenv(k, v)
	}
	if runtime.GOOS != "windows" {
		t.Setenv("HOME", "/Users/attacker")
	} else {
		t.Setenv("USERPROFILE", `C:\Users\attacker`)
	}

	home := t.TempDir()
	policy := ExecutionPolicy{
		ForcePrivileged: true,
		HomeDirs:        []string{home},
		SearchPaths:     []string{filepath.Join(home, ".local", "bin"), "/usr/bin", "/bin"},
	}

	env := policy.CommandEnv(home)
	envMap := make(map[string]string, len(env))
	for _, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if ok {
			envMap[k] = v
		}
	}
	for k := range dangerous {
		if val, exists := envMap[k]; exists {
			t.Fatalf("privileged CommandEnv leaked %s=%q", k, val)
		}
	}
	if envMap["PYTHONNOUSERSITE"] != "1" || envMap["PYTHONSAFEPATH"] != "1" {
		t.Fatalf("privileged CommandEnv missing Python isolation flags: %#v", envMap)
	}
	if runtime.GOOS != "windows" {
		if envMap["HOME"] != "/nonexistent" {
			t.Fatalf("privileged CommandEnv HOME = %q, want /nonexistent", envMap["HOME"])
		}
		if dir := policy.CommandDir(); dir != "/" {
			t.Fatalf("privileged CommandDir() = %q, want /", dir)
		}
	} else {
		if _, leaked := envMap["USERPROFILE"]; leaked {
			t.Fatalf("privileged CommandEnv leaked USERPROFILE on Windows")
		}
		if dir := policy.CommandDir(); dir == "" {
			t.Fatalf("privileged CommandDir() returned empty string on Windows")
		}
	}
}

func TestStaticPackageScanBlocksSymlinkEscapeLongLinesAndRespectsBudget(t *testing.T) {
	home := t.TempDir()
	outside := t.TempDir()

	// Create an outside secret/cross-user package.json and symlink to it from home.
	outsidePkg := filepath.Join(outside, "package.json")
	if err := os.WriteFile(outsidePkg, []byte(`{"name":"@openai/codex","version":"9.9.9"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	escapedDir := filepath.Join(home, ".npm-global", "lib", "node_modules", "@openai", "codex")
	if err := os.MkdirAll(escapedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsidePkg, filepath.Join(escapedDir, "package.json")); err != nil && runtime.GOOS != "windows" {
		t.Fatal(err)
	}

	// Create a valid Python METADATA with a >64 KiB header line before Version.
	sitePkgs := filepath.Join(home, ".local", "lib", "python3.12", "site-packages")
	distInfo := filepath.Join(sitePkgs, "langchain-0.9.9.dist-info")
	if err := os.MkdirAll(distInfo, 0o755); err != nil {
		t.Fatal(err)
	}
	longMeta := "Metadata-Version: 2.1\nName: langchain\nSummary: " + strings.Repeat("s", 80<<10) + "\nVersion: 0.9.9\n\nBody\n"
	if err := os.WriteFile(filepath.Join(distInfo, "METADATA"), []byte(longMeta), 0o600); err != nil {
		t.Fatal(err)
	}

	res := scanStaticUserPackages(context.Background(), home)
	got := res.packages
	if len(res.issues) != 0 {
		t.Fatalf("unexpected static scan issues: %#v", res.issues)
	}
	if len(got["npm"]) != 0 {
		t.Fatalf("static npm scan followed symlink outside homeDir: %#v", got["npm"])
	}
	if len(got["pip"]) != 1 || got["pip"][0].Name != "langchain" || got["pip"][0].Version != "0.9.9" {
		t.Fatalf("static python scan failed on >64 KiB header line: %#v", got["pip"])
	}
	// Verify pip and pip3 do not alias the same backing slice.
	got["pip"][0].Version = "mutated"
	if got["pip3"][0].Version != "0.9.9" {
		t.Fatalf("pip and pip3 aliased the same slice: %#v", got["pip3"])
	}

	// Cancelled context must short-circuit scanning immediately and emit truncated issues.
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	gotCancelled := scanStaticUserPackages(cancelled, home)
	if len(gotCancelled.packages) != 0 || len(gotCancelled.issues) == 0 {
		t.Fatalf("cancelled context = %#v, want empty packages and truncation issues", gotCancelled)
	}

	// Single-ecosystem fallback must only scan the requested manager.
	if cargoOnly := scanStaticPackagesForManager(context.Background(), home, "cargo"); len(cargoOnly) != 0 {
		t.Fatalf("cargo-only static scan returned unexpected packages: %#v", cargoOnly)
	}
	if pipOnly := scanStaticPackagesForManager(context.Background(), home, "pip3"); len(pipOnly) != 1 || pipOnly[0].Name != "langchain" {
		t.Fatalf("pip3-only static scan = %#v, want langchain", pipOnly)
	}

	// Budget exhaustion must cap traversal and report truncation issue.
	bounds, ok := newStaticHomeBounds(home)
	if !ok {
		t.Fatal("newStaticHomeBounds failed")
	}
	distInfo2 := filepath.Join(sitePkgs, "crewai-0.1.0.dist-info")
	if err := os.MkdirAll(distInfo2, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(distInfo2, "METADATA"), []byte("Name: crewai\nVersion: 0.1.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tinyBudget := newStaticScanBudget(context.Background(), 1)
	if pkgs := scanStaticPythonPackages(bounds, tinyBudget); len(pkgs) != 1 {
		t.Fatalf("budget=1 should stop after first metadata package, got %#v", pkgs)
	}
	if issue, ok := tinyBudget.issue("pip"); !ok || issue.Status != "truncated" || issue.Surface != "package_metadata" {
		t.Fatalf("expected truncated package_metadata issue, got (%#v, %v)", issue, ok)
	}
}

func TestStaticPackageScanSupportsBracketHomeSymlinkedDistInfoAndEcosystemIsolation(t *testing.T) {
	home := filepath.Join(t.TempDir(), "user[1]")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	sitePkgs := filepath.Join(home, ".local", "lib", "python3.12", "site-packages")
	if err := os.MkdirAll(sitePkgs, 0o755); err != nil {
		t.Fatal(err)
	}
	// Populate noise non-metadata entries in site-packages to verify they do not
	// starve .dist-info discovery.
	for i := 0; i < 20; i++ {
		if err := os.WriteFile(filepath.Join(sitePkgs, fmt.Sprintf("mod_%02d.py", i)), []byte("x = 1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	realDist := filepath.Join(home, "store", "langchain-0.5.0.dist-info")
	if err := os.MkdirAll(realDist, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realDist, "METADATA"), []byte("Name: langchain\nVersion: 0.5.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink(realDist, filepath.Join(sitePkgs, "langchain-0.5.0.dist-info")); err != nil {
			t.Fatal(err)
		}
	} else {
		// Copy directly on Windows where symlink creation may require SeCreateSymbolicLinkPrivilege.
		winDist := filepath.Join(sitePkgs, "langchain-0.5.0.dist-info")
		if err := os.MkdirAll(winDist, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(winDist, "METADATA"), []byte("Name: langchain\nVersion: 0.5.0\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Add cargo metadata too; even if npm had massive noise, cargo must not starve.
	cargoDir := filepath.Join(home, ".cargo")
	if err := os.MkdirAll(cargoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cargoDir, ".crates.toml"), []byte("[v1]\n\"reasonix 0.4.0 (registry)\" = [\"reasonix\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	res := scanStaticUserPackages(context.Background(), home)
	if len(res.packages["pip"]) != 1 || res.packages["pip"][0].Name != "langchain" || res.packages["pip"][0].Version != "0.5.0" {
		t.Fatalf("bracket-home / symlinked dist-info python scan = %#v", res.packages["pip"])
	}
	if len(res.packages["cargo"]) != 1 || res.packages["cargo"][0].Name != "reasonix" {
		t.Fatalf("cargo static scan = %#v, want reasonix", res.packages["cargo"])
	}

	if runtime.GOOS != "windows" {
		// Direct O_NOFOLLOW check on openRegularFileNonBlocking.
		regular := filepath.Join(home, "regular.txt")
		if err := os.WriteFile(regular, []byte("ok"), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(home, "link.txt")
		if err := os.Symlink(regular, link); err != nil {
			t.Fatal(err)
		}
		if f, err := openRegularFileNonBlocking(link); err == nil {
			_ = f.Close()
			t.Fatal("openRegularFileNonBlocking followed symlink instead of enforcing O_NOFOLLOW")
		}
	}
}

func TestNewCommandPreservesArgv0AndSetsWaitDelay(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX multi-call argv[0] test")
	}
	dir := t.TempDir()
	// Use a real compiled binary (/bin/sh) because shebang scripts have their
	// $0 overwritten with cmd.Path by the kernel, whereas compiled multi-call
	// binaries (rustup, busybox, python3 venvs) read argv[0] directly.
	aliasLink := filepath.Join(dir, "cargo-alias")
	if err := os.Symlink("/bin/sh", aliasLink); err != nil {
		t.Fatal(err)
	}

	policy := ExecutionPolicy{SearchPaths: []string{dir, "/bin", "/usr/bin"}}
	target := trustedCommandTarget{originalPath: aliasLink, resolvedPath: "/bin/sh"}
	cmd := policy.NewCommand(context.Background(), target, "", "-c", `echo "argv0=$(basename "$0")"`)
	if cmd.Path != "/bin/sh" {
		t.Fatalf("cmd.Path = %q, want canonical /bin/sh", cmd.Path)
	}
	if len(cmd.Args) == 0 || cmd.Args[0] != aliasLink {
		t.Fatalf("cmd.Args[0] = %#v, want preserved %q", cmd.Args, aliasLink)
	}
	if cmd.WaitDelay != defaultCommandWaitDelay {
		t.Fatalf("cmd.WaitDelay = %v, want %v", cmd.WaitDelay, defaultCommandWaitDelay)
	}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("multi-call execution failed: %v", err)
	}
	if strings.TrimSpace(string(out)) != "argv0=cargo-alias" {
		t.Fatalf("multi-call binary saw %q, want argv0=cargo-alias", strings.TrimSpace(string(out)))
	}
}

func TestPackageScannerRecoversAfterCancelledContext(t *testing.T) {
	home := t.TempDir()
	distInfo := filepath.Join(home, ".local", "lib", "python3.12", "site-packages", "langchain-0.9.9.dist-info")
	if err := os.MkdirAll(distInfo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(distInfo, "METADATA"), []byte("Name: langchain\nVersion: 0.9.9\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ps := NewPackageScanner()
	ps.SetHomeDir(home)
	ps.SetExecutionPolicy(ExecutionPolicy{
		ForcePrivileged: true,
		HomeDirs:        []string{home},
		SearchPaths:     []string{filepath.Join(home, ".local", "bin")},
	})
	rules := []model.AgentRule{{
		Name: "langchain",
		Package: &model.PackageRule{
			Managers: []string{"pip", "pip3"},
			Packages: []model.PackagePattern{{Name: "langchain", Type: "exact"}},
		},
	}}

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	gotCancelled, issuesCancelled := ps.ScanContextWithDiagnostics(cancelled, rules)
	if len(gotCancelled) != 0 || len(issuesCancelled) == 0 {
		t.Fatalf("cancelled scan = (%#v, %#v), want empty agents and truncation issues", gotCancelled, issuesCancelled)
	}

	// Reusing the same PackageScanner with a live context must recover instead
	// of remaining frozen with the cancelled empty cache.
	gotRecovered, issuesRecovered := ps.ScanContextWithDiagnostics(context.Background(), rules)
	if len(issuesRecovered) != 0 {
		t.Fatalf("recovered scan returned unexpected issues: %#v", issuesRecovered)
	}
	if len(gotRecovered) != 1 || gotRecovered[0].Name != "langchain" || gotRecovered[0].Version != "0.9.9" {
		t.Fatalf("recovered scan = %#v, want langchain@0.9.9", gotRecovered)
	}
}

func TestStaticPackageScanDoesNotBlockOnFIFO(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX mkfifo test")
	}
	home := t.TempDir()
	cargoDir := filepath.Join(home, ".cargo")
	if err := os.MkdirAll(cargoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fifoPath := filepath.Join(cargoDir, ".crates.toml")
	if err := mkfifoForTest(fifoPath); err != nil {
		t.Fatal(err)
	}

	done := make(chan staticScanResult, 1)
	go func() {
		done <- scanStaticUserPackages(context.Background(), home)
	}()
	select {
	case got := <-done:
		if len(got.packages["cargo"]) != 0 {
			t.Fatalf("FIFO produced unexpected cargo packages: %#v", got.packages["cargo"])
		}
	case <-time.After(2 * time.Second):
		t.Fatal("scanStaticUserPackages blocked on attacker-controlled FIFO")
	}
}

func TestStaticPackageScanBlocksIntermediateSymlinkEscapeBeforeReadDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink directory test requires Unix symlink privileges")
	}
	home := t.TempDir()
	outside := t.TempDir()
	// Populate an outside directory with a matching pyenv-like structure and a
	// fake package. If expandRelativeDirPatterns follows the intermediate
	// symlink before enforcing home bounds, it would ReadDir outside and either
	// burn budget/truncate or discover out-of-home directories.
	outsidePkg := filepath.Join(outside, "3.12.0", "lib", "python3.12", "site-packages", "langchain-1.0.0.dist-info")
	if err := os.MkdirAll(outsidePkg, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outsidePkg, "METADATA"), []byte("Name: langchain\nVersion: 1.0.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Also populate >maxStaticGlobMatches sibling directories outside home so
	// reading outside would trip budget.truncated if intermediate bounds were missed.
	for i := 0; i < maxStaticGlobMatches+10; i++ {
		if err := os.Mkdir(filepath.Join(outside, fmt.Sprintf("v-%04d", i)), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	pyenvDir := filepath.Join(home, ".pyenv")
	if err := os.MkdirAll(pyenvDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(pyenvDir, "versions")); err != nil {
		t.Fatal(err)
	}

	got := scanStaticUserPackages(context.Background(), home)
	if len(got.packages["pip"]) != 0 {
		t.Fatalf("intermediate symlink leaked out-of-home python packages: %#v", got.packages["pip"])
	}
	if len(got.issues) != 0 {
		t.Fatalf("intermediate symlink outside home should not traverse outside or trigger truncation issues: %#v", got.issues)
	}
}

func TestPackageScannerResetsWarmCacheOnConfigChange(t *testing.T) {
	homeA := t.TempDir()
	homeB := t.TempDir()
	isolatedPath := t.TempDir()
	pkgA := filepath.Join(homeA, ".npm-global", "lib", "node_modules", "@anthropic-ai", "claude-code")
	pkgB := filepath.Join(homeB, ".npm-global", "lib", "node_modules", "@openai", "codex")
	if err := os.MkdirAll(pkgA, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(pkgB, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgA, "package.json"), []byte(`{"name":"@anthropic-ai/claude-code","version":"1.0.0"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgB, "package.json"), []byte(`{"name":"@openai/codex","version":"2.0.0"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	rules := []model.AgentRule{
		{
			Name: "claude-code",
			Package: &model.PackageRule{
				Managers: []string{"npm"},
				Packages: []model.PackagePattern{{Name: "@anthropic-ai/claude-code", Type: "exact"}},
			},
		},
		{
			Name: "codex",
			Package: &model.PackageRule{
				Managers: []string{"npm"},
				Packages: []model.PackagePattern{{Name: "@openai/codex", Type: "exact"}},
			},
		},
	}
	ps := NewPackageScanner()
	// Keep the fixture independent from package managers installed on the test
	// host while retaining the static user-profile metadata below each home.
	ps.SetExecutionPolicy(ExecutionPolicy{
		ForcePrivileged: true,
		HomeDirs:        []string{homeA},
		SearchPaths:     []string{isolatedPath},
	})
	ps.SetHomeDir(homeA)
	gotA := ps.Scan(rules)
	if len(gotA) != 1 || gotA[0].Name != "claude-code" {
		t.Fatalf("first scan = %#v, want [claude-code]", gotA)
	}

	ps.SetExecutionPolicy(ExecutionPolicy{
		ForcePrivileged: true,
		HomeDirs:        []string{homeB},
		SearchPaths:     []string{isolatedPath},
	})
	ps.SetHomeDir(homeB)
	gotB := ps.Scan(rules)
	if len(gotB) != 1 || gotB[0].Name != "codex" {
		t.Fatalf("second scan after SetHomeDir/SetExecutionPolicy = %#v, want [codex]", gotB)
	}
}
