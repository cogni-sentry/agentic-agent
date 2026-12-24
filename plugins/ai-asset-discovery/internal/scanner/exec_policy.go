package scanner

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	// maxCommandOutputBytes bounds stdout and stderr captured from external CLI
	// tools (probes, package managers, and binary version checks) so a misbehaving
	// or noisy binary cannot exhaust Guard memory.
	maxCommandOutputBytes = 1 << 20 // 1 MiB
	// defaultCommandWaitDelay bounds how long cmd.Run waits for grandchild
	// processes holding stdout/stderr pipes open after a timeout kills the child.
	defaultCommandWaitDelay = 2 * time.Second
)

// trustedCommandTarget pairs the validated caller-visible executable path
// (preserved as argv[0] for multi-call binaries like rustup/busybox and PEP 405
// Python venvs) with the canonical symlink-resolved binary executed by the OS.
type trustedCommandTarget struct {
	originalPath string
	resolvedPath string
}

// limitedBuffer captures up to limit bytes and discards the remainder while
// still returning len(p), nil so the child process does not fail with EPIPE.
type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func newLimitedBuffer(limit int) *limitedBuffer {
	if limit <= 0 {
		limit = maxCommandOutputBytes
	}
	return &limitedBuffer{limit: limit}
}

func (lb *limitedBuffer) Write(p []byte) (int, error) {
	remaining := lb.limit - lb.buf.Len()
	if remaining > 0 {
		if len(p) <= remaining {
			_, _ = lb.buf.Write(p)
		} else {
			_, _ = lb.buf.Write(p[:remaining])
		}
	}
	return len(p), nil
}

func (lb *limitedBuffer) String() string {
	return lb.buf.String()
}

// ExecutionPolicy governs executable lookup, subprocess environment isolation,
// and privileged execution boundaries for discovery scanners.
type ExecutionPolicy struct {
	// ForcePrivileged enforces privileged-mode restrictions even when running as
	// an unprivileged user (used by security tests). It can only tighten checks
	// and never disables real OS privilege detection.
	ForcePrivileged bool
	// HomeDirs lists configured user home directories that privileged scans must
	// never execute binaries from.
	HomeDirs []string
	// SearchPaths provides explicit lookup directories without mutating the
	// process-global PATH environment variable.
	SearchPaths []string
	// HomeOnly restricts discovery to configured user-profile locations. It is
	// used by isolated unit scans so tests never inspect machine-wide
	// applications or execute host package managers.
	HomeOnly bool
}

// IsPrivileged reports whether the process is running with elevated privileges
// (Unix root or Windows SYSTEM/elevated token) or has privileged restrictions
// explicitly forced.
func (p ExecutionPolicy) IsPrivileged() bool {
	return p.ForcePrivileged || isCurrentProcessPrivileged()
}

// EffectiveSearchPaths returns the configured lookup directories or falls back
// to the current process PATH (with a safe OS default if unset).
func (p ExecutionPolicy) EffectiveSearchPaths() []string {
	if len(p.SearchPaths) > 0 {
		return cleanSearchDirs(p.SearchPaths)
	}
	return cleanSearchDirs(filepath.SplitList(defaultPathEnv()))
}

// LookupReadOnly resolves command to an executable path across the configured
// search directories using read-only filesystem metadata checks only.
func (p ExecutionPolicy) LookupReadOnly(command string) (string, bool) {
	command = strings.TrimSpace(command)
	if command == "" {
		return "", false
	}
	if hasPathSeparator(command) {
		abs, err := filepath.Abs(command)
		if err != nil {
			return "", false
		}
		if isExecutableFileForPolicy(abs, p.IsPrivileged()) {
			return abs, true
		}
		return "", false
	}
	for _, dir := range p.EffectiveSearchPaths() {
		if candidate, ok := lookupExecutableInDirForPolicy(dir, command, p.IsPrivileged()); ok {
			return candidate, true
		}
	}
	return "", false
}

// LookupTrustedExecutable resolves command to the canonical executable path of
// the first candidate permitted to run under this ExecutionPolicy.
func (p ExecutionPolicy) LookupTrustedExecutable(command string) (string, bool) {
	target, ok := p.LookupTrustedTarget(command)
	if !ok {
		return "", false
	}
	return target.resolvedPath, true
}

// LookupTrustedTarget resolves command to the first permitted candidate and
// preserves both the original path (for argv[0]) and the canonical path (for
// execve).
func (p ExecutionPolicy) LookupTrustedTarget(command string) (trustedCommandTarget, bool) {
	command = strings.TrimSpace(command)
	if command == "" {
		return trustedCommandTarget{}, false
	}
	if hasPathSeparator(command) {
		return p.ResolveTrustedTarget(command)
	}
	for _, dir := range p.EffectiveSearchPaths() {
		candidate, ok := lookupExecutableInDirForPolicy(dir, command, p.IsPrivileged())
		if !ok {
			continue
		}
		if target, ok := p.ResolveTrustedTarget(candidate); ok {
			return target, true
		}
	}
	return trustedCommandTarget{}, false
}

// CanExecute reports whether binaryPath may be executed by this scanner.
func (p ExecutionPolicy) CanExecute(binaryPath string) bool {
	_, ok := p.ResolveTrustedTarget(binaryPath)
	return ok
}

// ResolveTrustedExecutable validates binaryPath under this ExecutionPolicy and
// returns the canonical path to execute.
func (p ExecutionPolicy) ResolveTrustedExecutable(binaryPath string) (string, bool) {
	target, ok := p.ResolveTrustedTarget(binaryPath)
	if !ok {
		return "", false
	}
	return target.resolvedPath, true
}

// ResolveTrustedTarget validates binaryPath under this ExecutionPolicy and
// returns both the cleaned original path (for argv[0]) and the canonical
// resolved path (for kernel execution).
func (p ExecutionPolicy) ResolveTrustedTarget(binaryPath string) (trustedCommandTarget, bool) {
	binaryPath = strings.TrimSpace(binaryPath)
	if binaryPath == "" {
		return trustedCommandTarget{}, false
	}
	absPath, err := filepath.Abs(binaryPath)
	if err != nil {
		return trustedCommandTarget{}, false
	}
	absPath = filepath.Clean(absPath)
	if !isExecutableFileForPolicy(absPath, p.IsPrivileged()) {
		return trustedCommandTarget{}, false
	}
	if !p.IsPrivileged() {
		return trustedCommandTarget{originalPath: absPath, resolvedPath: absPath}, true
	}
	if p.isInUserHome(absPath) {
		return trustedCommandTarget{}, false
	}
	resolved, ok := resolveAndValidatePrivilegedExecutable(absPath, p.isInUserHome)
	if !ok {
		return trustedCommandTarget{}, false
	}
	return trustedCommandTarget{originalPath: absPath, resolvedPath: resolved}, true
}

// NewCommand creates a subprocess configured with the canonical executable
// path, preserved argv[0], safe working directory, isolated environment, and
// bounded WaitDelay so orphaned grandchildren cannot hang pipe teardown.
func (p ExecutionPolicy) NewCommand(ctx context.Context, target trustedCommandTarget, homeDir string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, target.resolvedPath, args...)
	if target.originalPath != "" && len(cmd.Args) > 0 {
		cmd.Args[0] = target.originalPath
	}
	cmd.Dir = p.CommandDir()
	cmd.Env = p.CommandEnv(homeDir)
	cmd.WaitDelay = defaultCommandWaitDelay
	return cmd
}

// CommandDir returns a safe working directory for subprocess execution.
// In privileged mode this neutralizes CWD-based module/config hijacking
// (e.g. Python sys.path[0] or .npmrc/.gemrc in an admin's current directory).
func (p ExecutionPolicy) CommandDir() string {
	if !p.IsPrivileged() {
		return ""
	}
	return trustedCommandDir()
}

// CommandEnv constructs an isolated subprocess environment without mutating the
// parent process environment.
//
// In privileged mode it builds a minimal allowlist environment containing only
// trusted system PATH entries and safe OS locale/system variables, explicitly
// disabling user-site and CWD interpreter hooks (HOME=/nonexistent,
// PYTHONNOUSERSITE=1, PYTHONSAFEPATH=1) so system-owned interpreters (pip,
// npm, gem, etc.) cannot execute attacker code via inherited variables such as
// HOME, PYTHONPATH, NODE_OPTIONS, RUBYOPT, LD_PRELOAD, or DYLD_INSERT_LIBRARIES.
func (p ExecutionPolicy) CommandEnv(homeDir string) []string {
	dirs := p.EffectiveSearchPaths()
	if p.IsPrivileged() {
		trusted := make([]string, 0, len(dirs))
		for _, dir := range dirs {
			if p.isInUserHome(dir) {
				continue
			}
			if isTrustedPrivilegedDir(dir) {
				trusted = append(trusted, dir)
			}
		}
		return buildPrivilegedCommandEnv(trusted)
	}
	env := setEnvValue(os.Environ(), "PATH", strings.Join(dirs, string(os.PathListSeparator)))
	if strings.TrimSpace(homeDir) != "" {
		if runtime.GOOS == "windows" {
			env = setEnvValue(env, "USERPROFILE", homeDir)
		} else {
			env = setEnvValue(env, "HOME", homeDir)
		}
	}
	return env
}

func buildPrivilegedCommandEnv(trustedDirs []string) []string {
	env := make([]string, 0, 14)
	env = append(env, "PATH="+strings.Join(trustedDirs, string(os.PathListSeparator)))
	env = append(env, privilegedPlatformEnvVars()...)
	env = append(env,
		"PYTHONNOUSERSITE=1",
		"PYTHONSAFEPATH=1",
	)
	return env
}

func (p ExecutionPolicy) isInUserHome(path string) bool {
	if isUserHomePath(path) {
		return true
	}
	for _, home := range p.HomeDirs {
		if pathWithinDirectory(path, home) {
			return true
		}
		if resolvedHome, err := filepath.EvalSymlinks(home); err == nil && pathWithinDirectory(path, resolvedHome) {
			return true
		}
	}
	return false
}

func isUserHomePath(path string) bool {
	path = filepath.Clean(strings.TrimSpace(path))
	if path == "" || !filepath.IsAbs(path) {
		return false
	}
	volume := filepath.VolumeName(path)
	remainder := strings.TrimPrefix(path, volume)
	parts := strings.FieldsFunc(remainder, func(r rune) bool {
		return r == '/' || r == '\\'
	})
	if len(parts) == 0 {
		return false
	}
	if volume == "" && strings.EqualFold(parts[0], "root") {
		return true
	}
	if len(parts) >= 2 && (strings.EqualFold(parts[0], "home") || strings.EqualFold(parts[0], "users")) {
		return true
	}
	return false
}

func pathWithinDirectory(path, root string) bool {
	path = filepath.Clean(strings.TrimSpace(path))
	root = filepath.Clean(strings.TrimSpace(root))
	if path == "" || root == "" {
		return false
	}
	if runtime.GOOS == "windows" {
		path = strings.ToLower(path)
		root = strings.ToLower(root)
	}
	relative, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	relative = filepath.ToSlash(relative)
	return relative == "." || (relative != ".." && !strings.HasPrefix(relative, "../"))
}

func cleanSearchDirs(dirs []string) []string {
	seen := make(map[string]bool, len(dirs))
	out := make([]string, 0, len(dirs))
	for _, dir := range dirs {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			continue
		}
		cleaned := filepath.Clean(dir)
		key := cleaned
		if runtime.GOOS == "windows" {
			key = strings.ToLower(cleaned)
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, cleaned)
	}
	return out
}

func hasPathSeparator(command string) bool {
	return strings.ContainsRune(command, '/') || strings.ContainsRune(command, '\\')
}

func defaultPathEnv() string {
	if path := os.Getenv("PATH"); path != "" {
		return path
	}
	if runtime.GOOS == "windows" {
		return `C:\Windows\System32;C:\Windows;C:\Windows\System32\Wbem`
	}
	return "/usr/local/bin:/usr/bin:/bin"
}

func setEnvValue(base []string, key, value string) []string {
	out := make([]string, 0, len(base)+1)
	replaced := false
	for _, entry := range base {
		name, _, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		matches := name == key
		if runtime.GOOS == "windows" {
			matches = strings.EqualFold(name, key)
		}
		if matches {
			if !replaced {
				out = append(out, key+"="+value)
				replaced = true
			}
			continue
		}
		out = append(out, entry)
	}
	if !replaced {
		out = append(out, key+"="+value)
	}
	return out
}
