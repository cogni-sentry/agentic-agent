//go:build windows

package scanner

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func mkfifoForTest(path string) error {
	return errors.New("mkfifo unsupported on windows")
}

func isRootOwnedInfoOrSkip(t *testing.T, path string) bool {
	t.Helper()
	return false
}

func TestWindowsLookupExecutableHandlesDottedNames(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "python3.12.exe")
	if err := os.WriteFile(target, []byte("MZ"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, ok := lookupExecutableInDir(dir, "python3.12")
	if !ok || !strings.EqualFold(filepath.Clean(got), filepath.Clean(target)) {
		t.Fatalf("lookupExecutableInDir(python3.12) = (%q, %v), want (%q, true)", got, ok, target)
	}
	gotExact, ok := lookupExecutableInDir(dir, "python3.12.exe")
	if !ok || !strings.EqualFold(filepath.Clean(gotExact), filepath.Clean(target)) {
		t.Fatalf("lookupExecutableInDir(python3.12.exe) = (%q, %v), want (%q, true)", gotExact, ok, target)
	}
}

func TestWindowsTrustedSystemBinaryPassesACLAllowlist(t *testing.T) {
	sysDir, err := windows.GetSystemWindowsDirectory()
	if err != nil || strings.TrimSpace(sysDir) == "" {
		t.Fatalf("GetSystemWindowsDirectory failed: %v", err)
	}
	system32 := filepath.Join(sysDir, "System32")
	cmdExe := filepath.Join(system32, "cmd.exe")
	if !isExecutableFile(cmdExe) {
		t.Fatalf("expected system binary %q to exist", cmdExe)
	}
	policy := ExecutionPolicy{
		ForcePrivileged: true,
		SearchPaths:     []string{system32},
	}
	// Poison ComSpec and PATHEXT before privileged lookup/validation to prove
	// privileged Windows lookups pin .COM;.EXE;.BAT;.CMD instead of os.Getenv.
	t.Setenv("ComSpec", `C:\Users\attacker\evil.exe`)
	t.Setenv("PATHEXT", ".EVIL")
	if !isTrustedPrivilegedDir(system32) {
		t.Fatalf("expected %q to pass Windows ACL allowlist (INHERIT_ONLY_ACE must not cause false rejection)", system32)
	}
	resolved, ok := policy.ResolveTrustedExecutable(cmdExe)
	if !ok || !strings.EqualFold(filepath.Clean(resolved), filepath.Clean(cmdExe)) {
		t.Fatalf("ResolveTrustedExecutable(%q) = (%q, %v), want (%q, true)", cmdExe, resolved, ok, cmdExe)
	}
	target, ok := policy.LookupTrustedTarget("cmd")
	if !ok || !strings.EqualFold(filepath.Clean(target.resolvedPath), filepath.Clean(cmdExe)) {
		t.Fatalf("LookupTrustedTarget(cmd) under poisoned PATHEXT = (%+v, %v), want %q", target, ok, cmdExe)
	}
	if isExecutableFileForPolicy(filepath.Join(system32, "fake.evil"), true) {
		t.Fatal("privileged isExecutableFileForPolicy must ignore poisoned PATHEXT=.EVIL")
	}
	env := policy.CommandEnv("")
	envMap := make(map[string]string, len(env))
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok {
			envMap[strings.ToUpper(k)] = v
		}
	}
	if !strings.Contains(strings.ToLower(envMap["PATH"]), strings.ToLower(system32)) {
		t.Fatalf("privileged CommandEnv PATH = %q, expected to retain %q", envMap["PATH"], system32)
	}
	wantComSpec := filepath.Join(filepath.Clean(sysDir), "System32", "cmd.exe")
	if !strings.EqualFold(envMap["COMSPEC"], wantComSpec) {
		t.Fatalf("privileged CommandEnv ComSpec = %q, want %q", envMap["COMSPEC"], wantComSpec)
	}
	if envMap["PATHEXT"] != ".COM;.EXE;.BAT;.CMD" {
		t.Fatalf("privileged CommandEnv PATHEXT = %q, want default .COM;.EXE;.BAT;.CMD", envMap["PATHEXT"])
	}
}

func TestWindowsPrivilegedRejectsUserTempExecutable(t *testing.T) {
	dir := t.TempDir()
	fakeCmd := filepath.Join(dir, "npm.cmd")
	if err := os.WriteFile(fakeCmd, []byte("@echo off\r\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	policy := ExecutionPolicy{
		ForcePrivileged: true,
		HomeDirs:        []string{dir},
		SearchPaths:     []string{dir},
	}
	if policy.CanExecute(fakeCmd) {
		t.Fatalf("privileged policy unexpectedly allowed user-writable executable %q", fakeCmd)
	}
}
