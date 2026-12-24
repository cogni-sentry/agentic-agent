//go:build !windows

package scanner

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func mkfifoForTest(path string) error {
	return syscall.Mkfifo(path, 0o600)
}

func isRootOwnedInfoOrSkip(t *testing.T, path string) bool {
	t.Helper()
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return false
	}
	return isRootOwnedAndNotWritable(info) && ancestorsRootOwnedAndNotWritable(filepath.Dir(resolved))
}

func TestUnixAncestorsCheckFollowsSymlinksHopByHop(t *testing.T) {
	if isRootOwnedInfoOrSkip(t, "/bin/sh") && !ancestorsRootOwnedAndNotWritable("/bin") {
		t.Fatal("expected /bin to pass hop-by-hop ancestor validation")
	}
	// A symlink directory under a non-root temp dir pointing to /bin must fail.
	dir := t.TempDir()
	hop := filepath.Join(dir, "hop-to-bin")
	if err := os.Symlink("/bin", hop); err != nil {
		t.Fatal(err)
	}
	if ancestorsRootOwnedAndNotWritable(hop) {
		t.Fatalf("expected non-root symlink hop %q -> /bin to be rejected", hop)
	}
}

func TestUnixRelativeSymlinkUnderSymlinkedDirMatchesKernelUsrmerge(t *testing.T) {
	// Simulate Linux usrmerge layout:
	//   <root>/usr/bin/npm -> ../share/nodejs/npm/bin/npm-cli.js
	//   <root>/bin -> usr/bin
	// Looking up <root>/bin/npm must resolve against canonical parent
	// <root>/usr/bin -> <root>/usr/share/nodejs/npm/bin/npm-cli.js (NOT <root>/share/...).
	root := t.TempDir()
	canonicalRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	usrBin := filepath.Join(root, "usr", "bin")
	shareBin := filepath.Join(root, "usr", "share", "nodejs", "npm", "bin")
	if err := os.MkdirAll(usrBin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(shareBin, 0o755); err != nil {
		t.Fatal(err)
	}
	npmTarget := filepath.Join(shareBin, "npm-cli.js")
	if err := os.WriteFile(npmTarget, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../share/nodejs/npm/bin/npm-cli.js", filepath.Join(usrBin, "npm")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("usr/bin", filepath.Join(root, "bin")); err != nil {
		t.Fatal(err)
	}

	got, ok := resolveRelativeSymlinkTarget(filepath.Join(root, "bin", "npm"), "../share/nodejs/npm/bin/npm-cli.js")
	want := filepath.Clean(filepath.Join(canonicalRoot, "usr", "share", "nodejs", "npm", "bin", "npm-cli.js"))
	if !ok || got != want {
		t.Fatalf("resolveRelativeSymlinkTarget(/bin/npm) = (%q, %v), want (%q, true)", got, ok, want)
	}
}
