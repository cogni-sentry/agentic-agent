package pki

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestEnsureLocalAuthorityIsStableAndPrivate(t *testing.T) {
	directory := t.TempDir()
	first, err := EnsureLocalAuthority(directory, "terminal-a")
	if err != nil {
		t.Fatal(err)
	}
	if !first.Certificate.IsCA {
		t.Fatal("local authority is not a CA")
	}
	if runtime.GOOS != "windows" {
		if mode := fileMode(t, first.KeyPath); mode.Perm() != 0o600 {
			t.Fatalf("local CA key mode = %o", mode.Perm())
		}
	}
	second, err := EnsureLocalAuthority(directory, "terminal-a")
	if err != nil {
		t.Fatal(err)
	}
	if !first.Certificate.Equal(second.Certificate) {
		t.Fatal("local authority certificate changed between loads")
	}
	if first.CertPath != filepath.Join(directory, LocalMITMCertFile) ||
		first.KeyPath != filepath.Join(directory, LocalMITMKeyFile) {
		t.Fatalf("unexpected paths: %s %s", first.CertPath, first.KeyPath)
	}
	if _, err := os.Stat(first.KeyPath); err != nil {
		t.Fatal(err)
	}
}
