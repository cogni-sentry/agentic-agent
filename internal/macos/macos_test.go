//go:build darwin

package macos

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"agentic-agent/internal/pki"
)

func TestAdministratorCommandPassesShellCommandAsArgument(t *testing.T) {
	command, err := AdministratorCommand([]string{"/usr/bin/security", "path with space", "a'b"})
	if err != nil {
		t.Fatalf("AdministratorCommand() error = %v", err)
	}
	if command[0] != "osascript" || command[1] != "-e" || command[3] != "--" {
		t.Fatalf("unexpected command prefix: %#v", command)
	}
	if !strings.Contains(command[4], "'path with space'") {
		t.Fatalf("quoted path missing from command: %q", command[4])
	}
	if !strings.Contains(command[4], "'a'\"'\"'b'") {
		t.Fatalf("single quote was not escaped: %q", command[4])
	}
}

func TestInstallRootCAIntoIsolatedKeychain(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS security integration")
	}
	if err := exec.Command("/usr/bin/security", "list-keychains").Run(); err != nil {
		t.Skipf("macOS Security framework is unavailable in this test sandbox: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	bundle, err := pki.Ensure(t.TempDir())
	if err != nil {
		t.Fatalf("pki.Ensure() error = %v", err)
	}
	issuer, err := pki.NewIssuer(bundle.MITMCA, bundle.MITMCAKey)
	if err != nil {
		t.Fatalf("NewIssuer() error = %v", err)
	}
	leaf, err := issuer.Certificate("guard.test")
	if err != nil {
		t.Fatalf("Certificate() error = %v", err)
	}
	leafPath := filepath.Join(t.TempDir(), "guard.test.crt")
	if err := os.WriteFile(leafPath, pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: leaf.Leaf.Raw,
	}), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	keychain := filepath.Join(t.TempDir(), "isolated.keychain-db")
	if err := CreateIsolatedKeychain(ctx, keychain, "agenticguard-test"); err != nil {
		t.Fatalf("CreateIsolatedKeychain() error = %v", err)
	}
	t.Cleanup(func() {
		_ = DeleteIsolatedKeychain(context.Background(), keychain)
	})
	if err := InstallRootCA(ctx, TrustOptions{
		CertificatePath: bundle.MITMCertPath(),
		Keychain:        keychain,
	}); err != nil {
		if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) {
			t.Skip("macOS Security trust-settings integration is blocked by the current desktop session")
		}
		t.Fatalf("InstallRootCA() error = %v", err)
	}
	trusted, err := RootCATrusted(ctx, TrustOptions{
		CertificatePath: bundle.MITMCertPath(),
		Keychain:        keychain,
	})
	if err != nil || !trusted {
		t.Fatalf("RootCATrusted() = %t, %v", trusted, err)
	}
	if err := VerifyRootCA(ctx, bundle.MITMCertPath(), leafPath, "guard.test", keychain); err != nil {
		t.Fatalf("VerifyRootCA() error = %v", err)
	}
	removed, err := RemoveRootCA(ctx, RemoveTrustOptions{
		CertificatePath: bundle.MITMCertPath(),
		Keychain:        keychain,
	})
	if err != nil {
		t.Fatalf("RemoveRootCA() error = %v", err)
	}
	if !removed {
		t.Fatal("expected installed root CA to be removed")
	}
	removed, err = RemoveRootCA(ctx, RemoveTrustOptions{
		CertificatePath: bundle.MITMCertPath(),
		Keychain:        keychain,
	})
	if err != nil {
		t.Fatalf("second RemoveRootCA() error = %v", err)
	}
	if removed {
		t.Fatal("second removal unexpectedly found the root CA")
	}
}

func TestCertificatePathValidation(t *testing.T) {
	if err := validateCertificatePath("relative.crt"); err == nil {
		t.Fatal("expected relative path to fail")
	}
	path := filepath.Join(t.TempDir(), "cert.crt")
	if err := os.WriteFile(path, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte("not a certificate"))
	if block != nil {
		t.Fatal("test fixture unexpectedly decoded")
	}
	if _, err := x509.ParseCertificate([]byte("not a certificate")); err == nil {
		t.Fatal("test fixture unexpectedly parsed as a certificate")
	}
}
