package pki

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestEnsureAndIssueCertificates(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not model unix permission bits; the key file ACL is inherited from the state directory")
	}
	dir := t.TempDir()
	bundle, err := Ensure(dir)
	if err != nil {
		t.Fatalf("Ensure() error = %v", err)
	}
	if !bundle.MITMCA.IsCA || !bundle.TransportCA.IsCA {
		t.Fatal("expected two CA certificates")
	}
	if bundle.MITMCA.Equal(bundle.TransportCA) {
		t.Fatal("MITM and transport CA must be separate trust domains")
	}
	if mode := fileMode(t, filepath.Join(dir, MITMKeyFile)); mode.Perm() != 0o600 {
		t.Fatalf("CA key mode = %o, want 600", mode.Perm())
	}

	issuer, err := NewIssuer(bundle.MITMCA, bundle.MITMCAKey)
	if err != nil {
		t.Fatalf("NewIssuer() error = %v", err)
	}
	certificate, err := issuer.Certificate("api.example.test")
	if err != nil {
		t.Fatalf("Certificate() error = %v", err)
	}
	if certificate.Leaf == nil {
		t.Fatal("leaf certificate is nil")
	}
	if err := certificate.Leaf.VerifyHostname("api.example.test"); err != nil {
		t.Fatalf("VerifyHostname() error = %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(bundle.MITMCA)
	if _, err := certificate.Leaf.Verify(x509.VerifyOptions{
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Fatalf("Verify() error = %v", err)
	}

	reloaded, err := Ensure(dir)
	if err != nil {
		t.Fatalf("second Ensure() error = %v", err)
	}
	if !reloaded.MITMCA.Equal(bundle.MITMCA) {
		t.Fatal("second Ensure() replaced the existing CA")
	}
}

func TestEnsuredPEMIsValid(t *testing.T) {
	bundle, err := Ensure(t.TempDir())
	if err != nil {
		t.Fatalf("Ensure() error = %v", err)
	}
	data, err := os.ReadFile(bundle.MITMCertPath())
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	block, rest := pem.Decode(data)
	if block == nil || len(rest) != 0 || block.Type != "CERTIFICATE" {
		t.Fatal("expected one certificate PEM block")
	}
}

func TestEnsureWebCertificateIncludesConfiguredHosts(t *testing.T) {
	certificate, err := EnsureWebCertificate(
		t.TempDir(),
		[]string{"gateway", "127.0.0.1", "203.0.113.36"},
	)
	if err != nil {
		t.Fatalf("EnsureWebCertificate() error = %v", err)
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"gateway", "127.0.0.1", "203.0.113.36"} {
		if err := leaf.VerifyHostname(host); err != nil {
			t.Errorf("VerifyHostname(%q) error = %v", host, err)
		}
	}
}

func TestIssueClientCertificateRetainsFullTerminalIdentity(t *testing.T) {
	bundle, err := Ensure(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	terminalID := strings.Repeat("terminal-", 20)
	issued, err := IssueClientCertificate(bundle, terminalID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(issued.Certificate.URIs) != 1 {
		t.Fatalf("client certificate URIs = %#v", issued.Certificate.URIs)
	}
	identity := issued.Certificate.URIs[0]
	if identity.Scheme != "agenticguard" || identity.Host != "terminal" ||
		strings.TrimPrefix(identity.Path, "/") != terminalID {
		t.Fatalf("client certificate identity = %q", identity.String())
	}
}

func fileMode(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat(%q) error = %v", path, err)
	}
	return info.Mode()
}
