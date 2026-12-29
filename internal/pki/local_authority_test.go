package pki

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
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

func TestIssuerTLSConfigForHostReusesSessionTicketState(t *testing.T) {
	authority, err := EnsureLocalAuthority(t.TempDir(), "terminal-tls-config")
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := NewIssuer(authority.Certificate, authority.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	first, err := issuer.TLSConfigForHost("Example.COM.")
	if err != nil {
		t.Fatal(err)
	}
	second, err := issuer.TLSConfigForHost("example.com")
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatal("same target received different TLS configs and lost session resumption state")
	}
	other, err := issuer.TLSConfigForHost("other.example")
	if err != nil {
		t.Fatal(err)
	}
	if other == first {
		t.Fatal("different targets unexpectedly shared fallback certificate configuration")
	}
}

func TestIssuerTLSConfigForHostResumesSessions(t *testing.T) {
	authority, err := EnsureLocalAuthority(t.TempDir(), "terminal-tls-resume")
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := NewIssuer(authority.Certificate, authority.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	serverConfig, err := issuer.TLSConfigForHost("resume.example")
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	resumed := make(chan bool, 2)
	go func() {
		for range 2 {
			connection, acceptErr := listener.Accept()
			if acceptErr != nil {
				resumed <- false
				continue
			}
			server := tls.Server(connection, serverConfig)
			if handshakeErr := server.Handshake(); handshakeErr != nil {
				_ = connection.Close()
				resumed <- false
				continue
			}
			resumed <- server.ConnectionState().DidResume
			_, _ = io.WriteString(server, "ok")
			_ = server.Close()
		}
	}()
	roots := x509.NewCertPool()
	roots.AddCert(authority.Certificate)
	clientConfig := &tls.Config{
		RootCAs:            roots,
		ServerName:         "resume.example",
		ClientSessionCache: tls.NewLRUClientSessionCache(4),
	}
	for attempt := 0; attempt < 2; attempt++ {
		connection, dialErr := tls.Dial("tcp", listener.Addr().String(), clientConfig)
		if dialErr != nil {
			t.Fatal(dialErr)
		}
		if _, readErr := io.ReadAll(connection); readErr != nil {
			t.Fatal(readErr)
		}
		_ = connection.Close()
		select {
		case didResume := <-resumed:
			if attempt == 1 && !didResume {
				t.Fatal("second connection performed a full handshake instead of resuming the session")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for server handshake")
		}
	}
}
