package explicit

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"
)

func TestPeekTLSServerNameReturnsConsumedBytes(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	go func() {
		tlsClient := tls.Client(client, &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         "chat.deepseek.com",
		})
		_ = tlsClient.HandshakeContext(context.Background())
	}()

	name, consumed, err := peekTLSServerName(server, bufio.NewReaderSize(server, 4096), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if name != "chat.deepseek.com" {
		t.Fatalf("server name = %q", name)
	}
	if len(consumed) <= 5 || consumed[0] != 0x16 {
		t.Fatalf("consumed bytes do not look like a TLS record: %d", len(consumed))
	}
}

func TestPeekTLSServerNameHandlesLargeClientHello(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	hello := buildClientHello("www.youtube.com", 8000)
	go func() { _, _ = client.Write(hello) }()

	// A 4096-byte buffered reader (net/http's hijack default) must not cap the
	// record size: Chromium's post-quantum ClientHello exceeds it.
	reader := bufio.NewReaderSize(server, 4096)
	name, consumed, err := peekTLSServerName(server, reader, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if name != "www.youtube.com" {
		t.Fatalf("server name = %q", name)
	}
	if len(consumed) != len(hello) {
		t.Fatalf("consumed %d bytes, want %d", len(consumed), len(hello))
	}

	replayed := bufio.NewReaderSize(io.MultiReader(bytes.NewReader(consumed), reader), 64*1024)
	replayedName, replayedBytes, replayedErr := peekTLSServerName(server, replayed, 2*time.Second)
	if replayedErr != nil {
		t.Fatalf("replayed bytes are not a client hello: %v", replayedErr)
	}
	if replayedName != name || !bytes.Equal(replayedBytes, consumed) {
		t.Fatalf("replayed hello = %q (%d bytes), want %q (%d bytes)", replayedName, len(replayedBytes), name, len(consumed))
	}
}

func TestPeekTLSServerNameRejectsPlainHTTP(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() {
		_, _ = client.Write([]byte("CONNECT example.com:443 HTTP/1.1\r\n\r\n"))
	}()
	name, consumed, err := peekTLSServerName(server, bufio.NewReaderSize(server, 4096), time.Second)
	if err == nil {
		t.Fatalf("expected plain HTTP to be rejected, got %q", name)
	}
	if len(consumed) == 0 {
		t.Fatal("consumed bytes must be returned even on failure")
	}
}

func TestPeekHTTPHostReturnsHostAndConsumedBytes(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	go func() {
		_, _ = io.WriteString(client, "GET /path HTTP/1.1\r\nHost: api.example.com:80\r\n\r\nbody")
	}()

	name, consumed, err := peekHTTPHost(server, bufio.NewReaderSize(server, 4096), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if name != "api.example.com" {
		t.Fatalf("name = %q", name)
	}
	if string(consumed) != "GET /path HTTP/1.1\r\nHost: api.example.com:80\r\n\r\n" {
		t.Fatalf("consumed = %q", consumed)
	}
}

func TestPeekHTTPHostRejectsMissingHost(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	go func() {
		_, _ = io.WriteString(client, "GET / HTTP/1.1\r\n\r\n")
	}()

	if _, _, err := peekHTTPHost(server, bufio.NewReaderSize(server, 4096), time.Second); err == nil {
		t.Fatal("expected missing Host header to fail")
	}
}

func TestIPOnlyHost(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1:443":         true,
		"203.0.113.4:443":       true,
		"[2001:db8::1]:443":     true,
		"chat.deepseek.com:443": false,
		"localhost:443":         false,
	}
	for target, want := range cases {
		if got := ipOnlyHost(target); got != want {
			t.Errorf("ipOnlyHost(%q) = %v, want %v", target, got, want)
		}
	}
}

// buildClientHello synthesises a TLS ClientHello with a server_name extension
// and a padding extension, so the record can exceed a 4 KiB buffer.
func buildClientHello(serverName string, padding int) []byte {
	appendExtension := func(dst []byte, extensionType uint16, payload []byte) []byte {
		dst = append(dst, byte(extensionType>>8), byte(extensionType))
		dst = append(dst, byte(len(payload)>>8), byte(len(payload)))
		return append(dst, payload...)
	}

	name := []byte(serverName)
	serverNameList := make([]byte, 0, 3+len(name))
	serverNameList = append(serverNameList, byte((3+len(name))>>8), byte(3+len(name)))
	serverNameList = append(serverNameList, 0) // host_name
	serverNameList = append(serverNameList, byte(len(name)>>8), byte(len(name)))
	serverNameList = append(serverNameList, name...)

	var extensions []byte
	extensions = appendExtension(extensions, 0x0000, serverNameList)
	if padding > 0 {
		extensions = appendExtension(extensions, 0x0021, make([]byte, padding))
	}

	body := make([]byte, 0, 64+len(extensions))
	body = append(body, 0x01, 0, 0, 0)       // handshake type + length placeholder
	body = append(body, 0x03, 0x03)          // legacy version
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0x00)                // session id length
	body = append(body, 0x00, 0x02, 0x13, 0x01)
	body = append(body, 0x01, 0x00) // compression methods
	body = append(body, byte(len(extensions)>>8), byte(len(extensions)))
	body = append(body, extensions...)
	handshakeLength := len(body) - 4
	body[1] = byte(handshakeLength >> 16)
	body[2] = byte(handshakeLength >> 8)
	body[3] = byte(handshakeLength)

	record := []byte{0x16, 0x03, 0x01, byte(len(body) >> 8), byte(len(body))}
	return append(record, body...)
}
