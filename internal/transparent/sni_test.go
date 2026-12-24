package transparent

import (
	"bufio"
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"
)

func TestPeekTLSServerName(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	go func() {
		tlsClient := tls.Client(client, &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         "example.com",
		})
		_ = tlsClient.HandshakeContext(context.Background())
	}()

	name, err := peekTLSServerName(server, bufio.NewReaderSize(server, maxTLSRecordSize+5), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if name != "example.com" {
		t.Fatalf("server name = %q", name)
	}
}

func TestPeekTLSServerNameRejectsPlainHTTP(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() {
		_, _ = client.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	}()
	if _, err := peekTLSServerName(server, bufio.NewReaderSize(server, 4096), time.Second); err == nil {
		t.Fatal("expected plain HTTP to be rejected")
	}
}
