package transparent

import (
	"bufio"
	"io"
	"net"
	"testing"
	"time"
)

func TestPeekHTTPHostPreservesRequestBytes(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	go func() {
		_, _ = io.WriteString(client, "GET / HTTP/1.1\r\nHost: api.example.com:80\r\n\r\nbody")
		_ = client.Close()
	}()
	reader := bufio.NewReaderSize(server, maxTLSRecordSize+5)
	wrapped, host, err := peekHTTPHost(server, reader, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if host != "api.example.com" {
		t.Fatalf("host = %q", host)
	}
	payload, err := io.ReadAll(wrapped)
	if err != nil {
		t.Fatal(err)
	}
	if string(payload) != "GET / HTTP/1.1\r\nHost: api.example.com:80\r\n\r\nbody" {
		t.Fatalf("payload = %q", payload)
	}
}
