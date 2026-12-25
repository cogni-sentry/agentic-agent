package transparent

import (
	"bufio"
	"io"
	"net"
	"testing"
	"time"
)

func TestRawProtocolProbeRecognizesAndReplaysHTTPOnArbitraryPort(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	const request = "POST /v1/traffic HTTP/1.1\r\nHost: custom.example:8080\r\nContent-Length: 4\r\n\r\nping"
	go func() {
		_, _ = io.WriteString(server, request)
		_ = server.Close()
	}()

	reader, protocolName, host, probeErr := probeRawEndpointProtocol(
		client,
		bufio.NewReader(client),
		2*time.Second,
	)
	if protocolName != "http" || host != "custom.example" {
		t.Fatalf("probe = protocol %q host %q error=%v", protocolName, host, probeErr)
	}
	replayed, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if string(replayed) != request {
		t.Fatalf("replayed request = %q, want %q", replayed, request)
	}
}

func TestRawProtocolProbeDoesNotConsumeOpaqueProtocol(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	const payload = "PING\x00\x01"
	go func() {
		_, _ = io.WriteString(server, payload)
	}()

	reader, protocolName, host := peekRawEndpointProtocol(
		client,
		bufio.NewReader(client),
		2*time.Second,
	)
	if protocolName != "" || host != "" {
		t.Fatalf("opaque probe = protocol %q host %q", protocolName, host)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(reader, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != payload {
		t.Fatalf("opaque bytes = %q, want %q", got, payload)
	}
}
