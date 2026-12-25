package transparent

import (
	"bufio"
	"fmt"
	"net"
	"strings"
	"time"
)

// peekRawEndpointProtocol performs one bounded, non-destructive protocol
// probe before transparent traffic is routed. TLS ClientHello bytes remain in
// the buffered reader. HTTP header bytes are consumed only to recover the Host
// header and are returned in a replacement reader so the original request is
// replayed byte-for-byte.
//
// An empty protocol means the stream is not HTTP-over-TLS or HTTP and must be
// handed back to the application's original network path without waiting for
// or inspecting further payload.
func peekRawEndpointProtocol(
	connection net.Conn,
	reader *bufio.Reader,
	timeout time.Duration,
) (*bufio.Reader, string, string) {
	reader, protocolName, host, _ := probeRawEndpointProtocol(connection, reader, timeout)
	return reader, protocolName, host
}

func probeRawEndpointProtocol(
	connection net.Conn,
	reader *bufio.Reader,
	timeout time.Duration,
) (*bufio.Reader, string, string, error) {
	if reader == nil {
		return reader, "", "", fmt.Errorf("protocol probe has no buffered reader")
	}
	if err := connection.SetReadDeadline(time.Now().Add(timeout)); err != nil && reader.Buffered() == 0 {
		return reader, "", "", fmt.Errorf("set protocol probe deadline: %w", err)
	}
	header, err := reader.Peek(len("CONNECT "))
	_ = connection.SetReadDeadline(time.Time{})
	if err != nil {
		return reader, "", "", fmt.Errorf("read protocol prefix: %w", err)
	}
	if header[0] == 0x16 && header[1] == 0x03 {
		name, nameErr := peekTLSServerName(connection, reader, timeout)
		if nameErr != nil {
			// This is still TLS, even when it has no usable SNI.
			return reader, "tls", "", nil
		}
		return reader, "tls", name, nil
	}
	if !looksLikeHTTPRequestStart(header[:5]) {
		return reader, "", "", nil
	}
	wrapped, host, hostErr := peekHTTPHost(connection, reader, timeout)
	if hostErr != nil || strings.TrimSpace(host) == "" {
		return wrapped, "", "", hostErr
	}
	if strings.HasPrefix(string(header), "CONNECT ") {
		return wrapped, "connect", host, nil
	}
	return wrapped, "http", host, nil
}

func looksLikeHTTPRequestStart(header []byte) bool {
	if len(header) < 5 {
		return false
	}
	for _, prefix := range []string{
		"GET ",
		"POST ",
		"HEAD ",
		"PUT ",
		"OPTI",
		"DELE",
		"PATC",
		"CONN",
		"TRAC",
	} {
		if strings.HasPrefix(string(header), prefix) {
			return true
		}
	}
	return false
}
