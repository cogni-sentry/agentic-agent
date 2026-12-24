package transparent

import (
	"bufio"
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
	if reader == nil {
		return reader, "", ""
	}
	if err := connection.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return reader, "", ""
	}
	header, err := reader.Peek(len("CONNECT "))
	_ = connection.SetReadDeadline(time.Time{})
	if err != nil {
		return reader, "", ""
	}
	if header[0] == 0x16 && header[1] == 0x03 {
		name, nameErr := peekTLSServerName(connection, reader, timeout)
		if nameErr != nil {
			// This is still TLS, even when it has no usable SNI.
			return reader, "tls", ""
		}
		return reader, "tls", name
	}
	if !looksLikeHTTPRequestStart(header[:5]) {
		return reader, "", ""
	}
	wrapped, host, hostErr := peekHTTPHost(connection, reader, timeout)
	if hostErr != nil || strings.TrimSpace(host) == "" {
		return wrapped, "", ""
	}
	if strings.HasPrefix(string(header), "CONNECT ") {
		return wrapped, "connect", host
	}
	return wrapped, "http", host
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
