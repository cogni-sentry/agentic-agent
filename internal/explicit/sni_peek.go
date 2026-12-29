package explicit

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

const maxConnectHeaderBytes = 64 * 1024

// hijackedClientKey carries a connection that was already hijacked for SNI
// peeking so the CONNECT handlers do not hijack it a second time.
type hijackedClientKey struct{}

type hijackedClient struct {
	conn      net.Conn
	rw        *bufio.ReadWriter
	responded bool
}

// alreadyResponded reports whether the 200 connection-established reply was
// already written while peeking SNI; the CONNECT handlers must not repeat it.
func alreadyResponded(request *http.Request) bool {
	existing, ok := request.Context().Value(hijackedClientKey{}).(*hijackedClient)
	return ok && existing != nil && existing.responded
}

func markResponded(request *http.Request) {
	if existing, ok := request.Context().Value(hijackedClientKey{}).(*hijackedClient); ok && existing != nil {
		existing.responded = true
	}
}

var errHijackUnavailable = errors.New("connection hijacking is unavailable")

// hijackOnce returns the hijacked client connection, reusing a connection that
// was already taken from the ResponseWriter during SNI peeking.
func (p *Proxy) hijackOnce(w http.ResponseWriter, request *http.Request) (net.Conn, *bufio.ReadWriter, error) {
	if existing, ok := request.Context().Value(hijackedClientKey{}).(*hijackedClient); ok && existing != nil {
		return existing.conn, existing.rw, nil
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		return nil, nil, errHijackUnavailable
	}
	return hijacker.Hijack()
}

// ipOnlyHost reports whether the CONNECT authority has no usable hostname.
func ipOnlyHost(target string) bool {
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		return false
	}
	return net.ParseIP(host) != nil
}

// sniPeekTimeout bounds the ClientHello wait. Browsers send the hello as soon
// as the tunnel is acknowledged, so a short deadline is enough and a non-TLS
// protocol on port 443 only pays this once.
const sniPeekTimeout = 3 * time.Second

// peekTLSServerName reads the TLS ClientHello of the tunnel and returns its SNI
// host name together with the consumed bytes. The caller replays those bytes
// through the relay, so nothing is lost. Reading (rather than Peek) keeps the
// function independent of the hijacked buffered reader's size; Chromium's
// ClientHello with post-quantum key shares routinely exceeds 4 KiB.
//
// Chromium and other applications resolve names in a sandboxed helper process,
// so a CONNECT authority is often a bare IP; the SNI is then the only
// authoritative hostname (the same ClientHello sniff ProxyLane's MITM does).
func peekTLSServerName(conn net.Conn, reader *bufio.Reader, timeout time.Duration) (string, []byte, error) {
	if reader == nil {
		return "", nil, errors.New("no buffered reader")
	}
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return "", nil, err
	}
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
	header := make([]byte, 5)
	if read, err := io.ReadFull(reader, header); err != nil {
		// A short read still consumed bytes (for example a non-TLS client that
		// sent a few bytes and then waited); hand them back for the relay.
		return "", header[:read], err
	}
	if header[0] != 0x16 || header[1] != 0x03 {
		return "", header, errors.New("connection did not start with a TLS handshake")
	}
	length := int(binary.BigEndian.Uint16(header[3:5]))
	if length <= 0 || length > 1<<16 {
		return "", header, errors.New("invalid TLS record length")
	}
	record := make([]byte, 5+length)
	copy(record, header)
	if read, err := io.ReadFull(reader, record[5:]); err != nil {
		return "", record[:5+read], err
	}
	name, err := sniFromClientHello(record[5:])
	return name, record, err
}

// peekHTTPHost reads an origin-form HTTP request from a CONNECT tunnel and
// returns its Host together with every consumed byte. Windows rewrites all
// outbound TCP connections to CONNECT, including plain HTTP on port 80, so an
// IP-only authority must recover the domain from the request as well as TLS
// does from SNI. Callers replay consumed bytes unchanged.
func peekHTTPHost(conn net.Conn, reader *bufio.Reader, timeout time.Duration) (string, []byte, error) {
	if reader == nil {
		return "", nil, errors.New("no buffered reader")
	}
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return "", nil, err
	}
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	var header bytes.Buffer
	for header.Len() < maxConnectHeaderBytes {
		line, err := reader.ReadString('\n')
		header.WriteString(line)
		consumed := append([]byte(nil), header.Bytes()...)
		if strings.HasSuffix(header.String(), "\r\n\r\n") || strings.HasSuffix(header.String(), "\n\n") {
			for _, line := range strings.Split(header.String(), "\n") {
				name, value, ok := strings.Cut(strings.TrimSpace(line), ":")
				if !ok || !strings.EqualFold(name, "Host") {
					continue
				}
				host := strings.TrimSpace(value)
				if parsed, _, splitErr := net.SplitHostPort(host); splitErr == nil {
					host = parsed
				}
				host = strings.Trim(host, "[]")
				if host == "" {
					return "", consumed, errors.New("empty HTTP Host header")
				}
				return host, consumed, nil
			}
			return "", consumed, errors.New("HTTP Host header not found")
		}
		if err != nil {
			return "", header.Bytes(), fmt.Errorf("read HTTP headers: %w", err)
		}
	}
	return "", header.Bytes(), fmt.Errorf("HTTP headers exceed %d bytes", maxConnectHeaderBytes)
}

// peekCONNECTProtocol performs one bounded protocol probe inside a CONNECT
// tunnel and always returns every consumed byte to the caller for replay.
// TLS is recognized by its record header even when SNI is unavailable; HTTP is
// recognized only after a valid Host header is recovered. Any other stream is
// reported as unknown so the caller can preserve it as opaque TCP.
func peekCONNECTProtocol(
	conn net.Conn,
	readWriter *bufio.ReadWriter,
	timeout time.Duration,
) (string, string, error) {
	if conn == nil || readWriter == nil || readWriter.Reader == nil {
		return "", "", errors.New("CONNECT protocol probe has no client stream")
	}
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return "", "", err
	}
	header, peekErr := readWriter.Reader.Peek(2)
	_ = conn.SetReadDeadline(time.Time{})
	if peekErr != nil {
		return "", "", peekErr
	}
	if header[0] == 0x16 && header[1] == 0x03 {
		name, consumed, err := peekTLSServerName(conn, readWriter.Reader, timeout)
		if len(consumed) > 0 {
			// MultiReader replays the complete consumed ClientHello. The
			// replacement reader only needs the normal streaming buffer;
			// allocating 64 KiB for every new connection added significant
			// allocation and GC pressure under browser connection churn.
			readWriter.Reader = bufio.NewReaderSize(
				io.MultiReader(bytes.NewReader(consumed), readWriter.Reader),
				4*1024,
			)
		}
		return "tls", name, err
	}
	name, consumed, err := peekHTTPHost(conn, readWriter.Reader, timeout)
	if len(consumed) > 0 {
		readWriter.Reader = bufio.NewReaderSize(
			io.MultiReader(bytes.NewReader(consumed), readWriter.Reader),
			4*1024,
		)
	}
	if err != nil || strings.TrimSpace(name) == "" {
		return "", "", err
	}
	return "http", name, nil
}

// connectPort returns the port of a host:port authority, defaulting to 443.
func connectPort(target string) string {
	_, port, err := net.SplitHostPort(target)
	if err != nil || port == "" {
		return "443"
	}
	return port
}

// sniFromClientHello extracts server_name from a ClientHello record body.
func sniFromClientHello(body []byte) (string, error) {
	// handshake header: type(1) length(3) version(2) random(32)
	if len(body) < 38 || body[0] != 0x01 {
		return "", errors.New("not a client hello")
	}
	index := 38
	if index >= len(body) {
		return "", errors.New("truncated client hello")
	}
	index++ // session id length
	if index >= len(body) {
		return "", errors.New("truncated session id")
	}
	index += int(body[index-1])
	if index+2 > len(body) {
		return "", errors.New("truncated cipher suites")
	}
	index += 2 + int(binary.BigEndian.Uint16(body[index:index+2]))
	if index >= len(body) {
		return "", errors.New("truncated compression")
	}
	index += 1 + int(body[index])
	if index+2 > len(body) {
		return "", errors.New("truncated extensions")
	}
	extensionsLength := int(binary.BigEndian.Uint16(body[index : index+2]))
	index += 2
	end := index + extensionsLength
	if end > len(body) {
		end = len(body)
	}
	for index+4 <= end {
		extensionType := binary.BigEndian.Uint16(body[index : index+2])
		extensionLength := int(binary.BigEndian.Uint16(body[index+2 : index+4]))
		index += 4
		if index+extensionLength > end {
			break
		}
		if extensionType == 0x0000 { // server_name
			payload := body[index : index+extensionLength]
			if len(payload) >= 5 {
				nameLength := int(binary.BigEndian.Uint16(payload[3:5]))
				if 5+nameLength <= len(payload) {
					name := strings.TrimSpace(string(payload[5 : 5+nameLength]))
					if name != "" {
						return name, nil
					}
				}
			}
		}
		index += extensionLength
	}
	return "", errors.New("no server_name extension")
}

// closeHijacked closes a connection that was already taken from the
// ResponseWriter, so error paths do not try to write an HTTP response onto a
// hijacked socket. It reports whether a hijacked connection existed.
func closeHijacked(request *http.Request) bool {
	existing, ok := request.Context().Value(hijackedClientKey{}).(*hijackedClient)
	if !ok || existing == nil || existing.conn == nil {
		return false
	}
	_ = existing.conn.Close()
	return true
}

// withHijackedClient records the hijacked connection on the request context.
func withHijackedClient(request *http.Request, conn net.Conn, rw *bufio.ReadWriter) *http.Request {
	return request.WithContext(context.WithValue(request.Context(), hijackedClientKey{}, &hijackedClient{conn: conn, rw: rw}))
}

// tlsServerName is kept for callers that only need validation semantics.
func tlsServerName(state *tls.ConnectionState) string {
	if state == nil {
		return ""
	}
	return state.ServerName
}
