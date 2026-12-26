package transparent

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

var errLocalProxyNonHTTP = errors.New("local proxy protocol is not HTTP CONNECT")

const (
	socks5Version       = 0x05
	socks5NoAuth        = 0x00
	socks5Connect       = 0x01
	socks5AddressIPv4   = 0x01
	socks5AddressDomain = 0x03
	socks5AddressIPv6   = 0x04
)

var socks5ConnectSuccess = []byte{0x05, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
var socks5MethodNoAuth = []byte{socks5Version, socks5NoAuth}

type localProxyRequest struct {
	bypassReader   *bufio.Reader
	liveReader     *bufio.Reader
	proxyEndpoint  string
	requestBytes   []byte
	target         string
	host           string
	connect        bool
	proxyHTTP      bool
	scheme         string
	socks5         bool
	socks5Selected bool
	socks5Greeting []byte
	socks5Request  []byte
	successReply   []byte
}

func normalizeLocalProxyEndpoints(values []string) (map[string]struct{}, error) {
	result := make(map[string]struct{}, len(values))
	for _, value := range values {
		host, portValue, err := net.SplitHostPort(strings.TrimSpace(value))
		if err != nil {
			return nil, fmt.Errorf("parse local proxy endpoint %q: %w", value, err)
		}
		host = strings.ToLower(strings.TrimSpace(host))
		if host == "localhost" {
			host = "127.0.0.1"
		}
		if host != "127.0.0.1" {
			return nil, fmt.Errorf("local proxy endpoint %q must use IPv4 loopback", value)
		}
		port, err := strconv.Atoi(portValue)
		if err != nil || port <= 0 || port > 65535 {
			return nil, fmt.Errorf("local proxy endpoint %q has an invalid port", value)
		}
		result[net.JoinHostPort(host, strconv.Itoa(port))] = struct{}{}
	}
	return result, nil
}

func (bridge *Bridge) isLocalProxy(target string) bool {
	if bridge == nil || bridge.localProxyMatcher == nil {
		return false
	}
	host, port, err := net.SplitHostPort(strings.TrimSpace(target))
	if err != nil {
		return false
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "localhost" {
		host = "127.0.0.1"
	}
	if host != "127.0.0.1" {
		return false
	}
	return bridge.localProxyMatcher(net.JoinHostPort(host, port))
}

func peekLocalProxyRequest(
	connection net.Conn,
	reader *bufio.Reader,
	timeout time.Duration,
) (localProxyRequest, error) {
	request := localProxyRequest{bypassReader: reader, liveReader: reader}
	if err := connection.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return request, err
	}
	defer connection.SetReadDeadline(time.Time{})

	first, err := reader.Peek(1)
	if err != nil {
		return request, err
	}
	if first[0] < 'A' || first[0] > 'Z' {
		if first[0] == socks5Version {
			return peekLocalProxySOCKS5Request(connection, reader)
		}
		// Unsupported local-proxy protocols stay on their original path and
		// are relayed without being misclassified as an HTTP origin.
		return request, errLocalProxyNonHTTP
	}

	var header bytes.Buffer
	for header.Len() < maxHTTPHeaderBytes {
		line, readErr := reader.ReadString('\n')
		header.WriteString(line)
		if strings.HasSuffix(header.String(), "\r\n\r\n") ||
			strings.HasSuffix(header.String(), "\n\n") {
			break
		}
		if readErr != nil {
			request.bypassReader = prependBuffered(header.Bytes(), reader)
			return request, fmt.Errorf("read local proxy HTTP headers: %w", readErr)
		}
	}
	request.bypassReader = prependBuffered(header.Bytes(), reader)
	request.requestBytes = append([]byte(nil), header.Bytes()...)
	if header.Len() >= maxHTTPHeaderBytes {
		return request, fmt.Errorf("local proxy HTTP headers exceed %d bytes", maxHTTPHeaderBytes)
	}

	lines := strings.Split(header.String(), "\n")
	if len(lines) == 0 {
		return request, fmt.Errorf("local proxy HTTP request is empty")
	}
	fields := strings.Fields(strings.TrimSpace(lines[0]))
	if len(fields) < 2 || fields[0] != "CONNECT" {
		if len(fields) >= 2 {
			if parsed, parseErr := url.Parse(fields[1]); parseErr == nil &&
				parsed.IsAbs() && parsed.Host != "" {
				scheme := strings.ToLower(parsed.Scheme)
				if scheme == "http" || scheme == "https" {
					host := strings.Trim(parsed.Hostname(), "[]")
					port := parsed.Port()
					if port == "" {
						if scheme == "https" {
							port = "443"
						} else {
							port = "80"
						}
					}
					if host != "" && strings.TrimSpace(port) != "" {
						if _, portErr := strconv.ParseUint(port, 10, 16); portErr == nil {
							request.proxyHTTP = true
							request.scheme = scheme
							request.host = host
							request.target = net.JoinHostPort(host, port)
						}
					}
				}
			}
		}
		return request, nil
	}
	target := strings.TrimSpace(fields[1])
	if _, _, splitErr := net.SplitHostPort(target); splitErr != nil {
		target = net.JoinHostPort(strings.Trim(target, "[]"), "443")
	}
	host, _, err := net.SplitHostPort(target)
	if err != nil || strings.TrimSpace(host) == "" {
		return request, fmt.Errorf("parse local proxy CONNECT target %q", fields[1])
	}
	request.connect = true
	request.target = target
	request.host = strings.Trim(host, "[]")
	request.successReply = []byte("HTTP/1.1 200 Connection Established\r\n\r\n")
	return request, nil
}

func peekLocalProxySOCKS5Request(
	connection net.Conn,
	reader *bufio.Reader,
) (localProxyRequest, error) {
	request := localProxyRequest{bypassReader: reader, liveReader: reader}
	var raw bytes.Buffer
	greetingLength := 0
	read := func(size int) ([]byte, error) {
		value := make([]byte, size)
		if _, err := io.ReadFull(reader, value); err != nil {
			return value, err
		}
		_, _ = raw.Write(value)
		return value, nil
	}
	preserve := func() {
		rawBytes := append([]byte(nil), raw.Bytes()...)
		if request.socks5Selected {
			if greetingLength > len(rawBytes) {
				greetingLength = len(rawBytes)
			}
			request.socks5Greeting = append([]byte(nil), rawBytes[:greetingLength]...)
			request.socks5Request = append([]byte(nil), rawBytes[greetingLength:]...)
		}
		request.bypassReader = prependBuffered(rawBytes, reader)
	}

	greeting, err := read(2)
	if err != nil {
		preserve()
		return request, err
	}
	if greeting[0] != socks5Version || greeting[1] == 0 {
		preserve()
		return request, errLocalProxyNonHTTP
	}
	methods, err := read(int(greeting[1]))
	if err != nil {
		preserve()
		return request, err
	}
	noAuthentication := false
	for _, method := range methods {
		if method == socks5NoAuth {
			noAuthentication = true
			break
		}
	}
	if !noAuthentication {
		preserve()
		return request, errLocalProxyNonHTTP
	}
	greetingLength = raw.Len()
	if _, err := connection.Write(socks5MethodNoAuth); err != nil {
		preserve()
		return request, err
	}
	request.socks5 = true
	request.socks5Selected = true

	command, err := read(4)
	if err != nil {
		preserve()
		return request, err
	}
	if command[0] != socks5Version || command[1] != socks5Connect || command[2] != 0 {
		preserve()
		return request, errLocalProxyNonHTTP
	}

	var host string
	switch command[3] {
	case socks5AddressIPv4:
		address, readErr := read(net.IPv4len)
		if readErr != nil {
			preserve()
			return request, readErr
		}
		host = net.IP(address).String()
	case socks5AddressDomain:
		length, readErr := read(1)
		if readErr != nil {
			preserve()
			return request, readErr
		}
		name, readErr := read(int(length[0]))
		if readErr != nil {
			preserve()
			return request, readErr
		}
		host = strings.TrimSuffix(strings.TrimSpace(string(name)), ".")
		if host == "" || strings.ContainsAny(host, "\x00\r\n") {
			preserve()
			return request, errLocalProxyNonHTTP
		}
	case socks5AddressIPv6:
		address, readErr := read(net.IPv6len)
		if readErr != nil {
			preserve()
			return request, readErr
		}
		host = net.IP(address).String()
	default:
		preserve()
		return request, errLocalProxyNonHTTP
	}
	portBytes, err := read(2)
	if err != nil {
		preserve()
		return request, err
	}
	port := int(portBytes[0])<<8 | int(portBytes[1])
	if port <= 0 {
		preserve()
		return request, errLocalProxyNonHTTP
	}

	// The transparent bridge terminates TLS for the model endpoint. TLS on
	// 443 is the standard AI transport; other SOCKS targets must remain on the
	// original byte-for-byte proxy path so SSH, UDP-like tools, and plaintext
	// protocols are never handed to the TLS MITM listener.
	if port != 443 {
		preserve()
		return request, errLocalProxyNonHTTP
	}

	preserve()
	request.target = net.JoinHostPort(host, strconv.Itoa(port))
	request.host = strings.Trim(host, "[]")
	request.connect = true
	request.successReply = append([]byte(nil), socks5ConnectSuccess...)
	return request, nil
}

func prependBuffered(header []byte, reader *bufio.Reader) *bufio.Reader {
	if len(header) == 0 {
		return reader
	}
	return bufio.NewReaderSize(
		io.MultiReader(bytes.NewReader(header), reader),
		maxTLSRecordSize+5,
	)
}
