package explicit

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"

	"agentic-agent/internal/protocol"
)

const (
	gatewaySessionIdleTimeout      = 5 * time.Minute
	gatewaySessionReadIdle         = 30 * time.Second
	gatewaySessionPingTimeout      = 15 * time.Second
	gatewaySessionDialTimeout      = 10 * time.Second
	gatewaySessionHandshakeTimeout = 10 * time.Second
)

// gatewayHTTP2 keeps one mTLS session per available HTTP/2 stream slot and
// multiplexes every accepted client TCP connection as an independent CONNECT
// stream. StrictMaxConcurrentStreams deliberately waits for a free stream
// instead of dialing a new TLS connection when the Gateway allows no more
// concurrency.
type gatewayHTTP2 struct {
	address   string
	transport *http2.Transport
	sessions  sync.Map
}

func newGatewayHTTP2(address string, baseTLS *tls.Config) (*gatewayHTTP2, error) {
	if baseTLS == nil {
		return nil, errors.New("gateway TLS configuration is required")
	}
	client := &gatewayHTTP2{address: address}
	tlsConfig := baseTLS.Clone()
	tlsConfig.NextProtos = []string{http2.NextProtoTLS}
	client.transport = &http2.Transport{
		TLSClientConfig:            tlsConfig,
		StrictMaxConcurrentStreams: true,
		IdleConnTimeout:            gatewaySessionIdleTimeout,
		ReadIdleTimeout:            gatewaySessionReadIdle,
		PingTimeout:                gatewaySessionPingTimeout,
		DialTLSContext: func(ctx context.Context, _, _ string, config *tls.Config) (net.Conn, error) {
			connection, err := dialGatewayTLS(ctx, address, config)
			if err != nil {
				return nil, fmt.Errorf("gateway session: %w", err)
			}
			if protocol := connection.ConnectionState().NegotiatedProtocol; protocol != http2.NextProtoTLS {
				_ = connection.Close()
				return nil, fmt.Errorf("gateway session negotiated %q; HTTP/2 is required", protocol)
			}
			tracked := &trackedGatewaySession{Conn: connection, owner: client}
			client.sessions.Store(tracked, struct{}{})
			return tracked, nil
		},
	}
	return client, nil
}

func newGatewayAIAuditTransport(
	address string,
	baseTLS *tls.Config,
) (*http2.Transport, error) {
	if baseTLS == nil {
		return nil, errors.New("gateway TLS configuration is required")
	}
	tlsConfig := baseTLS.Clone()
	tlsConfig.NextProtos = []string{http2.NextProtoTLS}
	return &http2.Transport{
		TLSClientConfig:            tlsConfig,
		StrictMaxConcurrentStreams: true,
		IdleConnTimeout:            gatewaySessionIdleTimeout,
		ReadIdleTimeout:            gatewaySessionReadIdle,
		PingTimeout:                gatewaySessionPingTimeout,
		DialTLSContext: func(ctx context.Context, _, _ string, config *tls.Config) (net.Conn, error) {
			connection, err := dialGatewayTLS(ctx, address, config)
			if err != nil {
				return nil, fmt.Errorf("gateway AI audit: %w", err)
			}
			if protocol := connection.ConnectionState().NegotiatedProtocol; protocol != http2.NextProtoTLS {
				_ = connection.Close()
				return nil, fmt.Errorf("gateway AI audit negotiated %q; HTTP/2 is required", protocol)
			}
			return connection, nil
		},
	}, nil
}

func dialGatewayTLS(ctx context.Context, address string, config *tls.Config) (*tls.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// The HTTP/2 transport shares one dial between every request waiting for a
	// stream slot. The context here belongs to whichever request started that
	// dial, so inheriting its cancellation can abort the TCP connect after the
	// gateway accepted it, before ClientHello is sent. Keep the connection setup
	// on a bounded guard-owned context once it has started.
	dialContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), gatewaySessionDialTimeout)
	defer cancel()
	dialer := &net.Dialer{Timeout: gatewaySessionDialTimeout, KeepAlive: 30 * time.Second}
	raw, err := dialer.DialContext(dialContext, "tcp", address)
	if err != nil {
		return nil, fmt.Errorf("dial: %w", err)
	}
	connection, err := handshakeGatewaySession(dialContext, raw, config)
	if err != nil {
		return nil, fmt.Errorf("TLS handshake: %w", err)
	}
	return connection, nil
}

// handshakeGatewaySession completes the mTLS handshake without inheriting the
// request cancellation that may have started the pooled dial. The transport
// shares one session between concurrent streams, so canceling a single browser
// request after its TCP connection was accepted must not close the socket
// before ClientHello and leave the gateway with a TLS handshake EOF.
func handshakeGatewaySession(ctx context.Context, raw net.Conn, config *tls.Config) (*tls.Conn, error) {
	handshakeContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), gatewaySessionHandshakeTimeout)
	defer cancel()
	connection := tls.Client(raw, config)
	if err := connection.HandshakeContext(handshakeContext); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return connection, nil
}

type trackedGatewaySession struct {
	net.Conn
	owner *gatewayHTTP2
	once  sync.Once
}

func (connection *trackedGatewaySession) Close() error {
	err := connection.Conn.Close()
	connection.once.Do(func() {
		connection.owner.sessions.Delete(connection)
	})
	return err
}

func (client *gatewayHTTP2) open(
	ctx context.Context,
	target string,
	headers http.Header,
) (*http.Response, *gatewayStream, error) {
	requestContext, cancel := context.WithCancel(ctx)
	reader, writer := io.Pipe()
	requestURL := &url.URL{Scheme: "https", Host: client.address}
	request := (&http.Request{
		Method:        http.MethodConnect,
		URL:           requestURL,
		Host:          target,
		Header:        headers.Clone(),
		Body:          reader,
		ContentLength: -1,
		Proto:         "HTTP/2.0",
		ProtoMajor:    2,
		ProtoMinor:    0,
	}).WithContext(requestContext)
	response, err := client.transport.RoundTrip(request)
	if err != nil {
		cancel()
		_ = reader.Close()
		_ = writer.Close()
		return nil, nil, err
	}
	stream := &gatewayStream{
		response: response.Body,
		writer:   writer,
		cancel:   cancel,
		local:    stringAddr(client.address),
		remote:   stringAddr(target),
	}
	return response, stream, nil
}

func (client *gatewayHTTP2) openRelay(
	ctx context.Context,
	terminalID string,
	domains []string,
	egress string,
	egressType string,
) (io.ReadCloser, *io.PipeWriter, error) {
	requestContext, cancel := context.WithCancel(ctx)
	reader, writer := io.Pipe()
	requestURL := &url.URL{
		Scheme: "https",
		Host:   client.address,
		Path:   protocol.PathGuardRelay,
	}
	request := (&http.Request{
		Method:        http.MethodGet,
		URL:           requestURL,
		Header:        make(http.Header),
		Body:          reader,
		ContentLength: -1,
		Proto:         "HTTP/2.0",
		ProtoMajor:    2,
		ProtoMinor:    0,
	}).WithContext(requestContext)
	request.Header.Set(protocol.HeaderTerminalID, terminalID)
	request.Header.Set(protocol.HeaderRelayCaps, "terminal-egress-v1")
	request.Header.Set(protocol.HeaderRelayDomains, strings.Join(domains, ","))
	request.Header.Set(protocol.HeaderRelayEgress, egress)
	request.Header.Set(protocol.HeaderRelayType, egressType)
	response, err := client.transport.RoundTrip(request)
	if err != nil {
		cancel()
		_ = reader.Close()
		_ = writer.Close()
		return nil, nil, err
	}
	if response.StatusCode != http.StatusOK {
		cancel()
		_ = reader.Close()
		_ = writer.Close()
		_ = response.Body.Close()
		return nil, nil, fmt.Errorf("relay registration status %s", response.Status)
	}
	body := &relayRegistrationBody{
		ReadCloser: response.Body,
		cancel:     cancel,
	}
	return body, writer, nil
}

type relayRegistrationBody struct {
	io.ReadCloser
	cancel context.CancelFunc
	once   sync.Once
}

func (body *relayRegistrationBody) Close() error {
	var err error
	body.once.Do(func() {
		err = body.ReadCloser.Close()
		body.cancel()
	})
	return err
}

func (client *gatewayHTTP2) closeSessions() {
	if client == nil {
		return
	}
	client.sessions.Range(func(key, _ any) bool {
		if connection, ok := key.(net.Conn); ok {
			_ = connection.Close()
		}
		return true
	})
}

func (client *gatewayHTTP2) closeIdleConnections() {
	if client != nil && client.transport != nil {
		client.transport.CloseIdleConnections()
	}
}

func (client *gatewayHTTP2) close() {
	if client == nil {
		return
	}
	client.transport.CloseIdleConnections()
	client.closeSessions()
}

type gatewayStream struct {
	response io.ReadCloser
	writer   *io.PipeWriter
	cancel   context.CancelFunc
	local    net.Addr
	remote   net.Addr
	once     sync.Once
}

func (stream *gatewayStream) Read(buffer []byte) (int, error) {
	return stream.response.Read(buffer)
}

func (stream *gatewayStream) Write(buffer []byte) (int, error) {
	return stream.writer.Write(buffer)
}

func (stream *gatewayStream) CloseWrite() error {
	return stream.writer.Close()
}

func (stream *gatewayStream) Close() error {
	var err error
	stream.once.Do(func() {
		_ = stream.writer.Close()
		err = stream.response.Close()
		stream.cancel()
	})
	return err
}

func (stream *gatewayStream) LocalAddr() net.Addr  { return stream.local }
func (stream *gatewayStream) RemoteAddr() net.Addr { return stream.remote }
func (stream *gatewayStream) SetDeadline(time.Time) error {
	return nil
}
func (stream *gatewayStream) SetReadDeadline(time.Time) error {
	return nil
}
func (stream *gatewayStream) SetWriteDeadline(time.Time) error {
	return nil
}

type stringAddr string

func (address stringAddr) Network() string { return "gateway-h2" }
func (address stringAddr) String() string  { return string(address) }
