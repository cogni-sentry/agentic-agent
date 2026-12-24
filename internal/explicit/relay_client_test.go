package explicit

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"agentic-agent/internal/relayproto"
)

func TestRelayDomainAllowedMatchesSubdomains(t *testing.T) {
	domains := []string{"deepseek.com", "*.openai.com"}
	for _, host := range []string{"deepseek.com", "chat.deepseek.com", "api.openai.com"} {
		if !relayDomainAllowed(host, domains) {
			t.Fatalf("host %q was not allowed", host)
		}
	}
	for _, host := range []string{"deepseek.com.evil", "openai.org"} {
		if relayDomainAllowed(host, domains) {
			t.Fatalf("host %q was unexpectedly allowed", host)
		}
	}
}

func TestRelayDomainAllowedExplicitWildcard(t *testing.T) {
	for _, host := range []string{"example.com", "api.openai.com", "new-service.invalid"} {
		if !relayDomainAllowed(host, []string{"*"}) {
			t.Fatalf("host %q was not allowed by explicit wildcard", host)
		}
	}
}

func TestRelayTargetRejectsIPAddresses(t *testing.T) {
	proxy := &Proxy{config: Config{
		GatewayAddress:     "10.0.0.1:8443",
		OriginRelayDomains: []string{"deepseek.com"},
	}}
	_, err := proxy.dialRelayTarget(context.Background(), "203.0.113.10:443")
	if err == nil || !strings.Contains(err.Error(), "all-ports") {
		t.Fatalf("IP relay target error = %v", err)
	}
}

func TestRelayEgressLocalAddressIsResolvedForEachDial(t *testing.T) {
	addresses := []string{"10.0.0.10", "10.0.0.11"}
	calls := 0
	proxy := &Proxy{config: Config{
		OriginRelayEgressLocalAddr: "10.0.0.9",
		OriginRelayEgressLocalAddrFunc: func() string {
			address := addresses[calls]
			calls++
			return address
		},
	}}
	if got := proxy.relayEgressLocalAddress(); got != "10.0.0.10" {
		t.Fatalf("first local address = %q", got)
	}
	if got := proxy.relayEgressLocalAddress(); got != "10.0.0.11" {
		t.Fatalf("second local address = %q", got)
	}
}

func TestRelayTargetAcceptsGlobalIPInAllPortsMode(t *testing.T) {
	proxy := &Proxy{
		config: Config{
			GatewayAddress:         "10.0.0.1:8443",
			OriginRelayDomains:     []string{"*"},
			OriginRelayAllPorts:    true,
			OriginRelayEgressProxy: "http://127.0.0.1:1",
		},
		originRelayAllPorts: true,
		originRelayLookupIP: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("203.0.113.20")}, nil
		},
	}
	connection, err := proxy.dialRelayTarget(context.Background(), "203.0.113.20:4242")
	if connection != nil {
		_ = connection.Close()
	}
	if err != nil && (strings.Contains(err.Error(), "requires all-ports relay mode") ||
		strings.Contains(err.Error(), "not allowed")) {
		t.Fatalf("global IP was rejected by relay policy: %v", err)
	}
}

func TestRelayTargetPrefersIPv4BeforeIPv6(t *testing.T) {
	var firstDialTarget string
	dial := func(_ context.Context, _ string, address string) (net.Conn, error) {
		firstDialTarget = address
		connection, peer := net.Pipe()
		_ = peer.Close()
		return connection, nil
	}
	proxy := &Proxy{
		config: Config{
			GatewayAddress:      "10.0.0.1:8443",
			OriginRelayDomains:  []string{"*"},
			OriginRelayAllPorts: true,
			OriginRelayDial:     dial,
		},
		originRelayAllPorts: true,
		originRelayLookupIP: func(_ context.Context, host string) ([]netip.Addr, error) {
			if host == "api.example.com" {
				return []netip.Addr{
					netip.MustParseAddr("2606:4700:4700::1111"),
					netip.MustParseAddr("203.0.113.20"),
				}, nil
			}
			return []netip.Addr{netip.MustParseAddr(host)}, nil
		},
	}
	connection, err := proxy.dialRelayTarget(context.Background(), "api.example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	_ = connection.Close()
	if firstDialTarget != "203.0.113.20:443" {
		t.Fatalf("first relay dial target = %q, want IPv4", firstDialTarget)
	}
}

func TestRelayTargetFallsBackToDirectWhenEgressProxyStalls(t *testing.T) {
	directListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = directListener.Close() })
	proxyListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proxyListener.Close() })
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	go acceptConnections(directListener, done)
	go acceptConnections(proxyListener, done)

	_, directPort, _ := net.SplitHostPort(directListener.Addr().String())
	targetAddress := netip.MustParseAddr("127.0.0.1")
	proxy := &Proxy{
		config: Config{
			GatewayAddress:         "192.0.2.10:8443",
			OriginRelayDomains:     []string{"*"},
			OriginRelayAllPorts:    true,
			OriginRelayEgressProxy: "http://" + proxyListener.Addr().String(),
		},
		originRelayAllPorts:     true,
		originRelayNetworks:     []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
		originRelayProxyTimeout: 100 * time.Millisecond,
		originRelayLookupIP: func(_ context.Context, host string) ([]netip.Addr, error) {
			if host == "192.0.2.10" {
				return []netip.Addr{netip.MustParseAddr(host)}, nil
			}
			return []netip.Addr{targetAddress}, nil
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	connection, err := proxy.dialRelayTarget(ctx, "relay.test:"+directPort)
	if err != nil {
		t.Fatalf("direct fallback failed: %v", err)
	}
	_ = connection.Close()
}

func TestRelayTargetPreservesHostnameForEgressProxy(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	requestLine := make(chan string, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer connection.Close()
		line, _ := bufio.NewReader(connection).ReadString('\n')
		requestLine <- strings.TrimSpace(line)
		_, _ = io.WriteString(connection, "HTTP/1.1 200 Connection Established\r\n\r\n")
		_, _ = io.Copy(io.Discard, connection)
	}()
	proxy := &Proxy{
		config: Config{
			GatewayAddress:         "192.0.2.10:8443",
			OriginRelayDomains:     []string{"*"},
			OriginRelayAllPorts:    true,
			OriginRelayEgressProxy: "http://" + listener.Addr().String(),
		},
		originRelayAllPorts:     true,
		originRelayNetworks:     []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		originRelayProxyTimeout: time.Second,
		originRelayLookupIP: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("203.0.113.20")}, nil
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	connection, err := proxy.dialRelayTarget(ctx, "relay.test:443")
	if err != nil {
		t.Fatal(err)
	}
	_ = connection.Close()
	if got := <-requestLine; got != "CONNECT relay.test:443 HTTP/1.1" {
		t.Fatalf("proxy request line = %q", got)
	}
}

func TestOriginRelayEgressProxyHandlesVPNSplitDNSHostname(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	requestLine := make(chan string, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer connection.Close()
		line, _ := bufio.NewReader(connection).ReadString('\n')
		requestLine <- strings.TrimSpace(line)
		_, _ = io.WriteString(connection, "HTTP/1.1 200 Connection Established\r\n\r\n")
		_, _ = io.Copy(io.Discard, connection)
	}()
	proxy := &Proxy{
		config: Config{
			GatewayAddress:         "192.0.2.10:8443",
			OriginRelayDomains:     []string{"*"},
			OriginRelayAllPorts:    true,
			OriginRelayEgressProxy: "http://" + listener.Addr().String(),
		},
		originRelayAllPorts:     true,
		originRelayProxyTimeout: time.Second,
		originRelayLookupIP: func(context.Context, string) ([]netip.Addr, error) {
			return nil, errors.New("local DNS cannot resolve VPN split-DNS name")
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	connection, err := proxy.dialRelayTarget(ctx, "vpn-only.example:443")
	if err != nil {
		t.Fatalf("VPN proxy path required local DNS: %v", err)
	}
	_ = connection.Close()
	if got := <-requestLine; got != "CONNECT vpn-only.example:443 HTTP/1.1" {
		t.Fatalf("proxy request line = %q", got)
	}
}

func TestLoopbackEgressProxyIgnoresNonLoopbackSourceAddress(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	accepted := make(chan net.Conn, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr == nil {
			accepted <- connection
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	connection, err := dialHTTPConnectProxy(
		ctx,
		"http://"+listener.Addr().String(),
		"example.com:443",
		"192.0.2.10",
	)
	if connection != nil {
		_ = connection.Close()
	}
	if err == nil {
		t.Fatal("test proxy did not require a CONNECT response")
	}
	select {
	case peer := <-accepted:
		_ = peer.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("loopback proxy was not dialed with the physical source address present")
	}
}

func TestDialHTTPConnectProxyHonorsContextDeadline(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	go acceptConnections(listener, done)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	started := time.Now()
	connection, err := dialHTTPConnectProxy(ctx, "http://"+listener.Addr().String(), "example.com:443", "")
	if connection != nil {
		_ = connection.Close()
	}
	if err == nil {
		t.Fatal("stalled proxy unexpectedly returned a connection")
	}
	if time.Since(started) > time.Second {
		t.Fatalf("stalled proxy exceeded its context deadline: %s", time.Since(started))
	}
}

func TestParseRelayEgressProxyAcceptsAddressWithoutScheme(t *testing.T) {
	for _, address := range []string{
		"127.0.0.1:7897",
		"http://127.0.0.1:7897",
	} {
		proxyURL, err := parseRelayEgressProxy(address)
		if err != nil {
			t.Fatalf("parse proxy %q: %v", address, err)
		}
		if proxyURL.Scheme != "http" || proxyURL.Host != "127.0.0.1:7897" {
			t.Fatalf("proxy %q parsed as scheme=%q host=%q",
				address, proxyURL.Scheme, proxyURL.Host)
		}
	}
}

func acceptConnections(listener net.Listener, done <-chan struct{}) {
	for {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			<-done
			_ = connection.Close()
		}()
	}
}

func TestRelayTargetRejectsUnsafeResolvedAddressesAndPorts(t *testing.T) {
	proxy := &Proxy{
		config: Config{
			GatewayAddress:     "10.0.0.1:8443",
			OriginRelayDomains: []string{"example.com"},
		},
		originRelayPorts: map[int]struct{}{443: {}},
		originRelayLookupIP: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
	}
	if _, err := proxy.dialRelayTarget(context.Background(), "api.example.com:443"); err == nil {
		t.Fatal("loopback relay target was accepted")
	}
	if _, err := proxy.dialRelayTarget(context.Background(), "api.example.com:8443"); err == nil {
		t.Fatal("unlisted relay port was accepted")
	}

	proxy.originRelayPorts[443] = struct{}{}
	proxy.originRelayLookupIP = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil
	}
	if _, err := proxy.dialRelayTarget(context.Background(), "api.example.com:443"); err == nil ||
		!strings.Contains(err.Error(), "gateway") {
		t.Fatalf("gateway loop target error = %v", err)
	}

	proxy.config.GatewayAddress = "192.0.2.10:8443"
	proxy.originRelayLookupIP = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.20")}, nil
	}
	proxy.originRelayNetworks = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	if _, err := proxy.dialRelayTarget(context.Background(), "api.example.com:443"); err == nil ||
		!strings.Contains(err.Error(), "disallowed") {
		t.Fatalf("CIDR-restricted target error = %v", err)
	}
}

func TestOriginRelayCloseCancelsPendingDial(t *testing.T) {
	gatewayToGuard, gatewayWriter := io.Pipe()
	_, guardWriter := io.Pipe()
	dialStarted := make(chan struct{})
	releaseDial := make(chan struct{})
	connectionClosed := make(chan struct{})
	var dialPeer net.Conn
	proxy := &Proxy{}
	proxy.originRelayDial = func(context.Context, string) (net.Conn, error) {
		close(dialStarted)
		<-releaseDial
		local, _ := net.Pipe()
		dialPeer = local
		return &closeSignalConn{Conn: local, closed: connectionClosed}, nil
	}
	session := &guardRelaySession{
		proxy:          proxy,
		reader:         gatewayToGuard,
		writer:         guardWriter,
		pending:        make(map[uint32]struct{}),
		pendingCancels: make(map[uint32]context.CancelFunc),
		canceled:       make(map[uint32]struct{}),
		connections:    make(map[uint32]*guardRelayStream),
		dialSem:        make(chan struct{}, 1),
		done:           make(chan struct{}),
	}
	go session.readFrames()
	t.Cleanup(func() {
		session.close(context.Canceled)
		_ = gatewayWriter.Close()
		_ = guardWriter.Close()
		if dialPeer != nil {
			_ = dialPeer.Close()
		}
	})

	if err := relayproto.WriteFrame(gatewayWriter, relayproto.Frame{
		Type: relayproto.FrameOpen, StreamID: 7, Payload: []byte("example.com:443"),
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-dialStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("relay dial did not start")
	}
	if err := relayproto.WriteFrame(gatewayWriter, relayproto.Frame{
		Type: relayproto.FrameClose, StreamID: 7,
	}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		session.mu.Lock()
		_, canceled := session.canceled[7]
		session.mu.Unlock()
		if canceled {
			break
		}
		time.Sleep(time.Millisecond)
	}
	session.mu.Lock()
	_, canceled := session.canceled[7]
	session.mu.Unlock()
	if !canceled {
		t.Fatal("close frame did not mark the pending relay stream canceled")
	}
	close(releaseDial)
	select {
	case <-connectionClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("canceled pending relay dial left the terminal connection open")
	}
	session.mu.Lock()
	defer session.mu.Unlock()
	if len(session.connections) != 0 || len(session.pending) != 0 || len(session.canceled) != 0 {
		t.Fatalf("canceled stream state remains: connections=%d pending=%d canceled=%d",
			len(session.connections), len(session.pending), len(session.canceled))
	}
}

func TestOriginRelayPeerCloseCancelsDialWaitingForCapacity(t *testing.T) {
	gatewayToGuard, gatewayWriter := io.Pipe()
	_, guardWriter := io.Pipe()
	firstDialStarted := make(chan struct{})
	releaseFirstDial := make(chan struct{})
	var secondDialStarted atomic.Bool
	proxy := &Proxy{}
	proxy.originRelayDial = func(_ context.Context, target string) (net.Conn, error) {
		if target == "first.example:443" {
			close(firstDialStarted)
			<-releaseFirstDial
		} else {
			secondDialStarted.Store(true)
		}
		local, peer := net.Pipe()
		_ = peer.Close()
		return local, nil
	}
	session := &guardRelaySession{
		proxy:          proxy,
		reader:         gatewayToGuard,
		writer:         guardWriter,
		pending:        make(map[uint32]struct{}),
		pendingCancels: make(map[uint32]context.CancelFunc),
		canceled:       make(map[uint32]struct{}),
		connections:    make(map[uint32]*guardRelayStream),
		dialSem:        make(chan struct{}, 1),
		done:           make(chan struct{}),
	}
	go session.readFrames()
	t.Cleanup(func() {
		session.close(context.Canceled)
		_ = gatewayWriter.Close()
		_ = guardWriter.Close()
	})

	if err := relayproto.WriteFrame(gatewayWriter, relayproto.Frame{
		Type: relayproto.FrameOpen, StreamID: 1, Payload: []byte("first.example:443"),
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-firstDialStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("first relay dial did not start")
	}
	if err := relayproto.WriteFrame(gatewayWriter, relayproto.Frame{
		Type: relayproto.FrameOpen, StreamID: 2, Payload: []byte("second.example:443"),
	}); err != nil {
		t.Fatal(err)
	}
	if err := relayproto.WriteFrame(gatewayWriter, relayproto.Frame{
		Type: relayproto.FrameClose, StreamID: 2,
	}); err != nil {
		t.Fatal(err)
	}
	close(releaseFirstDial)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		session.mu.Lock()
		_, pending := session.pending[2]
		session.mu.Unlock()
		if !pending {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if secondDialStarted.Load() {
		t.Fatal("peer-canceled relay stream dialed after capacity became available")
	}
}

func TestGuardRelayStreamQueueAppliesBackpressureAndCloseReleasesProducer(t *testing.T) {
	local, peer := net.Pipe()
	defer peer.Close()
	session := &guardRelaySession{done: make(chan struct{})}
	stream := newGuardRelayStream(session, 1, local)
	done := make(chan error, 1)
	go func() {
		for index := 0; index < maxRelayQueuedFrames+8; index++ {
			if err := stream.enqueue([]byte("payload")); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	select {
	case err := <-done:
		t.Fatalf("queue producer completed without backpressure: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	stream.close()
	select {
	case err := <-done:
		if !errors.Is(err, errRelayStreamClosed) {
			t.Fatalf("blocked producer error = %v, want closed stream", err)
		}
	case <-time.After(time.Second):
		t.Fatal("closing the stream did not release its blocked producer")
	}
}

type closeSignalConn struct {
	net.Conn
	once   sync.Once
	closed chan struct{}
}

func (connection *closeSignalConn) Close() error {
	connection.once.Do(func() {
		close(connection.closed)
	})
	return connection.Conn.Close()
}

func TestDialHTTPConnectProxyLive(t *testing.T) {
	if os.Getenv("AGENTICGUARD_RELAY_PROXY_E2E") != "1" {
		t.Skip("set AGENTICGUARD_RELAY_PROXY_E2E=1 to test the local VPN proxy")
	}
	connection, err := dialHTTPConnectProxy(
		context.Background(),
		"http://127.0.0.1:7890",
		"example.com:443",
		"",
	)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	tlsConnection := tls.Client(connection, &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: "example.com",
	})
	if err := tlsConnection.Handshake(); err != nil {
		t.Fatal(err)
	}
	request, _ := http.NewRequest(http.MethodGet, "https://example.com/", nil)
	if err := request.Write(tlsConnection); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(tlsConnection), request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK || len(body) == 0 {
		t.Fatalf("status=%d body=%q", response.StatusCode, body)
	}
}
