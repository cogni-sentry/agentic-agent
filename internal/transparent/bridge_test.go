package transparent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"agentic-agent/internal/pki"
	"agentic-agent/internal/protocol"
	"agentic-agent/internal/telemetry"
)

type staticResolver struct {
	target string
	err    error
}

func (resolver staticResolver) Resolve(context.Context, net.Addr) (string, error) {
	return resolver.target, resolver.err
}

type resolverFunc func(context.Context, net.Addr) (string, error)

func (resolve resolverFunc) Resolve(ctx context.Context, source net.Addr) (string, error) {
	return resolve(ctx, source)
}

func TestDirectRetryDelayUsesExponentialBackoffWithCap(t *testing.T) {
	expected := map[int]time.Duration{
		0: 0,
		1: time.Second,
		2: 2 * time.Second,
		3: 4 * time.Second,
		4: 8 * time.Second,
		5: 16 * time.Second,
		6: 30 * time.Second,
		9: 30 * time.Second,
	}
	for failures, want := range expected {
		if got := directRetryDelay(failures); got != want {
			t.Errorf("directRetryDelay(%d) = %s, want %s", failures, got, want)
		}
	}
}

func TestBridgeDialDirectUsesPlatformRoutePreservingDialer(t *testing.T) {
	bridge, err := NewBridge(BridgeConfig{
		GuardSocket:         filepath.Join(t.TempDir(), "guard.sock"),
		Resolver:            staticResolver{target: "198.51.100.8:18004"},
		DirectSourcePortMin: protocol.GuardDirectSourcePortMin,
		DirectSourcePortMax: protocol.GuardDirectSourcePortMax,
	})
	if err != nil {
		t.Fatal(err)
	}
	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	called := false
	bridge.config.DirectDialContext = func(
		_ context.Context,
		network string,
		address string,
	) (net.Conn, error) {
		called = true
		if network != "tcp" || address != "198.51.100.8:18004" {
			t.Fatalf("platform dial = %s %s", network, address)
		}
		return client, nil
	}
	connection, err := bridge.dialDirect(context.Background(), "198.51.100.8:18004")
	if err != nil {
		t.Fatal(err)
	}
	if !called || connection != client {
		t.Fatal("bridge ignored the platform route-preserving direct dialer")
	}
}

func TestBridgeRejectsRecursiveConnectionToInterceptListener(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	var directDials atomic.Int32
	bridge, err := NewBridge(BridgeConfig{
		GuardSocket: filepath.Join(t.TempDir(), "guard.sock"),
		Resolver:    staticResolver{target: listener.Addr().String()},
		DirectDialContext: func(context.Context, string, string) (net.Conn, error) {
			directDials.Add(1)
			return nil, errors.New("recursive direct dial must not occur")
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	serveContext, cancel := context.WithCancel(context.Background())
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- bridge.Serve(serveContext, listener)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-serveErr:
			if err != nil {
				t.Errorf("Serve returned error: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Error("Serve did not stop")
		}
	})

	client, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var payload [1]byte
	if _, err := client.Read(payload[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("recursive intercept connection remained open: %v", err)
	}
	if got := directDials.Load(); got != 0 {
		t.Fatalf("recursive intercept connection issued %d direct dials", got)
	}
}

type identityStaticResolver struct {
	staticResolver
	originalSource string
}

func (resolver identityStaticResolver) ResolveConnectionIdentity(
	context.Context,
	net.Conn,
) (string, string, error) {
	return resolver.target, resolver.originalSource, resolver.err
}

type recordingProcessResolver struct {
	sources chan string
}

func (resolver recordingProcessResolver) Lookup(
	_ context.Context,
	sourceEndpoint string,
) (telemetry.ProcessInfo, error) {
	resolver.sources <- sourceEndpoint
	return telemetry.ProcessInfo{PID: 123, Name: "vpn-client"}, nil
}

func TestBridgeUsesPreNATSourceForProcessAttribution(t *testing.T) {
	targetListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetListener.Close()
	go func() {
		connection, acceptErr := targetListener.Accept()
		if acceptErr != nil {
			return
		}
		defer connection.Close()
		payload := make([]byte, 4)
		if _, readErr := io.ReadFull(connection, payload); readErr == nil {
			_, _ = connection.Write(payload)
		}
	}()

	listener, err := ListenLoopback("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	sources := make(chan string, 1)
	bridge, err := NewBridge(BridgeConfig{
		GuardSocket: filepath.Join(shortTempDir(t), "unused.sock"),
		Resolver: identityStaticResolver{
			staticResolver: staticResolver{target: targetListener.Addr().String()},
			originalSource: "10.20.30.40:54321",
		},
		ProcessResolver: recordingProcessResolver{sources: sources},
		PolicyResolver: &fixedPolicyResolver{
			decision: ProcessDecision{ProxyEnabled: false, Bypass: true},
		},
		PeekTimeout: 150 * time.Millisecond,
		FlowTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = bridge.Serve(ctx, listener) }()

	connection, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := connection.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, 4)
	if _, err := io.ReadFull(connection, echo); err != nil {
		t.Fatal(err)
	}
	if string(echo) != "ping" {
		t.Fatalf("echo = %q", echo)
	}
	select {
	case source := <-sources:
		if source != "10.20.30.40:54321" {
			t.Fatalf("process lookup source = %q", source)
		}
	case <-time.After(time.Second):
		t.Fatal("bridge did not resolve process using the pre-NAT source")
	}
}

func TestBridgeNeverSuppressesDirectDialFallback(t *testing.T) {
	var dials atomic.Int32
	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()

	bridge, err := NewBridge(BridgeConfig{
		GuardSocket: filepath.Join(t.TempDir(), "guard.sock"),
		Resolver:    staticResolver{target: "blocked.example:443"},
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			dials.Add(1)
			return nil, errors.New("network unreachable")
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	bridge.bypassDirect(context.Background(), client, bufio.NewReader(client), "blocked.example:443", "")
	bridge.bypassDirect(context.Background(), client, bufio.NewReader(client), "blocked.example:443", "")
	if got := dials.Load(); got != 2 {
		t.Fatalf("direct dial count = %d, want 2", got)
	}

	bridge.directFailureMu.Lock()
	failure := bridge.directFailures["blocked.example:443"]
	failure.retryAt = time.Now().Add(-time.Second)
	bridge.directFailures["blocked.example:443"] = failure
	bridge.directFailureMu.Unlock()

	bridge.bypassDirect(context.Background(), client, bufio.NewReader(client), "blocked.example:443", "")
	if got := dials.Load(); got != 3 {
		t.Fatalf("direct dial count after repeated failure = %d, want 3", got)
	}
}

func TestBridgeLocalProxyUpstreamDoesNotCreateDuplicateTelemetry(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		connection, acceptErr := target.Accept()
		if acceptErr != nil {
			return
		}
		defer connection.Close()
		_, _ = io.Copy(connection, connection)
	}()

	now := time.Now().UTC()
	store := telemetry.NewStore(1, now, "", "", "", "", nil)
	proxyProcess := telemetry.ProcessInfo{
		PID:        4242,
		Name:       "clash",
		Executable: "/Applications/Clash.app/Contents/MacOS/clash",
	}
	bridge, err := NewBridge(BridgeConfig{
		GuardSocket: filepath.Join(t.TempDir(), "unused.sock"),
		Resolver:    staticResolver{target: target.Addr().String()},
		ProcessResolver: fixedProcessResolver{
			process: proxyProcess,
		},
		IsLocalProxyProcess: func(process telemetry.ProcessInfo) bool {
			return process.PID == proxyProcess.PID
		},
		Telemetry: store,
	})
	if err != nil {
		t.Fatal(err)
	}
	client, bridgeClient := net.Pipe()
	defer client.Close()
	go bridge.handleConnection(context.Background(), bridgeClient)
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := client.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, 4)
	if _, err := io.ReadFull(client, echo); err != nil {
		t.Fatal(err)
	}
	if string(echo) != "ping" {
		t.Fatalf("upstream relay echo = %q", echo)
	}
	_ = client.Close()
	time.Sleep(20 * time.Millisecond)

	snapshot := store.Snapshot(telemetry.ResourceSnapshot{})
	if len(snapshot.Sessions) != 0 {
		t.Fatalf("local proxy upstream created %d duplicate business sessions: %+v",
			len(snapshot.Sessions), snapshot.Sessions)
	}
}

func TestBridgeRelaysThroughGuardSocket(t *testing.T) {
	guardSocket, guardDial, guardConnections := pipeGuard(t)

	headers := make(chan http.Header, 1)
	go func() {
		connection := <-guardConnections
		defer connection.Close()
		reader := bufio.NewReader(connection)
		request, err := http.ReadRequest(reader)
		if err != nil {
			t.Logf("guard read: %v", err)
			return
		}
		headers <- request.Header.Clone()
		_, _ = io.WriteString(connection, "HTTP/1.1 200 Connection Established\r\n\r\n")
		if _, err := http.ReadRequest(reader); err != nil {
			t.Errorf("guard read relayed request: %v", err)
			return
		}
		_, _ = io.WriteString(
			connection,
			"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nokay",
		)
	}()

	bridge, err := NewBridge(BridgeConfig{
		GuardSocket: guardSocket,
		DialContext: guardDial,
		AppID:       "local.test",
		TeamID:      "LOCAL",
		ProcessPath: "/Applications/Test.app/Contents/MacOS/Test",
		ClientUID:   70,
		Resolver:    staticResolver{target: "example.com:8080"},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client, bridgeClient := net.Pipe()
	defer client.Close()
	go bridge.handleConnection(ctx, bridgeClient)
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	const requestText = "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
	if _, err := io.WriteString(client, requestText); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(client), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK || string(body) != "okay" {
		t.Fatalf("response = %s %q", response.Status, body)
	}

	received := <-headers
	for name, want := range map[string]string{
		protocol.HeaderTrustedBridge: "1",
		protocol.HeaderTargetScheme:  "http",
		protocol.HeaderMode:          "pf_uid",
		protocol.HeaderAppID:         "local.test",
		protocol.HeaderTeamID:        "LOCAL",
		protocol.HeaderProcessPath:   "/Applications/Test.app/Contents/MacOS/Test",
		protocol.HeaderClientUID:     "70",
	} {
		if got := received.Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	if received.Get(protocol.HeaderFlowID) == "" {
		t.Error("flow ID is empty")
	}
	if received.Get(protocol.HeaderSource) == "" {
		t.Error("source endpoint is empty")
	}
	if received.Get(protocol.HeaderDestination) != "example.com:8080" {
		t.Errorf("destination = %q", received.Get(protocol.HeaderDestination))
	}
}

func TestBridgeUnwrapsDynamicLocalProxyCONNECTBeforeGuard(t *testing.T) {
	guardSocket, guardDial, guardConnections := pipeGuard(t)
	headers := make(chan http.Header, 1)
	go func() {
		connection := <-guardConnections
		defer connection.Close()
		request, err := http.ReadRequest(bufio.NewReader(connection))
		if err != nil {
			t.Errorf("guard read: %v", err)
			return
		}
		headers <- request.Header.Clone()
		_, _ = io.WriteString(connection, "HTTP/1.1 200 Connection Established\r\n\r\n")
		payload := make([]byte, 4)
		if _, err := io.ReadFull(connection, payload); err == nil {
			_, _ = connection.Write(payload)
		}
	}()

	schemeTargets := make(chan string, 1)
	var localProxyEnabled atomic.Bool
	bridge, err := NewBridge(BridgeConfig{
		GuardSocket: guardSocket,
		DialContext: guardDial,
		Resolver:    staticResolver{target: "127.0.0.1:7890"},
		IsLocalProxyEndpoint: func(endpoint string) bool {
			return localProxyEnabled.Load() && endpoint == "127.0.0.1:7890"
		},
		PolicyResolver: &fixedPolicyResolver{decision: ProcessDecision{ProxyEnabled: true, Managed: true}},
		SchemeForTarget: func(target string) (string, error) {
			schemeTargets <- target
			return targetScheme(target)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	localProxyEnabled.Store(true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client, bridgeClient := net.Pipe()
	defer client.Close()
	go bridge.handleConnection(ctx, bridgeClient)
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(
		client,
		"CONNECT chat.deepseek.com:443 HTTP/1.1\r\nHost: chat.deepseek.com:443\r\n\r\n",
	); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(client), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("local proxy CONNECT response = %s", response.Status)
	}
	if got := <-schemeTargets; got != "chat.deepseek.com:443" {
		t.Fatalf("scheme target = %q, want chat.deepseek.com:443", got)
	}
	if _, err := client.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, 4)
	if _, err := io.ReadFull(client, echo); err != nil {
		t.Fatal(err)
	}
	if string(echo) != "ping" {
		t.Fatalf("echo = %q", echo)
	}
	received := <-headers
	if got := received.Get(protocol.HeaderDestination); got != "chat.deepseek.com:443" {
		t.Fatalf("guard destination = %q", got)
	}
	if got := received.Get(protocol.HeaderTargetHost); got != "chat.deepseek.com" {
		t.Fatalf("guard target host = %q", got)
	}
}

func TestBridgeUnwrapsNonLoopbackProxyCONNECTBeforeGuard(t *testing.T) {
	guardSocket, guardDial, guardConnections := pipeGuard(t)
	headers := make(chan http.Header, 1)
	go func() {
		connection := <-guardConnections
		defer connection.Close()
		request, err := http.ReadRequest(bufio.NewReader(connection))
		if err != nil {
			t.Errorf("guard read: %v", err)
			return
		}
		headers <- request.Header.Clone()
		_, _ = io.WriteString(connection, "HTTP/1.1 200 Connection Established\r\n\r\n")
		payload := make([]byte, 4)
		if _, err := io.ReadFull(connection, payload); err == nil {
			_, _ = connection.Write(payload)
		}
	}()

	const proxyTarget = "10.20.30.126:7897"
	bridge, err := NewBridge(BridgeConfig{
		GuardSocket:    guardSocket,
		DialContext:    guardDial,
		Resolver:       staticResolver{target: proxyTarget},
		PolicyResolver: &fixedPolicyResolver{decision: ProcessDecision{ProxyEnabled: true, Managed: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client, bridgeClient := net.Pipe()
	defer client.Close()
	go bridge.handleConnection(ctx, bridgeClient)
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(
		client,
		"CONNECT chat.deepseek.com:443 HTTP/1.1\r\nHost: chat.deepseek.com:443\r\n\r\n",
	); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(
		bufio.NewReader(client),
		&http.Request{Method: http.MethodConnect},
	)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("remote proxy CONNECT response = %s", response.Status)
	}
	if _, err := client.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, 4)
	if _, err := io.ReadFull(client, echo); err != nil {
		t.Fatal(err)
	}
	if string(echo) != "ping" {
		t.Fatalf("echo = %q", echo)
	}
	received := <-headers
	if got := received.Get(protocol.HeaderDestination); got != "chat.deepseek.com:443" {
		t.Fatalf("guard destination = %q", got)
	}
	if got := received.Get(protocol.HeaderOriginalProxy); got != proxyTarget {
		t.Fatalf("guard original proxy = %q", got)
	}
	if got := received.Get(protocol.HeaderTargetHost); got != "chat.deepseek.com" {
		t.Fatalf("guard target host = %q", got)
	}
}

func TestBridgePreservesAbsoluteProxyHTTPBeforeGuard(t *testing.T) {
	guardSocket, guardDial, guardConnections := pipeGuard(t)
	headers := make(chan http.Header, 1)
	innerRequests := make(chan string, 1)
	go func() {
		connection := <-guardConnections
		defer connection.Close()
		reader := bufio.NewReader(connection)
		request, err := http.ReadRequest(reader)
		if err != nil {
			t.Errorf("guard read: %v", err)
			return
		}
		headers <- request.Header.Clone()
		_, _ = io.WriteString(connection, "HTTP/1.1 200 Connection Established\r\n\r\n")
		inner, err := http.ReadRequest(reader)
		if err != nil {
			t.Errorf("guard read replayed proxy request: %v", err)
			return
		}
		innerRequests <- inner.RequestURI
		_, _ = io.WriteString(
			connection,
			"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
		)
	}()

	const proxyTarget = "10.20.30.126:7897"
	bridge, err := NewBridge(BridgeConfig{
		GuardSocket:    guardSocket,
		DialContext:    guardDial,
		Resolver:       staticResolver{target: proxyTarget},
		PolicyResolver: &fixedPolicyResolver{decision: ProcessDecision{ProxyEnabled: true, Managed: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client, bridgeClient := net.Pipe()
	defer client.Close()
	go bridge.handleConnection(ctx, bridgeClient)
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(
		client,
		"GET http://chat.deepseek.com:80/proxy-path?check=1 HTTP/1.1\r\n"+
			"Host: chat.deepseek.com\r\nConnection: close\r\n\r\n",
	); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(
		bufio.NewReader(client),
		&http.Request{Method: http.MethodGet},
	)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK || string(body) != "ok" {
		t.Fatalf("response = %s %q", response.Status, body)
	}
	received := <-headers
	if got := received.Get(protocol.HeaderDestination); got != "chat.deepseek.com:80" {
		t.Fatalf("guard destination = %q", got)
	}
	if got := received.Get(protocol.HeaderOriginalProxy); got != proxyTarget {
		t.Fatalf("guard original proxy = %q", got)
	}
	if got := received.Get(protocol.HeaderTargetScheme); got != "http" {
		t.Fatalf("guard target scheme = %q", got)
	}
	if got := <-innerRequests; got != "http://chat.deepseek.com:80/proxy-path?check=1" {
		t.Fatalf("replayed request target = %q", got)
	}
}

func TestBridgeUnwrapsLoopbackProxySOCKS5BeforeGuard(t *testing.T) {
	guardSocket, guardDial, guardConnections := pipeGuard(t)
	headers := make(chan http.Header, 1)
	go func() {
		connection := <-guardConnections
		defer connection.Close()
		request, err := http.ReadRequest(bufio.NewReader(connection))
		if err != nil {
			t.Errorf("guard read: %v", err)
			return
		}
		headers <- request.Header.Clone()
		_, _ = io.WriteString(connection, "HTTP/1.1 200 Connection Established\r\n\r\n")
		payload := make([]byte, 4)
		if _, err := io.ReadFull(connection, payload); err == nil {
			_, _ = connection.Write(payload)
		}
	}()

	schemeTargets := make(chan string, 1)
	bridge, err := NewBridge(BridgeConfig{
		GuardSocket:         guardSocket,
		DialContext:         guardDial,
		Resolver:            staticResolver{target: "127.0.0.1:7890"},
		LocalProxyEndpoints: []string{"127.0.0.1:7890"},
		PolicyResolver:      &fixedPolicyResolver{decision: ProcessDecision{ProxyEnabled: true, Managed: true}},
		SchemeForTarget: func(target string) (string, error) {
			schemeTargets <- target
			return targetScheme(target)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client, bridgeClient := net.Pipe()
	defer client.Close()
	go bridge.handleConnection(ctx, bridgeClient)
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	host := "chat.deepseek.com"
	if _, err := client.Write([]byte{socks5Version, 1, socks5NoAuth}); err != nil {
		t.Fatal(err)
	}
	methodReply := make([]byte, len(socks5MethodNoAuth))
	if _, err := io.ReadFull(client, methodReply); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(methodReply, socks5MethodNoAuth) {
		t.Fatalf("SOCKS5 method reply = %v, want %v", methodReply, socks5MethodNoAuth)
	}
	connectRequest := []byte{socks5Version, socks5Connect, 0, socks5AddressDomain, byte(len(host))}
	connectRequest = append(connectRequest, []byte(host)...)
	connectRequest = append(connectRequest, 0x01, 0xbb)
	if _, err := client.Write(connectRequest); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, len(socks5ConnectSuccess))
	if _, err := io.ReadFull(client, reply); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(reply, socks5ConnectSuccess) {
		t.Fatalf("SOCKS5 reply = %v, want %v", reply, socks5ConnectSuccess)
	}
	if got := <-schemeTargets; got != host+":443" {
		t.Fatalf("scheme target = %q, want %q", got, host+":443")
	}
	if _, err := client.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, 4)
	if _, err := io.ReadFull(client, echo); err != nil {
		t.Fatal(err)
	}
	if string(echo) != "ping" {
		t.Fatalf("echo = %q", echo)
	}
	received := <-headers
	if got := received.Get(protocol.HeaderDestination); got != host+":443" {
		t.Fatalf("guard destination = %q", got)
	}
	if got := received.Get(protocol.HeaderTargetHost); got != host {
		t.Fatalf("guard target host = %q", got)
	}
}

func TestBridgeBypassesUnmanagedLocalProxyWithoutDroppingCONNECT(t *testing.T) {
	proxyClient, proxyServer := net.Pipe()
	defer proxyClient.Close()
	defer proxyServer.Close()
	proxySawCONNECT := make(chan string, 1)
	go func() {
		reader := bufio.NewReader(proxyServer)
		firstLine, readErr := reader.ReadString('\n')
		if readErr != nil {
			return
		}
		for {
			line, lineErr := reader.ReadString('\n')
			if lineErr != nil {
				return
			}
			if line == "\r\n" || line == "\n" {
				break
			}
		}
		proxySawCONNECT <- strings.TrimSpace(firstLine)
		_, _ = io.WriteString(proxyServer, "HTTP/1.1 200 Connection Established\r\n\r\n")
		for {
			payload := make([]byte, 4)
			if _, echoErr := io.ReadFull(reader, payload); echoErr != nil {
				return
			}
			if _, echoErr := proxyServer.Write(payload); echoErr != nil {
				return
			}
		}
	}()

	bridge, err := NewBridge(BridgeConfig{
		GuardSocket:         filepath.Join(t.TempDir(), "unused.sock"),
		Resolver:            staticResolver{target: "127.0.0.1:7890"},
		LocalProxyEndpoints: []string{"127.0.0.1:7890"},
		DialContext: func(_ context.Context, _, address string) (net.Conn, error) {
			if address == "127.0.0.1:7890" {
				return proxyClient, nil
			}
			return nil, fmt.Errorf("unexpected dial target %s", address)
		},
		PolicyResolver: &fixedPolicyResolver{
			decision: ProcessDecision{Bypass: true, Managed: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client, bridgeClient := net.Pipe()
	defer client.Close()
	go bridge.handleConnection(ctx, bridgeClient)
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(
		client,
		"CONNECT chat.deepseek.com:443 HTTP/1.1\r\nHost: chat.deepseek.com:443\r\n\r\n",
	); err != nil {
		t.Fatal(err)
	}
	if requestLine := <-proxySawCONNECT; requestLine != "CONNECT chat.deepseek.com:443 HTTP/1.1" {
		t.Fatalf("local proxy request line = %q", requestLine)
	}
	responseReader := bufio.NewReader(client)
	statusLine, err := responseReader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(statusLine, "HTTP/1.1 200 ") {
		t.Fatalf("local proxy response = %q", statusLine)
	}
	if blank, err := responseReader.ReadString('\n'); err != nil || strings.TrimSpace(blank) != "" {
		t.Fatalf("local proxy response header terminator = %q, err=%v", blank, err)
	}
	if _, err := client.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, 4)
	if _, err := io.ReadFull(client, echo); err != nil {
		t.Fatal(err)
	}
	if string(echo) != "ping" {
		t.Fatalf("echo = %q", echo)
	}
}

func TestBridgeCertificateBypassReplaysConnectThroughOriginalHTTPProxy(t *testing.T) {
	proxyClient, proxyServer := net.Pipe()
	defer proxyClient.Close()
	defer proxyServer.Close()
	proxySawCONNECT := make(chan string, 1)
	go func() {
		reader := bufio.NewReader(proxyServer)
		firstLine, readErr := reader.ReadString('\n')
		if readErr != nil {
			return
		}
		for {
			line, lineErr := reader.ReadString('\n')
			if lineErr != nil {
				return
			}
			if line == "\r\n" || line == "\n" {
				break
			}
		}
		proxySawCONNECT <- strings.TrimSpace(firstLine)
		_, _ = io.WriteString(proxyServer, "HTTP/1.1 200 Connection Established\r\n\r\n")
		payload := make([]byte, 4)
		if _, echoErr := io.ReadFull(reader, payload); echoErr == nil {
			_, _ = proxyServer.Write(payload)
		}
	}()

	process := telemetry.ProcessInfo{AppID: "com.google.Chrome", TeamID: "TEAM1"}
	bypass := NewCertificateBypass(time.Minute)
	bypass.Record(process, "www.google.com")
	bridge, err := NewBridge(BridgeConfig{
		GuardSocket:         filepath.Join(t.TempDir(), "unused.sock"),
		Resolver:            staticResolver{target: "127.0.0.1:7890"},
		LocalProxyEndpoints: []string{"127.0.0.1:7890"},
		ProcessResolver:     fixedProcessResolver{process: process},
		CertificateBypass:   bypass,
		SessionTTL:          120 * time.Millisecond,
		DialContext: func(_ context.Context, _, address string) (net.Conn, error) {
			if address == "127.0.0.1:7890" {
				return proxyClient, nil
			}
			return nil, fmt.Errorf("certificate bypass dialed origin directly instead of the original proxy: %s", address)
		},
		PolicyResolver: &fixedPolicyResolver{
			decision: ProcessDecision{ProxyEnabled: true, Managed: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client, bridgeClient := net.Pipe()
	defer client.Close()
	go bridge.handleConnection(ctx, bridgeClient)
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(
		client,
		"CONNECT www.google.com:443 HTTP/1.1\r\nHost: www.google.com:443\r\n\r\n",
	); err != nil {
		t.Fatal(err)
	}
	if requestLine := <-proxySawCONNECT; requestLine != "CONNECT www.google.com:443 HTTP/1.1" {
		t.Fatalf("original local proxy request line = %q", requestLine)
	}
	responseReader := bufio.NewReader(client)
	statusLine, err := responseReader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(statusLine, "HTTP/1.1 200 ") {
		t.Fatalf("local proxy response = %q", statusLine)
	}
	if blank, err := responseReader.ReadString('\n'); err != nil || strings.TrimSpace(blank) != "" {
		t.Fatalf("local proxy response header terminator = %q, err=%v", blank, err)
	}
	if _, err := client.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, 4)
	if _, err := io.ReadFull(client, echo); err != nil {
		t.Fatal(err)
	}
	if string(echo) != "ping" {
		t.Fatalf("echo = %q", echo)
	}
	if !bypass.ShouldRetainSession(process, "www.google.com") {
		t.Fatal("known application evidence did not request raw session retention")
	}
	bridge.sessions.mu.Lock()
	retained := false
	for _, session := range bridge.sessions.sessions {
		retained = retained || session.retained
	}
	bridge.sessions.mu.Unlock()
	if !retained {
		t.Fatal("bridge did not retain the certificate-bypass session")
	}

	// The ordinary MITM session TTL must not sever a connection whose durable
	// certificate evidence requires raw transport-only forwarding.
	time.Sleep(250 * time.Millisecond)
	_ = client.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Fatal("retained certificate bypass session unexpectedly returned data")
	} else if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
		t.Fatalf("retained certificate bypass session closed at session TTL: %v", err)
	}
}

func TestBridgeExternalAccessBlockWinsBeforeCertificateBypass(t *testing.T) {
	process := telemetry.ProcessInfo{
		PID: 42, AppID: "com.google.Chrome.helper", Name: "Google Chrome Helper",
	}
	bypass := NewCertificateBypass(time.Minute)
	bypass.Record(process, "example.com")
	var dialed atomic.Bool
	bridge, err := NewBridge(BridgeConfig{
		GuardSocket:       filepath.Join(t.TempDir(), "unused.sock"),
		Resolver:          staticResolver{target: "127.0.0.1:443"},
		ProcessResolver:   fixedProcessResolver{process: process},
		PolicyResolver:    &fixedPolicyResolver{decision: ProcessDecision{ProxyEnabled: true, Managed: true}},
		CertificateBypass: bypass,
		ExternalAccessBlocked: func(got telemetry.ProcessInfo, host string) bool {
			return got.PID == process.PID && host == "example.com"
		},
		SessionTTL: time.Second,
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			dialed.Store(true)
			return nil, errors.New("blocked flow must not dial")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client, bridgeClient := net.Pipe()
	defer client.Close()
	go bridge.handleConnection(ctx, bridgeClient)
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(
		client,
		"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
	); err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(client)
	if dialed.Load() {
		t.Fatal("explicit external-access block allowed certificate-bypass dial to origin")
	}
}

func TestBridgeBypassesUntrustedSOCKS5WithExactHandshake(t *testing.T) {
	proxyClient, proxyServer := net.Pipe()
	defer proxyClient.Close()
	defer proxyServer.Close()
	proxySawHandshake := make(chan []byte, 1)
	go func() {
		reader := bufio.NewReader(proxyServer)
		greeting := make([]byte, 3)
		if _, err := io.ReadFull(reader, greeting); err != nil {
			return
		}
		_, _ = proxyServer.Write(socks5MethodNoAuth)
		requestHeader := make([]byte, 5)
		if _, err := io.ReadFull(reader, requestHeader); err != nil {
			return
		}
		remainder := make([]byte, int(requestHeader[4])+2)
		if _, err := io.ReadFull(reader, remainder); err != nil {
			return
		}
		handshake := append(append(greeting, requestHeader...), remainder...)
		proxySawHandshake <- handshake
		_, _ = proxyServer.Write(socks5ConnectSuccess)
		payload := make([]byte, 4)
		if _, err := io.ReadFull(reader, payload); err == nil {
			_, _ = proxyServer.Write(payload)
		}
	}()

	bridge, err := NewBridge(BridgeConfig{
		GuardSocket:         filepath.Join(t.TempDir(), "unused.sock"),
		Resolver:            staticResolver{target: "127.0.0.1:7890"},
		LocalProxyEndpoints: []string{"127.0.0.1:7890"},
		DialContext: func(_ context.Context, _, address string) (net.Conn, error) {
			if address == "127.0.0.1:7890" {
				return proxyClient, nil
			}
			return nil, fmt.Errorf("unexpected dial target %s", address)
		},
		PolicyResolver: &fixedPolicyResolver{
			decision: ProcessDecision{Bypass: true, Managed: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client, bridgeClient := net.Pipe()
	defer client.Close()
	go bridge.handleConnection(ctx, bridgeClient)
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	host := "chat.deepseek.com"
	greeting := []byte{socks5Version, 1, socks5NoAuth}
	if _, err := client.Write(greeting); err != nil {
		t.Fatal(err)
	}
	methodReply := make([]byte, len(socks5MethodNoAuth))
	if _, err := io.ReadFull(client, methodReply); err != nil {
		t.Fatal(err)
	}
	connectRequest := []byte{socks5Version, socks5Connect, 0, socks5AddressDomain, byte(len(host))}
	connectRequest = append(connectRequest, []byte(host)...)
	connectRequest = append(connectRequest, 0x01, 0xbb)
	if _, err := client.Write(connectRequest); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, len(socks5ConnectSuccess))
	if _, err := io.ReadFull(client, reply); err != nil {
		t.Fatal(err)
	}
	expectedHandshake := append(append([]byte(nil), greeting...), connectRequest...)
	if got := <-proxySawHandshake; !bytes.Equal(got, expectedHandshake) {
		t.Fatalf("proxy handshake = %v, want %v", got, expectedHandshake)
	}
	if _, err := client.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, 4)
	if _, err := io.ReadFull(client, echo); err != nil {
		t.Fatal(err)
	}
	if string(echo) != "ping" {
		t.Fatalf("echo = %q", echo)
	}
}

func TestBridgeBypassesSlowSOCKS5AfterInitialMethodReply(t *testing.T) {
	proxyClient, proxyServer := net.Pipe()
	defer proxyClient.Close()
	defer proxyServer.Close()
	go func() {
		reader := bufio.NewReader(proxyServer)
		greeting := make([]byte, 3)
		if _, err := io.ReadFull(reader, greeting); err != nil {
			return
		}
		_, _ = proxyServer.Write(socks5MethodNoAuth)
		requestHeader := make([]byte, 5)
		if _, err := io.ReadFull(reader, requestHeader); err != nil {
			return
		}
		remainder := make([]byte, int(requestHeader[4])+2)
		if _, err := io.ReadFull(reader, remainder); err != nil {
			return
		}
		_, _ = proxyServer.Write(socks5ConnectSuccess)
		payload := make([]byte, 4)
		if _, err := io.ReadFull(reader, payload); err == nil {
			_, _ = proxyServer.Write(payload)
		}
	}()

	bridge, err := NewBridge(BridgeConfig{
		GuardSocket:         filepath.Join(t.TempDir(), "unused.sock"),
		Resolver:            staticResolver{target: "127.0.0.1:7890"},
		LocalProxyEndpoints: []string{"127.0.0.1:7890"},
		PeekTimeout:         30 * time.Millisecond,
		DialContext: func(_ context.Context, _, address string) (net.Conn, error) {
			if address == "127.0.0.1:7890" {
				return proxyClient, nil
			}
			return nil, fmt.Errorf("unexpected dial target %s", address)
		},
		PolicyResolver: &fixedPolicyResolver{
			decision: ProcessDecision{Bypass: true, Managed: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client, bridgeClient := net.Pipe()
	defer client.Close()
	go bridge.handleConnection(ctx, bridgeClient)
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := client.Write([]byte{socks5Version, 1, socks5NoAuth}); err != nil {
		t.Fatal(err)
	}
	methodReply := make([]byte, len(socks5MethodNoAuth))
	if _, err := io.ReadFull(client, methodReply); err != nil {
		t.Fatal(err)
	}
	time.Sleep(80 * time.Millisecond)
	host := "chat.deepseek.com"
	connectRequest := []byte{socks5Version, socks5Connect, 0, socks5AddressDomain, byte(len(host))}
	connectRequest = append(connectRequest, []byte(host)...)
	connectRequest = append(connectRequest, 0x01, 0xbb)
	if _, err := client.Write(connectRequest); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, len(socks5ConnectSuccess))
	if _, err := io.ReadFull(client, reply); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(reply, socks5ConnectSuccess) {
		t.Fatalf("SOCKS5 reply = %v", reply)
	}
	if _, err := client.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, 4)
	if _, err := io.ReadFull(client, echo); err != nil {
		t.Fatal(err)
	}
	if string(echo) != "ping" {
		t.Fatalf("echo = %q", echo)
	}
}

func TestBridgeDropsEmptyLocalProxyConnectionWithoutRedial(t *testing.T) {
	listener, err := ListenLoopback("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	var dials atomic.Int32
	resolved := make(chan struct{}, 1)
	bridge, err := NewBridge(BridgeConfig{
		GuardSocket: filepath.Join(t.TempDir(), "unused.sock"),
		Resolver: resolverFunc(func(context.Context, net.Addr) (string, error) {
			resolved <- struct{}{}
			return "127.0.0.1:7890", nil
		}),
		LocalProxyEndpoints: []string{"127.0.0.1:7890"},
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			dials.Add(1)
			return nil, errors.New("unexpected proxy redial")
		},
		PeekTimeout: 500 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		if err := bridge.Serve(ctx, listener); err != nil {
			t.Errorf("bridge serve: %v", err)
		}
	}()

	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}

	select {
	case <-resolved:
	case <-time.After(2 * time.Second):
		t.Fatal("bridge did not handle the local proxy connection")
	}
	time.Sleep(50 * time.Millisecond)
	if dials.Load() != 0 {
		t.Fatal("empty local proxy connection triggered a proxy redial")
	}
}

func TestBridgeManagementPlaneBypassesLocalProxy(t *testing.T) {
	// This is a routing contract, not a kernel socket test. In-memory pipes keep
	// parallel package load and host network filters from injecting resets.
	bridgeTarget, target := net.Pipe()
	defer target.Close()
	go func() {
		defer target.Close()
		payload := make([]byte, 4)
		if _, readErr := io.ReadFull(target, payload); readErr == nil {
			_, _ = target.Write(payload)
		}
	}()

	client, bridgeClient := net.Pipe()
	defer client.Close()
	const managementTarget = "management.example.test:443"
	var directDials atomic.Int32
	bridge, err := NewBridge(BridgeConfig{
		GuardSocket:         filepath.Join(t.TempDir(), "unused.sock"),
		Resolver:            staticResolver{target: "127.0.0.1:1"},
		LocalProxyEndpoints: []string{"127.0.0.1:1"},
		DirectDialContext: func(
			_ context.Context, network, address string,
		) (net.Conn, error) {
			if network != "tcp" || address != managementTarget {
				t.Errorf("direct management dial = %s %s", network, address)
			}
			directDials.Add(1)
			return bridgeTarget, nil
		},
		PolicyResolver: &fixedPolicyResolver{
			decision: ProcessDecision{ManagementPlane: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		bridge.handleConnection(ctx, bridgeClient)
	}()

	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(
		client,
		"CONNECT "+managementTarget+" HTTP/1.1\r\n"+
			"Host: "+managementTarget+"\r\n\r\n",
	); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(client), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("direct management response = %s", response.Status)
	}
	if _, err := client.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, 4)
	if _, err := io.ReadFull(client, echo); err != nil {
		t.Fatal(err)
	}
	if string(echo) != "ping" {
		t.Fatalf("echo = %q", echo)
	}
	if directDials.Load() != 1 {
		t.Fatalf("direct management dials = %d, want 1", directDials.Load())
	}
	_ = client.Close()
	cancel()
	bridge.closeActive()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("bridge connection did not exit after client closed")
	}
}

func TestBridgeFailsClosedWithoutPFState(t *testing.T) {
	listener, err := ListenLoopback("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	bridge, err := NewBridge(BridgeConfig{
		GuardSocket: filepath.Join(t.TempDir(), "missing.sock"),
		Resolver:    staticResolver{err: os.ErrNotExist},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = bridge.Serve(ctx, listener) }()

	connection, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	_ = connection.SetReadDeadline(time.Now().Add(2 * time.Second))
	buffer := make([]byte, 1)
	if _, err := connection.Read(buffer); err == nil {
		t.Fatal("expected bridge to close the connection")
	}
}

func TestBridgeSignalsNetworkSafetyWhenPFStateCannotBeResolved(t *testing.T) {
	listener, err := ListenLoopback("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	failures := make(chan string, 1)
	bridge, err := NewBridge(BridgeConfig{
		GuardSocket: filepath.Join(t.TempDir(), "missing.sock"),
		Resolver:    staticResolver{err: os.ErrNotExist},
		OnNetworkFailure: func(reason string) {
			failures <- reason
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = bridge.Serve(ctx, listener) }()

	for attempt := 1; attempt < resolveFailureThreshold; attempt++ {
		connection, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = connection.Close()
		time.Sleep(20 * time.Millisecond)
		select {
		case reason := <-failures:
			t.Fatalf("isolated failure %d triggered global downgrade: %s", attempt, reason)
		default:
		}
	}
	connection, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = connection.Close()
	select {
	case reason := <-failures:
		if !strings.Contains(reason, "file does not exist") {
			t.Fatalf("failure reason = %q", reason)
		}
	case <-time.After(time.Second):
		t.Fatal("bridge did not signal the PF state failure")
	}
}

func TestBridgeUsesTLSClientHelloSNIOnArbitraryPort(t *testing.T) {
	bundle, err := pki.Ensure(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := pki.NewIssuer(bundle.MITMCA, bundle.MITMCAKey)
	if err != nil {
		t.Fatal(err)
	}
	tlsConfig, err := issuer.TLSConfigForHost("example.com")
	if err != nil {
		t.Fatal(err)
	}

	guardSocket, guardDial, guardConnections := pipeGuard(t)

	connectHost := make(chan string, 1)
	go func() {
		connection := <-guardConnections
		defer connection.Close()
		request, err := http.ReadRequest(bufio.NewReader(connection))
		if err != nil {
			return
		}
		connectHost <- request.Host
		_, _ = io.WriteString(connection, "HTTP/1.1 200 Connection Established\r\n\r\n")
		tlsConnection := tls.Server(connection, tlsConfig)
		if err := tlsConnection.Handshake(); err != nil {
			return
		}
		payload := make([]byte, 4)
		if _, err := io.ReadFull(tlsConnection, payload); err == nil {
			_, _ = tlsConnection.Write(payload)
		}
	}()

	listener, err := ListenLoopback("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	policy := &fixedPolicyResolver{decision: ProcessDecision{ProxyEnabled: true, Managed: true}}
	bridge, err := NewBridge(BridgeConfig{
		GuardSocket:    guardSocket,
		DialContext:    guardDial,
		Resolver:       staticResolver{target: "203.0.113.10:8443"},
		PolicyResolver: policy,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		if err := bridge.Serve(ctx, listener); err != nil {
			t.Errorf("bridge serve: %v", err)
		}
	}()

	connection, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
	tlsClient := tls.Client(connection, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         "example.com",
	})
	if err := tlsClient.Handshake(); err != nil {
		t.Fatal(err)
	}
	if _, err := tlsClient.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 4)
	if _, err := io.ReadFull(tlsClient, payload); err != nil {
		t.Fatal(err)
	}
	if string(payload) != "ping" {
		t.Fatalf("payload = %q", payload)
	}
	if host := <-connectHost; host != "example.com:8443" {
		t.Fatalf("guard CONNECT host = %q", host)
	}
	if policy.host != "example.com" {
		t.Fatalf("policy host = %q", policy.host)
	}
}

func TestBridgeExplicitNonAIWhitelistPreservesRawTLSWithoutMITM(t *testing.T) {
	certificateServer := httptest.NewUnstartedServer(http.NotFoundHandler())
	certificateServer.StartTLS()
	originCertificate := certificateServer.TLS.Certificates[0]
	certificateServer.Close()

	backend, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	backendPort := backend.Addr().(*net.TCPAddr).Port
	go func() {
		connection, acceptErr := backend.Accept()
		if acceptErr != nil {
			return
		}
		defer connection.Close()
		tlsConnection := tls.Server(connection, &tls.Config{
			Certificates: []tls.Certificate{originCertificate},
			NextProtos:   []string{"http/1.1"},
		})
		if handshakeErr := tlsConnection.Handshake(); handshakeErr != nil {
			return
		}
		payload := make([]byte, 4)
		if _, readErr := io.ReadFull(tlsConnection, payload); readErr == nil {
			_, _ = tlsConnection.Write(payload)
		}
	}()

	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	listener, err := ListenLoopback("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	process := telemetry.ProcessInfo{
		PID: 123, Name: "agent", Executable: "/Applications/Agent.app/Contents/MacOS/agent",
	}
	var whitelistCalls atomic.Int32
	bridge, err := NewBridge(BridgeConfig{
		GuardSocket:     filepath.Join(shortTempDir(t), "unused.sock"),
		Resolver:        staticResolver{target: backend.Addr().String()},
		ProcessResolver: fixedProcessResolver{process: process},
		PolicyResolver: &fixedPolicyResolver{
			decision: ProcessDecision{ProxyEnabled: true, Managed: true},
		},
		Telemetry: store,
		NonAIBypass: func(got telemetry.ProcessInfo, host string, port int) bool {
			whitelistCalls.Add(1)
			return got.PID == process.PID && host == "example.com" && port == backendPort
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = bridge.Serve(ctx, listener) }()

	connection, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
	tlsClient := tls.Client(connection, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         "example.com",
		NextProtos:         []string{"http/1.1"},
	})
	if err := tlsClient.Handshake(); err != nil {
		t.Fatalf("raw TLS bypass handshake: %v", err)
	}
	if whitelistCalls.Load() == 0 {
		t.Fatal("whitelist callback was not reached")
	}
	if _, err := tlsClient.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 4)
	if _, err := io.ReadFull(tlsClient, payload); err != nil {
		t.Fatal(err)
	}
	if string(payload) != "ping" || whitelistCalls.Load() == 0 {
		t.Fatalf("payload=%q whitelist_calls=%d", payload, whitelistCalls.Load())
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		sessions := store.Snapshot(telemetry.ResourceSnapshot{}).Sessions
		if len(sessions) == 1 && sessions[0].Mode == "non_ai_whitelist" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("whitelist session was not recorded: %#v", store.Snapshot(telemetry.ResourceSnapshot{}).Sessions)
}

func TestBridgePreservesNativeConnectionWithoutUsableSNI(t *testing.T) {
	const backendTarget = "203.0.113.10:443"
	probe := []byte{22, 3, 3, 0, 1, 0}
	backendPayload := make(chan []byte, 1)
	clientSide, serverSide := net.Pipe()
	defer clientSide.Close()
	defer serverSide.Close()
	go func() {
		defer serverSide.Close()
		got := make([]byte, len(probe))
		if _, err := io.ReadFull(serverSide, got); err != nil {
			return
		}
		backendPayload <- got
		_, _ = serverSide.Write(got)
	}()

	listener, err := ListenLoopback("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	policy := &fixedPolicyResolver{decision: ProcessDecision{ProxyEnabled: true, Managed: true}}
	bridge, err := NewBridge(BridgeConfig{
		GuardSocket:    filepath.Join(t.TempDir(), "must-not-connect.sock"),
		DialContext:    func(context.Context, string, string) (net.Conn, error) { return clientSide, nil },
		Resolver:       staticResolver{target: backendTarget},
		PolicyResolver: policy,
		PeekTimeout:    200 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = bridge.Serve(ctx, listener) }()

	connection, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := connection.Write(probe); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, len(probe))
	if _, err := io.ReadFull(connection, echo); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(echo, probe) {
		t.Fatalf("echo = %v, want %v", echo, probe)
	}
	select {
	case got := <-backendPayload:
		if !bytes.Equal(got, probe) {
			t.Fatalf("backend payload = %v, want %v", got, probe)
		}
	case <-time.After(time.Second):
		t.Fatal("connection was not forwarded to the original backend")
	}
	if policy.host != "" && policy.host != "203.0.113.10" {
		t.Fatalf("policy host = %q", policy.host)
	}
}

func TestBridgeForwardsProcessMetadataToGuard(t *testing.T) {
	guardSocket, guardDial, guardConnections := pipeGuard(t)

	headers := make(chan http.Header, 1)
	go func() {
		connection := <-guardConnections
		defer connection.Close()
		reader := bufio.NewReader(connection)
		request, err := http.ReadRequest(reader)
		if err != nil {
			t.Logf("guard read: %v", err)
			return
		}
		headers <- request.Header.Clone()
		_, _ = io.WriteString(connection, "HTTP/1.1 200 Connection Established\r\n\r\n")
		if _, err := http.ReadRequest(reader); err != nil {
			t.Errorf("guard read relayed request: %v", err)
			return
		}
		_, _ = io.WriteString(
			connection,
			"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nokay",
		)
	}()

	listener, err := ListenLoopback("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	bridge, err := NewBridge(BridgeConfig{
		GuardSocket: guardSocket,
		DialContext: guardDial,
		AppID:       "configured.default",
		TeamID:      "CONFIGURED",
		Resolver:    staticResolver{target: "example.com:8080"},
		ClientUID:   501,
		ProcessResolver: fixedProcessResolver{process: telemetry.ProcessInfo{
			PID:        123,
			Name:       "cagent",
			UID:        501,
			Executable: "/Applications/Docker.app/Contents/Resources/bin/cagent",
			AppID:      "com.docker.docker",
			TeamID:     "DOCKERTEAM",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = bridge.Serve(ctx, listener) }()

	connection, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(2 * time.Second))
	const requestText = "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
	if _, err := io.WriteString(connection, requestText); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(connection), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK || string(body) != "okay" {
		t.Fatalf("response = %s %q", response.Status, body)
	}
	received := <-headers
	for name, want := range map[string]string{
		protocol.HeaderClientPID:    "123",
		protocol.HeaderClientName:   "cagent",
		protocol.HeaderClientUID:    "501",
		protocol.HeaderAppID:        "com.docker.docker",
		protocol.HeaderTeamID:       "DOCKERTEAM",
		protocol.HeaderProcessPath:  "/Applications/Docker.app/Contents/Resources/bin/cagent",
		protocol.HeaderDestination:  "example.com:8080",
		protocol.HeaderTargetScheme: "http",
	} {
		if got := received.Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
}

type fixedProcessResolver struct {
	process telemetry.ProcessInfo
	err     error
}

func (resolver fixedProcessResolver) Lookup(context.Context, string) (telemetry.ProcessInfo, error) {
	return resolver.process, resolver.err
}

type fixedPolicyResolver struct {
	decision ProcessDecision
	err      error
	calls    int
	host     string
}

func (resolver *fixedPolicyResolver) Decide(_ context.Context, _ telemetry.ProcessInfo, host, _ string) (ProcessDecision, error) {
	resolver.calls++
	resolver.host = host
	return resolver.decision, resolver.err
}

type blockingPolicyResolver struct{}

func (*blockingPolicyResolver) Decide(ctx context.Context, _ telemetry.ProcessInfo, _, _ string) (ProcessDecision, error) {
	<-ctx.Done()
	return ProcessDecision{}, ctx.Err()
}

type switchPolicyResolver struct {
	mu             sync.Mutex
	decision       ProcessDecision
	status         BridgeStatus
	calls          int
	statusRequests int
}

func (resolver *switchPolicyResolver) Decide(context.Context, telemetry.ProcessInfo, string, string) (ProcessDecision, error) {
	resolver.mu.Lock()
	defer resolver.mu.Unlock()
	resolver.calls++
	return resolver.decision, nil
}

func (resolver *switchPolicyResolver) setDecision(decision ProcessDecision) {
	resolver.mu.Lock()
	resolver.decision = decision
	resolver.mu.Unlock()
}

func (resolver *switchPolicyResolver) Status(context.Context) (BridgeStatus, error) {
	resolver.mu.Lock()
	defer resolver.mu.Unlock()
	resolver.statusRequests++
	return resolver.status, nil
}

func (resolver *switchPolicyResolver) setStatus(status BridgeStatus) {
	resolver.mu.Lock()
	resolver.status = status
	resolver.mu.Unlock()
}

func TestBridgeBypassesDirectWhenGuardIsUnavailable(t *testing.T) {
	targetListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetListener.Close()
	go func() {
		connection, acceptErr := targetListener.Accept()
		if acceptErr != nil {
			return
		}
		defer connection.Close()
		payload := make([]byte, 4)
		if _, readErr := io.ReadFull(connection, payload); readErr == nil {
			_, _ = connection.Write(payload)
		}
	}()

	listener, err := ListenLoopback("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	bridge, err := NewBridge(BridgeConfig{
		GuardSocket: filepath.Join(shortTempDir(t), "missing-guard.sock"),
		Resolver:    staticResolver{target: targetListener.Addr().String()},
		ProcessResolver: fixedProcessResolver{process: telemetry.ProcessInfo{
			PID:        123,
			Name:       "Target",
			Executable: "/Applications/Target.app/Contents/MacOS/Target",
		}},
		PolicyResolver: &fixedPolicyResolver{
			decision: ProcessDecision{ProxyEnabled: true, Managed: true, Bypass: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = bridge.Serve(ctx, listener) }()

	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := client.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, 4)
	if _, err := io.ReadFull(client, echo); err != nil {
		t.Fatal(err)
	}
	if string(echo) != "ping" {
		t.Fatalf("echo = %q", echo)
	}
}

func TestBridgeFallsBackDirectWhenGuardReturnsServerError(t *testing.T) {
	targetListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetListener.Close()
	go func() {
		connection, acceptErr := targetListener.Accept()
		if acceptErr != nil {
			return
		}
		defer connection.Close()
		payload := make([]byte, 4)
		if _, readErr := io.ReadFull(connection, payload); readErr == nil {
			_, _ = connection.Write(payload)
		}
	}()

	guardSocket, guardDial, guardConnections := pipeGuard(t)
	go func() {
		connection := <-guardConnections
		defer connection.Close()
		if _, readErr := http.ReadRequest(bufio.NewReader(connection)); readErr != nil {
			return
		}
		_, _ = io.WriteString(connection, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
	}()

	listener, err := ListenLoopback("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	bridge, err := NewBridge(BridgeConfig{
		GuardSocket: guardSocket,
		DialContext: guardDial,
		Resolver:    staticResolver{target: targetListener.Addr().String()},
		PolicyResolver: &fixedPolicyResolver{
			decision: ProcessDecision{ProxyEnabled: true, Managed: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = bridge.Serve(ctx, listener) }()

	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := client.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, 4)
	if _, err := io.ReadFull(client, echo); err != nil {
		t.Fatal(err)
	}
	if string(echo) != "ping" {
		t.Fatalf("echo = %q", echo)
	}
}

func TestBridgePolicyTimeoutBypassesDirectQuickly(t *testing.T) {
	targetListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetListener.Close()
	go func() {
		connection, acceptErr := targetListener.Accept()
		if acceptErr != nil {
			return
		}
		defer connection.Close()
		payload := make([]byte, 4)
		if _, readErr := io.ReadFull(connection, payload); readErr == nil {
			_, _ = connection.Write(payload)
		}
	}()

	listener, err := ListenLoopback("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	bridge, err := NewBridge(BridgeConfig{
		GuardSocket:         filepath.Join(shortTempDir(t), "missing-guard.sock"),
		Resolver:            staticResolver{target: targetListener.Addr().String()},
		ProcessResolver:     fixedProcessResolver{process: telemetry.ProcessInfo{PID: 123, Executable: "/Applications/Target.app/Contents/MacOS/Target"}},
		PolicyResolver:      &blockingPolicyResolver{},
		PolicyTimeout:       40 * time.Millisecond,
		BypassOnPolicyError: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = bridge.Serve(ctx, listener) }()

	started := time.Now()
	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(time.Second))
	if _, err := client.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, 4)
	if _, err := io.ReadFull(client, echo); err != nil {
		t.Fatal(err)
	}
	if string(echo) != "ping" {
		t.Fatalf("echo = %q", echo)
	}
	if elapsed := time.Since(started); elapsed > 500*time.Millisecond {
		t.Fatalf("policy timeout delayed direct fallback by %s", elapsed)
	}
}

func TestBridgeHonorsExplicitGuardRejection(t *testing.T) {
	targetListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetListener.Close()

	guardSocket, guardDial, guardConnections := pipeGuard(t)
	go func() {
		connection := <-guardConnections
		defer connection.Close()
		if _, readErr := http.ReadRequest(bufio.NewReader(connection)); readErr == nil {
			_, _ = io.WriteString(connection, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
		}
	}()

	listener, err := ListenLoopback("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	bridge, err := NewBridge(BridgeConfig{
		GuardSocket: guardSocket,
		DialContext: guardDial,
		Resolver:    staticResolver{target: targetListener.Addr().String()},
		ProcessResolver: fixedProcessResolver{process: telemetry.ProcessInfo{
			PID:        123,
			Name:       "Target",
			Executable: "/Applications/Target.app/Contents/MacOS/Target",
		}},
		PolicyResolver: &fixedPolicyResolver{
			decision: ProcessDecision{ProxyEnabled: true, Managed: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = bridge.Serve(ctx, listener) }()

	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := client.Write([]byte("GET / HTTP/1.1\r\nHost: rejected.example\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Fatal("client connection remained open after explicit guard rejection")
	}
	if tcpListener, ok := targetListener.(*net.TCPListener); ok {
		_ = tcpListener.SetDeadline(time.Now().Add(100 * time.Millisecond))
		if connection, acceptErr := tcpListener.Accept(); acceptErr == nil {
			_ = connection.Close()
			t.Fatal("bridge bypassed an explicit guard rejection")
		}
	}
}

func TestBridgeKeepsEstablishedSessionWhenPolicyChangesRoute(t *testing.T) {
	// Keep both established sessions fully in memory so route revalidation is
	// tested independently of loopback port allocation and host firewall state.
	bridgeTarget, target := net.Pipe()
	defer target.Close()
	go func() {
		defer target.Close()
		payload := make([]byte, 4)
		if _, err := io.ReadFull(target, payload); err == nil {
			_, _ = target.Write(payload)
		}
		_, _ = io.Copy(io.Discard, target)
	}()

	guardSocket, guardDial, guardConnections := pipeGuard(t)
	go func() {
		connection := <-guardConnections
		defer connection.Close()
		reader := bufio.NewReader(connection)
		if _, err := http.ReadRequest(reader); err != nil {
			return
		}
		_, _ = io.WriteString(connection, "HTTP/1.1 200 Connection Established\r\n\r\n")
		if _, err := http.ReadRequest(reader); err != nil {
			return
		}
		_, _ = io.WriteString(
			connection,
			"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nping",
		)
		_, _ = io.Copy(io.Discard, reader)
	}()

	direct, bridgeDirect := net.Pipe()
	defer direct.Close()
	proxied, bridgeProxied := net.Pipe()
	defer proxied.Close()
	policy := &switchPolicyResolver{decision: ProcessDecision{Bypass: true, Managed: true}}
	var directDials atomic.Int32
	bridge, err := NewBridge(BridgeConfig{
		GuardSocket: guardSocket,
		DialContext: guardDial,
		DirectDialContext: func(
			_ context.Context, network, address string,
		) (net.Conn, error) {
			if directDials.Add(1) != 1 {
				return nil, fmt.Errorf("unexpected direct dial %s %s", network, address)
			}
			return bridgeTarget, nil
		},
		Resolver: staticResolver{target: "target.example.test:443"},
		ProcessResolver: fixedProcessResolver{process: telemetry.ProcessInfo{
			PID:        123,
			Name:       "Target",
			Executable: "/Applications/Target.app/Contents/MacOS/Target",
		}},
		PolicyResolver: policy,
		PolicyCacheTTL: 10 * time.Millisecond,
		SessionTTL:     time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	firstDone := make(chan struct{})
	go func() {
		defer close(firstDone)
		bridge.handleConnection(ctx, bridgeDirect)
	}()

	_ = direct.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := direct.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, 4)
	if _, err := io.ReadFull(direct, echo); err != nil {
		t.Fatal(err)
	}
	if directDials.Load() != 1 {
		t.Fatalf("direct dials = %d, want 1", directDials.Load())
	}

	policy.setDecision(ProcessDecision{Bypass: true, Managed: true, ProxyEnabled: true})
	time.Sleep(20 * time.Millisecond)
	secondDone := make(chan struct{})
	go func() {
		defer close(secondDone)
		bridge.handleConnection(ctx, bridgeProxied)
	}()
	_ = proxied.SetDeadline(time.Now().Add(2 * time.Second))
	const requestText = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
	if _, err := io.WriteString(proxied, requestText); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(proxied), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK || string(body) != "ping" {
		t.Fatalf("proxied response = %s %q", response.Status, body)
	}

	_ = direct.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err := direct.Read(make([]byte, 1)); err == nil {
		t.Fatal("established session unexpectedly returned data")
	} else if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
		t.Fatalf("established session was interrupted by a route change: %v", err)
	}
	cancel()
	bridge.closeActive()
	_ = proxied.Close()
	_ = direct.Close()
	for name, done := range map[string]chan struct{}{
		"direct": firstDone, "proxied": secondDone,
	} {
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatalf("%s bridge connection did not exit after client closed", name)
		}
	}
}

func TestBridgeRevalidationKeepsEstablishedSessionAfterGatewayRecovery(t *testing.T) {
	targetListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetListener.Close()
	go func() {
		connection, err := targetListener.Accept()
		if err != nil {
			return
		}
		defer connection.Close()
		payload := make([]byte, 4)
		if _, err := io.ReadFull(connection, payload); err == nil {
			_, _ = connection.Write(payload)
		}
		_, _ = io.Copy(io.Discard, connection)
	}()

	listener, err := ListenLoopback("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	policy := &switchPolicyResolver{
		decision: ProcessDecision{Bypass: true, Managed: true},
		status: BridgeStatus{
			Ready:          false,
			TrafficEnabled: true,
		},
	}
	bridge, err := NewBridge(BridgeConfig{
		GuardSocket: filepath.Join(shortTempDir(t), "unused.sock"),
		Resolver:    staticResolver{target: targetListener.Addr().String()},
		ProcessResolver: fixedProcessResolver{process: telemetry.ProcessInfo{
			PID:        123,
			Name:       "Target",
			Executable: "/Applications/Target.app/Contents/MacOS/Target",
		}},
		PolicyResolver:     policy,
		PolicyCacheTTL:     10 * time.Millisecond,
		RevalidateInterval: 10 * time.Millisecond,
		SessionTTL:         time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = bridge.Serve(ctx, listener) }()

	direct, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer direct.Close()
	_ = direct.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := direct.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, 4)
	if _, err := io.ReadFull(direct, echo); err != nil {
		t.Fatal(err)
	}

	policy.setDecision(ProcessDecision{Bypass: true, Managed: true, ProxyEnabled: true})
	policy.setStatus(BridgeStatus{Ready: true, TrafficEnabled: true})
	_ = direct.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err := direct.Read(make([]byte, 1)); err == nil {
		t.Fatal("established session unexpectedly returned data")
	} else if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
		t.Fatalf("established session was interrupted by route revalidation: %v", err)
	}
	policy.mu.Lock()
	statusRequests := policy.statusRequests
	policy.mu.Unlock()
	if statusRequests == 0 {
		t.Fatal("session revalidation did not query guard status")
	}
}

func TestBridgeBypassesDisabledProgramAndCachesDecision(t *testing.T) {
	targetListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetListener.Close()
	go func() {
		for index := 0; index < 2; index++ {
			connection, err := targetListener.Accept()
			if err != nil {
				return
			}
			payload := make([]byte, 4)
			if _, err := io.ReadFull(connection, payload); err == nil {
				_, _ = connection.Write(payload)
			}
			_ = connection.Close()
		}
	}()

	listener, err := ListenLoopback("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	policy := &fixedPolicyResolver{decision: ProcessDecision{ProxyEnabled: false, Bypass: true}}
	bridge, err := NewBridge(BridgeConfig{
		GuardSocket: filepath.Join(shortTempDir(t), "unused.sock"),
		Resolver:    staticResolver{target: targetListener.Addr().String()},
		ProcessResolver: fixedProcessResolver{process: telemetry.ProcessInfo{
			PID:        123,
			Name:       "cagent",
			Executable: "/Applications/Docker.app/Contents/Resources/bin/cagent",
		}},
		PolicyResolver: policy,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = bridge.Serve(ctx, listener) }()

	for index := 0; index < 2; index++ {
		connection, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = connection.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := connection.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		echo := make([]byte, 4)
		if _, err := io.ReadFull(connection, echo); err != nil {
			t.Fatal(err)
		}
		_ = connection.Close()
		if string(echo) != "ping" {
			t.Fatalf("echo = %q", echo)
		}
	}
	if policy.calls != 1 {
		t.Fatalf("policy calls = %d, want cached decision", policy.calls)
	}
}

func TestBridgeReturnsOpaqueTCPDirectlyWithoutDialingGuard(t *testing.T) {
	targetListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetListener.Close()
	go func() {
		connection, acceptErr := targetListener.Accept()
		if acceptErr != nil {
			return
		}
		defer connection.Close()
		payload := make([]byte, 4)
		if _, readErr := io.ReadFull(connection, payload); readErr == nil {
			_, _ = connection.Write(payload)
		}
	}()

	var guardDialed atomic.Bool
	listener, err := ListenLoopback("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	bridge, err := NewBridge(BridgeConfig{
		GuardSocket: filepath.Join(shortTempDir(t), "unused.sock"),
		Resolver:    staticResolver{target: targetListener.Addr().String()},
		ProcessResolver: fixedProcessResolver{process: telemetry.ProcessInfo{
			PID:        123,
			Name:       "vpn-helper",
			Executable: "/usr/local/bin/vpn-helper",
		}},
		PolicyResolver: &fixedPolicyResolver{
			decision: ProcessDecision{ProxyEnabled: true, Managed: true},
		},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if network == "unix" {
				guardDialed.Store(true)
				return nil, errors.New("unexpected Guard dial")
			}
			return (&net.Dialer{}).DialContext(ctx, network, address)
		},
		PeekTimeout: 150 * time.Millisecond,
		FlowTimeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = bridge.Serve(ctx, listener) }()

	started := time.Now()
	connection, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(time.Second))
	if _, err := connection.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, 4)
	if _, err := io.ReadFull(connection, echo); err != nil {
		t.Fatalf("read direct opaque echo: %v", err)
	}
	if string(echo) != "ping" {
		t.Fatalf("echo = %q", echo)
	}
	if guardDialed.Load() {
		t.Fatal("opaque TCP was sent through Guard instead of returning directly")
	}
	if elapsed := time.Since(started); elapsed >= time.Second {
		t.Fatalf("opaque TCP fallback took %s", elapsed)
	}
}

func TestBridgePersistsOpaqueTCPMetadataBeforeDirectForwarding(t *testing.T) {
	targetListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetListener.Close()
	go func() {
		connection, acceptErr := targetListener.Accept()
		if acceptErr != nil {
			return
		}
		defer connection.Close()
		payload := make([]byte, 4)
		if _, readErr := io.ReadFull(connection, payload); readErr == nil {
			_, _ = connection.Write(payload)
		}
	}()

	store := telemetry.NewStore(
		1, time.Now(), "", "", "", "", nil,
	)
	listener, err := ListenLoopback("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	process := telemetry.ProcessInfo{
		PID: 4242, Name: "unknown-service",
		Executable: "/Applications/Unknown Service.app/Contents/MacOS/service",
	}
	bridge, err := NewBridge(BridgeConfig{
		GuardSocket:     filepath.Join(shortTempDir(t), "unused.sock"),
		Resolver:        staticResolver{target: targetListener.Addr().String()},
		ProcessResolver: fixedProcessResolver{process: process},
		PolicyResolver: &fixedPolicyResolver{
			decision: ProcessDecision{ProxyEnabled: true, Managed: true},
		},
		Telemetry:   store,
		PeekTimeout: 150 * time.Millisecond,
		FlowTimeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = bridge.Serve(ctx, listener) }()

	connection, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = connection.SetDeadline(time.Now().Add(time.Second))
	if _, err := connection.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, 4)
	if _, err := io.ReadFull(connection, echo); err != nil {
		t.Fatalf("read direct opaque echo: %v", err)
	}
	if string(echo) != "ping" {
		t.Fatalf("echo = %q", echo)
	}
	_ = connection.Close()

	deadline := time.Now().Add(time.Second)
	for {
		page := store.QuerySessions(telemetry.SessionQuery{Page: 1, PageSize: 10})
		if len(page.Items) == 1 {
			session := page.Items[0]
			if session.State == "closed" {
				if session.Mode != "pf_uid" || session.Route != "direct" ||
					session.Protocol != "raw_tcp" ||
					session.Destination != targetListener.Addr().String() {
					t.Fatalf("opaque metadata = %#v", session)
				}
				if session.Process.PID != process.PID ||
					session.Process.Executable != process.Executable {
					t.Fatalf("opaque process metadata = %#v", session.Process)
				}
				if !strings.Contains(session.ClassificationReason, "未纳入 AI 审查") {
					t.Fatalf("opaque classification reason = %q", session.ClassificationReason)
				}
				if session.RequestBytes != 4 || session.ResponseBytes != 4 {
					t.Fatalf(
						"opaque byte counts request=%d response=%d",
						session.RequestBytes,
						session.ResponseBytes,
					)
				}
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("opaque session was not finalized: %#v", page.Items)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestBridgeAuditsLowUIDServiceBeforeDirectFallback(t *testing.T) {
	targetListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetListener.Close()
	go func() {
		connection, acceptErr := targetListener.Accept()
		if acceptErr != nil {
			return
		}
		defer connection.Close()
		payload := make([]byte, 4)
		if _, readErr := io.ReadFull(connection, payload); readErr == nil {
			_, _ = connection.Write(payload)
		}
	}()

	listener, err := ListenLoopback("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	policy := &fixedPolicyResolver{decision: ProcessDecision{ProxyEnabled: true, Managed: true}}
	bridge, err := NewBridge(BridgeConfig{
		GuardSocket: filepath.Join(shortTempDir(t), "unused.sock"),
		Resolver:    staticResolver{target: targetListener.Addr().String()},
		ProcessResolver: fixedProcessResolver{process: telemetry.ProcessInfo{
			PID: 80, UID: 80, Name: "system-helper",
			Executable: "/usr/libexec/system-helper",
		}},
		PolicyResolver: policy,
		PeekTimeout:    150 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = bridge.Serve(ctx, listener) }()

	connection, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(time.Second))
	if _, err := connection.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, 4)
	if _, err := io.ReadFull(connection, echo); err != nil {
		t.Fatalf("read low-UID echo: %v", err)
	}
	if string(echo) != "ping" {
		t.Fatalf("echo = %q", echo)
	}
	if policy.calls != 1 {
		t.Fatalf("policy calls = %d, want 1 before opaque direct fallback", policy.calls)
	}
}

func TestBridgePreservesHTTPRequestWhenBypassingDirect(t *testing.T) {
	dialed := make(chan net.Conn, 1)
	bridge, err := NewBridge(BridgeConfig{
		GuardSocket: filepath.Join(shortTempDir(t), "unused.sock"),
		Resolver:    staticResolver{target: "example.com:80"},
		PolicyResolver: &fixedPolicyResolver{
			decision: ProcessDecision{ProxyEnabled: false, Bypass: true},
		},
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			target, peer := net.Pipe()
			dialed <- peer
			return target, nil
		},
		PeekTimeout: 250 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	const requestText = "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
	go func() {
		target := <-dialed
		defer target.Close()
		_ = target.SetDeadline(time.Now().Add(time.Second))
		request, readErr := http.ReadRequest(bufio.NewReader(target))
		if readErr != nil {
			return
		}
		if request.Host != "example.com" || request.URL.Path != "/" {
			return
		}
		_, _ = io.WriteString(
			target,
			"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
		)
	}()

	client, bridgeClient := net.Pipe()
	defer client.Close()
	go bridge.handleConnection(context.Background(), bridgeClient)
	_ = client.SetDeadline(time.Now().Add(time.Second))
	if _, err := io.WriteString(client, requestText); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(client), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("read direct-bypass response: %v", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK || string(body) != "ok" {
		t.Fatalf("direct-bypass response = %s %q", response.Status, body)
	}
}

func TestBridgeAlwaysBypassesGuardProcess(t *testing.T) {
	targetListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetListener.Close()
	go func() {
		connection, err := targetListener.Accept()
		if err != nil {
			return
		}
		defer connection.Close()
		payload := make([]byte, 4)
		if _, err := io.ReadFull(connection, payload); err == nil {
			_, _ = connection.Write(payload)
		}
	}()

	listener, err := ListenLoopback("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	policy := &fixedPolicyResolver{decision: ProcessDecision{ProxyEnabled: true, Managed: true}}
	guardPath := "/usr/local/agenticguard/bin/guard"
	bridge, err := NewBridge(BridgeConfig{
		GuardSocket:        filepath.Join(shortTempDir(t), "unused.sock"),
		Resolver:           staticResolver{target: targetListener.Addr().String()},
		ProcessResolver:    fixedProcessResolver{process: telemetry.ProcessInfo{PID: 123, Executable: guardPath}},
		PolicyResolver:     policy,
		BypassProcessPaths: []string{guardPath},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = bridge.Serve(ctx, listener) }()
	connection, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := connection.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, 4)
	if _, err := io.ReadFull(connection, echo); err != nil {
		t.Fatal(err)
	}
	if string(echo) != "ping" || policy.calls != 0 {
		t.Fatalf("echo=%q policy_calls=%d", echo, policy.calls)
	}
}

func TestTargetScheme(t *testing.T) {
	for target, want := range map[string]string{
		"example.com:80":   "http",
		"example.com:443":  "https",
		"[::1]:443":        "https",
		"example.com:8080": "raw",
	} {
		got, err := targetScheme(target)
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("targetScheme(%q) = %q, want %q", target, got, want)
		}
	}
}

func TestMatchesConfiguredProgramByBundle(t *testing.T) {
	if !matchesConfiguredProgram(
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		"/Applications/Google Chrome.app/Contents/Frameworks/Helper",
	) {
		t.Fatal("expected Chrome helper to match the configured application")
	}
	if matchesConfiguredProgram(
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		"/Applications/Docker.app/Contents/Resources/bin/cagent",
	) {
		t.Fatal("Docker unexpectedly matched Chrome")
	}
}

func TestApplicationIdentityUsesResponsibleProcess(t *testing.T) {
	process := telemetry.ProcessInfo{
		Name:       "com.apple.WebKit.Networking",
		Executable: "/System/Library/Frameworks/WebKit.framework/com.apple.WebKit.Networking",
		Ancestors: []telemetry.ProcessInfo{{
			PID:        22151,
			Name:       "Safari",
			Executable: "/Applications/Safari.app/Contents/MacOS/Safari",
			AppID:      "com.apple.Safari",
		}},
	}
	identity := applicationIdentity(process)
	if identity.PID != 22151 || identity.AppID != "com.apple.Safari" {
		t.Fatalf("application identity = %#v", identity)
	}
}

func TestListenLoopbackFamilies(t *testing.T) {
	listeners, err := ListenLoopbackFamilies("127.0.0.1:0", true)
	if err == nil {
		for _, listener := range listeners {
			_ = listener.Close()
		}
		t.Fatal("expected port 0 to be rejected for dual-family listener")
	}

	probe, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()
	listeners, err = ListenLoopbackFamilies("127.0.0.1:"+strconv.Itoa(port), false)
	if err != nil {
		t.Skipf("test port unavailable: %v", err)
	}
	defer func() {
		for _, listener := range listeners {
			_ = listener.Close()
		}
	}()
	if len(listeners) != 1 {
		t.Fatalf("IPv4-only listener count = %d", len(listeners))
	}
	for _, listener := range listeners {
		_ = listener.Close()
	}

	probe, err = net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port = probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()
	listeners, err = ListenLoopbackFamilies("127.0.0.1:"+strconv.Itoa(port), true)
	if err != nil {
		t.Skipf("dual-family loopback unavailable: %v", err)
	}
	defer func() {
		for _, listener := range listeners {
			_ = listener.Close()
		}
	}()
	if len(listeners) != 2 {
		t.Fatalf("dual-family listener count = %d", len(listeners))
	}

}

func shortTempDir(t *testing.T) string {
	t.Helper()
	directory, err := os.MkdirTemp("", "agenticguard-pf-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	return directory
}

// pipeGuard returns an in-memory guard channel. The bridge takes its guard
// dialer from configuration, so relay behaviour can be asserted without kernel
// sockets: no loopback interception, no port allocation, deterministic. Addresses
// other than the guard still dial the real network so direct-bypass paths work.
func pipeGuard(t *testing.T) (string, DialContextFunc, <-chan net.Conn) {
	t.Helper()
	const guardAddress = "pipe:guard"
	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	connections := make(chan net.Conn, 1)
	connections <- server
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		if address == guardAddress {
			return client, nil
		}
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	return guardAddress, dial, connections
}
