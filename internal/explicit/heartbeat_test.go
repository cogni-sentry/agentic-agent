package explicit

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"agentic-agent/internal/pki"
	"agentic-agent/internal/protocol"
	"agentic-agent/internal/proxypolicy"
	"agentic-agent/internal/telemetry"
)

func TestHeartbeatFirstMissBreaksCircuitKeepsReconnectingAndRecovers(t *testing.T) {
	bundle, err := pki.Ensure(t.TempDir())
	if err != nil {
		t.Fatalf("pki.Ensure() error = %v", err)
	}
	transportCAs, err := bundle.TransportCertPool()
	if err != nil {
		t.Fatalf("TransportCertPool() error = %v", err)
	}

	var healthy atomic.Bool
	var heartbeatIdentity atomic.Bool
	var heartbeatAttempts atomic.Int32
	healthy.Store(true)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gatewayServer := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		heartbeatAttempts.Add(1)
		if request.Header.Get(protocol.HeaderTerminalID) == "terminal-heartbeat" &&
			request.Header.Get(protocol.HeaderAppID) == "com.example.heartbeat" {
			heartbeatIdentity.Store(true)
		}
		if !healthy.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	})}
	tlsListener := tls.NewListener(listener, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
		Certificates: []tls.Certificate{bundle.GatewayTLSCertificate()},
	})
	go func() {
		if err := gatewayServer.Serve(tlsListener); err != nil && err != http.ErrServerClosed {
			t.Logf("test gateway stopped: %v", err)
		}
	}()
	t.Cleanup(func() { _ = gatewayServer.Close() })

	proxy, err := NewProxy(Config{
		GatewayAddress:    listener.Addr().String(),
		GatewayServerName: "gateway",
		GatewayCAs:        transportCAs,
		ClientCertificate: bundle.GuardTLSCertificate(),
		AppID:             "com.example.heartbeat",
		TerminalID:        "terminal-heartbeat",
	})
	if err != nil {
		t.Fatalf("NewProxy() error = %v", err)
	}
	if !proxy.TrafficEnabled() {
		t.Fatal("new terminal proxy was not locally enabled before the first management policy sync")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	statuses := make(chan error, 64)
	go proxy.RunHealthMonitor(ctx, 20*time.Millisecond, 3, func(statusErr error) {
		select {
		case statuses <- statusErr:
		default:
		}
	})

	waitForReady(t, proxy, true)
	if !heartbeatIdentity.Load() {
		t.Fatal("gateway heartbeat did not include terminal metadata")
	}
	healthy.Store(false)
	attemptsAtFailure := heartbeatAttempts.Load()

	var heartbeatErr error
	deadline := time.After(time.Second)
	for heartbeatErr == nil {
		select {
		case statusErr := <-statuses:
			heartbeatErr = statusErr
		case <-deadline:
			t.Fatal("guard did not circuit break on the first failed heartbeat")
		}
	}
	if proxy.Ready() {
		t.Fatal("guard remained ready after circuit breaking")
	}

	// The circuit must stay open but the monitor must keep attempting to
	// reconnect. Three further probes prove failures do not stop the loop.
	deadline = time.After(time.Second)
	for heartbeatAttempts.Load() < attemptsAtFailure+3 {
		select {
		case <-deadline:
			t.Fatalf("reconnect probes stopped while circuit open: before=%d now=%d", attemptsAtFailure, heartbeatAttempts.Load())
		case <-time.After(5 * time.Millisecond):
		}
	}
	if proxy.Ready() {
		t.Fatal("guard became ready while gateway was still unhealthy")
	}

	healthy.Store(true)
	waitForReady(t, proxy, true)
	waitForFullyReady(t, proxy, true)
}

func TestHeartbeatRetriesTransientProbeFailureWithoutBreakingCircuit(t *testing.T) {
	bundle, err := pki.Ensure(t.TempDir())
	if err != nil {
		t.Fatalf("pki.Ensure() error = %v", err)
	}
	transportCAs, err := bundle.TransportCertPool()
	if err != nil {
		t.Fatalf("TransportCertPool() error = %v", err)
	}

	var failRemaining atomic.Int32
	var successful atomic.Int32
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gatewayServer := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if failRemaining.Add(-1) >= 0 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		successful.Add(1)
		w.WriteHeader(http.StatusOK)
	})}
	tlsListener := tls.NewListener(listener, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
		Certificates: []tls.Certificate{bundle.GatewayTLSCertificate()},
	})
	go func() {
		if serveErr := gatewayServer.Serve(tlsListener); serveErr != nil && serveErr != http.ErrServerClosed {
			t.Logf("test gateway stopped: %v", serveErr)
		}
	}()
	t.Cleanup(func() { _ = gatewayServer.Close() })

	proxy, err := NewProxy(Config{
		GatewayAddress:    listener.Addr().String(),
		GatewayServerName: "gateway",
		GatewayCAs:        transportCAs,
		ClientCertificate: bundle.GuardTLSCertificate(),
		AppID:             "com.example.heartbeat",
		TerminalID:        "terminal-heartbeat",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	statuses := make(chan error, 64)
	go proxy.RunHealthMonitor(ctx, 20*time.Millisecond, 3, func(statusErr error) {
		select {
		case statuses <- statusErr:
		default:
		}
	})
	waitForReady(t, proxy, true)
	for len(statuses) > 0 {
		<-statuses
	}

	before := successful.Load()
	failRemaining.Store(2)
	deadline := time.After(time.Second)
	for successful.Load() < before+2 {
		select {
		case statusErr := <-statuses:
			if statusErr != nil {
				t.Fatalf("transient failure broke the gateway circuit: %v", statusErr)
			}
		case <-deadline:
			t.Fatal("heartbeat did not retry the transient failure")
		case <-time.After(5 * time.Millisecond):
		}
	}
	for len(statuses) > 0 {
		if statusErr := <-statuses; statusErr != nil {
			t.Fatalf("transient failure broke the gateway circuit: %v", statusErr)
		}
	}
	if !proxy.Ready() {
		t.Fatal("transient retry changed gateway readiness")
	}
}

func TestCircuitBreakClosesOnlyGatewayConnections(t *testing.T) {
	proxy := &Proxy{}
	directClient, directTracked := net.Pipe()
	releaseDirect := proxy.trackConnection(directTracked)
	defer releaseDirect()
	defer directClient.Close()
	gatewayClient, gatewayTracked := net.Pipe()
	releaseGateway := proxy.trackGatewayConnection(gatewayTracked)
	defer releaseGateway()
	defer gatewayClient.Close()

	if err := gatewayClient.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	proxy.SetReady(false)
	if _, err := gatewayClient.Read(make([]byte, 1)); err == nil {
		t.Fatal("gateway connection remained open after circuit breaking")
	}
	if err := directClient.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := directClient.Read(make([]byte, 1)); err == nil {
		t.Fatal("direct connection was closed by circuit breaking")
	} else if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
		t.Fatalf("direct connection read error = %v, want timeout", err)
	}
}

func TestGatewayCircuitBreakDoesNotMarkTerminalNotReady(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	store.SetReady(true)
	proxy := &Proxy{config: Config{Telemetry: store}}
	proxy.SetReady(false)
	if !store.Snapshot(telemetry.ResourceSnapshot{}).Guard.Ready {
		t.Fatal("gateway outage cleared terminal local readiness")
	}
}

func TestGatewayRecoveryClosesFailOpenConnectionsAndKeepsIntentionalDirect(t *testing.T) {
	proxy := &Proxy{
		config:             Config{NetworkWideIntercept: true},
		gatewayFailureMode: GatewayFailureModeFailClosed,
	}
	proxy.enabled.Store(true)
	fallbackClient, fallbackTracked := net.Pipe()
	releaseFallback := proxy.trackFallbackConnection(fallbackTracked)
	defer releaseFallback()
	defer fallbackClient.Close()

	directClient, directTracked := net.Pipe()
	releaseDirect := proxy.trackConnection(directTracked)
	defer releaseDirect()
	defer directClient.Close()

	proxy.SetReady(true)

	_ = fallbackClient.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := fallbackClient.Read(make([]byte, 1)); err == nil {
		t.Fatal("fail-open connection remained active after gateway recovery")
	}
	if err := directClient.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := directClient.Read(make([]byte, 1)); err == nil {
		t.Fatal("intentional direct connection was closed after gateway recovery")
	} else if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
		t.Fatalf("direct connection read error = %v, want timeout", err)
	}
}

func TestHealthyHeartbeatDoesNotClosePerTargetFallback(t *testing.T) {
	proxy := &Proxy{}
	proxy.SetReady(true)
	fallbackClient, fallbackTracked := net.Pipe()
	releaseFallback := proxy.trackFallbackConnection(fallbackTracked)
	defer releaseFallback()
	defer fallbackClient.Close()

	proxy.onHeartbeatSuccess()
	_ = fallbackClient.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err := fallbackClient.Read(make([]byte, 1)); err != nil {
		if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
			t.Fatalf("healthy heartbeat closed target-specific fallback: %v", err)
		}
	} else {
		t.Fatal("unexpected fallback data")
	}
}

func TestCircuitOpenClosesGatewaySession(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	session := &gatewayHTTP2{}
	session.sessions.Store(server, struct{}{})
	proxy := &Proxy{gatewayHTTP2: session}
	proxy.ready.Store(true)

	proxy.SetReady(false)

	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Fatal("gateway session remained open after the circuit opened")
	}
}

func TestCircuitOpenRoutesHTTPDirect(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "direct-ok")
	}))
	defer target.Close()

	proxy := &Proxy{}
	proxy.enabled.Store(true)
	request := httptest.NewRequest(http.MethodGet, target.URL, nil)
	recorder := httptest.NewRecorder()
	proxy.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusOK || recorder.Body.String() != "direct-ok" {
		t.Fatalf("circuit-open fallback status=%d body=%q", recorder.Code, recorder.Body.String())
	}
}

func TestNonAIPlainHTTPDoesNotDependOnGateway(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "gateway-fallback-ok")
	}))
	defer target.Close()

	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	seedAgentAssets(t, store, `C:\App\app.exe`)
	store.ConfigureProcessPolicy([]string{`C:\App\`}, nil, true)
	if _, err := store.SetDomainProxy("127.0.0.1", true); err != nil {
		t.Fatal(err)
	}
	proxy := &Proxy{
		config: Config{
			GatewayAddress: "127.0.0.1:1",
			Telemetry:      store,
			ProcessResolver: staticProcessResolver{process: telemetry.ProcessInfo{
				PID: 42, Executable: `C:\App\app.exe`,
			}},
		},
	}
	proxy.enabled.Store(true)
	proxy.ready.Store(true)
	proxy.directHTTPTransport = newLocalOriginTransport()
	request := httptest.NewRequest(http.MethodGet, target.URL, nil)
	recorder := httptest.NewRecorder()
	proxy.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusOK || recorder.Body.String() != "gateway-fallback-ok" {
		t.Fatalf("gateway-failure fallback status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if !proxy.Ready() {
		t.Fatal("a non-AI plain HTTP request unexpectedly opened the gateway circuit")
	}
}

func TestCanceledClientDoesNotOpenGatewayCircuit(t *testing.T) {
	bundle, err := pki.Ensure(t.TempDir())
	if err != nil {
		t.Fatalf("pki.Ensure() error = %v", err)
	}
	transportCAs, err := bundle.TransportCertPool()
	if err != nil {
		t.Fatalf("TransportCertPool() error = %v", err)
	}
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	if _, err := store.SetDomainProxy("example.test", true); err != nil {
		t.Fatal(err)
	}
	proxy, err := NewProxy(Config{
		GatewayAddress:    "127.0.0.1:1",
		GatewayServerName: "gateway",
		GatewayCAs:        transportCAs,
		ClientCertificate: bundle.GuardTLSCertificate(),
		AppID:             "com.example.canceled",
		TerminalID:        "terminal-canceled",
		Telemetry:         store,
	})
	if err != nil {
		t.Fatalf("NewProxy() error = %v", err)
	}
	t.Cleanup(proxy.gatewayHTTP2.close)
	proxy.SetReady(true)

	canceledContext, cancel := context.WithCancel(context.Background())
	cancel()
	request := httptest.NewRequest(http.MethodConnect, "http://guard.test/", nil).WithContext(canceledContext)
	request.Host = "example.test:443"
	recorder := httptest.NewRecorder()
	proxy.handleConnect(recorder, request)
	if !proxy.Ready() {
		t.Fatal("canceled CONNECT opened the gateway circuit")
	}

	request = httptest.NewRequest(http.MethodGet, "http://example.test/path", nil).WithContext(canceledContext)
	recorder = httptest.NewRecorder()
	proxy.handleForward(recorder, request)
	if !proxy.Ready() {
		t.Fatal("canceled forwarded request opened the gateway circuit")
	}
}

func TestCircuitOpenRoutesConnectDirect(t *testing.T) {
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

	proxy := &Proxy{}
	proxy.enabled.Store(true)
	proxyServer := httptest.NewServer(proxy)
	defer proxyServer.Close()
	proxyAddress := strings.TrimPrefix(proxyServer.URL, "http://")
	connection, err := net.Dial("tcp", proxyAddress)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	if _, err := fmt.Fprintf(
		connection,
		"CONNECT %s HTTP/1.1\r\nHost: %s\r\n"+
			"X-AgenticGuard-Trusted-Bridge: 1\r\n"+
			"X-AgenticGuard-Mode: pf_uid\r\n"+
			"X-AgenticGuard-Process-Path: /usr/bin/test\r\n\r\n",
		target.Addr().String(),
		target.Addr().String(),
	); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(connection)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d", response.StatusCode)
	}
	if _, err := connection.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, 4)
	if _, err := io.ReadFull(reader, echo); err != nil {
		t.Fatal(err)
	}
	if string(echo) != "ping" {
		t.Fatalf("echo = %q", echo)
	}
}

func TestTrafficControlAndSessionClose(t *testing.T) {
	proxy := &Proxy{}
	proxy.enabled.Store(true)
	if !proxy.TrafficEnabled() {
		t.Fatal("proxy should start enabled")
	}
	proxy.SetTrafficEnabled(false)
	if proxy.TrafficEnabled() {
		t.Fatal("proxy should be paused")
	}

	client, tracked := net.Pipe()
	defer client.Close()
	releaseConnection := proxy.trackConnection(tracked)
	defer releaseConnection()
	releaseSession := proxy.trackSession("flow-1", tracked)
	defer releaseSession()
	if !proxy.CloseSession("flow-1") {
		t.Fatal("active session was not found")
	}
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Fatal("session connection remained open")
	}
}

func TestGatewayConnectRetriesTransientBadGateway(t *testing.T) {
	bundle, err := pki.Ensure(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	transportCAs, err := bundle.TransportCertPool()
	if err != nil {
		t.Fatal(err)
	}
	var attempts atomic.Int32
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gatewayServer := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if attempts.Add(1) == 1 {
			http.Error(w, "transient upstream failure", http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
	})}
	if err := http2.ConfigureServer(gatewayServer, &http2.Server{}); err != nil {
		t.Fatal(err)
	}
	tlsListener := tls.NewListener(listener, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{http2.NextProtoTLS, "http/1.1"},
		Certificates: []tls.Certificate{bundle.GatewayTLSCertificate()},
	})
	go func() { _ = gatewayServer.Serve(tlsListener) }()
	t.Cleanup(func() { _ = gatewayServer.Close() })

	proxy, err := NewProxy(Config{
		GatewayAddress:        listener.Addr().String(),
		GatewayServerName:     "127.0.0.1",
		GatewayCAs:            transportCAs,
		ClientCertificate:     bundle.GuardTLSCertificate(),
		AppID:                 "com.example.retry",
		GatewayConnectRetries: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	proxy.SetReady(true)
	request := httptest.NewRequest(http.MethodConnect, "http://guard.test/", nil)
	request.Host = "example.test:443"
	gatewayConn, _, response, err := proxy.openGatewayConnect(request, "example.test:443", "flow-retry", false)
	if err != nil {
		t.Fatal(err)
	}
	_ = response
	_ = gatewayConn.Close()
	if attempts.Load() != 2 {
		t.Fatalf("attempts = %d", attempts.Load())
	}
}

func TestGatewayConnectRetryExhaustionPreservesTargetFailure(t *testing.T) {
	bundle, err := pki.Ensure(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	transportCAs, err := bundle.TransportCertPool()
	if err != nil {
		t.Fatal(err)
	}
	var attempts atomic.Int32
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gatewayServer := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts.Add(1)
		http.Error(w, "target unavailable", http.StatusBadGateway)
	})}
	if err := http2.ConfigureServer(gatewayServer, &http2.Server{}); err != nil {
		t.Fatal(err)
	}
	tlsListener := tls.NewListener(listener, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{http2.NextProtoTLS, "http/1.1"},
		Certificates: []tls.Certificate{bundle.GatewayTLSCertificate()},
	})
	go func() { _ = gatewayServer.Serve(tlsListener) }()
	t.Cleanup(func() { _ = gatewayServer.Close() })

	proxy, err := NewProxy(Config{
		GatewayAddress:        listener.Addr().String(),
		GatewayServerName:     "127.0.0.1",
		GatewayCAs:            transportCAs,
		ClientCertificate:     bundle.GuardTLSCertificate(),
		AppID:                 "com.example.retry-exhausted",
		GatewayConnectRetries: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(proxy.gatewayHTTP2.close)
	proxy.SetReady(true)
	request := httptest.NewRequest(http.MethodConnect, "http://guard.test/", nil)
	request.Host = "example.test:443"
	gatewayConn, _, response, err := proxy.openGatewayConnect(request, "example.test:443", "flow-retry-exhausted", false)
	if err == nil {
		t.Fatal("expected the exhausted CONNECT to fail")
	}
	if gatewayConn != nil {
		_ = gatewayConn.Close()
		t.Fatal("failed CONNECT returned a gateway connection")
	}
	if response == nil || response.StatusCode != http.StatusBadGateway {
		t.Fatalf("final gateway response = %#v, want 502", response)
	}
	if !gatewayResponseAllowsDirectFallback(response) {
		t.Fatal("target-specific gateway 5xx must remain eligible for a direct fallback")
	}
	if attempts.Load() != 3 {
		t.Fatalf("attempts = %d, want 3", attempts.Load())
	}
}

func TestGatewayServerErrorsRemainEligibleForDirectDegradation(t *testing.T) {
	for _, status := range []int{
		http.StatusInternalServerError,
		http.StatusNotImplemented,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout,
		http.StatusHTTPVersionNotSupported,
	} {
		response := &http.Response{StatusCode: status}
		if !gatewayResponseAllowsDirectFallback(response) {
			t.Errorf("gateway status %d did not allow direct degradation", status)
		}
	}
	for _, status := range []int{
		http.StatusUnauthorized,
		http.StatusForbidden,
		http.StatusMethodNotAllowed,
	} {
		response := &http.Response{StatusCode: status}
		if gatewayResponseAllowsDirectFallback(response) {
			t.Errorf("gateway policy/authentication status %d was incorrectly bypassed", status)
		}
	}
}

func TestGatewayTarget5xxFallsBackDirectForConnect(t *testing.T) {
	bundle, err := pki.Ensure(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	transportCAs, err := bundle.TransportCertPool()
	if err != nil {
		t.Fatal(err)
	}

	gatewayListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gatewayServer := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodConnect {
			http.Error(w, "CONNECT required", http.StatusMethodNotAllowed)
			return
		}
		http.Error(w, "target-specific upstream failure", http.StatusBadGateway)
	})}
	if err := http2.ConfigureServer(gatewayServer, &http2.Server{}); err != nil {
		t.Fatal(err)
	}
	gatewayTLS := tls.NewListener(gatewayListener, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{http2.NextProtoTLS},
		Certificates: []tls.Certificate{bundle.GatewayTLSCertificate()},
	})
	go func() { _ = gatewayServer.Serve(gatewayTLS) }()
	t.Cleanup(func() { _ = gatewayServer.Close() })

	targetListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = targetListener.Close() })
	go func() {
		connection, acceptErr := targetListener.Accept()
		if acceptErr != nil {
			return
		}
		defer connection.Close()
		_, _ = io.Copy(connection, connection)
	}()

	now := time.Now().UTC()
	policy, err := proxypolicy.Normalize(proxypolicy.Policy{
		Configured:         true,
		TrafficEnabled:     true,
		AssetDefaultAction: proxypolicy.AssetAuditRequired,
		Assets: []proxypolicy.AssetRule{{
			AssetID:     "fallback-target",
			AuditPolicy: proxypolicy.AssetAuditRequired,
			Hosts:       []string{"fallback.test"},
		}},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	store := telemetry.NewStore(1, now, "", "", "", "", nil)
	store.ApplyGatewayPolicy(policy)
	proxy, err := NewProxy(Config{
		GatewayAddress:                gatewayListener.Addr().String(),
		GatewayServerName:             "127.0.0.1",
		GatewayFailureMode:            GatewayFailureModeFailOpen,
		GatewayCAs:                    transportCAs,
		ClientCertificate:             bundle.GuardTLSCertificate(),
		AppID:                         "com.example.fallback",
		TerminalID:                    "terminal-fallback",
		Telemetry:                     store,
		DisableExplicitClientIdentity: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(proxy.gatewayHTTP2.close)
	proxy.SetReady(true)
	proxyServer := httptest.NewServer(proxy)
	t.Cleanup(proxyServer.Close)

	connection, err := net.Dial("tcp", strings.TrimPrefix(proxyServer.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	if _, err := fmt.Fprintf(
		connection,
		"CONNECT fallback.test:443 HTTP/1.1\r\nHost: fallback.test:443\r\nX-AgenticGuard-Destination: %s\r\n\r\n",
		targetListener.Addr(),
	); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(connection)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT fallback status = %d, want 200", response.StatusCode)
	}
	if _, err := connection.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, 4)
	if _, err := io.ReadFull(reader, echo); err != nil {
		t.Fatal(err)
	}
	if string(echo) != "ping" {
		t.Fatalf("direct fallback echo = %q", echo)
	}
}

func TestGatewayConnectRetriesAllowZero(t *testing.T) {
	bundle, err := pki.Ensure(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	transportCAs, err := bundle.TransportCertPool()
	if err != nil {
		t.Fatal(err)
	}
	proxy, err := NewProxy(Config{
		GatewayAddress:        "127.0.0.1:1",
		GatewayServerName:     "gateway",
		GatewayCAs:            transportCAs,
		ClientCertificate:     bundle.GuardTLSCertificate(),
		AppID:                 "com.example.retry-zero",
		GatewayConnectRetries: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(proxy.gatewayHTTP2.close)
	if proxy.config.GatewayConnectRetries != 0 {
		t.Fatalf("gateway connect retries = %d, want 0", proxy.config.GatewayConnectRetries)
	}
}

func TestGatewayRecoveryAllowsOnlyOneHalfOpenProbe(t *testing.T) {
	proxy := &Proxy{}
	proxy.SetReady(false)
	proxy.onHeartbeatSuccess()

	if !proxy.Ready() {
		t.Fatal("heartbeat recovery did not make the gateway attemptable")
	}
	if proxy.FullyReady() {
		t.Fatal("first heartbeat recovery closed the circuit before a traffic probe")
	}
	recoveryProbe, allowed := proxy.acquireGatewayAttempt()
	if !allowed || !recoveryProbe {
		t.Fatalf("first recovery probe = allowed %v recovery %v", allowed, recoveryProbe)
	}
	if _, allowed := proxy.acquireGatewayAttempt(); allowed {
		t.Fatal("half-open circuit admitted more than one concurrent probe")
	}
	proxy.finishGatewayAttempt(recoveryProbe, gatewayAttemptSucceeded)
	if !proxy.FullyReady() {
		t.Fatal("successful recovery probe did not close the circuit")
	}
}

func TestPFBridgeStatusSeparatesHalfOpenRecoveryFromFullReadiness(t *testing.T) {
	proxy := &Proxy{}
	proxy.SetReady(false)
	proxy.onHeartbeatSuccess()

	request := httptest.NewRequest(http.MethodGet, "http://guard/internal/pf/status", nil)
	request = request.WithContext(context.WithValue(
		request.Context(),
		http.LocalAddrContextKey,
		&net.UnixAddr{Name: "/tmp/guard-test.sock", Net: "unix"},
	))
	request.Header.Set(protocol.HeaderTrustedBridge, "1")
	response := httptest.NewRecorder()
	proxy.handlePFBridgeStatus(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("status code = %d, body=%s", response.Code, response.Body.String())
	}
	var status struct {
		Ready            bool `json:"ready"`
		GatewayAvailable bool `json:"gateway_available"`
	}
	if err := json.NewDecoder(response.Body).Decode(&status); err != nil {
		t.Fatal(err)
	}
	if status.Ready {
		t.Fatal("half-open bridge status reported full recovery")
	}
	if !status.GatewayAvailable {
		t.Fatal("half-open bridge status did not permit a transparent recovery probe")
	}
}

func TestHalfOpenProbeFailureReopensCircuit(t *testing.T) {
	proxy := &Proxy{}
	proxy.SetReady(false)
	proxy.onHeartbeatSuccess()
	recoveryProbe, allowed := proxy.acquireGatewayAttempt()
	if !allowed || !recoveryProbe {
		t.Fatal("half-open recovery probe was not admitted")
	}
	proxy.finishGatewayAttempt(recoveryProbe, gatewayAttemptFailed)
	if proxy.Ready() || proxy.FullyReady() {
		t.Fatal("failed recovery probe did not reopen the circuit")
	}
}

func TestHalfOpenCircuitAdmitsExactlyOneConcurrentRecoveryProbe(t *testing.T) {
	proxy := &Proxy{}
	proxy.SetReady(false)
	proxy.onHeartbeatSuccess()

	const contenders = 64
	start := make(chan struct{})
	var admitted atomic.Int32
	var invalid atomic.Bool
	var wait sync.WaitGroup
	wait.Add(contenders)
	for index := 0; index < contenders; index++ {
		go func() {
			defer wait.Done()
			<-start
			recovery, allowed := proxy.acquireGatewayAttempt()
			if !allowed {
				if recovery {
					invalid.Store(true)
				}
				return
			}
			if !recovery {
				invalid.Store(true)
			}
			admitted.Add(1)
		}()
	}
	close(start)
	wait.Wait()
	if invalid.Load() || admitted.Load() != 1 {
		t.Fatalf("half-open admitted=%d invalid=%v", admitted.Load(), invalid.Load())
	}
	if proxy.FullyReady() {
		t.Fatal("half-open state became fully ready before its probe completed")
	}
	proxy.finishGatewayAttempt(true, gatewayAttemptSucceeded)
	if !proxy.FullyReady() {
		t.Fatal("successful half-open probe did not close the circuit")
	}
}

func TestHalfOpenHeartbeatsDoNotCloseCircuitWhileProbeIsInFlight(t *testing.T) {
	proxy := &Proxy{}
	proxy.SetReady(false)
	proxy.onHeartbeatSuccess()
	recovery, allowed := proxy.acquireGatewayAttempt()
	if !allowed || !recovery {
		t.Fatalf("recovery probe allowed=%v recovery=%v", allowed, recovery)
	}
	for index := 0; index < 10; index++ {
		proxy.onHeartbeatSuccess()
		if proxy.FullyReady() {
			t.Fatal("heartbeat closed half-open circuit while traffic probe was still active")
		}
	}
	proxy.finishGatewayAttempt(recovery, gatewayAttemptFailed)
	if proxy.Ready() || proxy.FullyReady() {
		t.Fatal("failed in-flight probe did not reopen the circuit")
	}
}

func TestNormalizeConnectTargetUsesSchemeDefaultPort(t *testing.T) {
	request := httptest.NewRequest(http.MethodConnect, "http://guard.test/", nil)
	request.Host = "example.test"
	request.Header.Set(protocol.HeaderTargetScheme, "http")
	target, err := normalizeConnectTarget(request)
	if err != nil {
		t.Fatal(err)
	}
	if target != "example.test:80" {
		t.Fatalf("HTTP CONNECT target = %q, want :80", target)
	}
	request.Header.Del(protocol.HeaderTargetScheme)
	target, err = normalizeConnectTarget(request)
	if err != nil {
		t.Fatal(err)
	}
	if target != "example.test:443" {
		t.Fatalf("default CONNECT target = %q, want :443", target)
	}
}

func waitForReady(t *testing.T, proxy *Proxy, expected bool) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if proxy.Ready() == expected {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("proxy ready = %v, want %v", proxy.Ready(), expected)
}

func waitForFullyReady(t *testing.T, proxy *Proxy, expected bool) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if proxy.FullyReady() == expected {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("proxy fully ready = %v, want %v", proxy.FullyReady(), expected)
}
