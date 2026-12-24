package explicit

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"agentic-agent/internal/pki"
	"agentic-agent/internal/protocol"
	"agentic-agent/internal/telemetry"
)

func TestGatewaySessionHandshakeSurvivesRequestCancellation(t *testing.T) {
	bundle, err := pki.Ensure(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	type acceptedConnection struct {
		connection net.Conn
		err        error
	}
	accepted := make(chan acceptedConnection, 1)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		connection, acceptErr := listener.Accept()
		accepted <- acceptedConnection{connection: connection, err: acceptErr}
	}()

	serverTLS := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{http2.NextProtoTLS},
		Certificates: []tls.Certificate{bundle.GatewayTLSCertificate()},
	}
	serverHandshake := make(chan error, 1)
	go func() {
		result := <-accepted
		if result.err != nil {
			serverHandshake <- result.err
			return
		}
		defer result.connection.Close()
		serverHandshake <- tls.Server(result.connection, serverTLS).Handshake()
	}()

	clientTLS := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{http2.NextProtoTLS},
		ServerName:   "gateway",
		Certificates: []tls.Certificate{bundle.GuardTLSCertificate()},
	}
	clientTLS.RootCAs, err = bundle.TransportCertPool()
	if err != nil {
		t.Fatal(err)
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	raw, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	connection, err := handshakeGatewaySession(canceled, raw, clientTLS)
	if err != nil {
		t.Fatalf("handshake after request cancellation: %v", err)
	}
	defer connection.Close()
	if protocol := connection.ConnectionState().NegotiatedProtocol; protocol != http2.NextProtoTLS {
		t.Fatalf("negotiated protocol = %q, want %q", protocol, http2.NextProtoTLS)
	}
	if err := <-serverHandshake; err != nil {
		t.Fatalf("server handshake: %v", err)
	}
}

func TestGatewayDialSkipsCanceledRequestBeforeConnecting(t *testing.T) {
	var accepted atomic.Int32
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			connection, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			accepted.Add(1)
			_ = connection.Close()
		}
	}()

	client, err := newGatewayHTTP2(listener.Addr().String(), &tls.Config{MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.close)
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	request, err := http.NewRequestWithContext(canceled, http.MethodConnect, "https://"+listener.Addr().String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = client.open(request.Context(), "example.test:443", nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("open error = %v, want context.Canceled", err)
	}
	if got := accepted.Load(); got != 0 {
		t.Fatalf("canceled request established %d gateway TCP connections", got)
	}
}

func TestCanceledGatewayStreamNeverLeavesUnhandshakedSession(t *testing.T) {
	bundle, err := pki.Ensure(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	transportCAs, err := bundle.TransportCertPool()
	if err != nil {
		t.Fatal(err)
	}
	var accepted atomic.Int32
	var handshaked atomic.Int32
	var handshakeErrors atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		controller := http.NewResponseController(w)
		if request.Method != http.MethodConnect {
			http.Error(w, "CONNECT required", http.StatusMethodNotAllowed)
			return
		}
		if err := controller.EnableFullDuplex(); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_ = controller.Flush()
		_, _ = io.Copy(io.Discard, request.Body)
	})
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	tlsConfig := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{http2.NextProtoTLS, "http/1.1"},
		Certificates: []tls.Certificate{bundle.GatewayTLSCertificate()},
	}
	http2Server := &http2.Server{}
	acceptedFirst := make(chan struct{})
	releaseFirst := make(chan struct{})
	go func() {
		for {
			connection, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			number := accepted.Add(1)
			if number == 1 {
				close(acceptedFirst)
				<-releaseFirst
			}
			go func() {
				tlsConnection := tls.Server(connection, tlsConfig)
				if handshakeErr := tlsConnection.Handshake(); handshakeErr != nil {
					handshakeErrors.Add(1)
					_ = connection.Close()
					return
				}
				handshaked.Add(1)
				http2Server.ServeConn(tlsConnection, &http2.ServeConnOpts{Handler: handler})
			}()
		}
	}()

	client, err := newGatewayHTTP2(listener.Addr().String(), &tls.Config{
		MinVersion:   tls.VersionTLS12,
		ServerName:   "gateway",
		RootCAs:      transportCAs,
		Certificates: []tls.Certificate{bundle.GuardTLSCertificate()},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.close)

	requestContext, cancelRequest := context.WithCancel(context.Background())
	firstDone := make(chan error, 1)
	go func() {
		response, _, openErr := client.open(requestContext, "example.test:443", nil)
		if response != nil {
			_ = response.Body.Close()
		}
		firstDone <- openErr
	}()
	select {
	case <-acceptedFirst:
	case <-time.After(2 * time.Second):
		t.Fatal("gateway did not accept the first TLS connection")
	}
	cancelRequest()
	close(releaseFirst)
	if err := <-firstDone; err == nil {
		t.Fatal("canceled stream unexpectedly completed")
	}
	second, stream, err := client.open(context.Background(), "example.test:443", nil)
	if err != nil {
		t.Fatalf("open after canceled stream: %v", err)
	}
	if second.StatusCode != http.StatusOK {
		t.Fatalf("second CONNECT status = %d", second.StatusCode)
	}
	defer stream.Close()
	// Whether the transport reuses the first session or dials a second one is an
	// implementation detail. The gateway-visible contract is stricter: every TCP
	// connection that was accepted must finish TLS, otherwise the gateway logs
	// "TLS handshake error ... EOF" for traffic that never started a request.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && handshaked.Load() < accepted.Load() {
		time.Sleep(5 * time.Millisecond)
	}
	if handshaked.Load() != accepted.Load() {
		t.Fatalf("gateway accepted %d TCP sessions but only %d completed TLS (%d handshake errors)", accepted.Load(), handshaked.Load(), handshakeErrors.Load())
	}
	if handshaked.Load() == 0 {
		t.Fatal("no gateway TLS session completed")
	}
}

func TestGatewayHTTPSharesOneMTLSSessionAcrossConnectStreams(t *testing.T) {
	bundle, err := pki.Ensure(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	transportCAs, err := bundle.TransportCertPool()
	if err != nil {
		t.Fatal(err)
	}
	gatewayServer := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodConnect {
			http.Error(w, "CONNECT required", http.StatusMethodNotAllowed)
			return
		}
		controller := http.NewResponseController(w)
		if err := controller.EnableFullDuplex(); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		if err := controller.Flush(); err != nil {
			return
		}
		buffer := make([]byte, 1024)
		for {
			n, readErr := request.Body.Read(buffer)
			if n > 0 {
				if _, err := w.Write(buffer[:n]); err != nil {
					return
				}
				if err := controller.Flush(); err != nil {
					return
				}
			}
			if readErr != nil {
				return
			}
		}
	})}
	if err := http2.ConfigureServer(gatewayServer, &http2.Server{}); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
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
		GatewayAddress:    listener.Addr().String(),
		GatewayServerName: "127.0.0.1",
		GatewayCAs:        transportCAs,
		ClientCertificate: bundle.GuardTLSCertificate(),
		AppID:             "com.example.stream",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(proxy.gatewayHTTP2.close)
	proxy.SetReady(true)

	newStream := func(flowID string) (net.Conn, io.Reader) {
		t.Helper()
		request := httptest.NewRequest(http.MethodConnect, "http://guard.test/", nil)
		request.Host = "example.test:80"
		request.Header.Set(protocol.HeaderTargetScheme, "http")
		connection, reader, response, err := proxy.openGatewayConnect(request, "example.test:80", flowID, false)
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusOK {
			t.Fatalf("CONNECT status = %d", response.StatusCode)
		}
		return connection, reader
	}

	first, firstReader := newStream("flow-one")
	defer first.Close()
	second, secondReader := newStream("flow-two")
	defer second.Close()
	sessionCount := 0
	proxy.gatewayHTTP2.sessions.Range(func(_, _ any) bool {
		sessionCount++
		return true
	})
	if sessionCount != 1 {
		t.Fatalf("gateway mTLS sessions = %d, want 1", sessionCount)
	}

	for index, stream := range []struct {
		connection net.Conn
		reader     io.Reader
	}{
		{first, firstReader},
		{second, secondReader},
	} {
		payload := []byte{byte('a' + index)}
		if _, err := stream.connection.Write(payload); err != nil {
			t.Fatal(err)
		}
		echo := make([]byte, len(payload))
		if _, err := io.ReadFull(stream.reader, echo); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(echo, payload) {
			t.Fatalf("stream %d echo = %q, want %q", index, echo, payload)
		}
	}
}

func TestExplicitForwardClassifiesIdentifiedPlainHTTPAndKeepsOriginLocal(t *testing.T) {
	const marker = "identified-plain-http-marker"
	payload := `{"model":"gpt-4.1-mini","messages":[{"role":"user","content":"` + marker + `"}]}`
	origin := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, _ := io.ReadAll(request.Body)
		if string(body) != payload {
			t.Errorf("origin body = %q, want exact replay", body)
		}
		_, _ = io.WriteString(writer, `{"reply":"local-http-origin"}`)
	}))
	defer origin.Close()

	bundle, err := pki.Ensure(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	transportCAs, err := bundle.TransportCertPool()
	if err != nil {
		t.Fatal(err)
	}
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	seedAgentAssets(t, store, `C:\App\app.exe`)
	store.ConfigureProcessPolicy([]string{`C:\App\`}, nil, true)
	if _, err := store.SetDomainProxy("127.0.0.1", true); err != nil {
		t.Fatal(err)
	}
	proxy, err := NewProxy(Config{
		GatewayAddress:    "127.0.0.1:1",
		GatewayServerName: "gateway",
		GatewayCAs:        transportCAs,
		ClientCertificate: bundle.GuardTLSCertificate(),
		AppID:             "com.example.forward",
		Telemetry:         store,
		PFUIDPrefixes:     []string{`C:\App\`},
		ProcessResolver: staticProcessResolver{process: telemetry.ProcessInfo{
			PID: 42, Executable: `C:\App\app.exe`,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(proxy.gatewayHTTP2.close)
	proxy.directHTTPTransport = newLocalOriginTransport()
	proxy.SetReady(false)
	request := httptest.NewRequest(http.MethodPost, origin.URL+"/forwarded", strings.NewReader(payload))
	request.Host = origin.Listener.Addr().String()
	request.RemoteAddr = "192.0.2.1:1234"
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	proxy.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || recorder.Body.String() != `{"reply":"local-http-origin"}` {
		t.Fatalf("forward status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	sessions := store.Snapshot(telemetry.ResourceSnapshot{}).Sessions
	if len(sessions) != 1 || sessions[0].TrafficClass != "ai" || sessions[0].Route != "local_ai_fallback" {
		t.Fatalf("plain HTTP local classification = %#v", sessions)
	}
}
