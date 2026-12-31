package explicit

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"agentic-agent/internal/protocol"
	"agentic-agent/internal/proxypolicy"
	"agentic-agent/internal/telemetry"
)

func TestPFDecisionKeepsLearnedDirectProcessInBoundedObservation(t *testing.T) {
	store := learnedPlainStore(t, "browser", "www.baidu.com", "203.0.113.10", 443)
	decision, confidence, _, ok := store.LearnedTrafficDecision(
		telemetry.ProcessInfo{
			AppID:      "browser",
			Executable: "/Applications/Browser.app/Contents/MacOS/Browser",
		},
		"www.baidu.com", 443,
	)
	if !ok || decision != "direct" || confidence != "confirmed" {
		t.Fatalf("direct learned state = %q %q %t", decision, confidence, ok)
	}
	proxy := &Proxy{config: Config{
		Telemetry: store, NetworkWideIntercept: true,
		GatewayAddress: "127.0.0.1:1", GatewayServerName: "gateway",
	}}
	request := httptest.NewRequest(http.MethodPost, "http://guard/internal/pf/process/decision", nil)
	request = request.WithContext(context.WithValue(
		request.Context(), http.LocalAddrContextKey,
		&net.UnixAddr{Name: "guard.sock", Net: "unix"},
	))
	request.Header.Set(protocol.HeaderTrustedBridge, "1")
	request.Header.Set(protocol.HeaderTargetHost, "www.baidu.com:443")
	request.Header.Set(protocol.HeaderDestination, "203.0.113.10:443")
	request.Header.Set(protocol.HeaderAppID, "browser")
	request.Header.Set(protocol.HeaderClientName, "Browser")
	request.Header.Set(protocol.HeaderProcessPath, "/Applications/Browser.app/Contents/MacOS/Browser")
	recorder := httptest.NewRecorder()
	proxy.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("PF decision status = %d: %s", recorder.Code, recorder.Body.String())
	}
	var pfDecision struct {
		ProxyEnabled bool `json:"proxy_enabled"`
		Managed      bool `json:"managed"`
		Block        bool `json:"block"`
	}
	if err := json.NewDecoder(recorder.Body).Decode(&pfDecision); err != nil {
		t.Fatal(err)
	}
	if !pfDecision.ProxyEnabled || !pfDecision.Managed || pfDecision.Block {
		t.Fatalf("PF decision = %#v; want bounded observation without blocking", pfDecision)
	}
}

func TestManualDomainRuleStaysBoundedInNetworkWideObservation(t *testing.T) {
	now := time.Now().UTC()
	store := telemetry.NewStore(1, now, "", "", "", "", nil)
	if err := store.RecordConfirmedNonAIDirectTarget(
		"ai.internal.example", "203.0.113.75", 80,
	); err != nil {
		t.Fatal(err)
	}
	proxy := &Proxy{config: Config{
		Telemetry: store, NetworkWideIntercept: true,
		GatewayAddress: "127.0.0.1:1", GatewayServerName: "gateway",
	}}
	decide := func() string {
		request := httptest.NewRequest(http.MethodPost, "http://guard/internal/pf/process/decision", nil)
		request = request.WithContext(context.WithValue(
			request.Context(), http.LocalAddrContextKey,
			&net.UnixAddr{Name: "guard.sock", Net: "unix"},
		))
		request.Header.Set(protocol.HeaderTrustedBridge, "1")
		request.Header.Set(protocol.HeaderTargetHost, "ai.internal.example")
		request.Header.Set(protocol.HeaderDestination, "203.0.113.75:80")
		request.Header.Set(protocol.HeaderAppID, "com.google.Chrome")
		request.Header.Set(protocol.HeaderClientName, "Google Chrome")
		request.Header.Set(protocol.HeaderProcessPath, "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
		recorder := httptest.NewRecorder()
		proxy.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusOK {
			t.Fatalf("PF decision status = %d: %s", recorder.Code, recorder.Body.String())
		}
		return recorder.Body.String()
	}
	assertBoundedObservation := func(stage, raw string) {
		t.Helper()
		var decision struct {
			ProxyEnabled bool `json:"proxy_enabled"`
			Managed      bool `json:"managed"`
			Block        bool `json:"block"`
		}
		if err := json.Unmarshal([]byte(raw), &decision); err != nil {
			t.Fatalf("%s decision = %s: %v", stage, raw, err)
		}
		if !decision.ProxyEnabled || !decision.Managed || decision.Block {
			t.Fatalf("%s decision = %#v; want bounded observation without blocking", stage, decision)
		}
	}
	assertBoundedObservation("learned direct", decide())
	if _, err := store.SetDomainProxy("ai.internal.example", true); err != nil {
		t.Fatal(err)
	}
	assertBoundedObservation("manual proxy rule", decide())
	if _, err := store.SetDomainProxy("ai.internal.example", false); err != nil {
		t.Fatal(err)
	}
	assertBoundedObservation("manual direct rule", decide())
}

func TestLearnedDirectDoesNotBypassInitialProtocolProbe(t *testing.T) {
	target := startEchoListener(t)
	defer target.Close()
	targetIP := target.Addr().(*net.TCPAddr).IP.String()
	store := learnedPlainStore(t, "browser", "echo.example.com", targetIP, target.Addr().(*net.TCPAddr).Port)
	proxy := &Proxy{config: Config{
		Telemetry: store, NetworkWideIntercept: true,
		TerminalID: "terminal-a",
	}}
	proxy.enabled.Store(true)
	proxy.SetReady(true)
	server := httptest.NewServer(trustedHandler(proxy))
	defer server.Close()

	connection, reader := dialGuardConnect(t, server.URL,
		net.JoinHostPort("echo.example.com", fmt.Sprint(target.Addr().(*net.TCPAddr).Port)),
		target.Addr().String(), "browser",
		"/Applications/Browser.app/Contents/MacOS/Browser",
	)
	defer connection.Close()
	if _, err := connection.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, 4)
	if _, err := io.ReadFull(reader, echo); err != nil {
		t.Fatal(err)
	}
	if string(echo) != "ping" {
		t.Fatalf("learned direct echo = %q", echo)
	}
}

func learnedPlainStore(t *testing.T, appID, host, targetIP string, port int) *telemetry.Store {
	t.Helper()
	now := time.Now().UTC()
	policy, err := proxypolicy.Normalize(proxypolicy.Policy{
		LearnedTrafficTargets: []proxypolicy.LearnedTrafficTarget{{
			AppID: appID, ProcessPath: "/Applications/Browser.app/Contents/MacOS/Browser",
			Host: host, TargetIP: targetIP, Port: port, Decision: "direct", Confidence: "confirmed",
			ExpiresAt: now.Add(10 * time.Minute), UpdatedAt: now,
		}},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	store := telemetry.NewStore(1, now, "", "", "", "", nil)
	store.ApplyGatewayPolicy(policy)
	return store
}

func trustedHandler(proxy *Proxy) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		ctx := context.WithValue(
			request.Context(), http.LocalAddrContextKey,
			&net.UnixAddr{Name: "guard.sock", Net: "unix"},
		)
		proxy.ServeHTTP(w, request.WithContext(ctx))
	})
}

func dialGuardConnect(
	t *testing.T,
	serverURL, authority, destination, appID, processPath string,
) (net.Conn, *bufio.Reader) {
	t.Helper()
	connection, err := net.Dial("tcp", strings.TrimPrefix(serverURL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(connection,
		"CONNECT %s HTTP/1.1\r\nHost: %s\r\n"+
			"X-AgenticGuard-Trusted-Bridge: 1\r\n"+
			"X-AgenticGuard-Mode: pf_uid\r\n"+
			"X-AgenticGuard-App-ID: %s\r\n"+
			"X-AgenticGuard-Client-Name: Browser\r\n"+
			"X-AgenticGuard-Process-Path: %s\r\n"+
			"X-AgenticGuard-Destination: %s\r\n\r\n",
		authority, authority, appID, processPath, destination,
	); err != nil {
		_ = connection.Close()
		t.Fatal(err)
	}
	reader := bufio.NewReader(connection)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = connection.Close()
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		_ = connection.Close()
		t.Fatalf("CONNECT status = %d", response.StatusCode)
	}
	return connection, reader
}

func startEchoListener(t *testing.T) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			connection, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func() {
				defer connection.Close()
				_, _ = io.Copy(connection, connection)
			}()
		}
	}()
	return listener
}
