package explicit

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"agentic-agent/internal/pki"
	"agentic-agent/internal/protocol"
	"agentic-agent/internal/telemetry"
)

func TestCompletionIsStillCapturedAfterEarlierNonAIRequestsToSameHost(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		request *http.Request,
	) {
		switch request.Host {
		case "chat.example.test":
			writer.Header().Set("Content-Type", "application/json")
			if request.URL.Path == "/api/v0/client/settings" {
				_, _ = io.WriteString(writer, `{"status":"settings"}`)
				return
			}
			_, _ = io.WriteString(writer, `{"status":"origin"}`)
		case "static.example.test":
			writer.Header().Set("Content-Type", "application/javascript")
			_, _ = io.WriteString(writer, `window.__staticApp = true`)
		default:
			writer.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(writer, `{"status":"origin"}`)
		}
	}))
	defer origin.Close()
	var gatewayCalls atomic.Int32
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		request *http.Request,
	) {
		gatewayCalls.Add(1)
		var report protocol.AIAuditReport
		if err := json.NewDecoder(request.Body).Decode(&report); err != nil {
			t.Errorf("decode AI audit report: %v", err)
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		writeAIAuditTestDecision(writer, protocol.AIAuditDecisionAllow)
	}))
	defer gateway.Close()

	authority, err := pki.EnsureLocalAuthority(t.TempDir(), "false-positive-e2e")
	if err != nil {
		t.Fatal(err)
	}
	store := telemetry.NewStore(
		1, time.Now(), gateway.Listener.Addr().String(),
		"", "", "", nil,
	)
	proxy, err := NewProxy(Config{
		GatewayOptional: true,
		AppID:           "com.example.browser",
		TerminalID:      "false-positive-e2e",
		Telemetry:       store,
		ProcessResolver: staticProcessResolver{process: telemetry.ProcessInfo{
			PID: 42, Name: "Google Chrome Helper (Renderer)",
			AppID:      "com.google.Chrome.helper",
			Executable: "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Helper",
		}},
		NetworkWideIntercept: true,
		LocalMITMCertificate: authority.Certificate,
		LocalMITMKey:         authority.PrivateKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	proxy.directHTTPTransport = &http.Transport{
		ForceAttemptHTTP2: false,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			return dialTLSTestServer(origin.Listener.Addr().String())
		},
	}
	gatewayTransport := &http.Transport{
		ForceAttemptHTTP2: false,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			return dialTLSTestServer(gateway.Listener.Addr().String())
		},
	}
	proxy.gatewayForwardTransport = gatewayTransport
	proxy.healthURL = gateway.URL + "/healthz"
	proxy.aiAuditWait.Store(true)
	proxy.SetReady(true)
	proxyServer := httptest.NewServer(proxy)
	defer proxyServer.Close()

	proxyURL, _ := url.Parse(proxyServer.URL)
	roots := x509.NewCertPool()
	roots.AddCert(authority.Certificate)
	clientTransport := &http.Transport{
		Proxy:             http.ProxyURL(proxyURL),
		ForceAttemptHTTP2: false,
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{RootCAs: roots},
	}
	defer clientTransport.CloseIdleConnections()
	client := &http.Client{Transport: clientTransport}

	settings, err := client.Get("https://chat.example.test/api/v0/client/settings")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(settings.Body)
	_ = settings.Body.Close()
	if gatewayCalls.Load() != 0 {
		t.Fatalf("settings traffic entered Gateway %d times", gatewayCalls.Load())
	}

	response, err := client.Post(
		"https://chat.example.test/api/v0/chat/completion",
		"application/json",
		strings.NewReader(
			`{"prompt":"hello","chat_session_id":"chrome-deepseek-session"}`,
		),
	)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || !strings.Contains(string(body), "origin") {
		t.Fatalf("AI response status=%d body=%q", response.StatusCode, body)
	}
	if gatewayCalls.Load() == 0 {
		t.Fatal("conversation bypassed MITM after the earlier non-AI request")
	}
	sessions := store.Snapshot(telemetry.ResourceSnapshot{}).Sessions
	found := false
	for _, session := range sessions {
		if session.Host == "chat.example.test" &&
			session.Path == "/api/v0/chat/completion" &&
			session.TrafficClass == "ai" &&
			session.ChatSessionID == "chrome-deepseek-session" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("conversation was not stored as AI: %#v", store.Snapshot(telemetry.ResourceSnapshot{}).Sessions)
	}
}
