package explicit

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"agentic-agent/internal/protocol"
	"agentic-agent/internal/telemetry"
)

func TestLocalMITMCapturesDeepSeekWebTurnsAndConversationID(t *testing.T) {
	frame := func(t *testing.T, value any) string {
		t.Helper()
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return "data: " + string(encoded) + "\n\n"
	}
	stream := strings.Join([]string{
		"event: ready\n",
		frame(t, map[string]any{"request_message_id": 1, "response_message_id": 2}),
		frame(t, map[string]any{"v": map[string]any{"response": map[string]any{
			"fragments": []any{
				map[string]any{"type": "SEARCH", "content": "检索结果"},
				map[string]any{"type": "RESPONSE", "content": "第一段"},
			},
		}}}),
		frame(t, map[string]any{"v": "\n\n第二"}),
		frame(t, map[string]any{"p": "response/fragments/-1/content", "o": "APPEND", "v": "段。"}),
		frame(t, map[string]any{"p": "response/fragments", "o": "SET", "v": []any{
			map[string]any{"type": "SEARCH", "content": "检索结果"},
			map[string]any{"type": "RESPONSE", "content": "第一段\n\n第二段。"},
			map[string]any{"type": "TIP", "content": "继续追问"},
		}}),
	}, "")
	origin := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(writer, stream)
	}))
	defer origin.Close()
	direct := &http.Transport{
		ForceAttemptHTTP2: false,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			return dialTLSTestServer(origin.Listener.Addr().String())
		},
	}
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	proxy := &Proxy{
		config:              Config{Telemetry: store},
		directHTTPTransport: direct,
	}
	body := `{"model":"deepseek-web","prompt":"第一问","chat_session_id":"deepseek-e2e-chat"}`
	request, err := http.NewRequest(
		http.MethodPost,
		"https://chat.deepseek.com/api/v0/chat/completion",
		strings.NewReader(body),
	)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, _, err := proxy.forwardLocalMITMRequest(request, "https", localMITMConnection{
		target: "chat.deepseek.com:443", source: "127.0.0.1:52001",
		classifier: &localMITMSessionClassifier{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(response.Body); err != nil {
		t.Fatal(err)
	}
	if err := response.Body.Close(); err != nil {
		t.Fatal(err)
	}
	sessions := store.Snapshot(telemetry.ResourceSnapshot{}).Sessions
	if len(sessions) != 1 || sessions[0].TrafficClass != "ai" {
		t.Fatalf("DeepSeek session = %#v", sessions)
	}
	session, found := store.SessionByID(sessions[0].ID)
	if !found || session.ChatSessionID != "deepseek-e2e-chat" ||
		session.AIContent == nil || session.AIContent.ResponseStructure == nil {
		t.Fatalf("captured DeepSeek session = %#v found=%v", session, found)
	}
	structure := session.AIContent.ResponseStructure
	if structure.Format != "sse" || !structure.Stream || len(structure.Messages) != 1 ||
		structure.Messages[0].Content != "第一段\n\n第二段。" {
		t.Fatalf("captured response structure = %#v", structure)
	}
}

func TestLocalMITMSSEResponseDoesNotClassifyAIOrEnterGateway(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		_ *http.Request,
	) {
		writer.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(writer, ": keepalive\n\n")
		_, _ = io.WriteString(
			writer,
			"data: {\"model\":\"local-model\",\n"+
				"data: \"messages\":[{\"role\":\"user\",\"content\":\"hello\"}]}\n\n",
		)
	}))
	defer origin.Close()
	direct := &http.Transport{
		ForceAttemptHTTP2: false,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			return dialTLSTestServer(origin.Listener.Addr().String())
		},
	}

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
	gatewayTransport := &http.Transport{
		ForceAttemptHTTP2: false,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			return dialTLSTestServer(gateway.Listener.Addr().String())
		},
	}
	store := telemetry.NewStore(
		1, time.Now(), gateway.Listener.Addr().String(),
		"", "", "", nil,
	)
	proxy := &Proxy{
		config: Config{
			AppID: "com.example.sse", TerminalID: "sse-e2e",
			GatewayAddress: gateway.Listener.Addr().String(),
			Telemetry:      store,
		},
		directHTTPTransport:     direct,
		gatewayForwardTransport: gatewayTransport,
		healthURL:               gateway.URL + "/healthz",
	}
	proxy.aiAuditWait.Store(true)
	proxy.SetReady(true)
	connection := localMITMConnection{
		target: "www.deepseek.com:443", source: "127.0.0.1:50000",
		classifier: &localMITMSessionClassifier{},
	}
	first, err := http.NewRequest(
		http.MethodPost,
		"https://www.deepseek.com/events",
		strings.NewReader(`{"operation":"subscribe"}`),
	)
	if err != nil {
		t.Fatal(err)
	}
	first.Header.Set("Accept", "text/event-stream")
	first.Header.Set("Content-Type", "application/json")
	response, _, err := proxy.forwardLocalMITMRequest(first, "https", connection)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(response.Body); err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if gatewayCalls.Load() != 0 {
		t.Fatalf("initial unclassified request entered Gateway %d times", gatewayCalls.Load())
	}
	sessions := store.Snapshot(telemetry.ResourceSnapshot{}).Sessions
	if len(sessions) != 1 ||
		sessions[0].TrafficClass != "non_ai" ||
		sessions[0].LocalRoute != "local_direct" {
		t.Fatalf("response-only SSE should remain non-AI: %#v", sessions)
	}
	for _, asset := range store.Assets() {
		if asset.ID == "network-ai:www.deepseek.com" {
			t.Fatalf("response-only SSE created a network AI asset: %#v", asset)
		}
	}

	secondBody := `{"messages":[{"role":"user","content":"must not change direct decision"}]}`
	second, err := http.NewRequest(
		http.MethodPost,
		"https://www.deepseek.com/events",
		strings.NewReader(secondBody),
	)
	if err != nil {
		t.Fatal(err)
	}
	second.Header.Set("Content-Type", "application/json")
	response, _, err = proxy.forwardLocalMITMRequest(second, "https", connection)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(response.Body)
	_ = response.Body.Close()
	if gatewayCalls.Load() != 0 {
		t.Fatalf("later AI-shaped request was inspected after first non-AI decision: Gateway calls=%d", gatewayCalls.Load())
	}
}
