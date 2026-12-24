package explicit

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"agentic-agent/internal/pki"
	"agentic-agent/internal/telemetry"
)

func TestExplicitForwardClassifiesPlainHTTPAIAndForwardsOriginLocally(t *testing.T) {
	const marker = "plain-http-ai-marker-20261221"
	payload := `{"model":"gpt-4.1-mini","chat_session_id":"plain-http-session",` +
		`"messages":[{"role":"user","content":"` + marker + `"}]}`
	origin := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, err := io.ReadAll(request.Body)
		if err != nil {
			t.Errorf("read origin request: %v", err)
		}
		if string(body) != payload {
			t.Errorf("origin body = %q, want exact replay", body)
		}
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, `{"reply":"origin-ok"}`)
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
	proxy, err := NewProxy(Config{
		AppID:                         "com.example.client",
		GatewayAddress:                "127.0.0.1:1",
		GatewayServerName:             "gateway",
		GatewayCAs:                    transportCAs,
		ClientCertificate:             bundle.GuardTLSCertificate(),
		Telemetry:                     store,
		NetworkWideIntercept:          true,
		DisableExplicitClientIdentity: true,
		PassThroughTCPPorts:           []int{22, 3389},
	})
	if err != nil {
		t.Fatal(err)
	}
	proxy.directHTTPTransport = newLocalOriginTransport()

	request := httptest.NewRequest(http.MethodPost, origin.URL+"/v1/chat/completions", strings.NewReader(payload))
	request.Host = origin.Listener.Addr().String()
	request.RemoteAddr = "127.0.0.1:34567"
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	proxy.handleForward(recorder, request)
	if recorder.Code != http.StatusOK || recorder.Body.String() != `{"reply":"origin-ok"}` {
		t.Fatalf("response = %d %q", recorder.Code, recorder.Body.String())
	}

	sessions := store.Snapshot(telemetry.ResourceSnapshot{}).Sessions
	if len(sessions) != 1 {
		t.Fatalf("sessions = %d, want 1: %#v", len(sessions), sessions)
	}
	session := sessions[0]
	if session.TrafficClass != "ai" || session.Route != "local_ai_fallback" {
		t.Fatalf(
			"classification = class %q route %q, want ai local_ai_fallback",
			session.TrafficClass,
			session.Route,
		)
	}
	encoded, err := json.Marshal(session.AIContent)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), marker) {
		t.Fatalf("AI content did not retain the request marker: %s", encoded)
	}
}
