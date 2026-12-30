package explicit

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"agentic-agent/internal/pki"
	"agentic-agent/internal/proxypolicy"
	"agentic-agent/internal/telemetry"
)

func TestExplicitConnectUsesExactLocalNonAIWhitelist(t *testing.T) {
	authority, err := pki.EnsureLocalAuthority(t.TempDir(), "non-ai-bypass-e2e")
	if err != nil {
		t.Fatal(err)
	}
	store := telemetry.NewStore(1, time.Now(), "", "", "127.0.0.1:18080", "", nil)
	if _, err := store.SetLocalNonAIBypassRules([]proxypolicy.NonAIBypassRule{{
		AppID: "com.example.meeting", Host: "media.example.test", Port: 443, Enabled: true,
	}}); err != nil {
		t.Fatal(err)
	}
	resolved := telemetry.ProcessInfo{
		PID: 42, AppID: "com.example.meeting",
		Name: "meeting", Executable: "/Applications/Meeting.app/Contents/MacOS/meeting",
	}
	proxy, err := NewProxy(Config{
		GatewayOptional:      true,
		AppID:                "com.example.guard",
		TerminalID:           "non-ai-bypass-e2e",
		Telemetry:            store,
		ProcessResolver:      staticProcessResolver{process: resolved},
		NetworkWideIntercept: true,
		LocalMITMCertificate: authority.Certificate,
		LocalMITMKey:         authority.PrivateKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	proxy.SetReady(true)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	request := httptest.NewRequest(http.MethodConnect, "http://guard.test/", nil).WithContext(ctx)
	request.Host = "media.example.test:443"
	recorder := httptest.NewRecorder()
	proxy.handleConnect(recorder, request)

	sessions := store.Snapshot(telemetry.ResourceSnapshot{}).Sessions
	if len(sessions) != 1 || sessions[0].Mode != "non_ai_whitelist" ||
		sessions[0].Route != "direct" {
		t.Fatalf("non-AI bypass sessions = %#v", sessions)
	}
}
