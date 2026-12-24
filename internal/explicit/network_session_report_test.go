package explicit

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"agentic-agent/internal/protocol"
	"agentic-agent/internal/telemetry"
)

func TestPublishPendingNetworkSessionsUploadsMetadataOnce(t *testing.T) {
	store := telemetry.NewStore(1, time.Now().UTC(), "", "", "", "", nil)
	store.Begin(telemetry.BeginOptions{
		ID: "non-ai-session", Mode: "local_mitm", Route: "local_direct",
		Protocol: "http", Method: http.MethodGet,
		Host: "ai.internal.example", Destination: "203.0.113.75:80",
		Process: telemetry.ProcessInfo{
			PID: 42, AppID: "com.google.Chrome", Name: "Google Chrome",
			Executable: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		},
	})
	store.SetClassification(
		"non-ai-session", "non_ai", "confirmed",
		"no known large-language-model message format matched",
		[]string{"no-model-schema"}, "local_direct",
	)
	store.End("non-ai-session", telemetry.EndOptions{
		State: "closed", Route: "local_direct", StatusCode: 200,
		RequestBytes: 64, ResponseBytes: 1736,
	})

	var uploads atomic.Int32
	var received protocol.TerminalNetworkSessionBatch
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != protocol.PathNetworkSessionBatch ||
			request.Method != http.MethodPost {
			t.Errorf("upload request = %s %s", request.Method, request.URL.Path)
		}
		if got := request.Header.Get(protocol.HeaderTerminalID); got != "terminal-a" {
			t.Errorf("terminal header = %q", got)
		}
		if err := json.NewDecoder(request.Body).Decode(&received); err != nil {
			t.Errorf("decode report: %v", err)
		}
		uploads.Add(1)
		writer.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()

	proxy := &Proxy{
		config: Config{
			Telemetry: store, TerminalID: "terminal-a",
			AppID: "com.openai.codex", TeamID: "team-a",
		},
		tls:          &tls.Config{ServerName: "gateway.test"},
		healthClient: server.Client(),
		healthURL:    server.URL + "/healthz",
	}
	if count, err := proxy.PublishPendingNetworkSessions(t.Context()); err != nil || count != 1 {
		t.Fatalf("first publish count=%d err=%v", count, err)
	}
	if uploads.Load() != 1 || len(received.Sessions) != 1 {
		t.Fatalf("uploads=%d sessions=%#v", uploads.Load(), received.Sessions)
	}
	session := received.Sessions[0]
	if session.ReportID != "non-ai-session" ||
		session.TerminalID != "terminal-a" ||
		session.ProcessName != "Google Chrome" ||
		session.Host != "ai.internal.example" ||
		session.DestinationIP != "203.0.113.75" || session.Port != 80 ||
		session.TrafficClass != "non_ai" ||
		session.Mode != "local_mitm" ||
		session.TLSInspection != "plaintext_available" ||
		session.StatusCode != http.StatusOK {
		t.Fatalf("reported session = %#v", session)
	}
	if count, err := proxy.PublishPendingNetworkSessions(t.Context()); err != nil || count != 0 {
		t.Fatalf("second publish count=%d err=%v", count, err)
	}
	if uploads.Load() != 1 {
		t.Fatalf("cursor replay caused %d uploads", uploads.Load())
	}
}

func TestNetworkSessionTLSInspectionMarksCertificateBypassAsIncompatible(t *testing.T) {
	status, reason := networkSessionTLSInspection(telemetry.Session{
		Mode:                 "certificate_bypass",
		ClassificationReason: "客户端拒绝终端 MITM 证书；已降级为原生 TLS 透传，正文不可见",
	})
	if status != "mitm_incompatible" ||
		reason != "客户端拒绝终端 MITM 证书；已降级为原生 TLS 透传，正文不可见" {
		t.Fatalf("TLS inspection status=%q reason=%q", status, reason)
	}
}

func TestPublishPendingNetworkSessionsPreservesManagementRejectionDetail(t *testing.T) {
	store := telemetry.NewStore(1, time.Now().UTC(), "", "", "", "", nil)
	store.Begin(telemetry.BeginOptions{
		ID: "rejected-session", Mode: "local_mitm", Route: "local_direct",
		Protocol: "https", Method: http.MethodGet,
		Host: "example.com", Destination: "example.com:443",
	})
	store.SetClassification(
		"rejected-session", "non_ai", "confirmed",
		"no known large-language-model message format matched",
		nil, "local_direct",
	)
	store.End("rejected-session", telemetry.EndOptions{
		State: "closed", Route: "local_direct", StatusCode: 200,
	})
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		http.Error(writer, "only confirmed non-AI sessions are accepted", http.StatusBadRequest)
	}))
	defer server.Close()
	proxy := &Proxy{
		config:       Config{Telemetry: store, TerminalID: "terminal-a"},
		tls:          &tls.Config{ServerName: "gateway.test"},
		healthClient: server.Client(),
		healthURL:    server.URL + "/healthz",
	}
	_, err := proxy.PublishPendingNetworkSessions(t.Context())
	if err == nil ||
		!strings.Contains(err.Error(), "management status 400") ||
		!strings.Contains(err.Error(), "only confirmed non-AI sessions are accepted") {
		t.Fatalf("publish error = %v", err)
	}
}
