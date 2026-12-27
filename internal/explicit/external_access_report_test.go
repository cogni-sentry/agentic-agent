package explicit

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"agentic-agent/internal/protocol"
	"agentic-agent/internal/proxypolicy"
	"agentic-agent/internal/telemetry"
)

func TestExternalAccessObservationsReuseManagementTransport(t *testing.T) {
	var uploads int
	var received protocol.ExternalAccessObservationBatch
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		uploads++
		if request.URL.Path != protocol.PathExternalAccessObservations ||
			request.Header.Get(protocol.HeaderTerminalID) != "terminal-external" {
			t.Errorf("path=%q terminal=%q", request.URL.Path, request.Header.Get(protocol.HeaderTerminalID))
		}
		body, _ := io.ReadAll(request.Body)
		if err := json.Unmarshal(body, &received); err != nil {
			t.Errorf("decode upload: %v", err)
		}
		writer.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	process := telemetry.ProcessInfo{AppID: "com.example.agent", Name: "Example Agent"}
	store.ApplyGatewayPolicy(proxypolicy.Policy{
		Configured: true, TrafficEnabled: true,
		Processes: []proxypolicy.ProcessRule{{AgentID: "example", Enabled: true, Name: process.Name}},
	})
	store.EvaluateExternalAccess(process, "api.vendor.example", "POST", "/v1/upload?secret=drop", 7)
	client := server.Client()
	client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // controlled test server
	proxy := &Proxy{
		config: Config{
			TerminalID: "terminal-external", AppID: "com.example.app", TeamID: "team-a",
			Telemetry: store,
		},
		tls:          &tls.Config{ServerName: "gateway"}, // request host only; transport trusts test cert
		healthClient: client,
		healthURL:    server.URL + "/healthz",
	}
	if count, err := proxy.PublishExternalAccessObservations(context.Background()); err != nil || count != 1 {
		t.Fatalf("count=%d err=%v", count, err)
	}
	if uploads != 1 || len(received.Observations) != 1 {
		t.Fatalf("uploads=%d received=%#v", uploads, received)
	}
	item := received.Observations[0]
	if item.Host != "api.vendor.example" || item.APIPath != "/v1/upload" ||
		item.RequestCount != 1 || item.RequestBytes != 7 {
		t.Fatalf("reported observation=%#v", item)
	}
	if _, err := proxy.PublishExternalAccessObservations(context.Background()); err != nil {
		t.Fatal(err)
	}
	if uploads != 1 {
		t.Fatalf("unchanged observation snapshot replayed %d times", uploads)
	}
}

func TestHeartbeatPolicyReportConvergesTerminalToAuthoritativePlatformCopy(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	process := telemetry.ProcessInfo{AppID: "com.example.agent", Name: "Example Agent"}
	_, err := store.SetExternalAccessLocal(proxypolicy.ExternalAccessPolicy{
		Enabled: true,
		Rules: []proxypolicy.ExternalAccessRule{{
			ID: "local-allow", AgentID: "app:com.example.agent", Host: "api.vendor.example",
			Method: "POST", APIPath: "/v1/chat", Action: proxypolicy.ExternalAccessAllow, Enabled: true,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var uploads int
	var reported proxypolicy.ExternalAccessPolicy
	authoritative := proxypolicy.Policy{
		Configured: true, TrafficEnabled: true, Revision: "platform-revision",
		Processes: []proxypolicy.ProcessRule{{AgentID: "example", Enabled: true, Name: process.Name}},
		ExternalAccess: proxypolicy.ExternalAccessPolicy{
			Enabled: true, DefaultAction: proxypolicy.ExternalAccessAllow, ForceOverride: true,
			Rules: []proxypolicy.ExternalAccessRule{{
				ID: "platform-agent-block", AgentID: "app:com.example.agent", Host: "*",
				Action: proxypolicy.ExternalAccessBlock, Enabled: true,
			}},
		},
	}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != protocol.PathExternalAccessPolicy || request.Method != http.MethodPost {
			t.Errorf("policy report request = %s %s", request.Method, request.URL.Path)
			http.NotFound(writer, request)
			return
		}
		if request.Header.Get(protocol.HeaderTerminalID) != "terminal-policy" {
			t.Errorf("terminal header = %q", request.Header.Get(protocol.HeaderTerminalID))
		}
		var report struct {
			TerminalID string                           `json:"terminal_id"`
			Policy     proxypolicy.ExternalAccessPolicy `json:"policy"`
		}
		if err := json.NewDecoder(request.Body).Decode(&report); err != nil {
			t.Errorf("decode policy report: %v", err)
		}
		reported = report.Policy
		uploads++
		_ = json.NewEncoder(writer).Encode(authoritative)
	}))
	defer server.Close()
	proxy := &Proxy{
		config:       Config{TerminalID: "terminal-policy", Telemetry: store},
		tls:          &tls.Config{ServerName: "gateway.test"},
		healthClient: server.Client(),
		healthURL:    server.URL + "/healthz",
	}
	if err := proxy.syncExternalAccessPolicy(context.Background()); err != nil {
		t.Fatal(err)
	}
	if uploads != 1 || reported.Enabled != true || len(reported.Rules) != 1 ||
		reported.Rules[0].ID != "local-allow" {
		t.Fatalf("reported policy uploads=%d policy=%#v", uploads, reported)
	}
	decision := store.EvaluateExternalAccess(process, "api.vendor.example", "POST", "/v1/chat", 16)
	if decision.Action != proxypolicy.ExternalAccessBlock ||
		decision.Source != "platform:external-access-agent" {
		t.Fatalf("terminal did not adopt authoritative platform policy: %#v", decision)
	}
	if snapshot := store.ExternalAccessSnapshot(); snapshot.PolicySource != "platform" {
		t.Fatalf("policy source = %q", snapshot.PolicySource)
	}
	if err := proxy.syncExternalAccessPolicy(context.Background()); err != nil {
		t.Fatal(err)
	}
	if uploads != 1 {
		current := store.ExternalAccessSnapshot()
		currentDigest, _ := externalAccessPolicyDigest(proxypolicy.ExternalAccessPolicy{
			Enabled: current.Enabled, DefaultAction: current.DefaultAction,
			ForceOverride: current.ForceOverride, Rules: current.Rules,
		})
		t.Fatalf("converged policy was reported again: uploads=%d last=%q current=%q policy=%#v",
			uploads, proxy.externalAccessPolicyLastReport, currentDigest, current)
	}
}
