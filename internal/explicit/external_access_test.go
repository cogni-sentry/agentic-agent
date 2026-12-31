package explicit

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"agentic-agent/internal/proxypolicy"
	"agentic-agent/internal/telemetry"
)

func TestLocalMITMBlocksDisallowedExternalAPIAndRecordsDecision(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	process := telemetry.ProcessInfo{
		AppID: "com.example.agent", Name: "Example Agent",
		Executable: "/Applications/Example Agent",
	}
	store.ApplyGatewayPolicy(proxypolicy.Policy{
		Configured: true, TrafficEnabled: true,
		Processes: []proxypolicy.ProcessRule{{
			AgentID: "example", Enabled: true, Name: process.Name,
		}},
	})
	agentID := "app:com.example.agent"
	_, err := store.SetExternalAccessLocal(proxypolicy.ExternalAccessPolicy{
		Enabled: true, DefaultAction: proxypolicy.ExternalAccessAllow,
		Rules: []proxypolicy.ExternalAccessRule{{
			ID: "deny-sensitive-upload", AgentID: agentID,
			Host: "api.vendor.example", Method: "POST", APIPath: "/v1/files/:id/upload",
			Action: proxypolicy.ExternalAccessBlock, Enabled: true,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	proxy := &Proxy{config: Config{Telemetry: store}}
	request := httptest.NewRequest(http.MethodPost,
		"https://api.vendor.example/v1/files/123/upload?token=must-not-leak",
		strings.NewReader("sensitive request body"))
	request.Host = "api.vendor.example"
	response, closeConnection, err := proxy.forwardLocalMITMRequestWithContext(
		request, "https", localMITMConnection{
			target: "api.vendor.example:443", process: process,
		}, nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusForbidden || !closeConnection {
		t.Fatalf("status=%d close=%v", response.StatusCode, closeConnection)
	}
	body, _ := io.ReadAll(response.Body)
	if !strings.Contains(string(body), "external access policy") {
		t.Fatalf("body=%q", body)
	}
	snapshot := store.ExternalAccessSnapshot()
	if len(snapshot.Observations) != 1 {
		t.Fatalf("observations=%#v", snapshot.Observations)
	}
	item := snapshot.Observations[0]
	if item.Action != proxypolicy.ExternalAccessBlock ||
		item.APIPath != "/v1/files/:id/upload" ||
		strings.Contains(item.APIPath, "token") {
		t.Fatalf("observation=%#v", item)
	}
}

func TestLocalMITMBlocksOrdinaryNetworkProcessAfterAgentBlock(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	process := telemetry.ProcessInfo{Name: "curl", Executable: "/usr/bin/curl"}
	_, err := store.SetExternalAccessLocal(proxypolicy.ExternalAccessPolicy{
		Enabled: true,
		Rules: []proxypolicy.ExternalAccessRule{{
			ID: "block-curl", AgentID: "path:/usr/bin/curl", Host: "*",
			Action: proxypolicy.ExternalAccessBlock, Enabled: true,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	proxy := &Proxy{config: Config{Telemetry: store}}
	request := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	request.Host = "example.com"
	response, closeConnection, err := proxy.forwardLocalMITMRequestWithContext(
		request, "https", localMITMConnection{
			target: "example.com:443", process: process,
		}, nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusForbidden || !closeConnection {
		t.Fatalf("status=%d close=%v", response.StatusCode, closeConnection)
	}
	observation := store.ExternalAccessSnapshot().Observations[0]
	if observation.AgentID != "path:/usr/bin/curl" ||
		observation.Action != proxypolicy.ExternalAccessBlock {
		t.Fatalf("observation=%#v", observation)
	}
}

func TestLocalMITMObservesExternalRequestWithDisabledPolicy(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()
	transport := newLocalOriginTransport()
	transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // controlled test origin
	transport.DialTLSContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		raw, err := net.Dial("tcp", origin.Listener.Addr().String())
		if err != nil {
			return nil, err
		}
		conn := tls.Client(raw, &tls.Config{InsecureSkipVerify: true}) // controlled test origin
		if err := conn.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return nil, err
		}
		return conn, nil
	}
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	process := telemetry.ProcessInfo{Name: "curl", Executable: "/usr/bin/curl"}
	proxy := &Proxy{
		config:              Config{Telemetry: store},
		directHTTPTransport: transport,
	}
	request := httptest.NewRequest(http.MethodGet, "https://example.com/v1/status?token=drop", nil)
	request.Host = "example.com"
	response, _, err := proxy.forwardLocalMITMRequest(
		request, "https", localMITMConnection{
			target: origin.Listener.Addr().String(), process: process,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("status=%d", response.StatusCode)
	}
	snapshot := store.ExternalAccessSnapshot()
	if snapshot.Enabled || len(snapshot.Observations) != 1 {
		t.Fatalf("disabled observe snapshot=%#v", snapshot)
	}
	observation := snapshot.Observations[0]
	if observation.AgentID != "path:/usr/bin/curl" ||
		observation.Host != "example.com" ||
		observation.Method != http.MethodGet ||
		observation.APIPath != "/v1/status" ||
		observation.Action != proxypolicy.ExternalAccessObserve {
		t.Fatalf("observation=%#v", observation)
	}
}

func TestLocalExternalAccessAllowsApprovedAPIThroughControlledOrigin(t *testing.T) {
	originBody := ""
	origin := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, _ := io.ReadAll(request.Body)
		originBody = string(body)
		writer.WriteHeader(http.StatusAccepted)
	}))
	defer origin.Close()
	transport := newLocalOriginTransport()
	transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // controlled test origin
	transport.DialTLSContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		raw, err := net.Dial("tcp", origin.Listener.Addr().String())
		if err != nil {
			return nil, err
		}
		conn := tls.Client(raw, &tls.Config{InsecureSkipVerify: true}) // controlled test origin
		if err := conn.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return nil, err
		}
		return conn, nil
	}
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	process := telemetry.ProcessInfo{
		AppID: "com.example.agent", Name: "Example Agent",
		Executable: "/Applications/Example Agent",
	}
	store.ApplyGatewayPolicy(proxypolicy.Policy{
		Configured: true, TrafficEnabled: true,
		Processes: []proxypolicy.ProcessRule{{AgentID: "example", Enabled: true, Name: process.Name}},
	})
	_, err := store.SetExternalAccessLocal(proxypolicy.ExternalAccessPolicy{
		Enabled: true, DefaultAction: proxypolicy.ExternalAccessBlock,
		Rules: []proxypolicy.ExternalAccessRule{{
			ID: "allow-model", AgentID: "app:com.example.agent",
			Host: "api.vendor.example", Method: "POST", APIPath: "/v1/chat/completions",
			Action: proxypolicy.ExternalAccessAllow, Enabled: true,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	proxy := &Proxy{
		config:              Config{Telemetry: store},
		directHTTPTransport: transport,
	}
	request := httptest.NewRequest(http.MethodPost,
		"https://api.vendor.example/v1/chat/completions?trace=drop",
		strings.NewReader(`{"messages":[{"role":"user","content":"hello"}]}`))
	request.Host = "api.vendor.example"
	response, _, err := proxy.forwardLocalMITMRequest(
		request, "https", localMITMConnection{
			target: origin.Listener.Addr().String(), process: process,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusAccepted ||
		originBody != `{"messages":[{"role":"user","content":"hello"}]}` {
		t.Fatalf("status=%d originBody=%q", response.StatusCode, originBody)
	}
	observation := store.ExternalAccessSnapshot().Observations[0]
	if observation.Action != proxypolicy.ExternalAccessAllow ||
		observation.APIPath != "/v1/chat/completions" {
		t.Fatalf("observation=%#v", observation)
	}
}
