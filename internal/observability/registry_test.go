package observability

import (
	"testing"
	"time"
)

func TestTerminalHeartbeatAndOfflineState(t *testing.T) {
	registry := NewTerminalRegistry(3 * time.Second)
	registry.Heartbeat(TerminalMetadata{
		TerminalID:  "terminal-1",
		AppID:       "com.example.app",
		TeamID:      "TEAM",
		ProcessPath: "/Applications/Example.app",
		Capabilities: []string{
			"process-proof-v1", "execution-evidence-v1", "process-proof-v1",
		},
	})
	terminals := registry.Snapshot()
	if len(terminals) != 1 || !terminals[0].Online {
		t.Fatalf("terminals = %#v", terminals)
	}
	if len(terminals[0].Capabilities) != 2 ||
		terminals[0].Capabilities[0] != "execution-evidence-v1" ||
		terminals[0].Capabilities[1] != "process-proof-v1" {
		t.Fatalf("capabilities = %#v", terminals[0].Capabilities)
	}
	registry.mu.Lock()
	registry.entries["terminal-1"].LastHeartbeat = time.Now().Add(-4 * time.Second)
	registry.mu.Unlock()
	terminals = registry.Snapshot()
	if terminals[0].Online {
		t.Fatalf("terminal remained online: %#v", terminals[0])
	}
}

func TestNetworkSessionLifecycle(t *testing.T) {
	registry := NewNetworkRegistry()
	id := registry.Begin(NetworkMetadata{
		FlowID:            "flow-1",
		TerminalID:        "terminal-1",
		AppID:             "com.example.codex",
		ProcessPath:       `C:\Apps\codex.exe`,
		Target:            "example.com:443",
		Protocol:          "CONNECT",
		Source:            "192.0.2.10:51000",
		Destination:       "93.184.216.34:443",
		TransportProtocol: "tcp",
		RelayPath:         "terminal-http",
	})
	registry.Touch(id)
	registry.Touch(id)
	registry.RecordHTTP(id, NetworkHTTPTransaction{
		Method: "POST", Path: "/v3/access/", Query: "q=test",
		StatusCode: 200, RequestPreview: `{"theme":"dark"}`,
		ResponsePreview: "<html>ok</html>", TrafficClass: "non_ai",
		Classification: "no_ai_protocol_or_content_match",
		ObservedAt:     time.Now().UTC(),
	})
	sessions := registry.Snapshot()
	if len(sessions) != 1 || sessions[0].State != NetworkStateOpen || sessions[0].RequestCount != 2 {
		t.Fatalf("open sessions = %#v", sessions)
	}
	if sessions[0].AppID != "com.example.codex" ||
		sessions[0].ProcessPath != `C:\Apps\codex.exe` {
		t.Fatalf("network attribution = %#v", sessions[0])
	}
	if sessions[0].SourceAddress != "192.0.2.10" || sessions[0].SourcePort != 51000 ||
		sessions[0].DestinationAddress != "93.184.216.34" || sessions[0].DestinationPort != 443 ||
		sessions[0].TransportProtocol != "tcp" ||
		sessions[0].RelayPath != "terminal-http" ||
		sessions[0].NetworkTupleKey != "tcp|192.0.2.10|51000|93.184.216.34|443" {
		t.Fatalf("network five tuple = %#v", sessions[0])
	}
	if len(sessions[0].HTTPTransactions) != 1 ||
		sessions[0].HTTPTransactions[0].Path != "/v3/access/" ||
		sessions[0].HTTPTransactions[0].TrafficClass != "non_ai" {
		t.Fatalf("network plaintext transaction = %#v", sessions[0].HTTPTransactions)
	}
	registry.End(id)
	sessions = registry.Snapshot()
	if sessions[0].State != NetworkStateClosed || sessions[0].ClosedAt == nil {
		t.Fatalf("closed sessions = %#v", sessions)
	}
}
