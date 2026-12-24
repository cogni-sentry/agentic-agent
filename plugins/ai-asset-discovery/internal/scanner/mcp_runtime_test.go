package scanner

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ai-asset-discovery/internal/model"
)

func TestMCPRuntimeHandshakeJSONAndSSE(t *testing.T) {
	for _, sse := range []bool{false, true} {
		t.Run(map[bool]string{false: "json", true: "sse"}[sse], func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost {
					t.Errorf("method = %s", r.Method)
				}
				var request struct {
					ID     int    `json:"id"`
					Method string `json:"method"`
				}
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
					t.Errorf("decode request: %v", err)
				}
				payload := map[string]any{"jsonrpc": "2.0", "id": request.ID}
				switch request.Method {
				case "initialize":
					payload["result"] = map[string]any{
						"protocolVersion": "2025-03-26",
						"serverInfo":      map[string]any{"name": "runtime-server", "version": "1.2.3"},
					}
				case "tools/list":
					payload["result"] = map[string]any{"tools": []any{
						map[string]any{"name": "search", "description": "secret body"},
						map[string]any{"name": "read"},
					}}
				default:
					t.Errorf("unexpected method %q", request.Method)
				}
				encoded, _ := json.Marshal(payload)
				if sse {
					w.Header().Set("Content-Type", "text/event-stream")
					w.Write([]byte("event: message\ndata: " + string(encoded) + "\n\n"))
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.Write(encoded)
			}))
			defer server.Close()
			asset := mcpRuntimeFixture(t, server.URL)
			scanner := newMCPRuntimeScanner()
			scanner.client = server.Client()
			assets, issues := scanner.Handshake(context.Background(), []model.DiscoveredAgent{asset}, MCPRuntimeConfig{
				Targets: []string{server.URL}, Hosts: []string{"127.0.0.1"}, AllowLocalhost: true,
			})
			if len(issues) != 0 {
				t.Fatalf("issues = %#v", issues)
			}
			if assets[0].Liveness != "active" || !containsFold(assets[0].Risk.Factors, "runtime_verified") {
				t.Fatalf("asset = %#v", assets[0])
			}
			if !containsFold(assets[0].Capabilities, "mcp:tool:search") || !containsFold(assets[0].Capabilities, "mcp:tool:read") {
				t.Fatalf("capabilities = %#v", assets[0].Capabilities)
			}
			encoded, _ := json.Marshal(assets[0])
			if strings.Contains(string(encoded), "secret body") || strings.Contains(string(encoded), "instructions") {
				t.Fatalf("unneeded response content leaked: %s", encoded)
			}
		})
	}
}

func TestMCPRuntimeRequiresAllowlistAndDoesNotRunLocalCommand(t *testing.T) {
	asset := model.DiscoveredAgent{
		Name: "local", Category: "mcp_server", Liveness: "declared_only",
		Metadata: map[string]any{"runtime_endpoint": "/bin/sh"},
		Risk:     &model.RiskInfo{Factors: []string{"remote"}},
	}
	scanner := newMCPRuntimeScanner()
	assets, issues := scanner.Handshake(context.Background(), []model.DiscoveredAgent{asset}, MCPRuntimeConfig{
		Targets: []string{"https://mcp.example.invalid/mcp"},
	})
	if len(assets) != 1 || len(issues) != 1 || issues[0].Status != "rejected" {
		t.Fatalf("assets=%#v issues=%#v", assets, issues)
	}
}

func TestMCPRuntimeRejectsFailureAndDoesNotMutateDeclaration(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer server.Close()
	asset := mcpRuntimeFixture(t, server.URL)
	scanner := newMCPRuntimeScanner()
	scanner.client = server.Client()
	assets, issues := scanner.Handshake(context.Background(), []model.DiscoveredAgent{asset}, MCPRuntimeConfig{
		Targets: []string{server.URL}, Hosts: []string{"127.0.0.1"}, AllowLocalhost: true,
	})
	if len(issues) == 0 || assets[0].Liveness != "declared_only" || assets[0].Metadata["runtime_verified"] != nil {
		t.Fatalf("assets=%#v issues=%#v", assets, issues)
	}
}

func TestMCPRuntimeRejectsRedirect(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/other", http.StatusFound)
	}))
	defer server.Close()
	asset := mcpRuntimeFixture(t, server.URL)
	scanner := newMCPRuntimeScanner()
	scanner.client = server.Client()
	assets, issues := scanner.Handshake(context.Background(), []model.DiscoveredAgent{asset}, MCPRuntimeConfig{
		Targets: []string{server.URL}, Hosts: []string{"127.0.0.1"}, AllowLocalhost: true,
	})
	if len(issues) == 0 || assets[0].Liveness != "declared_only" {
		t.Fatalf("assets=%#v issues=%#v", assets, issues)
	}
}

func mcpRuntimeFixture(t *testing.T, endpoint string) model.DiscoveredAgent {
	t.Helper()
	return model.DiscoveredAgent{
		Name: "mcp-fixture", DisplayName: "fixture", Category: "mcp_server",
		Liveness: "declared_only", AssetType: model.AssetTypeConfig,
		Risk:     &model.RiskInfo{Factors: []string{"remote"}},
		Metadata: map[string]any{"runtime_endpoint": endpoint},
		Evidence: []model.Evidence{{Channel: model.EvidenceConfig, Source: "mcp"}},
	}
}
