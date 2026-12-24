package scanner

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ai-asset-discovery/internal/model"
)

func TestRemoteA2AScannerVerifiesCardWithBoundedFetch(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path != "/.well-known/agent-card.json" {
			http.NotFound(w, r)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{
			"name": "Remote Research", "version": "2.0.0",
			"url":                "https://agent.example/a2a?token=do-not-leak",
			"preferredTransport": "JSONRPC",
			"capabilities":       map[string]any{"streaming": true},
			"securitySchemes":    map[string]any{"oauth2": map[string]any{"type": "oauth2"}},
			"skills":             []any{map[string]any{"name": "search", "description": "Search"}},
		})
	}))
	defer server.Close()
	scanner := NewA2ARemoteScanner()
	scanner.client = server.Client()
	assets, audits := scanner.ScanContext(context.Background(), RemoteA2AConfig{
		Targets: []string{server.URL}, Hosts: []string{"127.0.0.1"}, AllowLocalhost: true,
	})
	if requests.Load() != 1 || len(assets) != 1 {
		t.Fatalf("requests=%d assets=%#v audits=%#v", requests.Load(), assets, audits)
	}
	asset := assets[0]
	if asset.Liveness != "active" || asset.AssetType != model.AssetTypeAgentCard || asset.Category != "a2a_agent" {
		t.Fatalf("asset = %#v", asset)
	}
	if !containsFold(asset.Risk.Factors, "runtime_verified") || !containsFold(asset.Risk.Factors, "auth_declared") {
		t.Fatalf("risk = %#v", asset.Risk)
	}
	encoded, _ := json.Marshal(asset)
	if strings.Contains(string(encoded), "do-not-leak") {
		t.Fatalf("credential leaked: %s", encoded)
	}
	for _, evidence := range asset.Evidence {
		if evidence.Channel == model.EvidenceRuntime {
			return
		}
	}
	t.Fatalf("runtime evidence missing: %#v", asset.Evidence)
}

func TestRemoteA2AScannerRequiresAllowlistAndRejectsIPAndRedirect(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://example.invalid/card", http.StatusFound)
	}))
	defer server.Close()
	scanner := NewA2ARemoteScanner()
	scanner.client = server.Client()
	assets, audits := scanner.ScanContext(context.Background(), RemoteA2AConfig{Targets: []string{server.URL}})
	if len(assets) != 0 || len(audits) != 1 || audits[0].Status != "rejected" {
		t.Fatalf("assets=%#v audits=%#v", assets, audits)
	}
	ipURL := strings.Replace(server.URL, "127.0.0.1", "127.0.0.1", 1)
	if _, err := remoteA2ACardURL(ipURL, false); err == nil {
		t.Fatal("IP literal was accepted")
	}
	assets, audits = scanner.ScanContext(context.Background(), RemoteA2AConfig{
		Targets: []string{server.URL}, Hosts: []string{"127.0.0.1"}, AllowLocalhost: true,
	})
	if len(assets) != 0 || len(audits) != 1 || audits[0].Status != "unavailable" {
		t.Fatalf("redirect assets=%#v audits=%#v", assets, audits)
	}
}

func TestRemoteA2AScannerRejectsWildcardHostAndMalformedCard(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("not json"))
	}))
	defer server.Close()
	scanner := NewA2ARemoteScanner()
	scanner.client = server.Client()
	_, audits := scanner.ScanContext(context.Background(), RemoteA2AConfig{
		Targets: []string{server.URL}, Hosts: []string{"*"},
	})
	if len(audits) != 1 || audits[0].Status != "rejected" {
		t.Fatalf("wildcard audits = %#v", audits)
	}
	_, audits = scanner.ScanContext(context.Background(), RemoteA2AConfig{
		Targets: []string{server.URL}, Hosts: []string{"127.0.0.1"}, AllowLocalhost: true,
	})
	if len(audits) != 1 || audits[0].Status != "invalid" {
		t.Fatalf("invalid card audits = %#v", audits)
	}
}
