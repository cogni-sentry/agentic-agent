package plugin

import (
	"os"
	"path/filepath"
	"testing"
)

func TestScanPlatformExportsUsesConnectorEvidence(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "github", "installations.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"installations":[{"app_slug":"sweep-ai","permissions":{"contents":"write"}},{"app_slug":"agent-health-monitor","permissions":{"contents":"read"}}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := ScanPlatformExports("saas", root)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Assets) != 1 || result.Assets[0].ID != "app:sweep-ai" {
		t.Fatalf("assets = %#v", result.Assets)
	}
	if result.Assets[0].Category != "desktop_assistant" || result.Assets[0].Evidence[0] == "" {
		t.Fatalf("asset = %#v", result.Assets[0])
	}
	if result.Summary.TotalAgents != 1 || result.Summary.ConfirmedAgents != 1 {
		t.Fatalf("summary = %#v", result.Summary)
	}
}

func TestScanPlatformExportsDoesNotCountLLMCallersAsAgents(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "litellm", "spend_logs.jsonl")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	body := "{\"api_key_alias\":\"plain\",\"call_type\":\"acompletion\",\"metadata\":{\"user_agent\":\"OpenAI/Python\"},\"proxy_server_request\":{\"body\":{\"messages\":[]}},\"response\":{\"choices\":[{\"finish_reason\":\"stop\"}]}}\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := ScanPlatformExports("gateway", root)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Assets) != 1 || result.Assets[0].ID != "caller:plain" {
		t.Fatalf("assets = %#v", result.Assets)
	}
	if result.Summary.TotalAgents != 0 || result.Summary.ConfirmedAgents != 0 {
		t.Fatalf("summary = %#v", result.Summary)
	}
}

func TestScanPlatformExportsPreservesInventoryConfidenceAndLiveness(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, ".bash_history")
	if err := os.WriteFile(path, []byte("claude \"fix tests\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := ScanPlatformExports("code", root)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Assets) != 1 || result.Assets[0].ID != "agent-config:claude-md" {
		t.Fatalf("assets = %#v", result.Assets)
	}
	asset := result.Assets[0]
	if asset.Confidence != "possible" || asset.Liveness != "declared_only" {
		t.Fatalf("asset confidence/liveness = %q/%q", asset.Confidence, asset.Liveness)
	}
	s := result.Summary
	if s.TotalAgents != 1 || s.PossibleAgents != 1 || s.ConfirmedAgents != 0 || s.GhostAgents != 0 {
		t.Fatalf("summary = %#v", result.Summary)
	}
}
