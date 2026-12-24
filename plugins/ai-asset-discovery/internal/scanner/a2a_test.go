package scanner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ai-asset-discovery/internal/model"
)

func TestA2AScannerParsesCardCapabilitiesSkillsAndRedactsEndpoint(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".well-known", "agent-card.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	card := `{
		"name": "Research Agent",
		"description": "Answers research questions",
		"version": "1.2.0",
		"url": "https://agent.example.com/a2a?token=secret#frag",
		"protocolVersion": "0.3.0",
		"preferredTransport": "JSONRPC",
		"capabilities": {"streaming": true, "pushNotifications": false, "extensions": [{"uri": "urn:demo"}]},
		"defaultInputModes": ["text/plain", "application/json"],
		"defaultOutputModes": ["text/plain"],
		"securitySchemes": {"oauth": {"type": "oauth2"}},
		"skills": [
			{"id": "research", "name": "Research", "description": "Find sources"},
			{"id": "cite", "name": "Cite", "description": "Cite sources"}
		]
	}`
	if err := os.WriteFile(path, []byte(card), 0o600); err != nil {
		t.Fatal(err)
	}
	assets, err := NewA2AScanner().Scan([]model.AgentRule{{
		Name: "a2a", DisplayName: "A2A", Category: "a2a_agent",
		A2A: &model.A2ARule{CardPaths: []model.A2ACardPath{{Path: path}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 1 {
		t.Fatalf("A2A assets = %#v", assets)
	}
	asset := assets[0]
	if asset.Category != "a2a_agent" || asset.AssetType != model.AssetTypeAgentCard ||
		asset.Confidence != model.ConfidenceConfirmed || asset.Version != "1.2.0" {
		t.Fatalf("A2A classification = %#v", asset)
	}
	if !containsFold(asset.Capabilities, "a2a:streaming") ||
		!containsFold(asset.Capabilities, "input:text/plain") ||
		containsFold(asset.Capabilities, "a2a:pushnotifications") {
		t.Fatalf("A2A capabilities = %#v", asset.Capabilities)
	}
	if len(asset.Skills) != 2 || asset.Skills[0].Name != "Research" ||
		asset.Skills[0].Format != "a2a" {
		t.Fatalf("A2A skills = %#v", asset.Skills)
	}
	encoded := asset.Metadata["card_url"]
	if encoded != "https://agent.example.com/a2a" {
		t.Fatalf("card URL was not redacted: %#v", encoded)
	}
	if !containsFold(asset.Risk.Factors, "auth_declared") ||
		!containsFold(asset.Risk.Factors, "remote") {
		t.Fatalf("A2A risk = %#v", asset.Risk)
	}
	raw := []string{asset.Identity}
	for _, value := range asset.Evidence {
		raw = append(raw, value.Path)
	}
	if strings.Contains(strings.Join(raw, " "), "token=secret") {
		t.Fatalf("A2A evidence leaked URL credentials: %#v", asset)
	}
}

func TestA2AScannerRejectsInvalidOrUnnamedCards(t *testing.T) {
	root := t.TempDir()
	for name, body := range map[string]string{
		"missing-name.json": `{"description":"no identity","url":"https://example.com"}`,
		"malformed.json":    `{`,
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	assets, err := NewA2AScanner().Scan([]model.AgentRule{{
		Name: "a2a", DisplayName: "A2A",
		A2A: &model.A2ARule{CardPaths: []model.A2ACardPath{{Path: filepath.Join(root, "*.json")}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 0 {
		t.Fatalf("invalid A2A cards were accepted: %#v", assets)
	}
}
