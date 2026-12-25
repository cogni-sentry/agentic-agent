package plugin

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/ai-asset-discovery/internal/model"
	"gopkg.in/yaml.v3"
)

func TestConvertAssetPreservesDeploymentCorrelation(t *testing.T) {
	asset := convertAsset(model.DiscoveredAgent{
		Name: "skill:pdf", DisplayName: "pdf", Identity: "skill|pdf",
		AssetType: model.AssetTypeSkill, Category: "skill",
		Correlation: &model.AssetCorrelation{
			LineageID: "skill:01", Kind: "skill", State: "variants",
			Clients:  []string{"Claude Code", "Qwen Code"},
			Variants: 2,
			Deployments: []model.AssetDeployment{
				{Client: "Claude Code", Path: "/a", Scope: "user", Fingerprint: "a"},
				{Client: "Qwen Code", Path: "/b", Scope: "user", Fingerprint: "b"},
			},
		},
	})
	if asset.Correlation == nil || asset.Correlation.LineageID != "skill:01" ||
		asset.Correlation.State != "variants" || asset.Correlation.Variants != 2 ||
		len(asset.Correlation.Deployments) != 2 ||
		asset.Correlation.Deployments[1].Client != "Qwen Code" {
		t.Fatalf("correlation=%#v", asset.Correlation)
	}
}

func TestDiscoverCorrelatesSameMCPServerAcrossClients(t *testing.T) {
	home := t.TempDir()
	claude := filepath.Join(home, ".claude.json")
	cursor := filepath.Join(home, ".cursor", "mcp.json")
	if err := os.MkdirAll(filepath.Dir(cursor), 0o700); err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"mcpServers":{"filesystem":{"command":"npx","args":["@modelcontextprotocol/server-filesystem","/tmp"]}}}`)
	if err := os.WriteFile(claude, body, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cursor, body, 0o600); err != nil {
		t.Fatal(err)
	}
	before := map[string][]byte{
		claude: append([]byte(nil), body...), cursor: append([]byte(nil), body...),
	}
	rules := []byte(`
version: "1"
discovery:
  mcp:
    server_keys: [mcpservers]
agents:
  - name: mcp-client-config
    display_name: MCP Client
    category: mcp_server
    min_confidence: confirmed
    skills: {enabled: false}
    mcp:
      config_paths:
        - path: ~/.claude.json
        - path: ~/.cursor/mcp.json
`)
	result, err := New().DiscoverWithOptions(
		context.Background(), rules,
		Options{HomeDir: home, HomeOnly: true},
	)
	if err != nil {
		t.Fatal(err)
	}
	var found []Asset
	for _, asset := range result.Assets {
		if asset.Category == "mcp_server" && asset.DisplayName == "filesystem" {
			found = append(found, asset)
		}
	}
	if len(found) != 2 {
		t.Fatalf("correlated MCP assets=%#v result=%#v coverage=%#v summary=%#v", found, result.Assets, result.Coverage, result.Summary)
	}
	for path, want := range before {
		after, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(after, want) {
			t.Fatalf("read-only inventory changed %s", path)
		}
	}
	lineage := ""
	for _, asset := range found {
		correlation := asset.Correlation
		if correlation == nil || correlation.State != "mirrored" ||
			!reflect.DeepEqual(correlation.Clients, []string{"Claude Code", "Cursor"}) ||
			len(correlation.Deployments) != 2 {
			t.Fatalf("correlation=%#v", correlation)
		}
		if lineage == "" {
			lineage = correlation.LineageID
		} else if lineage != correlation.LineageID {
			t.Fatalf("lineage IDs differ: %q and %q", lineage, correlation.LineageID)
		}
		encoded, err := json.Marshal(asset)
		if err != nil {
			t.Fatal(err)
		}
		var decoded Asset
		if err := json.Unmarshal(encoded, &decoded); err != nil {
			t.Fatal(err)
		}
		if decoded.Correlation == nil ||
			decoded.Correlation.LineageID != asset.Correlation.LineageID ||
			len(decoded.Correlation.Deployments) != 2 {
			t.Fatalf("JSON correlation=%#v", decoded.Correlation)
		}
	}
}

func TestEmbeddedRulesCoverMagpieNativeAssetSurfaces(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "rules", "agents.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var rulesFile model.RulesFile
	if err := yaml.Unmarshal(data, &rulesFile); err != nil {
		t.Fatal(err)
	}
	mcpPaths := make(map[string]bool)
	hookPaths := make(map[string]bool)
	piSkills := false
	for _, rule := range rulesFile.Agents {
		if rule.Name == "pi-coding-agent" && rule.Skills != nil {
			for _, path := range rule.Skills.ScanPaths {
				if path == "~/.pi/agent/skills" {
					piSkills = true
				}
			}
		}
		if rule.MCP != nil {
			for _, path := range rule.MCP.ConfigPaths {
				mcpPaths[path.Path] = true
			}
		}
		if rule.Artifacts != nil {
			for _, path := range rule.Artifacts.ConfigPaths {
				hookPaths[path.Path] = true
			}
		}
	}
	for _, path := range []string{
		"~/.gemini/settings.json", "~/.qwen/settings.json", "~/.qoder/settings.json",
		"~/.pi/agent/mcp.json", "~/.omp/mcp.json", "~/.factory/mcp.json",
		"~/.config/crush/crush.json", "~/.config/alma/mcp.json", "~/.kimi-code/mcp.json",
	} {
		if !mcpPaths[path] {
			t.Errorf("MCP discovery path %s is missing", path)
		}
	}
	for _, path := range []string{
		"~/.codex/hooks.json", "~/.gemini/settings.json",
		"~/.cursor/hooks.json", "~/.zcode/cli/config.json",
	} {
		if !hookPaths[path] {
			t.Errorf("hook discovery path %s is missing", path)
		}
	}
	if !piSkills {
		t.Error("Pi skill discovery path is missing")
	}
}
