package discovery

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/ai-asset-discovery/internal/model"
)

func TestMCPDeduplicationKeepsCrossClientDeployments(t *testing.T) {
	assets := []model.DiscoveredAgent{
		{
			Name: "search", DisplayName: "Search", Category: "mcp_server",
			Identity: "search|same-launch", Liveness: "declared_only",
			Metadata: map[string]any{
				"client": "Claude Code", "config_path": "/home/me/.claude.json",
				"config_scope": "user", "launch_signature": "same-launch",
			},
		},
		{
			Name: "search", DisplayName: "Search", Category: "mcp_server",
			Identity: "search|same-launch", Liveness: "declared_only",
			Metadata: map[string]any{
				"client": "Cursor", "config_path": "/home/me/.cursor/mcp.json",
				"config_scope": "user", "launch_signature": "same-launch",
			},
		},
	}
	seedAssetDeployments(assets)
	deduplicated := deduplicateAgents(assets)
	if len(deduplicated) != 1 {
		t.Fatalf("deduplicated MCP assets=%d want=1", len(deduplicated))
	}
	correlateAssetDeployments(deduplicated)
	correlation := deduplicated[0].Correlation
	if correlation == nil || correlation.Kind != "mcp_server" ||
		correlation.State != "mirrored" || correlation.Variants != 1 {
		t.Fatalf("correlation=%#v", correlation)
	}
	if !reflect.DeepEqual(correlation.Clients, []string{"Claude Code", "Cursor"}) ||
		len(correlation.Deployments) != 2 {
		t.Fatalf("deployments were lost: %#v", correlation)
	}
}

func TestSkillCopiesAndVariantsShareLineage(t *testing.T) {
	assets := []model.DiscoveredAgent{
		skillAsset("/home/me/.claude/skills/pdf", "Claude Code", "hash-a"),
		skillAsset("/home/me/.codex/skills/pdf", "Codex", "hash-a"),
		skillAsset("/home/me/.qwen/skills/pdf", "Qwen Code", "hash-b"),
	}
	seedAssetDeployments(assets)
	correlateAssetDeployments(assets)
	lineage := assets[0].Correlation.LineageID
	for _, asset := range assets {
		correlation := asset.Correlation
		if correlation == nil || correlation.LineageID != lineage ||
			correlation.Kind != "skill" || correlation.State != "variants" ||
			correlation.Variants != 2 {
			t.Fatalf("skill correlation=%#v", correlation)
		}
		if !reflect.DeepEqual(correlation.Clients, []string{"Claude Code", "Codex", "Qwen Code"}) {
			t.Fatalf("clients=%#v", correlation.Clients)
		}
	}

	mirrored := []model.DiscoveredAgent{
		skillAsset("/home/me/.claude/skills/review", "Claude Code", "same"),
		skillAsset("/home/me/.codex/skills/review", "Codex", "same"),
	}
	seedAssetDeployments(mirrored)
	correlateAssetDeployments(mirrored)
	if mirrored[0].Correlation.State != "mirrored" ||
		mirrored[0].Correlation.Variants != 1 {
		t.Fatalf("mirrored correlation=%#v", mirrored[0].Correlation)
	}
}

func TestArtifactVariantsAreCorrelatedByKindAndName(t *testing.T) {
	assets := []model.DiscoveredAgent{
		{
			Name: "artifact:command:a", DisplayName: "release", AssetType: model.AssetTypeArtifact,
			Category: "ai_command", Identity: "artifact|one", InstallPath: "/home/me/.claude/commands/release.md",
			Metadata: map[string]any{
				"artifact_kind": "command", "client": "Claude Code",
				"config_scope": "user", "content_hash": "one",
			},
		},
		{
			Name: "artifact:command:b", DisplayName: "release", AssetType: model.AssetTypeArtifact,
			Category: "ai_command", Identity: "artifact|two", InstallPath: "/home/me/.codex/prompts/release.md",
			Metadata: map[string]any{
				"artifact_kind": "command", "client": "Codex",
				"config_scope": "user", "content_hash": "two",
			},
		},
	}
	seedAssetDeployments(assets)
	correlateAssetDeployments(assets)
	for _, asset := range assets {
		if asset.Correlation == nil || asset.Correlation.Kind != "artifact:command" ||
			asset.Correlation.State != "variants" || asset.Correlation.Variants != 2 {
			t.Fatalf("artifact correlation=%#v", asset.Correlation)
		}
	}
}

func TestHookCorrelationUsesCommandFingerprintNotEventAlone(t *testing.T) {
	assets := []model.DiscoveredAgent{
		{
			Name: "hook-a", DisplayName: "Stop Hook", AssetType: model.AssetTypeArtifact,
			Category: "ai_hook", Identity: "hook|a", InstallPath: "/home/me/.claude/settings.json",
			Metadata: map[string]any{
				"artifact_kind": "hook", "client": "Claude Code",
				"content_hash": "command-a",
			},
		},
		{
			Name: "hook-b", DisplayName: "Stop Hook", AssetType: model.AssetTypeArtifact,
			Category: "ai_hook", Identity: "hook|b", InstallPath: "/home/me/.codex/hooks.json",
			Metadata: map[string]any{
				"artifact_kind": "hook", "client": "Codex",
				"content_hash": "command-b",
			},
		},
	}
	seedAssetDeployments(assets)
	correlateAssetDeployments(assets)
	if assets[0].Correlation.LineageID == assets[1].Correlation.LineageID ||
		assets[0].Correlation.State != "single" ||
		assets[1].Correlation.State != "single" {
		t.Fatalf("different hooks merged by event: %#v / %#v", assets[0].Correlation, assets[1].Correlation)
	}

	matching := []model.DiscoveredAgent{assets[0], assets[1]}
	matching[0].Correlation = nil
	matching[1].Correlation = nil
	matching[1].Identity = "hook|copy"
	matching[1].Metadata = map[string]any{
		"artifact_kind": "hook", "client": "Codex", "content_hash": "command-a",
	}
	seedAssetDeployments(matching)
	correlateAssetDeployments(matching)
	if matching[0].Correlation.LineageID != matching[1].Correlation.LineageID ||
		matching[0].Correlation.State != "mirrored" ||
		len(matching[0].Correlation.Deployments) != 2 {
		t.Fatalf("identical hooks not correlated: %#v / %#v", matching[0].Correlation, matching[1].Correlation)
	}
}

func TestDeploymentMetadataSurvivesJSONRoundTripAndRemainsIdempotent(t *testing.T) {
	first := model.DiscoveredAgent{
		Name: "search", DisplayName: "search", Category: "mcp_server",
		Identity: "search|same", Metadata: map[string]any{
			"client": "Claude Code", "config_path": "/home/me/.claude.json",
			"config_scope": "user", "config_fingerprint": "same",
		},
	}
	second := model.DiscoveredAgent{
		Name: "search", DisplayName: "search", Category: "mcp_server",
		Identity: "search|same", Metadata: map[string]any{
			"client": "Cursor", "config_path": "/home/me/.cursor/mcp.json",
			"config_scope": "user", "config_fingerprint": "same",
		},
	}
	assets := []model.DiscoveredAgent{first, second}
	seedAssetDeployments(assets)
	seedAssetDeployments(assets)
	if len(deploymentsFrom(assets[0])) != 1 {
		t.Fatalf("seed was not idempotent: %#v", deploymentsFrom(assets[0]))
	}
	encoded, err := json.Marshal(assets)
	if err != nil {
		t.Fatal(err)
	}
	var decoded []model.DiscoveredAgent
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if got := deploymentsFrom(decoded[0]); len(got) != 1 ||
		got[0].Client != "Claude Code" || got[0].Fingerprint != "same" {
		t.Fatalf("round-trip deployments=%#v raw=%#v", got, decoded[0].Metadata["deployments"])
	}
	correlateAssetDeployments(decoded)
	for _, asset := range decoded {
		if asset.Correlation == nil || asset.Correlation.State != "mirrored" ||
			len(asset.Correlation.Deployments) != 2 {
			t.Fatalf("round-trip correlation=%#v", asset.Correlation)
		}
	}
}

func TestCorrelationOutputIsIndependentOfInputOrder(t *testing.T) {
	first := skillAsset("/home/me/.claude/skills/pdf", "Claude Code", "same")
	second := skillAsset("/home/me/.codex/skills/pdf", "Codex", "same")
	third := skillAsset("/home/me/.qwen/skills/pdf", "Qwen Code", "other")
	forward := []model.DiscoveredAgent{first, second, third}
	reverse := []model.DiscoveredAgent{third, second, first}
	seedAssetDeployments(forward)
	seedAssetDeployments(reverse)
	correlateAssetDeployments(forward)
	correlateAssetDeployments(reverse)
	expected := forward[0].Correlation
	for index := range reverse {
		got := reverse[index].Correlation
		if got == nil || expected == nil ||
			got.LineageID != expected.LineageID ||
			got.State != expected.State ||
			got.Variants != expected.Variants ||
			!reflect.DeepEqual(got.Clients, expected.Clients) ||
			!reflect.DeepEqual(got.Deployments, expected.Deployments) {
			t.Fatalf("order-dependent correlation forward=%#v reverse=%#v", expected, got)
		}
	}
}

func skillAsset(path, client, hash string) model.DiscoveredAgent {
	return model.DiscoveredAgent{
		Name: "skill:" + path, DisplayName: "pdf", AssetType: model.AssetTypeSkill,
		Category: "skill", Identity: path, InstallPath: path, Liveness: "declared_only",
		Skills: []model.Skill{{Name: "pdf", ContentHash: hash, FilePath: path + "/SKILL.md"}},
		Metadata: map[string]any{
			"client": client, "config_scope": "user", "content_hash": hash,
		},
	}
}

func FuzzAssetCorrelationIsStableAndSerializable(f *testing.F) {
	f.Add("Claude Code", "/home/me/.claude/skills/pdf", "hash-a")
	f.Add("", "", "")
	f.Fuzz(func(t *testing.T, client, path, fingerprint string) {
		assets := []model.DiscoveredAgent{
			skillAsset(path, client, fingerprint),
			skillAsset(path+"-copy", client, fingerprint),
		}
		seedAssetDeployments(assets)
		correlateAssetDeployments(assets)
		first := assets[0].Correlation
		if first == nil || first.LineageID == "" || first.State == "" {
			t.Fatalf("missing correlation: %#v", first)
		}
		if _, err := json.Marshal(assets); err != nil {
			t.Fatalf("correlation is not serializable: %v", err)
		}
		correlateAssetDeployments(assets)
		second := assets[0].Correlation
		if second == nil || second.LineageID != first.LineageID ||
			second.State != first.State || second.Variants != first.Variants {
			t.Fatalf("correlation changed after repeat: first=%#v second=%#v", first, second)
		}
	})
}
