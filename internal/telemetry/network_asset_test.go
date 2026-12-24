package telemetry

import (
	"strings"
	"testing"
	"time"
)

func TestTerminalNetworkAIAssetRecordsDiscoveryMethodAndSurvivesScanRefresh(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	store.RecordNetworkAIAsset(
		"api.deepseek.com",
		"DeepSeek",
		"llm_http",
		ProcessInfo{
			PID: 42, Name: "codex", Executable: "/usr/bin/codex",
			AppID: "com.openai.codex",
		},
		"AI provider host",
		[]string{"AI provider host", "AI protocol path /responses"},
		now,
	)
	store.RecordNetworkAIAsset(
		"api.deepseek.com",
		"DeepSeek",
		"llm_http",
		ProcessInfo{PID: 42, Name: "codex", Executable: "/usr/bin/codex"},
		"AI provider host",
		[]string{"AI provider host"},
		now.Add(time.Minute),
	)
	store.ReplaceAssets([]AssetSummary{{
		ID: "process:/usr/bin/codex", Name: "codex", DisplayName: "Codex",
		AssetType: "process", Category: "cli_agent", DiscoverySource: "endpoint",
	}}, now.Add(2*time.Minute))

	var network *AssetSummary
	for _, asset := range store.Assets() {
		if asset.ID == "network-ai:api.deepseek.com" {
			copied := asset
			network = &copied
		}
	}
	if network == nil {
		t.Fatal("terminal network AI asset did not survive an endpoint scan refresh")
	}
	if network.DiscoverySource != "terminal_network" ||
		network.Source != "network" ||
		network.NetworkRequests != 2 ||
		network.Details["discovery_method"] != "local_mitm_ai_session" ||
		network.Details["provider"] != "DeepSeek" ||
		network.Details["protocol"] != "llm_http" ||
		network.Details["classification_version"] != networkAIAssetClassificationVersion ||
		network.Details["observed_process"] != "/usr/bin/codex" {
		t.Fatalf("network asset = %#v", network)
	}
	if len(network.EvidenceDetails) != 1 ||
		network.EvidenceDetails[0].Channel != "network" ||
		network.EvidenceDetails[0].Source != "local_mitm_ai_session" ||
		network.EvidenceDetails[0].Confidence != "confirmed" {
		t.Fatalf("network evidence = %#v", network.EvidenceDetails)
	}
	if len(network.DomainObservations) != 1 ||
		network.DomainObservations[0].RequestCount != 2 {
		t.Fatalf("domain observations = %#v", network.DomainObservations)
	}

	store.ReplaceAssets([]AssetSummary{
		{
			ID: "process:/usr/bin/codex", Name: "codex", DisplayName: "Codex",
			AssetType: "process", Category: "cli_agent", DiscoverySource: "endpoint",
		},
		{
			ID: "network-ai:legacy.example", Name: "legacy.example",
			DisplayName: "Legacy", AssetType: "network_session",
			Category: "ai_service", DiscoverySource: "terminal_network",
			Details: map[string]string{"discovery_method": "local_mitm_ai_session"},
		},
	}, now.Add(3*time.Minute))
	for _, asset := range store.Assets() {
		if asset.ID == "network-ai:legacy.example" {
			t.Fatalf("legacy classifier asset survived catalog replacement: %#v", asset)
		}
	}
	foundCurrent := false
	for _, asset := range store.Assets() {
		if asset.ID == "network-ai:api.deepseek.com" {
			foundCurrent = true
		}
	}
	if !foundCurrent {
		t.Fatal("current classifier network asset did not survive catalog replacement")
	}
}

func TestLoopbackMCPEvidenceBelongsToCallingAppInsteadOfIPAsset(t *testing.T) {
	now := time.Date(2026, 12, 20, 11, 0, 0, 0, time.UTC)
	store := NewStore(1, now, "", "", "", "", nil)
	process := ProcessInfo{
		PID: 640, Name: "WorkBuddy",
		Executable: "/Applications/WorkBuddy.app/Contents/MacOS/WorkBuddy",
		AppID:      "com.workbuddy.desktop",
	}
	store.replaceAssets([]AssetSummary{{
		ID: "app:com.workbuddy.desktop", Name: "WorkBuddy",
		DisplayName: "WorkBuddy", AssetType: "ai_application",
		Category: "desktop_app", DiscoverySource: "endpoint",
		ProcessName: process.Name, Executable: process.Executable,
		AppID: process.AppID,
	}}, now, false)
	store.RecordNetworkAIAsset(
		"127.0.0.1", "WorkBuddy local tools", "mcp", process,
		"已确认本地 MCP JSON-RPC 会话",
		[]string{"method initialize", "method tools/call"}, now,
	)
	assets := store.Assets()
	for _, asset := range assets {
		if strings.Contains(strings.ToLower(asset.ID), "127.0.0.1") ||
			asset.AssetType == "network_mcp" || asset.Category == "mcp_service" {
			t.Fatalf("loopback was exposed as a network asset: %#v", asset)
		}
	}
	var workBuddy *AssetSummary
	for index := range assets {
		if assets[index].ID == "app:com.workbuddy.desktop" {
			workBuddy = &assets[index]
			break
		}
	}
	if workBuddy == nil || len(workBuddy.EvidenceDetails) != 1 {
		t.Fatalf("calling app evidence = %#v", workBuddy)
	}
	evidence := workBuddy.EvidenceDetails[0]
	if evidence.Channel != "local_transport" ||
		evidence.Source != "loopback_ai_session" ||
		!strings.Contains(evidence.Proof, "不作为独立远端 AI 资产") ||
		!strings.Contains(evidence.Proof, "method tools/call") {
		t.Fatalf("loopback evidence = %#v", evidence)
	}
}

func TestLegacyLoopbackNetworkAssetIsPurgedDuringCatalogReplacement(t *testing.T) {
	now := time.Date(2026, 12, 20, 11, 0, 0, 0, time.UTC)
	store := NewStore(1, now, "", "", "", "", nil)
	store.assets["network-ai:127.0.0.1"] = AssetSummary{
		ID: "network-ai:127.0.0.1", Name: "127.0.0.1",
		AssetType: "network_mcp", Category: "mcp_service",
		DiscoverySource: "terminal_network", Source: "network",
		AssetClass: "network_service", Identity: "network-ai|127.0.0.1",
		Details: map[string]string{
			"classification_version": networkAIAssetClassificationVersion,
			"host":                   "127.0.0.1",
		},
	}
	store.replaceAssets(nil, now.Add(time.Minute), false)
	if _, exists := store.assets["network-ai:127.0.0.1"]; exists {
		t.Fatal("legacy loopback network asset survived catalog replacement")
	}
}
