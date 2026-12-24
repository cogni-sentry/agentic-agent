package protocol

import (
	"encoding/json"
	"testing"
	"time"
)

func TestDeriveAssetClass(t *testing.T) {
	tests := []struct {
		category  string
		assetType string
		want      string
	}{
		{category: "cli_agent", assetType: "process", want: "agent"},
		{category: "browser", assetType: "process", want: "software"},
		{category: "ide_extension", assetType: "ide_extension", want: "editor_extension"},
		{category: "ai_browser_extension", assetType: "browser_extension", want: "browser_extension"},
		{category: "mcp_server", assetType: "config", want: "mcp_server"},
		{category: "skill", assetType: "skill", want: "agent_skill"},
		{category: "vector_database", assetType: "package", want: "rag_component"},
		{category: "embedding_service", assetType: "package", want: "rag_component"},
		{category: "model_runtime", assetType: "binary", want: "model_runtime"},
		{category: "memory_layer", assetType: "package", want: "ai_infrastructure"},
		{category: "ai_hook", assetType: "artifact", want: "ai_artifact"},
		{category: "ai_workspace", assetType: "artifact", want: "ai_artifact"},
		{category: "ai_secret_exposure", assetType: "artifact", want: "ai_artifact"},
		{category: "model_artifact", assetType: "artifact", want: "ai_artifact"},
		{category: "ai_service", assetType: "network", want: "network_service"},
		{category: "", assetType: "skill", want: "agent_skill"},
	}
	for _, test := range tests {
		if got := DeriveAssetClass(test.category, test.assetType); got != test.want {
			t.Errorf("DeriveAssetClass(%q, %q) = %q, want %q",
				test.category, test.assetType, got, test.want)
		}
	}
}

func TestNormalizeAssetClassRepairsLegacyBrowserAndKeepsFutureClasses(t *testing.T) {
	if got := NormalizeAssetClass("ai_application", "browser", "process"); got != "software" {
		t.Fatalf("legacy browser class = %q, want software", got)
	}
	if got := NormalizeAssetClass("custom_future_class", "future_agent_kind", "process"); got != "custom_future_class" {
		t.Fatalf("future class = %q, want preserved value", got)
	}
	inventory := AgentInventory{Assets: []AgentAsset{
		{Category: "browser", AssetType: "process", AssetClass: "ai_application"},
		{Category: "future_agent_kind", AssetType: "process", AssetClass: "custom_future_class"},
	}}
	NormalizeAssetClasses(&inventory)
	if inventory.Assets[0].AssetClass != "software" || inventory.Assets[1].AssetClass != "custom_future_class" {
		t.Fatalf("normalized classes = %#v", inventory.Assets)
	}
}

func TestAgentInventoryDomainCatalogRoundTripAndLegacyCompatibility(t *testing.T) {
	seen := time.Date(2026, 11, 12, 11, 26, 52, 0, time.UTC)
	inventory := AgentInventory{
		TerminalID: "terminal-domain-catalog", Environment: "production",
		ObservedDomains: []string{"qianfan.baidubce.com"},
		DomainObservations: []AgentDomainObservation{{
			Host: "qianfan.baidubce.com", FirstSeen: seen, LastSeen: seen,
			RequestCount: 3, Sources: []string{"guard_session"},
		}},
	}
	encoded, err := json.Marshal(inventory)
	if err != nil {
		t.Fatal(err)
	}
	var decoded AgentInventory
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Environment != "production" ||
		len(decoded.ObservedDomains) != 1 || decoded.ObservedDomains[0] != "qianfan.baidubce.com" ||
		len(decoded.DomainObservations) != 1 || decoded.DomainObservations[0].RequestCount != 3 {
		t.Fatalf("domain catalog round trip = %#v", decoded)
	}
	var legacy AgentInventory
	if err := json.Unmarshal([]byte(`{"terminal_id":"legacy","assets":[],"coverage":{"complete":true}}`), &legacy); err != nil {
		t.Fatal(err)
	}
	if legacy.TerminalID != "legacy" || len(legacy.DomainObservations) != 0 {
		t.Fatalf("legacy inventory decode = %#v", legacy)
	}
}

func TestAgentInventoryMaterialHashIgnoresVolatileRuntimeObservations(t *testing.T) {
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	base := AgentInventory{
		TerminalID: "terminal-material", Environment: "production",
		ScannedAt: now, ProcessScannedAt: now,
		Assets: []AgentAsset{{
			ID: "agent", Name: "Agent", FirstSeen: now, LastSeen: now,
			PID: 100, Running: true, NetworkRequests: 10,
			DomainObservations: []AgentDomainObservation{{
				Host: "api.example.com", FirstSeen: now, LastSeen: now, RequestCount: 10,
			}},
		}},
		Processes: []AgentProcess{{
			PID: 100, PIDs: []int{100, 101}, Instances: 2, Executable: "/opt/agent",
		}},
		DomainObservations: []AgentDomainObservation{{
			Host: "api.example.com", FirstSeen: now, LastSeen: now, RequestCount: 10,
		}},
	}
	volatile := base
	volatile.ScannedAt = now.Add(time.Minute)
	volatile.ProcessScannedAt = now.Add(time.Minute)
	volatile.Assets = append([]AgentAsset(nil), base.Assets...)
	volatile.Assets[0].PID = 999
	volatile.Assets[0].Running = false
	volatile.Assets[0].NetworkRequests = 999
	volatile.Assets[0].LastSeen = now.Add(time.Minute)
	volatile.Processes = append([]AgentProcess(nil), base.Processes...)
	volatile.Processes[0].PID = 999
	volatile.Processes[0].PIDs = []int{999, 1000}
	volatile.Processes[0].Instances = 3
	volatile.DomainObservations = append([]AgentDomainObservation(nil), base.DomainObservations...)
	volatile.DomainObservations[0].RequestCount = 999
	volatile.DomainObservations[0].LastSeen = now.Add(time.Minute)
	if AgentInventoryMaterialHash(base) != AgentInventoryMaterialHash(volatile) {
		t.Fatal("volatile runtime observations changed the material inventory hash")
	}
	volatile.Assets[0].Name = "Renamed Agent"
	if AgentInventoryMaterialHash(base) == AgentInventoryMaterialHash(volatile) {
		t.Fatal("stable asset change did not change the material inventory hash")
	}
	environmentChange := base
	environmentChange.Environment = "staging"
	if AgentInventoryMaterialHash(base) == AgentInventoryMaterialHash(environmentChange) {
		t.Fatal("deployment environment change did not change the material inventory hash")
	}
}
