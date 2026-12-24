package assetdiscovery

import (
	"testing"

	"agentic-agent/internal/telemetry"
)

func TestLocalConversationAssociatesOnlyWithOwningApplication(t *testing.T) {
	record := localConversationRecord{
		AppID: codexDesktopAppID,
		AssetNames: []string{
			"chatgpt-desktop", "ChatGPT Desktop", "ChatGPT", "Codex",
		},
	}
	desktop := telemetry.AssetSummary{
		Name: "chatgpt-desktop", DisplayName: "ChatGPT Desktop",
		AppID: codexDesktopAppID, AssetType: "process", Category: "desktop_app",
	}
	if !localConversationMatchesAsset(&desktop, record) {
		t.Fatal("Codex desktop application did not own its local transcript")
	}

	for _, unrelated := range []telemetry.AssetSummary{
		{
			Name: "browser-extension:google-chrome:hehgg", DisplayName: "ChatGPT",
			AssetType: "browser_extension", Category: "ai_browser_extension",
		},
		{
			Name: "mcp-server:node-repl", DisplayName: "node_repl",
			AppID: codexDesktopAppID, AssetType: "config", Category: "mcp_server",
		},
		{
			Name: "chatgpt", DisplayName: "ChatGPT",
			AppID: "example.other-agent", AssetType: "application",
			Category: "desktop_app",
		},
	} {
		if localConversationMatchesAsset(&unrelated, record) {
			t.Fatalf("unrelated asset received Codex transcript: %#v", unrelated)
		}
	}
}
