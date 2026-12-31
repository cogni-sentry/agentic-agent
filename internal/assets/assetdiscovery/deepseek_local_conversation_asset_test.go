package assetdiscovery

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"agentic-agent/internal/telemetry"
)

func TestDeepSeekLocalHistoryPromotesWorkspaceFallbackToApplication(t *testing.T) {
	home := t.TempDir()
	writeDeepSeekProfileFixture(t, home)
	sessionPath := filepath.Join(
		home, ".dsh", "sessions", "workspace", "session-linux-app",
		"session.v4.jsonl.zstd",
	)
	if err := os.MkdirAll(filepath.Dir(sessionPath), 0o700); err != nil {
		t.Fatal(err)
	}
	writeZstdLines(t, sessionPath, []string{
		`{"type":"session","id":"session-linux-app","createdAt":1793548781936,"cwd":"/workspace/project"}`,
		`{"type":"turn/start","time":1793548782000}`,
		`{"type":"user/message","time":1793548782100,"data":{"content":"summarize the workspace"}}`,
		`{"type":"assistant/message","time":1793548783000,"data":{"message":"workspace summary"}}`,
		`{"type":"turn/end","time":1793548784000}`,
	})

	recordsByHome := discoverLocalConversationHistory(
		context.Background(), []string{home},
	)
	if len(recordsByHome[home]) != 1 {
		t.Fatalf("discovered local history = %#v", recordsByHome)
	}
	summaries := []telemetry.AssetSummary{{
		ID:          "deepseek-harness-workspace",
		Name:        "deepseek-harness-workspace",
		DisplayName: "DeepSeek Harness Workspace",
		AssetType:   "file",
		Category:    "ai_workspace",
		AssetClass:  "ai_artifact",
		Confidence:  "possible",
		Liveness:    "declared_only",
		EvidenceDetails: []telemetry.AssetEvidence{{
			Channel: "filesystem",
			Source:  "deepseek-harness-workspace",
			Path:    filepath.Join(home, ".dsh", "profiles", "web", "package.json"),
			Proof:   "filesystem match",
		}},
	}}
	summaries = promoteSessionBackedLocalConversationAssets(
		summaries, recordsByHome,
	)
	if len(summaries) != 1 {
		t.Fatalf("promotion changed inventory cardinality: %#v", summaries)
	}
	application := summaries[0]
	if application.ID != "deepseek-harness" ||
		application.DisplayName != "DeepSeek Harness" ||
		application.AssetType != "application" ||
		application.Category != "desktop_app" ||
		application.AssetClass != "ai_application" ||
		application.Confidence != "confirmed" ||
		application.AppID != deepSeekAppID ||
		application.Liveness != "observed" ||
		application.Identity != "application:local_history|com.deepseek.dsh" {
		t.Fatalf("canonical session-backed application = %#v", application)
	}
	if len(application.LocalSessions) != 1 ||
		application.LocalSessions[0].ID != "session-linux-app" ||
		application.LocalSessions[0].Source != deepSeekSessionSource ||
		application.Details["discovery_method"] != "local_history" {
		t.Fatalf("session-backed application evidence = %#v", application)
	}
	foundLocalEvidence := false
	for _, evidence := range application.EvidenceDetails {
		if evidence.Channel == "local_app_data" &&
			evidence.Source == deepSeekSessionSource &&
			evidence.Path == sessionPath {
			foundLocalEvidence = true
			break
		}
	}
	if !foundLocalEvidence {
		t.Fatalf("local transcript evidence was not attached: %#v", application.EvidenceDetails)
	}
	idempotent := append([]telemetry.AssetSummary(nil), summaries...)
	after := promoteSessionBackedLocalConversationAssets(
		idempotent, recordsByHome,
	)
	if !reflect.DeepEqual(after, summaries) {
		t.Fatalf("promotion was not idempotent: before=%#v after=%#v", summaries, after)
	}
}

func TestDeepSeekWorkspaceWithoutTranscriptsStaysFallbackArtifact(t *testing.T) {
	home := t.TempDir()
	writeDeepSeekProfileFixture(t, home)
	before := []telemetry.AssetSummary{{
		ID:          "deepseek-harness-workspace",
		Name:        "deepseek-harness-workspace",
		DisplayName: "DeepSeek Harness Workspace",
		AssetType:   "file",
		Category:    "ai_workspace",
		AssetClass:  "ai_artifact",
		Confidence:  "possible",
		EvidenceDetails: []telemetry.AssetEvidence{{
			Channel: "filesystem",
			Path:    filepath.Join(home, ".dsh", "profiles", "web", "package.json"),
		}},
	}}
	after := promoteSessionBackedLocalConversationAssets(
		append([]telemetry.AssetSummary(nil), before...),
		discoverLocalConversationHistory(context.Background(), []string{home}),
	)
	if !reflect.DeepEqual(after, before) {
		t.Fatalf("workspace without transcripts was promoted: %#v", after)
	}
}

func TestDeepSeekLocalHistoryDoesNotDuplicateInstalledApplication(t *testing.T) {
	home := t.TempDir()
	writeDeepSeekProfileFixture(t, home)
	sessionPath := filepath.Join(
		home, ".dsh", "sessions", "workspace", "session-installed",
		"session.v4.jsonl.zstd",
	)
	if err := os.MkdirAll(filepath.Dir(sessionPath), 0o700); err != nil {
		t.Fatal(err)
	}
	writeZstdLines(t, sessionPath, []string{
		`{"type":"session","id":"session-installed","createdAt":1793548781936,"cwd":"/workspace/project"}`,
		`{"type":"user/message","time":1793548782100,"data":{"content":"check the installed app"}}`,
		`{"type":"assistant/message","time":1793548783000,"data":{"message":"checked"}}`,
	})
	recordsByHome := discoverLocalConversationHistory(
		context.Background(), []string{home},
	)
	before := []telemetry.AssetSummary{
		{
			ID:          "deepseek-harness",
			Name:        "deepseek-harness",
			DisplayName: "DeepSeek Harness",
			AssetType:   "file",
			Category:    "desktop_app",
			AssetClass:  "ai_application",
			Confidence:  "possible",
			AppID:       deepSeekAppID,
		},
		{
			ID:          "deepseek-harness-workspace",
			Name:        "deepseek-harness-workspace",
			DisplayName: "DeepSeek Harness Workspace",
			AssetType:   "file",
			Category:    "ai_workspace",
			AssetClass:  "ai_artifact",
			Confidence:  "possible",
			EvidenceDetails: []telemetry.AssetEvidence{{
				Channel: "filesystem",
				Path:    filepath.Join(home, ".dsh", "profiles", "web", "package.json"),
			}},
		},
	}
	after := promoteSessionBackedLocalConversationAssets(
		append([]telemetry.AssetSummary(nil), before...),
		recordsByHome,
	)
	if !reflect.DeepEqual(after, before) {
		t.Fatalf("existing canonical application was duplicated or fallback promoted: %#v", after)
	}
}

func writeDeepSeekProfileFixture(t *testing.T, home string) {
	t.Helper()
	profileDir := filepath.Join(home, ".dsh", "profiles", "web")
	if err := os.MkdirAll(profileDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(profileDir, "package.json"),
		[]byte(`{"name":"deepseek-harness-web","dsh":{"profile":{"bundles":["@deepseek-ai/dsh-base"]}}}`),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
}
