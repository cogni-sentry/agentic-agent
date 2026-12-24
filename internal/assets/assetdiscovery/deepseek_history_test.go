package assetdiscovery

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"

	assetplugin "github.com/ai-asset-discovery/plugin"

	"agentic-agent/internal/telemetry"
)

func TestDiscoverDeepSeekHarnessHistoryWhileApplicationIsClosed(t *testing.T) {
	home := t.TempDir()
	profileDir := filepath.Join(home, ".dsh", "profiles", "desktop")
	if err := os.MkdirAll(profileDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(profileDir, "package.json"),
		[]byte(`{"name":"dsh-profile-desktop","dsh":{"profile":{"bundles":["@deepseek-ai/dsh-base","@deepseek-ai/dsh-web-app"]}}}`),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	sessionID := "session-offline-history"
	sessionDir := filepath.Join(home, ".dsh", "sessions", "workspace", sessionID)
	if err := os.MkdirAll(sessionDir, 0o700); err != nil {
		t.Fatal(err)
	}
	lines := []string{
		`{"type":"session","id":"session-offline-history","createdAt":1793548781936,"cwd":"/tmp/workspace"}`,
		`{"type":"turn/start","time":1793548782000}`,
		`{"type":"user/message","time":1793548782100,"data":{"content":"private user content must not be retained"}}`,
		`{"type":"session/title","time":1793548782200,"data":{"title":"Analyze local policy"}}`,
		`{"type":"assistant/message","time":1793548783000,"data":{"message":"private response"}}`,
		`{"type":"tool/call","time":1793548783100}`,
		`{"type":"turn/end","time":1793548784000}`,
	}
	writeZstdLines(t, filepath.Join(sessionDir, "session.v4.jsonl.zstd"), lines)

	sessionsByHome, bundlesByHome := discoverDeepSeekHarnessLocalState(
		context.Background(), []string{home},
	)
	sessions := sessionsByHome[home]
	if len(sessions) != 1 {
		t.Fatalf("sessions = %#v", sessions)
	}
	session := sessions[0]
	if session.ID != sessionID || session.Title != "Analyze local policy" ||
		session.UserMessages != 1 || session.AssistantMessages != 1 ||
		session.Turns != 1 || session.ToolCalls != 1 ||
		session.Source != deepSeekSessionSource {
		t.Fatalf("session = %#v", session)
	}
	if session.Workspace != "/tmp/workspace" ||
		session.CreatedAt.UnixMilli() != 1793548781936 ||
		session.UpdatedAt.UnixMilli() != 1793548784000 {
		t.Fatalf("session metadata = %#v", session)
	}
	if got := bundlesByHome[home]; len(got) != 2 ||
		got[0] != "@deepseek-ai/dsh-base" ||
		got[1] != "@deepseek-ai/dsh-web-app" {
		t.Fatalf("profile bundles = %#v", got)
	}

	var summary telemetry.AssetSummary
	enrichDeepSeekHarnessAsset(
		assetplugin.Asset{
			Name: "deepseek-harness",
			EvidenceDetails: []assetplugin.Evidence{{
				Path: filepath.Join(home, "Library", "Application Support", "@deepseek-ai", "dsh-desktop"),
			}},
		},
		&summary,
		sessionsByHome,
		bundlesByHome,
	)
	if len(summary.LocalSessions) != 1 ||
		summary.Details["profile_bundles"] != "@deepseek-ai/dsh-base, @deepseek-ai/dsh-web-app" {
		t.Fatalf("enriched summary = %#v", summary)
	}
	persisted := telemetry.AssetSummary{
		ID: "deepseek-harness", Name: "deepseek-harness",
		EvidenceDetails: []telemetry.AssetEvidence{{
			Path: filepath.Join(home, "Library", "Application Support", "@deepseek-ai", "dsh-desktop"),
		}},
	}
	enriched, changed := ApplyDeepSeekHarnessLocalHistory(
		context.Background(), []telemetry.AssetSummary{persisted}, []string{home},
	)
	if !changed || len(enriched[0].LocalSessions) != 1 ||
		enriched[0].Details["profile_bundles"] == "" {
		t.Fatalf("persisted asset was not enriched immediately: %#v", enriched)
	}
	_, changed = ApplyDeepSeekHarnessLocalHistory(
		context.Background(), enriched, []string{home},
	)
	if changed {
		t.Fatal("unchanged local history retriggered an asset update")
	}
}

func TestDeepSeekHarnessMessagesUseUnifiedRoleTimelineAndSkipEmptySessions(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, ".dsh", "sessions", "workspace")
	sessionID := "session-message-timeline"
	sessionPath := filepath.Join(root, sessionID, "session.v4.jsonl.zstd")
	if err := os.MkdirAll(filepath.Dir(sessionPath), 0o700); err != nil {
		t.Fatal(err)
	}
	const secret = "sk-proj-abcdefghijklmnop1234"
	writeZstdLines(t, sessionPath, []string{
		`{"type":"session","id":"session-message-timeline","createdAt":1793548781936,"cwd":"/tmp/workspace"}`,
		`{"type":"turn/start","time":1793548782000}`,
		`{"type":"user/message","time":1793548782100,"data":{"id":"user-1","role":"user","content":[{"type":"text","text":"question with ` + secret + `"}]}}`,
		`{"type":"assistant/message","time":1793548782200,"data":{"message":{"id":"assistant-1","role":"assistant","content":[{"type":"reasoning","text":"reasoning"}]}}}`,
		`{"type":"assistant/message","time":1793548782300,"data":{"message":{"id":"assistant-2","role":"assistant","content":[{"type":"tool-call","id":"call-1","name":"exec_command","arguments":"{\"cmd\":\"pwd\"}"}]}}}`,
		`{"type":"tool/call","time":1793548782301,"data":{"callId":"call-1","name":"exec_command","arguments":"{\"cmd\":\"pwd\"}"}}`,
		`{"type":"tool/result","time":1793548782400,"data":{"message":{"id":"tool-1","role":"tool","toolCallId":"call-1","content":[{"type":"text","text":"/tmp/workspace"}]}}}`,
		`{"type":"assistant/message","time":1793548782500,"data":{"message":{"id":"assistant-3","role":"assistant","content":[{"type":"text","text":"final answer"}]}}}`,
		`{"type":"turn/end","time":1793548783000}`,
	})
	emptyID := "session-empty"
	if err := os.MkdirAll(filepath.Join(root, emptyID), 0o700); err != nil {
		t.Fatal(err)
	}
	writeZstdLines(t, filepath.Join(root, emptyID, "session.v4.jsonl.zstd"), []string{
		`{"type":"session","id":"session-empty","createdAt":1793548700000,"cwd":"/tmp/workspace"}`,
		`{"type":"permission/preset","time":1793548700001}`,
	})

	results := discoverDeepSeekConversationResults(context.Background(), home)
	if len(results) != 1 {
		t.Fatalf("results = %#v, want message-bearing session only", results)
	}
	session := results[0].Session
	if session.Content == nil || len(session.Content.Messages) != 5 ||
		session.UserMessages != 1 || session.AssistantMessages != 3 ||
		session.ToolCalls != 1 || session.Turns != 1 {
		t.Fatalf("normalized session = %#v content=%#v", session, session.Content)
	}
	messages := session.Content.Messages
	if messages[0].Role != "user" ||
		!strings.Contains(messages[0].Content, "[REDACTED_KEY]") {
		t.Fatalf("user message was not redacted for display: %#v", messages[0])
	}
	if messages[1].Role != "assistant" || messages[1].Event != "reasoning" {
		t.Fatalf("reasoning message = %#v", messages[1])
	}
	if messages[2].Event != "tool_use" || messages[2].ToolUseID != "call-1" ||
		messages[2].ToolName != "exec_command" ||
		len(messages[2].ToolCallDetails) != 1 {
		t.Fatalf("tool call message = %#v", messages[2])
	}
	if messages[3].Role != "tool" || messages[3].Event != "tool_result" ||
		messages[3].ToolUseID != "call-1" || messages[3].ToolName != "exec_command" ||
		messages[3].Content != "/tmp/workspace" {
		t.Fatalf("tool result message = %#v", messages[3])
	}
	if messages[4].Role != "assistant" || messages[4].Content != "final answer" {
		t.Fatalf("final assistant message = %#v", messages[4])
	}
	analysis := results[0].Analysis
	if len(analysis) != 5 || !strings.Contains(analysis[0].Content, secret) {
		t.Fatalf("unredacted analysis timeline = %#v", analysis)
	}
	records := (deepSeekHarnessLocalConversationAdapter{}).Discover(
		context.Background(), []string{home},
	)
	if len(records) != 1 || records[0].Evidence.Path != sessionPath ||
		len(records[0].Analysis) != 5 {
		t.Fatalf("local conversation adapter = %#v", records)
	}
	registered := discoverLocalConversationHistory(context.Background(), []string{home})
	if len(registered[home]) != 1 ||
		registered[home][0].Evidence.Source != deepSeekSessionSource ||
		len(registered[home][0].Session.Content.Messages) != 5 {
		t.Fatalf("registered local conversation history = %#v", registered)
	}
}

func writeZstdLines(t *testing.T, path string, lines []string) {
	t.Helper()
	var compressed bytes.Buffer
	writer, err := zstd.NewWriter(&compressed, zstd.WithEncoderConcurrency(1))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range lines {
		if _, err := writer.Write([]byte(line + "\n")); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, compressed.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}
