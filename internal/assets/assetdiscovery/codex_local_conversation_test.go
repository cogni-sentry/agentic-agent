package assetdiscovery

import (
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"agentic-agent/internal/telemetry"
)

func TestCodexLocalConversationNormalizesMessagesAndToolTimeline(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(
		home, ".codex", "sessions", "2026", "12", "20",
		"rollout-test.jsonl",
	)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	const secret = "sk-proj-abcdefghijklmnop1234"
	lines := []string{
		`{"timestamp":"2026-12-20T01:00:00Z","type":"session_meta","payload":{"id":"codex-session-1","cwd":"/tmp/workspace","source":"vscode"}}`,
		`{"timestamp":"2026-12-20T01:00:01Z","type":"turn_context","payload":{"turn_id":"turn-1","model":"deepseek-flash"}}`,
		`{"timestamp":"2026-12-20T01:00:02Z","type":"response_item","payload":{"type":"message","role":"developer","content":[{"type":"input_text","text":"internal developer context"}]}}`,
		`{"timestamp":"2026-12-20T01:00:03Z","type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"<environment_context>\n<cwd>/tmp/workspace</cwd>\n</environment_context>"}]}}`,
		`{"timestamp":"2026-12-20T01:00:04Z","type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"检查工具调用与 ` + secret + `"}]}}`,
		`{"timestamp":"2026-12-20T01:00:05Z","type":"response_item","payload":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"开始检查"}]}}`,
		`{"timestamp":"2026-12-20T01:00:06Z","type":"response_item","payload":{"type":"reasoning","content":[{"type":"reasoning_text","text":"需要先执行命令"}]}}`,
		`{"timestamp":"2026-12-20T01:00:07Z","type":"response_item","payload":{"type":"function_call","call_id":"call-1","name":"exec_command","arguments":"{\"cmd\":\"printf test\"}"}}`,
		`{"timestamp":"2026-12-20T01:00:07Z","type":"response_item","payload":{"type":"function_call","call_id":"call-1","name":"exec_command","arguments":"{\"cmd\":\"duplicate\"}"}}`,
		`{"timestamp":"2026-12-20T01:00:08Z","type":"response_item","payload":{"type":"function_call_output","call_id":"call-1","output":"test"}}`,
		`{"timestamp":"2026-12-20T01:00:09Z","type":"response_item","payload":{"type":"custom_tool_call","call_id":"call-2","name":"apply_patch","input":"*** Begin Patch\n*** End Patch"}}`,
		`{"timestamp":"2026-12-20T01:00:10Z","type":"response_item","payload":{"type":"custom_tool_call_output","call_id":"call-2","output":[{"type":"input_text","text":"patch applied"}]}}`,
		`{"timestamp":"2026-12-20T01:00:11Z","type":"event_msg","payload":{"type":"item_completed","item":{"type":"message","role":"assistant","content":"must not duplicate"}}}`,
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(path, base, base); err != nil {
		t.Fatal(err)
	}

	result, ok := parseCodexSessionFile(context.Background(), path)
	if !ok {
		t.Fatal("valid Codex session was not parsed")
	}
	session := result.Session
	if session.ID != "codex-session-1" ||
		session.Title != "检查工具调用与 "+secret ||
		session.Workspace != "/tmp/workspace" ||
		session.Model != "deepseek-flash" ||
		session.UserMessages != 1 ||
		session.AssistantMessages != 1 ||
		session.ToolCalls != 2 {
		t.Fatalf("session metadata = %#v", session)
	}
	if !session.CreatedAt.Equal(time.Date(2026, 12, 20, 1, 0, 0, 0, time.UTC)) ||
		!session.UpdatedAt.Equal(time.Date(2026, 12, 20, 1, 0, 11, 0, time.UTC)) {
		t.Fatalf("session times = %#v", session)
	}
	messages := session.Content.Messages
	if len(messages) != 7 {
		t.Fatalf("display messages = %#v", messages)
	}
	if messages[0].Role != "user" || messages[1].Role != "assistant" ||
		messages[2].Event != "reasoning" ||
		messages[3].Event != "tool_use" ||
		messages[3].ToolName != "exec_command" ||
		messages[3].ToolCallDetails[0].ID != "call-1" ||
		messages[4].Event != "tool_result" ||
		messages[4].ToolName != "exec_command" ||
		messages[4].Content != "test" ||
		messages[5].ToolName != "apply_patch" ||
		messages[6].Content != "patch applied" {
		t.Fatalf("message timeline = %#v", messages)
	}
	if strings.Contains(session.Content.Messages[0].Content, secret) ||
		!strings.Contains(session.Content.Messages[0].Content, "[REDACTED_KEY]") {
		t.Fatalf("stored display preview was not redacted: %#v", session.Content.Messages[0])
	}
	if len(result.Analysis) != 9 ||
		!strings.Contains(result.Analysis[2].Content, secret) ||
		result.Analysis[0].Role != "developer" ||
		result.Analysis[1].Role != "user" {
		t.Fatalf("unredacted analysis timeline = %#v", result.Analysis)
	}
	registered := discoverLocalConversationHistory(context.Background(), []string{home})
	if len(registered[home]) != 1 ||
		registered[home][0].AppID != codexDesktopAppID ||
		registered[home][0].Evidence.Source != codexLocalConversationKind {
		t.Fatalf("registered Codex history = %#v", registered)
	}
}

func TestCodexLocalConversationKeepsRepeatedNaturalMessagesByOccurrence(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(
		home, ".codex", "sessions", "2026", "12", "30",
		"rollout-repeat.jsonl",
	)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	lines := []string{
		`{"timestamp":"2026-12-30T01:00:00Z","type":"session_meta","payload":{"id":"codex-repeat"}}`,
		`{"timestamp":"2026-12-30T01:00:01Z","type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"继续"}]}}`,
		`{"timestamp":"2026-12-30T01:00:02Z","type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"继续"}]}}`,
		// A replayed snapshot carries the same source timestamp and must not
		// add a third occurrence.
		`{"timestamp":"2026-12-30T01:00:02Z","type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"继续"}]}}`,
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, ok := parseCodexSessionFile(context.Background(), path)
	if !ok {
		t.Fatal("repeated-message Codex session was not parsed")
	}
	if result.Session.UserMessages != 2 {
		t.Fatalf("user messages = %d, want 2", result.Session.UserMessages)
	}
	if len(result.Session.Content.Messages) != 2 {
		t.Fatalf("display messages = %#v", result.Session.Content.Messages)
	}
	if len(result.Analysis) != 2 {
		t.Fatalf("analysis messages = %#v", result.Analysis)
	}
}

func TestMonitoredLocalConversationsExcludeStableCodexTranscripts(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, ".codex", "sessions", "2026", "12", "22", "rollout-monitor.jsonl")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	lines := []string{
		`{"timestamp":"2026-12-22T01:00:00Z","type":"session_meta","payload":{"id":"codex-monitor-session","cwd":"/tmp/workspace","source":"cli"}}`,
		`{"timestamp":"2026-12-22T01:00:01Z","type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"check this"}]}}`,
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if all := discoverLocalConversationHistory(context.Background(), []string{home}); len(all[home]) != 1 {
		t.Fatalf("full local conversation scan did not find Codex: %#v", all)
	}
	if monitored := discoverMonitoredLocalConversationHistory(context.Background(), []string{home}); len(monitored[home]) != 0 {
		t.Fatalf("high-frequency monitor reread stable Codex history: %#v", monitored)
	}
}

func TestCodexLocalConversationSkipsEmptyAndNonTranscriptFiles(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, ".codex", "sessions", "2026", "12", "20")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "empty.jsonl"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(root, "not-a-transcript.txt"),
		[]byte(`{"type":"response_item","payload":{"type":"message","role":"user","content":"ignored"}}`),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(root, "only-context.jsonl"),
		[]byte(`{"type":"session_meta","payload":{"id":"only-context"}}`+"\n"+
			`{"type":"response_item","payload":{"type":"message","role":"developer","content":"internal"}}`+"\n"),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	if records := (codexLocalConversationAdapter{}).Discover(
		context.Background(), []string{home},
	); len(records) != 0 {
		t.Fatalf("empty/context-only files produced records: %#v", records)
	}
}

func TestCodexLocalConversationMarksAnalysisWindowTruncation(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(
		home, ".codex", "sessions", "2026", "12", "20",
		"rollout-long.jsonl",
	)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	var encoded strings.Builder
	encoded.WriteString(`{"timestamp":"2026-12-20T01:00:00Z","type":"session_meta","payload":{"id":"codex-long"}}` + "\n")
	for index := 0; index < maxCodexSessionMessages+2; index++ {
		if index%2 == 0 {
			encoded.WriteString(`{"type":"response_item","payload":{"type":"message","role":"user","content":`)
		} else {
			encoded.WriteString(`{"type":"response_item","payload":{"type":"message","role":"assistant","content":`)
		}
		encoded.WriteString(strconv.Quote("message-" + strconv.Itoa(index)))
		encoded.WriteString(`}}` + "\n")
	}
	if err := os.WriteFile(path, []byte(encoded.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	result, ok := parseCodexSessionFile(context.Background(), path)
	if !ok {
		t.Fatal("long Codex transcript was not parsed")
	}
	if !result.AnalysisTruncated || !result.Session.Truncated {
		t.Fatalf("long transcript was reported complete: analysis=%v display=%v",
			result.AnalysisTruncated, result.Session.Truncated)
	}
}

func TestCodexOccurrenceCacheDoesNotRetainFullMessageBodies(t *testing.T) {
	builder := newCodexSessionBuilder()
	content := strings.Repeat("sensitive-message-body-", 10_000)
	builder.add(
		telemetry.AIMessagePreview{Role: "user", Content: content},
		"record-1", true, true, false,
	)
	if len(builder.seenOccurrences) != 1 {
		t.Fatalf("occurrence cache size = %d", len(builder.seenOccurrences))
	}
	for key := range builder.seenOccurrences {
		if len(key) != sha256.Size || strings.Contains(key, "sensitive-message-body") {
			t.Fatalf("occurrence cache retained unbounded message body: key length=%d", len(key))
		}
	}
}
