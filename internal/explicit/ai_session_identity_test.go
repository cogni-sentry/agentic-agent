package explicit

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"agentic-agent/internal/protocol"
	"agentic-agent/internal/telemetry"
)

func TestDerivedAIChatSessionIDIsStableAcrossFlowsAndHistoryGrowth(t *testing.T) {
	identity := "terminal-a\x00com.openai.codex\x00/usr/local/bin/codex"
	first := []byte(`{
		"model":"gpt-test",
		"messages":[
			{"role":"system","content":"changing system instructions"},
			{"role":"developer","content":"developer instructions"},
			{"role":"user","content":[{"type":"input_text","text":"Investigate   backend load"}]},
			{"role":"assistant","content":"working"}
		]
	}`)
	continued := []byte(`{
		"model":"gpt-test",
		"messages":[
			{"role":"system","content":"new system instructions"},
			{"role":"developer","content":"new developer instructions"},
			{"role":"user","content":[{"type":"input_text","text":"Investigate\nbackend load"}]},
			{"role":"assistant","content":"first answer"},
			{"role":"tool","content":"first tool result"},
			{"role":"user","content":"continue"}
		]
	}`)
	firstRequest := httptest.NewRequest(
		http.MethodPost,
		"https://api.example.test/v1/responses",
		nil,
	)
	secondRequest := httptest.NewRequest(
		http.MethodPost,
		"https://api.example.test/v1/responses",
		nil,
	)
	firstID := deriveAIChatSessionID(
		firstRequest, "api.example.test", first, identity,
	)
	secondID := deriveAIChatSessionID(
		secondRequest, "api.example.test", continued, identity,
	)
	if firstID == "" || firstID != secondID {
		t.Fatalf("derived session first=%q second=%q", firstID, secondID)
	}
	if strings.HasPrefix(firstID, "terminal-flow-") {
		t.Fatalf("derived session used unstable flow identity: %q", firstID)
	}
	if otherHost := deriveAIChatSessionID(
		firstRequest, "api.other.test", first, identity,
	); otherHost == firstID {
		t.Fatalf("different hosts shared session %q", firstID)
	}
	if otherTerminal := deriveAIChatSessionID(
		firstRequest,
		"api.example.test",
		first,
		"terminal-b\x00com.openai.codex\x00/usr/local/bin/codex",
	); otherTerminal == firstID {
		t.Fatalf("different terminals shared session %q", firstID)
	}
}

func TestAIChatSessionIDExplicitFieldsTakePrecedence(t *testing.T) {
	body := []byte(`{
		"metadata":{"session_id":"nested-session"},
		"messages":[{"role":"user","content":"first prompt"}]
	}`)
	request := httptest.NewRequest(
		http.MethodPost,
		"https://api.example.test/v1/messages",
		nil,
	)
	if got := deriveAIChatSessionID(
		request, "api.example.test", body, "terminal-a",
	); got != "nested-session" {
		t.Fatalf("nested body session = %q", got)
	}
	request.Header.Set("X-Conversation-ID", "workbuddy-conversation")
	if got := deriveAIChatSessionID(
		request, "wb.tencentbuddy.com", body, "terminal-a",
	); got != "workbuddy-conversation" {
		t.Fatalf("WorkBuddy conversation header = %q", got)
	}
	request.Header.Set(protocol.HeaderChatSessionID, "header-session")
	if got := deriveAIChatSessionID(
		request, "api.example.test", body, "terminal-a",
	); got != "header-session" {
		t.Fatalf("header session = %q", got)
	}
}

func TestDerivedAIChatSessionIDSurvivesTruncatedBody(t *testing.T) {
	prefix := []byte(`{
		"model":"gpt-5",
		"input":[
			{"role":"user","content":"inspect the deployment workspace"},
			{"role":"tool","content":"`)
	// Simulate a recognition-context sampler ending inside a later tool-result object.
	prefix = append(prefix, bytes.Repeat([]byte("x"), 4096)...)
	request := httptest.NewRequest(
		http.MethodPost,
		"https://api.example.test/v1/responses",
		nil,
	)
	first := deriveAIChatSessionID(
		request, "api.example.test", prefix, "terminal\x00codex\x00/bin/codex",
	)
	second := deriveAIChatSessionID(
		request,
		"api.example.test",
		[]byte(`{"input":[{"role":"user","content":"  inspect   the deployment workspace "}],"model":"gpt-5"}`),
		"terminal\x00codex\x00/bin/codex",
	)
	if first == "" || first != second ||
		!strings.HasPrefix(first, "ai-session-") {
		t.Fatalf("truncated derived session first=%q complete=%q", first, second)
	}
}

func TestFirstAIUserAnchorSkipsToolOutputAndNormalizesText(t *testing.T) {
	body := []byte(`{
		"contents":[
			{"role":"system","parts":[{"text":"system"}]},
			{"role":"user","content":[{"type":"tool_result","content":"volatile output"}]},
			{"role":"user","parts":[{"text":"stable"},{"text":"anchor"}]}
		]
	}`)
	request := httptest.NewRequest(
		http.MethodPost,
		"https://api.example.test/v1/contents",
		nil,
	)
	got := deriveAIChatSessionID(
		request, "api.example.test", body, "terminal-a",
	)
	want := stableAIChatSessionID(
		"terminal-a", "api.example.test", "/v1/contents", "stable anchor",
	)
	if got != want {
		t.Fatalf("derived session = %q, want %q", got, want)
	}
}

func TestInspectAIRequestIncrementDerivesStableTerminalSession(t *testing.T) {
	proxy := &Proxy{config: Config{
		TerminalID:  "terminal-a",
		AppID:       "com.openai.codex",
		ProcessPath: "/usr/local/bin/codex",
	}}
	identity := proxy.aiChatSessionIdentity(
		httptest.NewRequest(http.MethodPost, "https://api.example.test", nil),
		telemetry.ProcessInfo{
			Name:       "codex",
			AppID:      "com.openai.codex",
			Executable: "/usr/local/bin/codex",
		},
	)
	firstBody := []byte(`{"input":[
		{"role":"developer","content":"policy"},
		{"role":"user","content":"same anchor"}
	]}`)
	secondBody := []byte(`{"input":[
		{"role":"developer","content":"policy"},
		{"role":"user","content":"same anchor"},
		{"role":"assistant","content":"answer"}
	]}`)
	request := httptest.NewRequest(
		http.MethodPost,
		"https://api.example.test/v1/responses",
		nil,
	)
	first, ok := inspectAIRequestIncrementWithIdentity(
		request, "api.example.test", firstBody, identity,
	)
	if !ok {
		t.Fatal("first request was not inspectable")
	}
	second, ok := inspectAIRequestIncrementWithIdentity(
		request, "api.example.test", secondBody, identity,
	)
	if !ok {
		t.Fatal("continued request was not inspectable")
	}
	if first.sessionID == "" || first.sessionID != second.sessionID ||
		first.stateKey != second.stateKey {
		t.Fatalf(
			"derived incremental identity first=%q second=%q firstKey=%q secondKey=%q",
			first.sessionID, second.sessionID, first.stateKey, second.stateKey,
		)
	}
}

func TestAIChatSessionIdentityDoesNotUseGuardIdentityAsProcessFallback(t *testing.T) {
	proxy := &Proxy{config: Config{
		TerminalID:  "terminal-a",
		AppID:       "com.openai.codex",
		ProcessPath: "/Applications/AgenticGuard.app/Contents/MacOS/AgenticGuard",
	}}
	request := httptest.NewRequest(http.MethodPost, "https://api.example.test", nil)
	unknown := proxy.aiChatSessionIdentity(request, telemetry.ProcessInfo{})
	if unknown != "terminal-a\x00\x00" {
		t.Fatalf("unknown process identity = %q", unknown)
	}
	partial := proxy.aiChatSessionIdentity(request, telemetry.ProcessInfo{
		PID:  4242,
		Name: "mystery-helper",
	})
	if partial != "terminal-a\x00mystery-helper\x00" {
		t.Fatalf("partial process identity = %q", partial)
	}
	if strings.Contains(partial, proxy.config.AppID) ||
		strings.Contains(partial, proxy.config.ProcessPath) {
		t.Fatalf("Guard identity leaked into process identity: %q", partial)
	}
}

func TestAIAuditRequestAndResponseUseSameDerivedSessionID(t *testing.T) {
	body := []byte(`{"messages":[{"role":"user","content":"audit anchor"}]}`)
	request := httptest.NewRequest(
		http.MethodPost,
		"https://api.example.test/v1/chat/completions",
		nil,
	)
	sessionID := deriveAIChatSessionID(
		request, "api.example.test", body, "terminal-a\x00codex",
	)
	if sessionID == "" {
		t.Fatal("missing derived session")
	}
	request.Header.Set(protocol.HeaderChatSessionID, sessionID)
	requestReport := localAIAuditReport(
		request, "api.example.test", "https", "api.example.test:443",
		"flow-request", "request-id", protocol.AIAuditPhaseRequest,
		"provider", "protocol", body, int64(len(body)), false,
	)
	responseReport := localAIAuditReport(
		request, "api.example.test", "https", "api.example.test:443",
		"flow-response", "response-id", protocol.AIAuditPhaseResponse,
		"provider", "protocol", body, int64(len(body)), false,
	)
	if requestReport.ChatSessionID != sessionID ||
		responseReport.ChatSessionID != sessionID {
		t.Fatalf(
			"request=%q response=%q want=%q",
			requestReport.ChatSessionID,
			responseReport.ChatSessionID,
			sessionID,
		)
	}
}
