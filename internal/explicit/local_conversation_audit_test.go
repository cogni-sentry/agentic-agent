package explicit

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"agentic-agent/internal/aimatch"
	"agentic-agent/internal/assets"
	"agentic-agent/internal/protocol"
	"agentic-agent/internal/telemetry"
)

func TestLocalConversationFeedsMitmSecurityAndPlatformAudit(t *testing.T) {
	var mu sync.Mutex
	var reports []protocol.AIAuditReport
	var captureModes []string
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != protocol.PathAIAudit {
			http.NotFound(writer, request)
			return
		}
		var report protocol.AIAuditReport
		if err := json.NewDecoder(request.Body).Decode(&report); err != nil {
			t.Errorf("decode local conversation report: %v", err)
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		reports = append(reports, report)
		captureModes = append(captureModes, request.Header.Get(protocol.HeaderCaptureMode))
		mu.Unlock()
		writeAIAuditTestDecision(writer, protocol.AIAuditDecisionAllow)
	}))
	defer gateway.Close()
	origin := httptest.NewTLSServer(http.NotFoundHandler())
	defer origin.Close()
	store := newLocalConversationTestStore(t)
	proxy := newAIAuditTestProxy(t, origin, gateway)
	proxy.config.Telemetry = store
	proxy.aiAuditWait.Store(false)

	const (
		userSecret      = "sk-proj-abcdefghijklmnop1234"
		assistantSecret = "ghp_abcdefghijklmnopqrstuvwxyz123456"
	)
	snapshot := assets.LocalConversationSnapshot{
		Home: "/Users/test", Source: "workbuddy-session-jsonl",
		CaptureSource: "local-app-data", AppID: "com.tencent.workbuddy.mac",
		AppName: "WorkBuddy", Provider: "workbuddy",
		TargetHost: "www.workbuddy.cn", Protocol: "local-workbuddy",
		SessionID: "workbuddy-local-session", Model: "Hy4 flash",
		UpdatedAt: time.Now().UTC(),
		Messages: []telemetry.AIMessagePreview{
			{Role: "user", Content: "check this request " + userSecret},
			{Role: "assistant", Content: "the response is " + assistantSecret},
		},
	}
	proxy.ConsumeLocalConversations(context.Background(), []assets.LocalConversationSnapshot{snapshot})
	first := waitLocalConversationReports(t, &mu, &reports, 2)
	if first[0].Phase != protocol.AIAuditPhaseRequest ||
		first[1].Phase != protocol.AIAuditPhaseResponse {
		t.Fatalf("report phases = %q, %q", first[0].Phase, first[1].Phase)
	}
	if first[0].FlowID == "" || first[0].FlowID != first[1].FlowID ||
		first[0].RequestID == "" || first[0].RequestID != first[1].RequestID ||
		first[0].ChatSessionID == "" || first[0].ChatSessionID != first[1].ChatSessionID {
		t.Fatalf("report identity mismatch: request=%+v response=%+v", first[0], first[1])
	}
	if first[0].AIProvider != "workbuddy" ||
		first[0].AIProtocol != "local-workbuddy" ||
		first[0].TargetScheme != "local" ||
		first[0].TargetHost != "www.workbuddy.cn" ||
		first[0].CaptureSource != telemetry.CaptureSourceLocalHistory ||
		first[0].ProviderSessionID != snapshot.SessionID ||
		first[0].ObservedAt.IsZero() {
		t.Fatalf("report source metadata = %+v", first[0])
	}
	mu.Lock()
	modes := append([]string(nil), captureModes...)
	mu.Unlock()
	if len(modes) != 2 || modes[0] != localConversationMode || modes[1] != localConversationMode {
		t.Fatalf("local conversation capture modes = %#v", modes)
	}
	var request localConversationRequestBody
	if err := json.Unmarshal(first[0].RequestBody, &request); err != nil {
		t.Fatal(err)
	}
	if len(request.Messages) != 1 ||
		request.Messages[0].Role != "user" ||
		request.Messages[0].Content != snapshot.Messages[0].Content {
		t.Fatalf("synthetic request = %#v", request)
	}
	if len(first[0].AIRegexResults) != 1 ||
		!aimatchResultHasRule(first[0].AIRegexResults[0], "secret.provider-token") ||
		len(first[1].AIRegexResults) != 1 ||
		!aimatchResultHasRule(first[1].AIRegexResults[0], "secret.provider-token") {
		t.Fatalf("local regex results request=%#v response=%#v",
			first[0].AIRegexResults, first[1].AIRegexResults)
	}

	session, found := store.SessionByID(first[0].FlowID)
	if !found || session.Mode != localConversationMode ||
		session.Route != localConversationRoute ||
		session.TrafficClass != "ai" ||
		session.AIContent == nil ||
		session.AIContent.RequestMatch == nil ||
		session.AIContent.ResponseMatch == nil ||
		!aimatchResultHasRule(*session.AIContent.RequestMatch, "secret.provider-token") ||
		!aimatchResultHasRule(*session.AIContent.ResponseMatch, "secret.provider-token") {
		t.Fatalf("terminal local history session = %+v found=%v", session, found)
	}

	// An unchanged scan is idempotent.
	proxy.ConsumeLocalConversations(context.Background(), []assets.LocalConversationSnapshot{snapshot})
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	unchangedReports := len(reports)
	mu.Unlock()
	if unchangedReports != 2 {
		t.Fatalf("unchanged transcript produced %d reports, want 2", unchangedReports)
	}

	// Appending another turn produces a new synthetic exchange while retaining
	// the same logical local conversation and telemetry session.
	snapshot.Messages = append(snapshot.Messages,
		telemetry.AIMessagePreview{Role: "user", Content: "follow-up"},
		telemetry.AIMessagePreview{Role: "assistant", Content: "follow-up answer"},
	)
	snapshot.UpdatedAt = time.Now().UTC()
	proxy.ConsumeLocalConversations(context.Background(), []assets.LocalConversationSnapshot{snapshot})
	second := waitLocalConversationReports(t, &mu, &reports, 4)[2:]
	if second[0].FlowID != first[0].FlowID ||
		second[0].RequestID == first[0].RequestID ||
		second[0].ChatSessionID != first[0].ChatSessionID {
		t.Fatalf("updated exchange identity = %+v", second[0])
	}
}

func TestLocalConversationSyntheticReportPreservesMessageSemantics(t *testing.T) {
	body, err := marshalLocalConversationBody("local-model", []telemetry.AIMessagePreview{
		{Role: "assistant", Event: "reasoning", Content: "private reasoning"},
		{Role: "assistant", Event: "tool_use", ToolName: "exec_command",
			ToolUseID: "call-1", ToolCallDetails: []telemetry.AIToolCallDetail{{
				ID: "call-1", Name: "exec_command", Arguments: `{"cmd":"pwd"}`,
			}}},
		{Role: "tool", Event: "tool_result", ToolName: "exec_command",
			ToolUseID: "call-1", IsError: true, Content: "failed", Truncated: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	var decoded localConversationRequestBody
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Messages) != 3 ||
		decoded.Messages[0].Event != "reasoning" ||
		decoded.Messages[1].Event != "tool_use" ||
		len(decoded.Messages[1].ToolCalls) != 1 ||
		decoded.Messages[1].ToolCalls[0].ID != "call-1" ||
		decoded.Messages[2].Event != "tool_result" ||
		decoded.Messages[2].ToolCallID != "call-1" ||
		decoded.Messages[2].ToolName != "exec_command" ||
		!decoded.Messages[2].IsError ||
		!decoded.Messages[2].Truncated {
		t.Fatalf("synthetic semantic report = %#v", decoded.Messages)
	}
}

func TestLocalConversationHistoryTruncationDoesNotInvalidateCompleteRetainedMessages(t *testing.T) {
	store := newLocalConversationTestStore(t)
	proxy := &Proxy{config: Config{Telemetry: store}}
	snapshot := assets.LocalConversationSnapshot{
		Home: "/Users/test", Source: "codex-local-session",
		CaptureSource: "local-app-data", AppID: "com.openai.codex",
		AppName: "chatgpt-desktop", Provider: "chatgpt",
		TargetHost: "codex-local-session.local", Protocol: "local-history",
		SessionID: "long-history-complete-response",
		// The adapter omitted older turns to bound the analysis window. The
		// retained request and response below are nevertheless complete.
		Truncated: true,
		Messages: []telemetry.AIMessagePreview{
			{Role: "user", Content: "inspect this request"},
			{Role: "assistant", Content: "response contains sk-proj-abcdefghijklmnop1234"},
		},
	}

	proxy.ConsumeLocalConversations(
		context.Background(), []assets.LocalConversationSnapshot{snapshot},
	)
	page := store.QuerySessions(telemetry.SessionQuery{
		AppIDs: []string{"com.openai.codex"}, Page: 1, PageSize: 10,
	})
	if page.Total != 1 || page.Items[0].AIContent == nil ||
		page.Items[0].AIContent.RequestMatch == nil ||
		page.Items[0].AIContent.ResponseMatch == nil {
		t.Fatalf("local conversation results = %#v", page)
	}
	content := page.Items[0].AIContent
	if content.RequestMatch.Status != aimatch.CoverageComplete ||
		content.ResponseMatch.Status != aimatch.CoverageComplete ||
		content.ResponseMatch.Reason != "" ||
		!aimatchResultHasRule(*content.ResponseMatch, "secret.provider-token") {
		t.Fatalf("complete retained messages inherited history truncation: %#v", content)
	}
	if !content.Truncated {
		t.Fatal("history-window truncation was lost from display metadata")
	}
}

func TestLocalConversationReprocessesPassesFromBeforeTheIntegrityRevision(t *testing.T) {
	store := newLocalConversationTestStore(t)
	proxy := &Proxy{config: Config{Telemetry: store}}
	snapshot := assets.LocalConversationSnapshot{
		Home: "/Users/test", Source: "codex-local-session",
		CaptureSource: "local-app-data", AppID: "com.openai.codex",
		AppName: "chatgpt-desktop", Provider: "chatgpt",
		TargetHost: "codex-local-session.local", Protocol: "local-history",
		SessionID: "previously-marked-incomplete", Truncated: true,
		Messages: []telemetry.AIMessagePreview{
			{Role: "user", Content: "inspect this request"},
			{Role: "assistant", Content: "this retained response is complete"},
		},
	}
	messages, _ := normalizedLocalConversationMessages(snapshot)
	stateKey := "local-conversation-v1\x00" +
		strings.TrimSpace(snapshot.Source) + "\x00" +
		strings.TrimSpace(snapshot.Home) + "\x00" +
		strings.TrimSpace(snapshot.AppID) + "\x00" +
		strings.TrimSpace(snapshot.SessionID)
	digest := localConversationContentDigest(snapshot, messages)
	_, _, analysisRequestID := localConversationAuditIdentity(
		snapshot, digest,
		currentLocalConversationAnalysisVersion(),
	)
	flowID, _, previousRequestID := localConversationAuditIdentity(
		snapshot, digest, aimatch.CurrentRulesetVersion(),
	)
	store.BeginWithOptions(flowID, telemetry.BeginOptions{
		Mode: localConversationMode, Route: localConversationRoute,
		Protocol: localConversationProtocol, Source: snapshot.Source,
		Destination: "local-app-data", Method: "LOCAL",
		Host: snapshot.TargetHost, Path: "/local-history/" + snapshot.Source,
		Process: telemetry.ProcessInfo{
			AppID: snapshot.AppID, Name: snapshot.AppName,
		},
	})
	store.SetAIResponseMatch(flowID, &aimatch.Result{
		SchemaVersion: aimatch.ResultSchemaVersion,
		CaptureID:     previousRequestID + ":response",
		Direction:     aimatch.DirectionResponse,
		Status:        aimatch.CoverageIncomplete,
		Reason:        "local_conversation_truncated",
	})
	store.End(flowID, telemetry.EndOptions{State: "closed"})
	if err := store.SaveLocalConversationState(stateKey, telemetry.LocalConversationIngestionState{
		Digest:         digest,
		RulesetVersion: "local-only:" + aimatch.CurrentRulesetVersion(),
	}); err != nil {
		t.Fatal(err)
	}

	proxy.ConsumeLocalConversations(
		context.Background(), []assets.LocalConversationSnapshot{snapshot},
	)
	page := store.QuerySessions(telemetry.SessionQuery{
		AppIDs: []string{"com.openai.codex"}, Page: 1, PageSize: 10,
	})
	if page.Total != 1 || page.Items[0].AIContent == nil ||
		page.Items[0].AIContent.ResponseMatch == nil ||
		page.Items[0].AIContent.ResponseMatch.Status != aimatch.CoverageComplete {
		t.Fatalf("old coverage state suppressed repaired analysis: %#v", page)
	}
	if page.Items[0].ID != flowID {
		t.Fatalf("repaired analysis created a duplicate session: got=%q want=%q", page.Items[0].ID, flowID)
	}
	if page.Items[0].AIContent.ResponseMatch.CaptureID != analysisRequestID+":response" {
		t.Fatalf(
			"repaired report reused the completed platform identity: got=%q old=%q",
			page.Items[0].AIContent.ResponseMatch.CaptureID,
			previousRequestID+":response",
		)
	}
}

func TestLocalConversationMarksOnlyTheSideWithAClippedMessageIncomplete(t *testing.T) {
	store := newLocalConversationTestStore(t)
	proxy := &Proxy{config: Config{Telemetry: store}}
	snapshot := assets.LocalConversationSnapshot{
		Home: "/Users/test", Source: "codex-local-session",
		CaptureSource: "local-app-data", AppID: "com.openai.codex",
		AppName: "chatgpt-desktop", Provider: "chatgpt",
		TargetHost: "codex-local-session.local", Protocol: "local-history",
		SessionID: "clipped-current-response",
		Messages: []telemetry.AIMessagePreview{
			{Role: "user", Content: "inspect this request"},
			{
				Role: "assistant", Content: "only the retained prefix",
				Truncated: true,
			},
		},
	}

	proxy.ConsumeLocalConversations(
		context.Background(), []assets.LocalConversationSnapshot{snapshot},
	)
	page := store.QuerySessions(telemetry.SessionQuery{
		AppIDs: []string{"com.openai.codex"}, Page: 1, PageSize: 10,
	})
	if page.Total != 1 || page.Items[0].AIContent == nil ||
		page.Items[0].AIContent.RequestMatch == nil ||
		page.Items[0].AIContent.ResponseMatch == nil {
		t.Fatalf("local conversation results = %#v", page)
	}
	content := page.Items[0].AIContent
	if content.RequestMatch.Status != aimatch.CoverageComplete {
		t.Fatalf("complete request was invalidated by response clipping: %#v", content.RequestMatch)
	}
	if content.ResponseMatch.Status != aimatch.CoverageIncomplete ||
		content.ResponseMatch.Reason != "local_conversation_truncated" ||
		len(content.ResponseMatch.Matches) != 0 {
		t.Fatalf("clipped response was treated as final: %#v", content.ResponseMatch)
	}
}

func TestLocalConversationKeepsCoverageGapWhenClippingLeavesNoMessageText(t *testing.T) {
	store := newLocalConversationTestStore(t)
	proxy := &Proxy{config: Config{Telemetry: store}}
	snapshot := assets.LocalConversationSnapshot{
		Home: "/Users/test", Source: "doubao-local-conversation",
		CaptureSource: "local-app-data", AppID: "com.bytedance.doubao",
		AppName: "Doubao", Provider: "doubao",
		TargetHost: "doubao.local", Protocol: "local-doubao",
		SessionID: "clipped-tool-call",
		Messages: []telemetry.AIMessagePreview{
			{Role: "user", Content: "inspect this request"},
			{
				Role: "assistant", Event: "tool_use", Truncated: true,
			},
		},
	}

	proxy.ConsumeLocalConversations(
		context.Background(), []assets.LocalConversationSnapshot{snapshot},
	)
	page := store.QuerySessions(telemetry.SessionQuery{
		AppIDs: []string{"com.bytedance.doubao"}, Page: 1, PageSize: 10,
	})
	if page.Total != 1 || page.Items[0].AIContent == nil ||
		page.Items[0].AIContent.ResponseMatch == nil {
		t.Fatalf("clipped message disappeared without a coverage result: %#v", page)
	}
	result := page.Items[0].AIContent.ResponseMatch
	if result.Status != aimatch.CoverageIncomplete ||
		result.Reason != "local_conversation_truncated" ||
		len(result.Matches) != 0 {
		t.Fatalf("clipped message was treated as safely checked: %#v", result)
	}
}

func TestLocalConversationIsFallbackAndMITMSupersedesItsStoredCopy(t *testing.T) {
	store := newLocalConversationTestStore(t)
	proxy := &Proxy{config: Config{Telemetry: store}}
	const (
		rolloutSessionID  = "rollout-2026-12-22T12-55-08-01a29c1a-722f-7b31-ab19-3126acebb1c0"
		providerSessionID = "01a29c1a-722f-7b31-ab19-3126acebb1c0"
	)
	snapshot := assets.LocalConversationSnapshot{
		Home: "/Users/test", Source: "deepseek-harness-conversation",
		CaptureSource: "local-app-data", AppID: "com.deepseek.dsh",
		AppName: "DeepSeek Harness", Provider: "deepseek-harness",
		TargetHost: "deepseek-harness.local", Protocol: "local-deepseek-harness",
		SessionID: rolloutSessionID, Title: "Local fallback title",
		Workspace: "/Users/test/workspace",
		Messages: []telemetry.AIMessagePreview{
			{Role: "user", Content: "same conversation"},
			{Role: "assistant", Content: "captured locally"},
		},
	}

	proxy.ConsumeLocalConversations(context.Background(), []assets.LocalConversationSnapshot{snapshot})
	page := store.QuerySessions(telemetry.SessionQuery{
		Class: "ai", AppIDs: []string{"com.deepseek.dsh"}, Page: 1, PageSize: 10,
	})
	if page.Total != 1 || page.Items[0].CaptureSource != "local_history" ||
		page.Items[0].SourceSessionID != providerSessionID ||
		page.Items[0].ConversationTitle != snapshot.Title ||
		page.Items[0].Workspace != snapshot.Workspace {
		t.Fatalf("local fallback session = %#v", page)
	}
	localID := page.Items[0].ID

	store.BeginWithOptions("mitm-conversation", telemetry.BeginOptions{
		Mode: "local_mitm", Route: "local_ai_fallback", Protocol: "https",
		Destination: "api.deepseek.com:443", Host: "api.deepseek.com",
		Process: telemetry.ProcessInfo{
			Name: "DeepSeek Harness", AppID: "com.deepseek.dsh",
		},
	})
	store.SetClassification(
		"mitm-conversation", "ai", "confirmed", "confirmed model request",
		[]string{"messages"}, "local_ai_fallback",
	)
	store.SetChatSessionID("mitm-conversation", providerSessionID)
	store.End("mitm-conversation", telemetry.EndOptions{
		State: "closed", Route: "local_ai_fallback", StatusCode: http.StatusOK,
	})

	page = store.QuerySessions(telemetry.SessionQuery{
		Class: "ai", AppIDs: []string{"com.deepseek.dsh"}, Page: 1, PageSize: 10,
	})
	if page.Total != 1 || page.Items[0].ID != "mitm-conversation" ||
		page.Items[0].CaptureSource != "mitm" ||
		page.Items[0].SourceSessionID != providerSessionID {
		t.Fatalf("MITM did not supersede local fallback: %#v", page)
	}
	if _, found := store.SessionByID(localID); found {
		t.Fatalf("superseded local fallback %q still exists", localID)
	}
	if !store.HasPreferredMITMCapture(snapshot.AppID, rolloutSessionID) {
		t.Fatal("MITM session was not selected as the preferred capture")
	}

	proxy.ConsumeLocalConversations(context.Background(), []assets.LocalConversationSnapshot{snapshot})
	page = store.QuerySessions(telemetry.SessionQuery{
		Class: "ai", AppIDs: []string{"com.deepseek.dsh"}, Page: 1, PageSize: 10,
	})
	if page.Total != 1 || page.Items[0].ID != "mitm-conversation" {
		t.Fatalf("local fallback was re-created after MITM succeeded: %#v", page)
	}
}

func TestLocalConversationIsNotImportedWhenMITMCapturedItFirst(t *testing.T) {
	store := newLocalConversationTestStore(t)
	store.BeginWithOptions("mitm-first", telemetry.BeginOptions{
		Mode: "local_mitm", Route: "local_ai_fallback", Protocol: "https",
		Host: "api.deepseek.com", Process: telemetry.ProcessInfo{
			Name: "DeepSeek Harness", AppID: "com.deepseek.dsh",
		},
	})
	store.SetClassification(
		"mitm-first", "ai", "confirmed", "confirmed model request",
		[]string{"messages"}, "local_ai_fallback",
	)
	store.SetChatSessionID("mitm-first", "mitm-first-conversation")
	store.End("mitm-first", telemetry.EndOptions{
		State: "closed", Route: "local_ai_fallback", StatusCode: http.StatusOK,
	})
	proxy := &Proxy{config: Config{Telemetry: store}}
	proxy.ConsumeLocalConversations(context.Background(), []assets.LocalConversationSnapshot{{
		Home: "/Users/test", Source: "deepseek-harness-conversation",
		CaptureSource: "local-app-data", AppID: "com.deepseek.dsh",
		AppName: "DeepSeek Harness", Provider: "deepseek-harness",
		TargetHost: "deepseek-harness.local", Protocol: "local-deepseek-harness",
		SessionID: "mitm-first-conversation",
		Messages: []telemetry.AIMessagePreview{{
			Role: "user", Content: "already captured through MITM",
		}},
	}})
	page := store.QuerySessions(telemetry.SessionQuery{
		Class: "ai", AppIDs: []string{"com.deepseek.dsh"}, Page: 1, PageSize: 10,
	})
	if page.Total != 1 || page.Items[0].ID != "mitm-first" {
		t.Fatalf("local file/database created a duplicate session: %#v", page)
	}
}

func TestLocalConversationIngestionStatePersistsAcrossRestart(t *testing.T) {
	databasePath := filepath.Join(t.TempDir(), "guard.db")
	openStore := func() *telemetry.Store {
		database, err := telemetry.OpenSQLite(databasePath, telemetry.SQLiteOptions{})
		if err != nil {
			t.Fatal(err)
		}
		store := telemetry.NewStore(1, time.Now().UTC(), "", "", "", "", nil)
		if err := store.AttachSQLite(database); err != nil {
			t.Fatal(err)
		}
		return store
	}
	firstStore := openStore()
	origin := httptest.NewTLSServer(http.NotFoundHandler())
	defer origin.Close()
	var firstMu sync.Mutex
	var firstReports []protocol.AIAuditReport
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var report protocol.AIAuditReport
		if err := json.NewDecoder(request.Body).Decode(&report); err != nil {
			t.Errorf("decode restart report: %v", err)
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		firstMu.Lock()
		firstReports = append(firstReports, report)
		firstMu.Unlock()
		writeAIAuditTestDecision(writer, protocol.AIAuditDecisionAllow)
	}))
	defer gateway.Close()
	firstProxy := newAIAuditTestProxy(t, origin, gateway)
	firstProxy.config.Telemetry = firstStore
	firstProxy.aiAuditWait.Store(false)
	snapshot := assets.LocalConversationSnapshot{
		Home: "/Users/test", Source: "doubao-indexeddb",
		CaptureSource: "local-app-data", AppID: "com.bot.neotix.doubao",
		AppName: "Doubao", Provider: "doubao",
		TargetHost: "doubao.local", Protocol: "local-doubao",
		SessionID: "doubao-local-session",
		Messages: []telemetry.AIMessagePreview{
			{Role: "user", Content: "remember WORKBUDDY-RESTART-MARKER"},
			{Role: "assistant", Content: "stored"},
		},
	}
	firstProxy.ConsumeLocalConversations(context.Background(), []assets.LocalConversationSnapshot{snapshot})
	waitLocalConversationReports(t, &firstMu, &firstReports, 2)
	if err := firstStore.Close(); err != nil {
		t.Fatal(err)
	}

	secondStore := openStore()
	defer secondStore.Close()
	var secondReports int
	secondGateway := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_, _ = io.Copy(io.Discard, request.Body)
		secondReports++
		writeAIAuditTestDecision(writer, protocol.AIAuditDecisionAllow)
	}))
	defer secondGateway.Close()
	secondProxy := newAIAuditTestProxy(t, origin, secondGateway)
	secondProxy.config.Telemetry = secondStore
	secondProxy.aiAuditWait.Store(false)
	secondProxy.ConsumeLocalConversations(context.Background(), []assets.LocalConversationSnapshot{snapshot})
	if secondReports != 0 {
		t.Fatalf("persisted transcript emitted %d duplicate reports after restart", secondReports)
	}
}

func TestLocalConversationProcessedStandaloneIsUploadedAfterManagementConfigured(t *testing.T) {
	store := newLocalConversationTestStore(t)
	origin := httptest.NewTLSServer(http.NotFoundHandler())
	defer origin.Close()
	var mu sync.Mutex
	var reports []protocol.AIAuditReport
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var report protocol.AIAuditReport
		if err := json.NewDecoder(request.Body).Decode(&report); err != nil {
			t.Errorf("decode promoted report: %v", err)
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		reports = append(reports, report)
		mu.Unlock()
		writeAIAuditTestDecision(writer, protocol.AIAuditDecisionAllow)
	}))
	defer gateway.Close()
	snapshot := assets.LocalConversationSnapshot{
		Home: "/Users/test", Source: "workbuddy-session-jsonl",
		CaptureSource: "local-app-data", AppID: "com.tencent.workbuddy.mac",
		AppName: "WorkBuddy", Provider: "workbuddy",
		TargetHost: "www.workbuddy.cn", Protocol: "local-workbuddy",
		SessionID: "standalone-then-connected",
		Messages: []telemetry.AIMessagePreview{{
			Role: "user", Content: "queued for later platform review",
		}},
	}
	standalone := newAIAuditTestProxy(t, origin, gateway)
	standalone.config.Telemetry = store
	standalone.gatewayForwardTransport = nil
	standalone.ConsumeLocalConversations(context.Background(), []assets.LocalConversationSnapshot{snapshot})

	connected := newAIAuditTestProxy(t, origin, gateway)
	connected.config.Telemetry = store
	connected.aiAuditWait.Store(false)
	connected.ConsumeLocalConversations(context.Background(), []assets.LocalConversationSnapshot{snapshot})
	uploaded := waitLocalConversationReports(t, &mu, &reports, 1)
	if uploaded[0].FlowID == "" || uploaded[0].RequestBodyBytes == 0 {
		t.Fatalf("standalone transcript was not promoted to platform audit: %+v", uploaded[0])
	}
}

func TestLocalConversationRuleChangeCreatesNewPlatformExchange(t *testing.T) {
	original := aimatch.CurrentRuleBundle()
	t.Cleanup(func() { _ = aimatch.InstallRuleBundle(original) })
	store := newLocalConversationTestStore(t)
	origin := httptest.NewTLSServer(http.NotFoundHandler())
	defer origin.Close()
	var mu sync.Mutex
	var reports []protocol.AIAuditReport
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var report protocol.AIAuditReport
		if err := json.NewDecoder(request.Body).Decode(&report); err != nil {
			t.Errorf("decode rule-change report: %v", err)
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		reports = append(reports, report)
		mu.Unlock()
		writeAIAuditTestDecision(writer, protocol.AIAuditDecisionAllow)
	}))
	defer gateway.Close()
	proxy := newAIAuditTestProxy(t, origin, gateway)
	proxy.config.Telemetry = store
	proxy.aiAuditWait.Store(false)
	snapshot := assets.LocalConversationSnapshot{
		Home: "/Users/test", Source: "workbuddy-session-jsonl",
		CaptureSource: "local-app-data", AppID: "com.tencent.workbuddy.mac",
		AppName: "WorkBuddy", Provider: "workbuddy",
		TargetHost: "www.workbuddy.cn", Protocol: "local-workbuddy",
		SessionID: "rules-change-session",
		Messages: []telemetry.AIMessagePreview{{
			Role: "user", Content: "same content under new policy",
		}},
	}
	proxy.ConsumeLocalConversations(context.Background(), []assets.LocalConversationSnapshot{snapshot})
	first := waitLocalConversationReports(t, &mu, &reports, 1)

	changed := original
	changed.RulesetVersion = original.RulesetVersion + "-local-history-test"
	if err := aimatch.InstallRuleBundle(changed); err != nil {
		t.Fatal(err)
	}
	proxy.ConsumeLocalConversations(context.Background(), []assets.LocalConversationSnapshot{snapshot})
	second := waitLocalConversationReports(t, &mu, &reports, 2)[1:]
	if second[0].FlowID != first[0].FlowID ||
		second[0].RequestID == first[0].RequestID ||
		len(second[0].AIRegexResults) != 1 ||
		second[0].AIRegexResults[0].RulesetVersion != changed.RulesetVersion {
		t.Fatalf("rule change did not create a new exchange: first=%+v second=%+v", first[0], second[0])
	}
}

func TestLocalConversationToolCallIsPreservedAndScannedAsToolArguments(t *testing.T) {
	const secret = "sk-proj-abcdefghijklmnop1234"
	arguments := `{"tool":"web_search","query":"` + secret + `"}`
	responseBody, err := marshalLocalConversationBody(
		"Hy4 flash",
		[]telemetry.AIMessagePreview{
			{Role: "assistant", Content: "final answer"},
			{Role: "assistant", Content: "", ToolCalls: []string{arguments}},
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Messages []struct {
			Role      string `json:"role"`
			ToolCalls []struct {
				Type     string `json:"type"`
				Function struct {
					Name      string `json:"name"`
					Arguments string `json:"arguments"`
				} `json:"function"`
			} `json:"tool_calls"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(responseBody, &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Messages) != 2 ||
		len(decoded.Messages[1].ToolCalls) != 1 ||
		decoded.Messages[1].ToolCalls[0].Type != "function" ||
		decoded.Messages[1].ToolCalls[0].Function.Arguments != arguments {
		t.Fatalf("synthetic tool-call body = %s", responseBody)
	}
	result := localAIReportRegexResult(
		"local-history:response", aimatch.DirectionResponse, "local-doubao",
		nil, responseBody, nil,
		map[string][]string{"Content-Type": {"application/json"}},
		http.StatusOK, true, "", localContentSHA256(responseBody),
	)
	if result.Status != aimatch.CoverageComplete || len(result.Matches) == 0 {
		t.Fatalf("tool-call regex result = %#v", result)
	}
	found := false
	for _, match := range result.Matches {
		if match.RuleID == "secret.provider-token" &&
			match.UnitKind == aimatch.UnitToolArguments {
			found = true
		}
	}
	if !found {
		t.Fatalf("tool arguments were not scanned as tool arguments: %#v", result.Matches)
	}
}

func TestLocalConversationAuditPreservesReasoningAndToolEvents(t *testing.T) {
	store := newLocalConversationTestStore(t)
	proxy := &Proxy{config: Config{Telemetry: store}}
	snapshot := assets.LocalConversationSnapshot{
		Home: "/Users/test", Source: "codex-local-session",
		CaptureSource: "local-app-data", AppID: "com.openai.codex",
		AppName: "chatgpt-desktop", Provider: "chatgpt",
		TargetHost: "codex-local-session.local", Protocol: "local-history",
		SessionID: "event-preservation",
		Messages: []telemetry.AIMessagePreview{
			{Role: "user", Content: "inspect the workspace"},
			{
				Role: "assistant", Event: "reasoning",
				Content: "reasoning before the tool",
			},
			{
				Role: "assistant", Event: "tool_use", ToolName: "exec_command",
				ToolUseID: "call-1",
				ToolCallDetails: []telemetry.AIToolCallDetail{{
					ID: "call-1", Name: "exec_command", Arguments: `{"cmd":"pwd"}`,
				}},
			},
			{
				Role: "tool", Event: "tool_result", ToolName: "exec_command",
				ToolUseID: "call-1", Content: "/tmp/workspace",
			},
			{Role: "assistant", Content: "workspace checked"},
		},
	}
	proxy.ConsumeLocalConversations(
		context.Background(),
		[]assets.LocalConversationSnapshot{snapshot},
	)
	page := store.QuerySessions(telemetry.SessionQuery{
		Route: localConversationRoute, PageSize: 10,
	})
	if len(page.Items) != 1 || page.Items[0].AIContent == nil ||
		page.Items[0].AIContent.ResponseStructure == nil {
		t.Fatalf("persisted local conversation = %#v", page.Items)
	}
	structure := page.Items[0].AIContent.ResponseStructure
	if len(structure.Messages) != 4 ||
		structure.Messages[0].Event != "reasoning" ||
		structure.Messages[1].Event != "tool_use" ||
		structure.Messages[1].ToolName != "exec_command" ||
		structure.Messages[1].ToolUseID != "call-1" ||
		len(structure.Messages[1].ToolCallDetails) != 1 ||
		structure.Messages[2].Event != "tool_result" ||
		structure.Messages[2].ToolUseID != "call-1" ||
		structure.Messages[3].Event != "" {
		t.Fatalf("role-aware event timeline was not preserved: %#v", structure.Messages)
	}
}

func TestLocalConversationDigestTracksEventSemantics(t *testing.T) {
	base := assets.LocalConversationSnapshot{
		Model: "test-model",
		Messages: []telemetry.AIMessagePreview{{
			Role: "assistant", Content: "same text",
		}},
	}
	plain := localConversationContentDigest(base, base.Messages)
	reasoning := base
	reasoning.Messages = append(
		[]telemetry.AIMessagePreview(nil),
		base.Messages...,
	)
	reasoning.Messages[0].Event = "reasoning"
	reasoned := localConversationContentDigest(reasoning, reasoning.Messages)
	if plain == reasoned {
		t.Fatal("event-only change did not invalidate the persisted local transcript digest")
	}
	toolUse := reasoning
	toolUse.Messages = append(
		[]telemetry.AIMessagePreview(nil),
		reasoning.Messages...,
	)
	toolUse.Messages[0].Event = "tool_use"
	toolUse.Messages[0].ToolName = "exec_command"
	toolUse.Messages[0].ToolUseID = "call-1"
	if reasoned == localConversationContentDigest(toolUse, toolUse.Messages) {
		t.Fatal("tool identity change did not invalidate the persisted local transcript digest")
	}
}

func newLocalConversationTestStore(t *testing.T) *telemetry.Store {
	t.Helper()
	database, err := telemetry.OpenSQLite(
		filepath.Join(t.TempDir(), "guard.db"), telemetry.SQLiteOptions{},
	)
	if err != nil {
		t.Fatal(err)
	}
	store := telemetry.NewStore(1, time.Now().UTC(), "", "", "", "", nil)
	if err := store.AttachSQLite(database); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func waitLocalConversationReports(
	t *testing.T,
	mu *sync.Mutex,
	reports *[]protocol.AIAuditReport,
	count int,
) []protocol.AIAuditReport {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		if len(*reports) >= count {
			result := append([]protocol.AIAuditReport(nil), (*reports)[:count]...)
			mu.Unlock()
			return result
		}
		mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	t.Fatalf("audit reports = %d, want at least %d", len(*reports), count)
	return nil
}

func aimatchResultHasRule(result aimatch.Result, ruleID string) bool {
	if result.Status != aimatch.CoverageComplete {
		return false
	}
	for _, match := range result.Matches {
		if match.RuleID == ruleID {
			return true
		}
	}
	return false
}
