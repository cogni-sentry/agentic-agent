package flows

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestFlowAndSessionIsolationAndLifecycle(t *testing.T) {
	manager := NewManager()
	flowA := FlowMetadata{FlowID: "flow-a", AppID: "app-a"}
	flowB := FlowMetadata{FlowID: "flow-b", AppID: "app-b"}

	if decision := manager.BeginRequest(flowA, "shared-session"); decision != DecisionAllow {
		t.Fatalf("default decision = %q, want allow", decision)
	}
	if decision := manager.BeginRequest(flowB, "shared-session"); decision != DecisionAllow {
		t.Fatalf("default decision in second flow = %q, want allow", decision)
	}
	if _, err := manager.Conclude("flow-a", "shared-session", DecisionBlock, "external block", "test"); err != nil {
		t.Fatalf("Conclude() error = %v", err)
	}
	manager.RecordOutcome("flow-a", "shared-session", RequestOutcome{
		StatusCode:    200,
		RequestBytes:  120,
		ResponseBytes: 340,
		ElapsedMS:     12,
	})

	if decision := manager.BeginRequest(flowA, "shared-session"); decision != DecisionBlock {
		t.Fatalf("blocked decision = %q, want block", decision)
	}
	if decision := manager.BeginRequest(flowB, "shared-session"); decision != DecisionAllow {
		t.Fatalf("decision leaked across flows: %q", decision)
	}
	if decision := manager.BeginRequest(flowA, "other-session"); decision != DecisionAllow {
		t.Fatalf("decision leaked across sessions: %q", decision)
	}

	flowView, ok := manager.Flow("flow-a")
	if !ok {
		t.Fatal("flow-a not found")
	}
	if flowView.State != StateInProgress || flowView.ActiveRequests != 3 {
		t.Fatalf("flow state = %q active = %d", flowView.State, flowView.ActiveRequests)
	}
	if len(flowView.Sessions) != 2 {
		t.Fatalf("session count = %d, want 2", len(flowView.Sessions))
	}
	if flowView.RequestCount != 3 || flowView.RequestBytes != 120 || flowView.ResponseBytes != 340 {
		t.Fatalf("flow metrics = %#v", flowView)
	}

	manager.EndRequest("flow-a", "shared-session")
	manager.EndRequest("flow-a", "shared-session")
	manager.EndRequest("flow-a", "other-session")
	flowView, _ = manager.Flow("flow-a")
	if flowView.State != StateCompleted || flowView.ActiveRequests != 0 {
		t.Fatalf("completed flow = %#v", flowView)
	}
	for _, session := range flowView.Sessions {
		if session.State != StateCompleted {
			t.Errorf("session %q state = %q, want completed", session.ChatSessionID, session.State)
		}
		if len(session.Transitions) < 3 {
			t.Errorf("session %q transitions = %#v", session.ChatSessionID, session.Transitions)
		}
	}
	blocked, _ := manager.Flow("flow-a")
	for _, session := range blocked.Sessions {
		if session.ChatSessionID == "shared-session" && len(session.DecisionHistory) != 2 {
			t.Errorf("decision history = %#v", session.DecisionHistory)
		}
	}
}

func TestConcludeValidatesScopeAndDecision(t *testing.T) {
	manager := NewManager()
	manager.BeginRequest(FlowMetadata{FlowID: "flow"}, "session")
	manager.EndRequest("flow", "session")

	if _, err := manager.Conclude("missing", "session", DecisionAllow, "", "test"); err == nil {
		t.Fatal("expected missing flow to fail")
	}
	if _, err := manager.Conclude("flow", "missing", DecisionAllow, "", "test"); err == nil {
		t.Fatal("expected missing session to fail")
	}
	if _, err := manager.Conclude("flow", "session", Decision("maybe"), "", "test"); err == nil {
		t.Fatal("expected invalid decision to fail")
	}
	if _, err := manager.Conclude("flow", "session", DecisionAllow, "verified", "test"); err != nil {
		t.Fatalf("external allow failed: %v", err)
	}
	if decision := manager.BeginRequest(FlowMetadata{FlowID: "flow"}, "session"); decision != DecisionAllow {
		t.Fatalf("external allow decision = %q", decision)
	}
}

func TestReassignSessionMergesTemporarySessionAndAliasesCompletion(t *testing.T) {
	manager := NewManager()
	metadata := FlowMetadata{FlowID: "flow-ws"}
	manager.BeginRequest(metadata, "ws-flow-ws")
	manager.RecordOutcome("flow-ws", "ws-flow-ws", RequestOutcome{
		StatusCode: 200, RequestBytes: 12, ResponseBytes: 34,
	})
	if !manager.ReassignSession("flow-ws", "ws-flow-ws", "provider-session") {
		t.Fatal("session reassignment failed")
	}
	flow, _ := manager.Flow("flow-ws")
	if len(flow.Sessions) != 1 ||
		flow.Sessions[0].ChatSessionID != "provider-session" ||
		flow.Sessions[0].RequestCount != 1 ||
		flow.Sessions[0].ActiveRequests != 1 {
		t.Fatalf("reassigned flow = %#v", flow)
	}
	manager.EndRequest("flow-ws", "ws-flow-ws")
	flow, _ = manager.Flow("flow-ws")
	if flow.Sessions[0].State != StateCompleted ||
		flow.Sessions[0].ActiveRequests != 0 {
		t.Fatalf("completed reassigned session = %#v", flow.Sessions[0])
	}
}

func TestHistoryIsBounded(t *testing.T) {
	manager := NewManager()
	metadata := FlowMetadata{FlowID: "flow"}
	for i := 0; i < maxHistoryEntries+50; i++ {
		manager.BeginRequest(metadata, "")
		manager.EndRequest(metadata.FlowID, "")
	}
	flow, _ := manager.Flow(metadata.FlowID)
	if len(flow.Transitions) != maxHistoryEntries {
		t.Fatalf("flow transition count = %d, want %d", len(flow.Transitions), maxHistoryEntries)
	}
}

func TestUnifiedFlowNetworkState(t *testing.T) {
	manager := NewManager()
	metadata := FlowMetadata{
		FlowID:      "flow-network",
		TerminalID:  "terminal",
		ProcessPath: `C:\Apps\codex.exe`,
	}
	manager.BeginNetwork(NetworkObservation{
		NetworkSessionID: "network-1",
		Target:           "api.example.test:443",
		Protocol:         "CONNECT",
		Metadata:         metadata,
	})
	manager.BeginRequest(FlowMetadata{
		FlowID:      "flow-network",
		TerminalID:  "terminal",
		ProcessPath: `C:\Apps\codex.exe`,
		Method:      "POST",
		Host:        "api.deepseek.com:443",
		Path:        "/responses",
	}, "")
	manager.BeginRequest(FlowMetadata{
		FlowID:      "flow-network",
		TerminalID:  "terminal",
		ProcessPath: `C:\Apps\codex.exe`,
		Method:      "POST",
		Host:        "api.deepseek.com:443",
		Path:        "/responses",
	}, "")
	manager.EndRequest("flow-network", "")
	manager.EndRequest("flow-network", "")
	flow, ok := manager.Flow(metadata.FlowID)
	if !ok || flow.NetworkSessionCount != 1 || flow.OpenNetworkSessions != 1 ||
		flow.NetworkState != "open" || flow.State != StateInProgress {
		t.Fatalf("open unified flow = %#v", flow)
	}
	if flow.ProcessPath != `C:\Apps\codex.exe` || len(flow.APIs) != 1 ||
		flow.APIs[0].Method != "POST" ||
		flow.APIs[0].Host != "api.deepseek.com:443" ||
		flow.APIs[0].Path != "/responses" || flow.APIs[0].Count != 2 {
		t.Fatalf("flow attribution = %#v", flow)
	}
	manager.EndNetwork(metadata.FlowID, "network-1")
	flow, _ = manager.Flow(metadata.FlowID)
	if flow.OpenNetworkSessions != 0 || flow.NetworkState != "closed" || flow.State != StateCompleted {
		t.Fatalf("closed unified flow = %#v", flow)
	}
}

func TestNetworkOnlyRequestTracksDomainUsageWithoutEndpointOrSession(t *testing.T) {
	manager := NewManager()
	defer manager.Close()
	metadata := FlowMetadata{
		FlowID: "flow-network-only", TerminalID: "terminal",
		ProcessPath: "/usr/local/bin/agent",
	}
	manager.BeginNetwork(NetworkObservation{
		NetworkSessionID: "network-only",
		Target:           "api.openai.com:443",
		Protocol:         "CONNECT",
		Metadata:         metadata,
	})
	manager.BeginNetworkRequest(FlowMetadata{
		FlowID: "flow-network-only", TerminalID: "terminal",
		ProcessPath: "/usr/local/bin/agent",
		Method:      "POST", Host: "api.openai.com:443", Path: "/v1/responses",
	})
	manager.EndRequest(metadata.FlowID, "")
	manager.EndNetwork(metadata.FlowID, "network-only")

	view, ok := manager.Flow(metadata.FlowID)
	if !ok {
		t.Fatal("network-only flow missing")
	}
	if view.RequestCount != 1 || view.NetworkOnlyRequests != 1 ||
		view.ConversationRequests != 0 || len(view.APIs) != 0 || len(view.Sessions) != 0 {
		t.Fatalf("network-only flow attribution = %#v", view)
	}
	if len(view.Targets) != 1 || view.Targets[0] != "api.openai.com:443" ||
		view.FirstNetworkAt.IsZero() || view.LastNetworkAt.IsZero() {
		t.Fatalf("domain usage evidence = %#v", view)
	}

	manager.Restore([]FlowView{view})
	restored, ok := manager.Flow(metadata.FlowID)
	if !ok || restored.NetworkOnlyRequests != 1 || restored.ConversationRequests != 0 {
		t.Fatalf("restored classification = %#v", restored)
	}
}

func TestAPITimelineAndCallerEvidenceSurviveSummariesAndRestore(t *testing.T) {
	manager := NewManager()
	metadata := FlowMetadata{
		FlowID: "flow-timeline", TerminalID: "terminal", ProcessPath: "/usr/bin/python3",
		Method: "POST", Host: "api.openai.com:443", Path: "/v1/chat/completions",
		UserAgent: "OpenAI/Python 1.51.0",
	}
	manager.BeginRequest(metadata, "session")
	manager.EndRequest(metadata.FlowID, "session")
	view, ok := manager.Flow(metadata.FlowID)
	if !ok || len(view.APICallEvents) != 1 || len(view.UserAgents) != 1 ||
		view.APICallEvents[0].UserAgent != metadata.UserAgent ||
		view.UserAgents[0].Value != metadata.UserAgent || view.BrowserRequests != 0 {
		t.Fatalf("live flow evidence = %#v", view)
	}
	manager.Restore([]FlowView{view})
	restored, ok := manager.Flow(metadata.FlowID)
	if !ok || len(restored.APICallEvents) != 1 ||
		restored.APICallEvents[0].UserAgent != metadata.UserAgent ||
		len(restored.UserAgents) != 1 || restored.BrowserRequests != 0 {
		t.Fatalf("restored flow evidence = %#v", restored)
	}
	if restored.APICallEvents[0].At.IsZero() {
		t.Fatal("API timeline lost its timestamp")
	}
	if summaries := manager.Summaries(); len(summaries) != 1 || len(summaries[0].APICallEvents) != 0 {
		t.Fatalf("lightweight summaries leaked API timelines: %#v", summaries)
	}
	if summaries := manager.BehaviorSummaries(); len(summaries) != 1 || len(summaries[0].APICallEvents) != 1 {
		t.Fatalf("behavior summaries lost API timelines: %#v", summaries)
	}
}

func TestAPITimelineAndUserAgentEvidenceAreBounded(t *testing.T) {
	manager := NewManager()
	defer manager.Close()
	for index := 0; index < maxUserAgentsPerFlow+10; index++ {
		metadata := FlowMetadata{
			FlowID: "bounded", Method: "POST", Host: "api.openai.com:443", Path: "/v1/chat/completions",
			UserAgent: strings.Repeat("a", index%8+1) + "/" + strings.Repeat("b", index),
		}
		manager.BeginRequest(metadata, "")
		manager.EndRequest(metadata.FlowID, "")
	}
	for index := 0; index < maxAPIEventsPerFlow+20; index++ {
		manager.BeginRequest(FlowMetadata{
			FlowID: "bounded", Method: "POST", Host: "api.openai.com:443", Path: "/v1/chat/completions",
			UserAgent: "OpenAI/Python 1.51.0",
		}, "")
		manager.EndRequest("bounded", "")
	}
	flow, ok := manager.Flow("bounded")
	if !ok {
		t.Fatal("bounded flow missing")
	}
	if len(flow.APICallEvents) > maxAPIEventsPerFlow || len(flow.UserAgents) > maxUserAgentsPerFlow {
		t.Fatalf("bounded evidence exceeded limits: events=%d user_agents=%d",
			len(flow.APICallEvents), len(flow.UserAgents))
	}
}

func TestRecordTargetAddsSNIWithoutChangingTrafficCounters(t *testing.T) {
	manager := NewManager()
	defer manager.Close()
	metadata := FlowMetadata{
		FlowID: "ip-connect", TerminalID: "terminal", Method: "CONNECT", Host: "203.0.113.10:443",
	}
	manager.BeginNetwork(NetworkObservation{
		NetworkSessionID: "network", Target: "203.0.113.10:443", Protocol: "CONNECT",
		Metadata: metadata, Time: time.Now().UTC(),
	})
	manager.EndNetwork(metadata.FlowID, "network")
	if !manager.RecordTarget(metadata.FlowID, "api.openai.com:443") {
		t.Fatal("SNI target was not recorded")
	}
	if manager.RecordTarget(metadata.FlowID, "api.openai.com:443") {
		t.Fatal("duplicate SNI target was recorded twice")
	}
	if !manager.RecordSNI(metadata.FlowID, "api.openai.com:443") {
		t.Fatal("SNI provenance was not upgraded on an existing target")
	}
	flow, ok := manager.Flow(metadata.FlowID)
	if !ok || !slices.Contains(flow.Targets, "203.0.113.10:443") ||
		!slices.Contains(flow.Targets, "api.openai.com:443") ||
		!slices.Contains(flow.SNIHosts, "api.openai.com:443") {
		t.Fatalf("flow targets = %#v", flow.Targets)
	}
	if flow.RequestCount != 0 || flow.RequestBytes != 0 || flow.ResponseBytes != 0 {
		t.Fatalf("SNI changed traffic counters: %#v", flow)
	}
}

func TestToolCallsDeduplicateBySessionAndCallID(t *testing.T) {
	manager := NewManager()
	manager.BeginNetwork(NetworkObservation{
		NetworkSessionID: "network-tool",
		Target:           "api.deepseek.com:443",
		Protocol:         "CONNECT",
		Metadata: FlowMetadata{FlowID: "flow-tool", TerminalID: "terminal-1",
			ProcessPath: `C:\Apps\codex.exe`},
	})
	call := ToolCallObservation{
		ChatSessionID: "session-1", CallID: "call-1", Name: "node_repl",
		Event: "tool_use", Bytes: 40,
	}
	manager.RecordTools("flow-tool", []ToolCallObservation{call, call})
	manager.RecordTools("flow-tool", []ToolCallObservation{{
		ChatSessionID: "session-1", CallID: "call-1", Event: "tool_result",
		Bytes: 12,
	}})
	view, ok := manager.Flow("flow-tool")
	if !ok || len(view.ToolCalls) != 1 {
		t.Fatalf("tool calls = %#v", view.ToolCalls)
	}
	got := view.ToolCalls[0]
	if got.Name != "node_repl" || got.Status != "success" ||
		got.ArgumentsBytes != 40 || got.ResultBytes != 12 {
		t.Fatalf("tool call = %#v", got)
	}
}

func TestBusinessModelUsageAggregatesReportedAndUnreportedCalls(t *testing.T) {
	manager := NewManager()
	defer manager.Close()
	manager.BeginRequest(FlowMetadata{FlowID: "flow-usage", TerminalID: "terminal-usage"}, "session-usage")
	manager.RecordAIUsage("flow-usage", AIUsageObservation{
		Model: "gpt-test", PromptTokens: 12, CompletionTokens: 8,
		CachedTokens: 3, ReasoningTokens: 2, TotalTokens: 20, Reported: true,
	})
	manager.RecordAIUsage("flow-usage", AIUsageObservation{Model: "gpt-test"})
	manager.RecordAIUsage("flow-usage", AIUsageObservation{
		Model: "gpt-test", PromptTokens: 30, TotalTokens: 30,
		Reported: true, Estimated: true,
	})
	view, ok := manager.Flow("flow-usage")
	if !ok || view.AIUsage == nil || view.AIUsage.Calls != 3 ||
		view.AIUsage.ReportedCalls != 2 || view.AIUsage.TotalTokens != 50 ||
		view.AIUsage.EstimatedCalls != 1 || view.AIUsage.EstimatedTokens != 30 ||
		view.AIUsage.CachedCalls != 1 || len(view.AIUsage.Models) != 1 ||
		view.AIUsage.Models[0].Calls != 3 ||
		view.AIUsage.Models[0].EstimatedCalls != 1 {
		t.Fatalf("business usage = %#v", view.AIUsage)
	}
}

func TestBusinessModelUsageUpdatesStreamingSnapshotInsteadOfDoubleCounting(t *testing.T) {
	manager := NewManager()
	defer manager.Close()
	manager.BeginRequest(FlowMetadata{FlowID: "flow-stream-usage"}, "session-stream-usage")
	observedAt := time.Now().UTC()
	manager.RecordAIUsage("flow-stream-usage", AIUsageObservation{
		ID: "exchange-1", ObservedAt: observedAt, Model: "gpt-test",
		PromptTokens: 10, CompletionTokens: 2, TotalTokens: 12, Reported: true,
	})
	manager.RecordAIUsage("flow-stream-usage", AIUsageObservation{
		ID: "exchange-1", ObservedAt: observedAt, Model: "gpt-test",
		PromptTokens: 10, CompletionTokens: 8, TotalTokens: 18, Reported: true,
	})
	view, ok := manager.Flow("flow-stream-usage")
	if !ok || view.AIUsage == nil || view.AIUsage.Calls != 1 ||
		view.AIUsage.TotalTokens != 18 || view.AIUsage.CompletionTokens != 8 ||
		len(view.AIUsageEvents) != 1 {
		t.Fatalf("streaming business usage = %#v", view.AIUsage)
	}
}
