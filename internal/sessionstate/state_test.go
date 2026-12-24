package sessionstate

import (
	"testing"
	"time"

	"agentic-agent/internal/securityaudit"
)

func TestObservePairsToolResultAcrossExchanges(t *testing.T) {
	now := time.Date(2026, 11, 27, 8, 0, 0, 0, time.UTC)
	state := Observe(Snapshot{SessionID: "session-a"}, nil, []securityaudit.Message{{
		Role: "tool", Event: "tool_use", ToolName: "exec_command",
		ToolUseID: "call-a", Content: `{"cmd":"pwd"}`,
	}}, "exchange-call", now)
	if len(state.Pending) != 1 || state.Pending[0].CallID != "call-a" {
		t.Fatalf("pending call = %#v", state.Pending)
	}
	state = Observe(state, []securityaudit.Message{{
		Role: "tool", Event: "tool_result", ToolUseID: "call-a",
		Content: "/workspace",
	}}, []securityaudit.Message{{Role: "assistant", Content: "done"}},
		"exchange-result", now.Add(time.Second))
	if len(state.Pending) != 0 || len(state.Pairs) != 1 {
		t.Fatalf("completed state pending=%#v pairs=%#v", state.Pending, state.Pairs)
	}
	pair := state.Pairs[0]
	if pair.PairStatus != "paired" || pair.CallExchangeID != "exchange-call" ||
		pair.ResultExchangeID != "exchange-result" || pair.TurnID != "exchange-call" {
		t.Fatalf("pair = %#v", pair)
	}
}

func TestObserveDoesNotCrossSessionsWithSameCallID(t *testing.T) {
	now := time.Now().UTC()
	first := Observe(Snapshot{SessionID: "session-a"}, nil, []securityaudit.Message{{
		Role: "tool", Event: "tool_use", ToolUseID: "shared", ToolName: "exec_command",
	}}, "call-a", now)
	second := Observe(Snapshot{SessionID: "session-b"}, []securityaudit.Message{{
		Role: "tool", Event: "tool_result", ToolUseID: "shared", Content: "secret",
	}}, nil, "result-b", now)
	if len(first.Pending) != 1 || len(second.Pending) != 0 ||
		len(second.Pairs) != 1 || second.Pairs[0].PairStatus != "orphan" {
		t.Fatalf("cross-session state first=%#v second=%#v", first, second)
	}
}

func TestObserveHandlesParallelAndOutOfOrderResultsWithoutVersionChurn(t *testing.T) {
	now := time.Now().UTC()
	state := Observe(Snapshot{SessionID: "session"}, nil, []securityaudit.Message{
		{Role: "tool", Event: "tool_use", ToolUseID: "call-1", ToolName: "exec_command", Content: "one"},
		{Role: "tool", Event: "tool_use", ToolUseID: "call-2", ToolName: "exec_command", Content: "two"},
	}, "turn", now)
	state = Observe(state, []securityaudit.Message{
		{Role: "tool", Event: "tool_result", ToolUseID: "call-2", Content: "two-result"},
	}, nil, "result-2", now.Add(time.Second))
	state = Observe(state, []securityaudit.Message{
		{Role: "tool", Event: "tool_result", ToolUseID: "call-1", Content: "one-result"},
	}, nil, "result-1", now.Add(2*time.Second))
	versions := state.Pairs[0].ContentVersion + state.Pairs[1].ContentVersion
	state = Observe(state, []securityaudit.Message{
		{Role: "tool", Event: "tool_use", ToolUseID: "call-1", ToolName: "exec_command", Content: "one"},
		{Role: "tool", Event: "tool_result", ToolUseID: "call-1", Content: "one-result"},
		{Role: "tool", Event: "tool_use", ToolUseID: "call-2", ToolName: "exec_command", Content: "two"},
		{Role: "tool", Event: "tool_result", ToolUseID: "call-2", Content: "two-result"},
	}, nil, "result-1", now.Add(3*time.Second))
	if len(state.ChangedPairs) != 0 ||
		state.Pairs[0].ContentVersion+state.Pairs[1].ContentVersion != versions {
		t.Fatalf("repeated cumulative context changed versions: %#v", state)
	}
}

func TestObserveRepairsOrphanWhenMatchingCallArrives(t *testing.T) {
	now := time.Now().UTC()
	state := Observe(Snapshot{SessionID: "session"}, []securityaudit.Message{{
		Role: "tool", Event: "tool_result", ToolUseID: "late", Content: "result",
	}}, nil, "result", now)
	if state.Pairs[0].PairStatus != "orphan" {
		t.Fatalf("initial pair = %#v", state.Pairs[0])
	}
	state = Observe(state, []securityaudit.Message{{
		Role: "tool", Event: "tool_use", ToolUseID: "late", ToolName: "exec_command", Content: "call",
		ExchangeID: "call-exchange",
	}}, nil, "call", now.Add(time.Second))
	if state.Pairs[0].PairStatus != "paired" || state.Pairs[0].CallExchangeID != "call-exchange" {
		t.Fatalf("repaired pair = %#v", state.Pairs[0])
	}
}

func TestCumulativeContinuationKeepsOriginalCallExchange(t *testing.T) {
	now := time.Now().UTC()
	state := Observe(Snapshot{SessionID: "session"}, nil, []securityaudit.Message{{
		Role: "tool", Event: "tool_use", ToolUseID: "call-origin",
		ToolName: "exec_command", Content: "pwd", ExchangeID: "call-exchange",
	}}, "call-exchange", now)
	state = Observe(state, []securityaudit.Message{
		{Role: "user", Content: "inspect"},
		{Role: "tool", Event: "tool_use", ToolUseID: "call-origin",
			ToolName: "exec_command", Content: "pwd"},
		{Role: "tool", Event: "tool_result", ToolUseID: "call-origin",
			Content: "/workspace"},
	}, []securityaudit.Message{{Role: "assistant", Content: "continue"}},
		"result-exchange", now.Add(time.Second))
	if len(state.Pairs) != 1 || state.Pairs[0].PairStatus != "paired" ||
		state.Pairs[0].CallExchangeID != "call-exchange" ||
		state.Pairs[0].ResultExchangeID != "result-exchange" ||
		state.Pairs[0].TurnID != "call-exchange" {
		t.Fatalf("cumulative continuation pair = %#v", state.Pairs)
	}
}
