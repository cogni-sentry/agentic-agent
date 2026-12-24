package telemetry

import (
	"testing"
	"time"
)

func TestConfirmedNonAISessionReportUsesMonotonicCursor(t *testing.T) {
	store := NewStore(1, time.Now().UTC(), "", "", "", "", nil)
	store.Begin(BeginOptions{
		ID: "non-ai", Mode: "local_mitm", Route: "local_direct",
		Protocol: "https", Host: "example.test", Destination: "192.0.2.10:443",
		Process: ProcessInfo{PID: 42, Name: "Browser", Executable: "/Applications/Browser.app"},
	})
	store.SetClassification(
		"non-ai", "non_ai", "confirmed", "no model schema",
		nil, "local_direct",
	)
	store.End("non-ai", EndOptions{State: "closed", Route: "local_direct", StatusCode: 200})

	aiID := "ai"
	store.Begin(BeginOptions{
		ID: aiID, Mode: "local_mitm", Route: "local_ai_gateway",
		Protocol: "https", Host: "api.example.test", Destination: "192.0.2.20:443",
	})
	store.SetClassification(
		aiID, "ai", "confirmed", "model input schema",
		[]string{"messages"}, "local_ai_gateway",
	)
	store.End(aiID, EndOptions{State: "closed", Route: "local_ai_gateway"})

	sessions, cursor := store.ConfirmedNonAISessionsAfter(0, 20)
	if len(sessions) != 1 || sessions[0].ID != "non-ai" ||
		sessions[0].AIContent != nil || sessions[0].Process.Executable == "" {
		t.Fatalf("report sessions = %#v", sessions)
	}
	if cursor != 2 {
		t.Fatalf("cursor = %d, want 2", cursor)
	}
	if more, next := store.ConfirmedNonAISessionsAfter(cursor, 20); len(more) != 0 || next != cursor {
		t.Fatalf("replayed sessions=%#v next=%d", more, next)
	}
}
