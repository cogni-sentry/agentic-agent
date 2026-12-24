package telemetry

import (
	"testing"
	"time"

	"agentic-agent/internal/aimatch"
)

func TestSnapshotCarriesAIRegexResultsWithoutStructures(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	store.mu.Lock()
	store.sessions["flow-match"] = &Session{
		ID: "flow-match", TrafficClass: "ai", State: "closed",
		StartedAt: time.Now(), UpdatedAt: time.Now(),
	}
	store.mu.Unlock()
	result := &aimatch.Result{
		CaptureID: "flow-match:response", Direction: aimatch.DirectionResponse,
		Status: aimatch.CoverageComplete,
		Matches: []aimatch.Match{{
			RuleID: "secret.provider-token", Category: "credential",
			Masked: "[CREDENTIAL]",
		}},
	}
	store.SetAIResponseMatch("flow-match", result)

	snapshot := store.Snapshot(ResourceSnapshot{})
	if len(snapshot.Sessions) != 1 || snapshot.Sessions[0].AIContent == nil ||
		snapshot.Sessions[0].AIContent.ResponseMatch == nil ||
		len(snapshot.Sessions[0].AIContent.ResponseMatch.Matches) != 1 ||
		snapshot.Sessions[0].AIContent.ResponseStructure != nil {
		t.Fatalf("snapshot lost AI regex results: %#v", snapshot.Sessions)
	}
}
