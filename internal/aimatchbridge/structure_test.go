package aimatchbridge

import (
	"testing"

	"agentic-agent/internal/aimatch"
	"agentic-agent/internal/telemetry"
)

func TestRequestAndResponseAreIndependent(t *testing.T) {
	request := FromStructure(
		"flow:request", aimatch.DirectionRequest, "chat",
		&telemetry.AIContentStructure{Format: "messages", Messages: []telemetry.AIMessagePreview{{
			Role: "user", Content: "send sk-proj-abcdefghijklmnop1234",
		}}},
		true, "",
	)
	response := FromStructure(
		"flow:response", aimatch.DirectionResponse, "chat",
		&telemetry.AIContentStructure{Format: "messages", Messages: []telemetry.AIMessagePreview{{
			Role: "assistant", Content: "ordinary answer",
		}}},
		true, "",
	)
	if request.Status != aimatch.CoverageComplete || len(request.Matches) != 1 {
		t.Fatalf("request match missing: %#v", request)
	}
	if response.Status != aimatch.CoverageComplete || len(response.Matches) != 0 {
		t.Fatalf("request content contaminated response: %#v", response)
	}
}

func TestIncompleteStructureNeverLooksClean(t *testing.T) {
	result := FromStructure(
		"flow:response", aimatch.DirectionResponse, "sse",
		&telemetry.AIContentStructure{Messages: []telemetry.AIMessagePreview{{
			Role: "assistant", Content: "captured prefix",
		}}},
		false, "stream_completion_not_observed",
	)
	if result.Status == aimatch.CoverageComplete || result.Reason != "stream_completion_not_observed" {
		t.Fatalf("incomplete response has final status: %#v", result)
	}
}
