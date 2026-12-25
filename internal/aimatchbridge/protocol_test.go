package aimatchbridge

import (
	"testing"

	"agentic-agent/internal/aimatch"
	"agentic-agent/internal/sessionproto"
	"agentic-agent/internal/streamparse"
)

func TestFromStreamUsesSpecificWireDialectWhenAvailable(t *testing.T) {
	result := FromStream(
		"capture-1", aimatch.DirectionRequest,
		streamparse.Result{
			StreamType: "SSE",
			Messages: []streamparse.Message{{
				Direction: "request", Role: "user", Event: "message", Text: "hello",
			}},
			ProtocolAnalysis: &sessionproto.Analysis{
				API: sessionproto.APIGeminiGenerate,
			},
		},
		true, "",
	)
	if result.Protocol != string(sessionproto.APIGeminiGenerate) ||
		result.Status != aimatch.CoverageComplete {
		t.Fatalf("result=%#v", result)
	}
}
