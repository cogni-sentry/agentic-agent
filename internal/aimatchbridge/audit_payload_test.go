package aimatchbridge

import (
	"testing"

	"agentic-agent/internal/aimatch"
)

func TestFromAuditPayloadMatchesRequestAndResponseReportedToPlatform(t *testing.T) {
	const requestBody = `{
		"model":"test-model",
		"messages":[
			{"role":"system","content":"normal system instructions"},
			{"role":"user","content":"please inspect sk-proj-abcdefghijklmnop1234"}
		]
	}`
	request := FromAuditPayload(
		"request-1", aimatch.DirectionRequest, "openai-chat",
		[]byte(requestBody), nil,
		map[string][]string{"Content-Type": {"application/json"}}, nil,
		0, true, "",
	)
	if request.Status != aimatch.CoverageComplete ||
		request.Protocol != "openai-chat" ||
		len(request.Matches) != 1 ||
		request.Matches[0].RuleID != "secret.provider-token" {
		t.Fatalf("unexpected request result: %#v", request)
	}

	const responseBody = "" +
		"data: {\"type\":\"response.output_text.delta\",\"delta\":\"answer sk-proj-abc\"}\n\n" +
		"data: {\"type\":\"response.output_text.delta\",\"delta\":\"defghijklmnop1234 complete\"}\n\n" +
		"data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[]}}\n\n"
	response := FromAuditPayload(
		"response-1", aimatch.DirectionResponse, "openai-responses",
		[]byte(requestBody), []byte(responseBody),
		map[string][]string{"Content-Type": {"application/json"}},
		map[string][]string{"Content-Type": {"text/event-stream"}},
		200, true, "",
	)
	if response.Status != aimatch.CoverageComplete ||
		response.Protocol != "openai-responses" ||
		len(response.Matches) != 1 ||
		response.Matches[0].RuleID != "secret.provider-token" ||
		response.Matches[0].MatchedText != "sk-proj-abcdefghijklmnop1234" {
		t.Fatalf("unexpected response result: %#v", response)
	}
}

func TestFromAuditPayloadKeepsIncompleteReportedContentNonFinal(t *testing.T) {
	response := FromAuditPayload(
		"response-incomplete", aimatch.DirectionResponse, "test",
		nil, []byte(`{"output":[{"role":"assistant","content":"visible sk-proj-abcdefghijklmnop1234"}]}`),
		nil, map[string][]string{"Content-Type": {"application/json"}},
		200, false, "response_capture_truncated",
	)
	if response.Status != aimatch.CoverageIncomplete ||
		len(response.Matches) != 0 {
		t.Fatalf("incomplete report produced a final match: %#v", response)
	}
}
