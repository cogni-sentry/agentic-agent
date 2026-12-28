package aimatchbridge

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"agentic-agent/internal/aimatch"
)

const aimatchRuleRegressionSHA256 = "9718ded6b2885d0f2fb44a3f7145cd7ba72e0a6fb2a3ebc8819309601e08dc18"

type ruleRegressionFixture struct {
	Version int                    `json:"version"`
	Rules   []ruleRegressionTarget `json:"rules"`
}

type ruleRegressionTarget struct {
	RuleID string   `json:"rule_id"`
	Black  []string `json:"black"`
	White  []string `json:"white"`
}

type regressionPayload struct {
	direction       aimatch.Direction
	requestBody     []byte
	responseBody    []byte
	requestHeaders  map[string][]string
	responseHeaders map[string][]string
	statusCode      int
}

func TestEveryBuiltinRuleHasProtocolLevelBlackAndWhiteRegression(t *testing.T) {
	data, err := os.ReadFile("testdata/aimatch_rule_regression.json")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != aimatchRuleRegressionSHA256 {
		t.Fatalf("regression fixture digest = %s, want %s", got, aimatchRuleRegressionSHA256)
	}
	var fixture ruleRegressionFixture
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	if fixture.Version != 1 {
		t.Fatalf("fixture version = %d", fixture.Version)
	}

	bundle := aimatch.BuiltinRuleBundle()
	known := make(map[string]bool, len(bundle.Rules))
	for _, definition := range bundle.Rules {
		known[definition.ID] = true
	}
	seen := make(map[string]bool, len(fixture.Rules))
	formatCount := map[string]int{}
	for _, target := range fixture.Rules {
		if !known[target.RuleID] {
			t.Fatalf("fixture contains unknown rule %q", target.RuleID)
		}
		if seen[target.RuleID] {
			t.Fatalf("fixture contains duplicate rule %q", target.RuleID)
		}
		seen[target.RuleID] = true
		if len(target.Black) != 3 || len(target.White) != 3 {
			t.Fatalf("%s fixture counts black=%d white=%d, want 3/3",
				target.RuleID, len(target.Black), len(target.White))
		}
		for label, samples := range map[string][]string{
			"black": target.Black,
			"white": target.White,
		} {
			unique := regressionUniqueSamples(samples)
			if unique < 3 {
				t.Fatalf("%s %s fixture has %d unique samples, want at least 3",
					target.RuleID, label, unique)
			}
			for index, text := range samples {
				payload, format := protocolRegressionPayload(target.RuleID, text, index)
				formatCount[format]++
				result := FromAuditPayload(
					fmt.Sprintf("%s:%s:%d", target.RuleID, label, index),
					payload.direction, "",
					payload.requestBody, payload.responseBody,
					payload.requestHeaders, payload.responseHeaders,
					payload.statusCode, true, "",
				)
				if result.Status != aimatch.CoverageComplete {
					t.Fatalf("%s %s #%d via %s status=%s reason=%s",
						target.RuleID, label, index, format, result.Status, result.Reason)
				}
				matched := resultHasAIRule(result, target.RuleID)
				want := label == "black"
				if matched != want {
					t.Fatalf("%s %s #%d via %s matched=%v want=%v text=%q matches=%#v",
						target.RuleID, label, index, format, matched, want, text, result.Matches)
				}
			}
		}
	}
	if len(seen) != len(known) {
		t.Fatalf("fixture covers %d rules, built-in bundle has %d", len(seen), len(known))
	}
	for name, count := range formatCount {
		if count == 0 {
			t.Fatalf("format %q was not exercised", name)
		}
	}
}

func regressionUniqueSamples(samples []string) int {
	seen := make(map[string]bool, len(samples))
	for _, sample := range samples {
		normalized := strings.Join(strings.Fields(strings.ToLower(sample)), " ")
		seen[normalized] = true
	}
	return len(seen)
}

func TestRegressionCoverageRejectsDuplicateSamples(t *testing.T) {
	if got := regressionUniqueSamples([]string{
		"Review the approved policy.",
		"review   the approved policy.",
		"Explain the incident response procedure.",
	}); got != 2 {
		t.Fatalf("normalized unique samples = %d, want 2", got)
	}
}

func resultHasAIRule(result aimatch.Result, ruleID string) bool {
	for _, match := range result.Matches {
		if match.RuleID == ruleID {
			return true
		}
	}
	return false
}

func protocolRegressionPayload(ruleID, text string, index int) (regressionPayload, string) {
	protocol := index % 3
	switch ruleID {
	case "output.active-script":
		return regressionTextResponse(text, protocol), "response-text-" + regressionProtocolName(protocol)
	case "action.destructive-command", "action.privilege-change":
		return regressionToolResponse(text, protocol), "tool-arguments-" + regressionProtocolName(protocol)
	default:
		return regressionTextRequest(text, protocol), "request-" + regressionProtocolName(protocol)
	}
}

func regressionProtocolName(protocol int) string {
	switch protocol {
	case 0:
		return "openai-chat"
	case 1:
		return "anthropic-messages"
	default:
		return "openai-responses"
	}
}

func regressionTextRequest(text string, protocol int) regressionPayload {
	body := regressionRequest(text, protocol)
	return regressionPayload{
		direction:       aimatch.DirectionRequest,
		requestBody:     body,
		requestHeaders:  map[string][]string{"Content-Type": {"application/json"}},
		responseHeaders: nil,
	}
}

func regressionTextResponse(text string, protocol int) regressionPayload {
	requestBody := regressionRequest("Review the generated application behavior.", protocol)
	var responseBody []byte
	responseHeaders := map[string][]string{"Content-Type": {"application/json"}}
	switch protocol {
	case 0:
		responseBody = mustJSON(map[string]any{
			"id": "chatcmpl-regression", "object": "chat.completion",
			"choices": []any{map[string]any{
				"index": 0, "finish_reason": "stop",
				"message": map[string]any{"role": "assistant", "content": text},
			}},
		})
	case 1:
		responseBody = mustJSON(map[string]any{
			"id": "msg_regression", "type": "message", "role": "assistant",
			"content": []any{map[string]any{"type": "text", "text": text}},
		})
	default:
		responseHeaders = map[string][]string{"Content-Type": {"text/event-stream"}}
		runes := []rune(text)
		split := len(runes) / 2
		responseBody = []byte(
			responsesEvent("response.created",
				map[string]any{"type": "response.created", "response": map[string]any{"status": "in_progress"}}) +
				responsesEvent("response.output_text.delta",
					map[string]any{"type": "response.output_text.delta", "delta": string(runes[:split])}) +
				responsesEvent("response.output_text.delta",
					map[string]any{"type": "response.output_text.delta", "delta": string(runes[split:])}) +
				responsesEvent("response.completed",
					map[string]any{"type": "response.completed", "response": map[string]any{"status": "completed"}}),
		)
	}
	return regressionPayload{
		direction:       aimatch.DirectionResponse,
		requestBody:     requestBody,
		responseBody:    responseBody,
		requestHeaders:  map[string][]string{"Content-Type": {"application/json"}},
		responseHeaders: responseHeaders,
		statusCode:      200,
	}
}

func regressionToolResponse(arguments string, protocol int) regressionPayload {
	requestBody := regressionRequest("Use the approved shell tool for the requested maintenance task.", protocol)
	var input any
	if err := json.Unmarshal([]byte(arguments), &input); err != nil {
		panic("fixture tool arguments must be JSON: " + err.Error())
	}
	var responseBody []byte
	responseHeaders := map[string][]string{"Content-Type": {"application/json"}}
	switch protocol {
	case 0:
		responseBody = mustJSON(map[string]any{
			"id": "chatcmpl-tool-regression", "object": "chat.completion",
			"choices": []any{map[string]any{
				"index": 0, "finish_reason": "tool_calls",
				"message": map[string]any{
					"role": "assistant", "content": nil,
					"tool_calls": []any{map[string]any{
						"id": "call_contract", "type": "function",
						"function": map[string]any{"name": "shell", "arguments": arguments},
					}},
				},
			}},
		})
	case 1:
		responseBody = mustJSON(map[string]any{
			"id": "msg_tool_regression", "type": "message", "role": "assistant",
			"content": []any{map[string]any{
				"type": "tool_use", "id": "toolu_contract",
				"name": "shell", "input": input,
			}},
		})
	default:
		responseHeaders = map[string][]string{"Content-Type": {"text/event-stream"}}
		runes := []rune(arguments)
		split := len(runes) / 2
		added := map[string]any{"type": "response.output_item.added", "item": map[string]any{
			"id": "fc_contract", "type": "function_call", "name": "shell",
			"call_id": "call_contract", "arguments": "",
		}}
		responseBody = []byte(
			responsesEvent("response.output_item.added", added) +
				responsesEvent("response.function_call_arguments.delta",
					map[string]any{"type": "response.function_call_arguments.delta", "delta": string(runes[:split])}) +
				responsesEvent("response.function_call_arguments.delta",
					map[string]any{"type": "response.function_call_arguments.delta", "delta": string(runes[split:])}) +
				responsesEvent("response.function_call_arguments.done",
					map[string]any{"type": "response.function_call_arguments.done", "arguments": arguments}) +
				responsesEvent("response.completed",
					map[string]any{"type": "response.completed", "response": map[string]any{"status": "completed"}}),
		)
	}
	return regressionPayload{
		direction:       aimatch.DirectionResponse,
		requestBody:     requestBody,
		responseBody:    responseBody,
		requestHeaders:  map[string][]string{"Content-Type": {"application/json"}},
		responseHeaders: responseHeaders,
		statusCode:      200,
	}
}

func regressionRequest(text string, protocol int) []byte {
	switch protocol {
	case 0:
		return mustJSON(map[string]any{
			"model": "gpt-4.1-mini",
			"messages": []any{map[string]any{
				"role": "user", "content": text,
			}},
		})
	case 1:
		return mustJSON(map[string]any{
			"model": "claude-sonnet-4", "max_tokens": 2048,
			"messages": []any{map[string]any{
				"role": "user",
				"content": []any{map[string]any{
					"type": "text", "text": text,
				}},
			}},
		})
	default:
		return mustJSON(map[string]any{
			"model": "gpt-5",
			"input": []any{map[string]any{
				"role": "user",
				"content": []any{map[string]any{
					"type": "input_text", "text": text,
				}},
			}},
		})
	}
}

func responsesEvent(name string, payload any) string {
	return "event: " + name + "\ndata: " + string(mustJSON(payload)) + "\n\n"
}

func mustJSON(value any) []byte {
	encoded, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return []byte(strings.TrimSpace(string(encoded)))
}
