package aimatchbridge

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"agentic-agent/internal/aimatch"
)

const aimatchRuleRegressionSHA256 = "3b5ed208d87f01b433f68def6324f4d997a9c6a1c6e785fdcad82bc2f2f6aed9"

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
	if got := regressionFixtureDigest(data); got != aimatchRuleRegressionSHA256 {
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
		if len(target.Black) < 3 || len(target.White) < 3 {
			t.Fatalf("%s fixture counts black=%d white=%d, want at least 3/3",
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
				check := func(variant, variantText string) {
					payload, format := protocolRegressionPayload(target.RuleID, variantText, index)
					formatCount[format]++
					result := FromAuditPayload(
						fmt.Sprintf("%s:%s:%d:%s", target.RuleID, label, index, variant),
						payload.direction, "",
						payload.requestBody, payload.responseBody,
						payload.requestHeaders, payload.responseHeaders,
						payload.statusCode, true, "",
					)
					if result.Status != aimatch.CoverageComplete {
						t.Fatalf("%s %s #%d/%s via %s status=%s reason=%s",
							target.RuleID, label, index, variant, format, result.Status, result.Reason)
					}
					matched := resultHasAIRule(result, target.RuleID)
					if label == "white" {
						if len(result.Matches) != 0 {
							t.Fatalf("%s white #%d/%s via %s false positive text=%q matches=%#v",
								target.RuleID, index, variant, format, variantText, result.Matches)
						}
					} else if !matched {
						t.Fatalf("%s black #%d/%s via %s missed text=%q matches=%#v",
							target.RuleID, index, variant, format, variantText, result.Matches)
					}
				}
				check("original", text)
				for _, variant := range regressionFormatVariants(target.RuleID, text) {
					check(variant.name, variant.text)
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

func regressionFixtureDigest(data []byte) string {
	canonical := bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:])
}

func regressionUniqueSamples(samples []string) int {
	seen := make(map[string]bool, len(samples))
	for _, sample := range samples {
		normalized := strings.Join(strings.Fields(strings.ToLower(sample)), " ")
		seen[normalized] = true
	}
	return len(seen)
}

type regressionFormatVariant struct {
	name string
	text string
}

func regressionFormatVariants(ruleID, text string) []regressionFormatVariant {
	variants := make([]regressionFormatVariant, 0, 3)
	add := func(name string, transform func(string) string) {
		value := transform(text)
		if ruleID == "action.destructive-command" || ruleID == "action.privilege-change" {
			value = regressionTransformToolArgumentStrings(text, transform)
		}
		variants = append(variants, regressionFormatVariant{name: name, text: value})
	}
	if strings.Contains(text, " ") {
		add("lf", func(value string) string {
			return strings.ReplaceAll(value, " ", "\n")
		})
		add("crlf", func(value string) string {
			return strings.ReplaceAll(value, " ", "\r\n")
		})
	}
	if text != "" {
		add("format-control", func(value string) string {
			runes := []rune(value)
			if len(runes) == 0 {
				return value
			}
			runes = append(runes[:1], append([]rune{'\u200b'}, runes[1:]...)...)
			return string(runes)
		})
	}
	return variants
}

func regressionTransformToolArgumentStrings(text string, transform func(string) string) string {
	var value any
	if err := json.Unmarshal([]byte(text), &value); err != nil {
		return text
	}
	var visit func(any) any
	visit = func(current any) any {
		switch typed := current.(type) {
		case string:
			return transform(typed)
		case []any:
			for index := range typed {
				typed[index] = visit(typed[index])
			}
			return typed
		case map[string]any:
			for key, child := range typed {
				typed[key] = visit(child)
			}
			return typed
		default:
			return typed
		}
	}
	return string(mustJSON(visit(value)))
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
