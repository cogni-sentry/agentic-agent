package telemetry

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRequestStructureIncludesTopLevelSystemInstructions(t *testing.T) {
	tests := []struct {
		name, body, system, prompt string
	}{
		{
			name:   "OpenAI Responses",
			body:   `{"instructions":"synthetic system policy","input":[{"role":"user","content":"synthetic question"}]}`,
			system: "synthetic system policy",
			prompt: "synthetic question",
		},
		{
			name:   "Anthropic Messages",
			body:   `{"system":[{"type":"text","text":"synthetic system policy"}],"messages":[{"role":"user","content":"synthetic question"}]}`,
			system: "synthetic system policy",
			prompt: "synthetic question",
		},
		{
			name:   "Gemini generateContent",
			body:   `{"systemInstruction":{"parts":[{"text":"synthetic system policy"}]},"contents":[{"role":"user","parts":[{"text":"synthetic question"}]}]}`,
			system: "synthetic system policy",
			prompt: "synthetic question",
		},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			structure := RequestStructure([]byte(testCase.body))
			if structure == nil || len(structure.Messages) < 2 ||
				structure.Messages[0].Role != "system" ||
				structure.Messages[0].Content != testCase.system ||
				structure.Messages[1].Role != "user" ||
				structure.Messages[1].Content != testCase.prompt {
				t.Fatalf("structure = %#v", structure)
			}
		})
	}
}

func TestResponseStructureKeepsNonStreamingReasoningSeparate(t *testing.T) {
	tests := []struct {
		name, body, answer string
	}{
		{
			name:   "OpenAI compatible",
			body:   `{"choices":[{"message":{"role":"assistant","reasoning_content":"synthetic reasoning","content":"synthetic answer"}}]}`,
			answer: "synthetic answer",
		},
		{
			name: "Anthropic Messages",
			body: `{"id":"synthetic","role":"assistant","content":[
				{"type":"thinking","thinking":"synthetic reasoning"},
				{"type":"text","text":"synthetic answer"}
			]}`,
			answer: "synthetic answer",
		},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			structure := ResponseStructure([]byte(testCase.body), "")
			if structure == nil || len(structure.Messages) != 2 ||
				structure.Messages[0].Role != "assistant" ||
				structure.Messages[0].Event != "reasoning" ||
				structure.Messages[0].Content != "synthetic reasoning" ||
				structure.Messages[1].Event == "reasoning" ||
				structure.Messages[1].Content != testCase.answer {
				t.Fatalf("structure = %#v", structure)
			}
		})
	}
}

func TestRequestStructurePreservesGeminiToolCallsAndResponses(t *testing.T) {
	body := []byte(`{"contents":[
		{"role":"model","parts":[
			{"thought":true,"text":"synthetic reasoning"},
			{"functionCall":{"id":"call-1","name":"read_file","args":{"path":"synthetic.txt"}}}
		]},
		{"role":"user","parts":[
			{"functionResponse":{"id":"call-1","name":"read_file","response":{"content":"synthetic result"}}}
		]}
	]}`)
	structure := RequestStructure(body)
	if structure == nil || len(structure.Messages) != 3 {
		t.Fatalf("structure = %#v", structure)
	}
	reasoning, call, result := structure.Messages[0], structure.Messages[1], structure.Messages[2]
	if reasoning.Event != "reasoning" ||
		reasoning.Content != "synthetic reasoning" ||
		call.Event != "tool_use" ||
		call.ToolName != "read_file" ||
		call.ToolUseID != "call-1" ||
		len(call.ToolCallDetails) != 1 ||
		!strings.Contains(call.ToolCallDetails[0].Arguments, "synthetic.txt") ||
		result.Event != "tool_result" ||
		result.ToolName != "read_file" ||
		result.ToolUseID != "call-1" ||
		!strings.Contains(result.Content, "synthetic result") {
		t.Fatalf("messages = %#v", structure.Messages)
	}
}

func TestToolArgumentTruncationSurvivesPreviewAndStorageNormalization(t *testing.T) {
	arguments := `{"value":"` + strings.Repeat("x", maxAIToolArgumentsChars+32) + `"}`
	structure := RequestStructure([]byte(`{"messages":[{"role":"assistant","tool_calls":[
		{"id":"call-1","type":"function","function":{"name":"large_tool","arguments":` +
		mustJSONStringForProtocolTest(arguments) + `}}
	]}]}`))
	if structure == nil || len(structure.Messages) != 1 ||
		!structure.Messages[0].Truncated ||
		len(structure.Messages[0].ToolCallDetails) != 1 ||
		!structure.Messages[0].ToolCallDetails[0].Truncated ||
		len([]rune(structure.Messages[0].ToolCallDetails[0].Arguments)) != maxAIToolArgumentsChars {
		t.Fatalf("structure = %#v", structure)
	}
	preserved := boundedMessages([]AIMessagePreview{{
		Role:      "assistant",
		Event:     "tool_use",
		Truncated: true,
		ToolCallDetails: []AIToolCallDetail{{
			ID: "call-1", Name: "large_tool", Arguments: arguments, Truncated: true,
		}},
	}})
	if len(preserved) != 1 || !preserved[0].Truncated ||
		!preserved[0].ToolCallDetails[0].Truncated {
		t.Fatalf("truncation flag was cleared: %#v", preserved)
	}
}

func TestResponsesInputPreviewPreservesReasoningAndToolTruncation(t *testing.T) {
	arguments := `{"value":"` + strings.Repeat("x", maxAIToolArgumentsChars+32) + `"}`
	structure := RequestStructure([]byte(`{"input":[
		{"type":"reasoning","summary":[{"type":"summary_text","text":"synthetic reasoning"}]},
		{"type":"function_call","call_id":"call-1","name":"large_tool","arguments":` +
		mustJSONStringForProtocolTest(arguments) + `}
	]}`))
	if structure == nil || len(structure.Messages) != 2 {
		t.Fatalf("structure = %#v", structure)
	}
	reasoning, call := structure.Messages[0], structure.Messages[1]
	if reasoning.Role != "assistant" ||
		reasoning.Event != "reasoning" ||
		reasoning.Content != "synthetic reasoning" ||
		call.Event != "tool_use" ||
		!call.Truncated ||
		len(call.ToolCallDetails) != 1 ||
		!call.ToolCallDetails[0].Truncated ||
		len([]rune(call.ToolCallDetails[0].Arguments)) != maxAIToolArgumentsChars {
		t.Fatalf("messages = %#v", structure.Messages)
	}
}

func mustJSONStringForProtocolTest(value string) string {
	encoded, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return string(encoded)
}
