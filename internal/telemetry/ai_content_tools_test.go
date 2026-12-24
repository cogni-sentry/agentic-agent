package telemetry

import (
	"strings"
	"testing"
)

func TestRequestStructureRetainsToolCallIDArgumentsAndToolResult(t *testing.T) {
	body := []byte(`{
		"model":"deepseek-flash",
		"messages":[
			{"role":"assistant","content":"先检查工作区", "tool_calls":[{
				"id":"call-17","type":"function",
				"function":{"name":"exec_command","arguments":"{\"cmd\":\"pwd && ls -la\"}"}
			}]},
			{"role":"tool","tool_call_id":"call-17","content":"file-a\nfile-b"}
		]
	}`)
	structure := RequestStructure(body)
	if structure == nil || len(structure.Messages) != 2 {
		t.Fatalf("structure = %#v", structure)
	}
	callMessage := structure.Messages[0]
	if callMessage.Role != "assistant" || len(callMessage.ToolCallDetails) != 1 {
		t.Fatalf("tool call message = %#v", callMessage)
	}
	call := callMessage.ToolCallDetails[0]
	if call.ID != "call-17" || call.Name != "exec_command" ||
		!strings.Contains(call.Arguments, `"cmd":"pwd && ls -la"`) {
		t.Fatalf("tool call detail = %#v", call)
	}
	result := structure.Messages[1]
	if result.Role != "tool" || result.Event != "tool_result" ||
		result.ToolUseID != "call-17" || !strings.Contains(result.Content, "file-a") {
		t.Fatalf("tool result message = %#v", result)
	}
}

func TestResponseStructureRetainsAnthropicToolUseArguments(t *testing.T) {
	body := []byte(`{
		"type":"message","role":"assistant","content":[
			{"type":"text","text":"开始检查"},
			{"type":"tool_use","id":"toolu_01","name":"bash","input":{"command":"git status --short"}}
		]
	}`)
	structure := ResponseStructure(body, "")
	if structure == nil || len(structure.Messages) == 0 {
		t.Fatalf("structure = %#v", structure)
	}
	var call *AIToolCallDetail
	for index := range structure.Messages {
		message := structure.Messages[index]
		if len(message.ToolCallDetails) > 0 {
			call = &message.ToolCallDetails[0]
			if message.Event != "tool_use" || message.ToolUseID != "toolu_01" {
				t.Fatalf("tool use message = %#v", message)
			}
		}
	}
	if call == nil || call.Name != "bash" ||
		!strings.Contains(call.Arguments, `"command"`) ||
		!strings.Contains(call.Arguments, `git status --short`) {
		t.Fatalf("tool detail = %#v", call)
	}
}

func TestResponseStructureAssemblesStreamedToolCallArguments(t *testing.T) {
	body := []byte(
		`data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call-stream-1","function":{"name":"weather","arguments":"{\"city\":"}}]}}]}` + "\n\n" +
			`data: {"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"杭州\"}"}}]}}]}` + "\n\n" +
			`data: [DONE]` + "\n\n",
	)
	structure := ResponseStructure(body, "")
	if structure == nil || len(structure.Messages) == 0 {
		t.Fatalf("structure = %#v", structure)
	}
	for _, message := range structure.Messages {
		for _, call := range message.ToolCallDetails {
			if call.ID == "call-stream-1" && call.Name == "weather" &&
				strings.Contains(call.Arguments, "杭州") {
				return
			}
		}
	}
	t.Fatalf("streamed tool call was lost: %#v", structure.Messages)
}
