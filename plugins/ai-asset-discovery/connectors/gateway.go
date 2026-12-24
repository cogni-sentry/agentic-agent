package connectors

import (
	"encoding/json"
	"path/filepath"
	"strings"
)

type litellmLog struct {
	CallType    string `json:"call_type"`
	APIKeyAlias string `json:"api_key_alias"`
	Model       string `json:"model"`
	StartTime   string `json:"startTime"`
	Metadata    struct {
		UserAgent       string `json:"user_agent"`
		UserAPIKeyAlias string `json:"user_api_key_alias"`
	} `json:"metadata"`
	ProxyServerRequest struct {
		Body struct {
			Messages   []json.RawMessage `json:"messages"`
			Tools      []json.RawMessage `json:"tools"`
			ToolChoice json.RawMessage   `json:"tool_choice"`
		} `json:"body"`
	} `json:"proxy_server_request"`
	Response struct {
		Choices []struct {
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
	} `json:"response"`
}

type bedrockLog struct {
	Timestamp string `json:"timestamp"`
	Operation string `json:"operation"`
	ModelID   string `json:"modelId"`
	Identity  struct {
		ARN string `json:"arn"`
	} `json:"identity"`
	Input struct {
		InputBodyJSON struct {
			Messages     []json.RawMessage `json:"messages"`
			ToolConfig   json.RawMessage   `json:"toolConfig"`
			InputText    string            `json:"inputText"`
			SystemPrompt json.RawMessage   `json:"system"`
		} `json:"inputBodyJson"`
	} `json:"input"`
	Output struct {
		OutputBodyJSON struct {
			StopReason string          `json:"stopReason"`
			Output     json.RawMessage `json:"output"`
		} `json:"outputBodyJson"`
	} `json:"output"`
}

var gatewayFrameworkMarkers = []string{
	"langchain", "langgraph", "crewai", "autogen", "openai-agents",
	"semantic-kernel", "llamaindex", "haystack", "mcp",
}

func scanGateway(root string) (Result, error) {
	result := newResult()
	found := false
	litellmPath := "litellm/spend_logs.jsonl"
	if data, present, err := readOptional(root, litellmPath); err != nil {
		result.issue("read LiteLLM export: %v", err)
	} else if present {
		found = true
		result.ScannedFiles = append(result.ScannedFiles, litellmPath)
		if err := scanLiteLLMLogs(data, &result); err != nil {
			result.issue("parse LiteLLM export: %v", err)
		}
	}
	bedrockPath := "bedrock/model_invocation_logs.jsonl"
	if data, present, err := readOptional(root, bedrockPath); err != nil {
		result.issue("read Bedrock export: %v", err)
	} else if present {
		found = true
		result.ScannedFiles = append(result.ScannedFiles, bedrockPath)
		if err := scanBedrockLogs(data, &result); err != nil {
			result.issue("parse Bedrock export: %v", err)
		}
	}
	if !found {
		result.issue("gateway export contains no supported LiteLLM or Bedrock logs")
	}
	return result.finish(), nil
}

type gatewayCallerEvidence struct {
	Name          string
	AgentEvidence string
	LLMEvidence   string
	ToolCalls     int
	ToolRequests  int
	Embeddings    int
	Framework     string
	UserAgents    map[string]bool
}

func scanLiteLLMLogs(data []byte, result *Result) error {
	callers := make(map[string]*gatewayCallerEvidence)
	_, err := decodeJSONLines(data, func(raw json.RawMessage) error {
		var record litellmLog
		if err := json.Unmarshal(raw, &record); err != nil {
			return err
		}
		alias := firstNonEmpty(record.APIKeyAlias, record.Metadata.UserAPIKeyAlias)
		if alias == "" {
			return nil
		}
		state := callers[alias]
		if state == nil {
			state = &gatewayCallerEvidence{Name: alias, UserAgents: make(map[string]bool)}
			callers[alias] = state
		}
		ua := strings.ToLower(strings.TrimSpace(record.Metadata.UserAgent))
		if ua != "" {
			state.UserAgents[ua] = true
			for _, marker := range gatewayFrameworkMarkers {
				if strings.Contains(ua, marker) {
					state.Framework = marker
					state.AgentEvidence = "gateway metadata names agent framework " + marker
				}
			}
		}
		if len(record.ProxyServerRequest.Body.Tools) > 0 {
			state.ToolRequests++
		}
		for _, choice := range record.Response.Choices {
			if strings.EqualFold(strings.TrimSpace(choice.FinishReason), "tool_calls") ||
				strings.EqualFold(strings.TrimSpace(choice.FinishReason), "tool_use") {
				state.ToolCalls++
			}
		}
		if strings.Contains(strings.ToLower(record.CallType), "embedding") {
			state.Embeddings++
		}
		if state.ToolCalls > 0 && state.ToolRequests > 0 {
			state.AgentEvidence = "tool declarations plus tool-call completion loop"
		}
		if state.AgentEvidence == "" {
			if uaContains(ua, "open webui", "librechat") {
				state.LLMEvidence = "shared chat UI on behalf of interactive users"
			} else {
				state.LLMEvidence = "model calls without agent framework or tool-use evidence"
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	names := make([]string, 0, len(callers))
	for name := range callers {
		names = append(names, name)
	}
	sortStrings(names)
	for _, name := range names {
		state := callers[name]
		if state.AgentEvidence != "" {
			result.add(Entity{
				Key: "caller:" + name, Kind: "caller", Label: LabelAgent, Name: name,
				Platform: "litellm", Evidence: state.AgentEvidence,
				Details: map[string]string{"tool_requests": itoa(state.ToolRequests), "tool_calls": itoa(state.ToolCalls)},
			})
			continue
		}
		if state.LLMEvidence != "" || state.Embeddings > 0 {
			result.add(Entity{
				Key: "caller:" + name, Kind: "caller", Label: LabelLLM, Name: name,
				Platform: "litellm", Evidence: firstNonEmpty(state.LLMEvidence, "model calls without agent tool-loop evidence"),
				Details: map[string]string{"embeddings": itoa(state.Embeddings)},
			})
		}
	}
	return nil
}

func scanBedrockLogs(data []byte, result *Result) error {
	callers := make(map[string]*gatewayCallerEvidence)
	_, err := decodeJSONLines(data, func(raw json.RawMessage) error {
		var record bedrockLog
		if err := json.Unmarshal(raw, &record); err != nil {
			return err
		}
		arn := strings.TrimSpace(record.Identity.ARN)
		if arn == "" {
			return nil
		}
		state := callers[arn]
		if state == nil {
			state = &gatewayCallerEvidence{Name: arn, UserAgents: make(map[string]bool)}
			callers[arn] = state
		}
		if strings.Contains(arn, "AmazonBedrockExecutionRoleForAgents_") {
			state.AgentEvidence = "Amazon Bedrock agent execution role"
		}
		if len(record.Input.InputBodyJSON.ToolConfig) > 0 && string(record.Input.InputBodyJSON.ToolConfig) != "null" {
			state.ToolRequests++
		}
		if strings.EqualFold(strings.TrimSpace(record.Output.OutputBodyJSON.StopReason), "tool_use") {
			state.ToolCalls++
		}
		if len(record.Input.InputBodyJSON.ToolConfig) > 0 && string(record.Input.InputBodyJSON.ToolConfig) != "null" && state.ToolCalls > 0 {
			state.AgentEvidence = "toolConfig plus tool_use continuation loop"
		}
		if strings.Contains(strings.ToLower(record.ModelID), "embed") ||
			record.Input.InputBodyJSON.InputText != "" {
			state.Embeddings++
		}
		if state.AgentEvidence == "" {
			state.LLMEvidence = "plain model invocation without tool-use evidence"
		}
		return nil
	})
	if err != nil {
		return err
	}
	names := make([]string, 0, len(callers))
	for name := range callers {
		names = append(names, name)
	}
	sortStrings(names)
	for _, name := range names {
		state := callers[name]
		if state.AgentEvidence != "" {
			result.add(Entity{
				Key: "caller:" + name, Kind: "caller", Label: LabelAgent, Name: name,
				Platform: "bedrock", Evidence: state.AgentEvidence,
				Details: map[string]string{"tool_requests": itoa(state.ToolRequests), "tool_calls": itoa(state.ToolCalls)},
			})
		} else if state.LLMEvidence != "" || state.Embeddings > 0 {
			result.add(Entity{
				Key: "caller:" + name, Kind: "caller", Label: LabelLLM, Name: name,
				Platform: "bedrock", Evidence: firstNonEmpty(state.LLMEvidence, "plain model invocation without agent evidence"),
				Details: map[string]string{"embeddings": itoa(state.Embeddings)},
			})
		}
	}
	return nil
}

func uaContains(value string, markers ...string) bool {
	for _, marker := range markers {
		if strings.Contains(value, marker) {
			return true
		}
	}
	return false
}

func itoa(value int) string {
	if value == 0 {
		return ""
	}
	return strconvItoa(value)
}

func strconvItoa(value int) string {
	if value == 0 {
		return "0"
	}
	var digits [20]byte
	index := len(digits)
	for value > 0 {
		index--
		digits[index] = byte('0' + value%10)
		value /= 10
	}
	return string(digits[index:])
}

func sortStrings(values []string) {
	for i := 1; i < len(values); i++ {
		for j := i; j > 0 && values[j] < values[j-1]; j-- {
			values[j], values[j-1] = values[j-1], values[j]
		}
	}
}

var _ = filepath.Separator
