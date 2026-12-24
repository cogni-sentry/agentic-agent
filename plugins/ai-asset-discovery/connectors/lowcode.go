package connectors

import (
	"encoding/json"
	"strings"
)

type genericCollection[T any] struct {
	Value []T `json:"value"`
}

type powerBot struct {
	BotID         string `json:"botid"`
	Name          string `json:"name"`
	Configuration string `json:"configuration"`
}

type powerBotComponent struct {
	ParentBotID   string `json:"_parentbotid_value"`
	ComponentType int    `json:"componenttype"`
	ComponentName string `json:"componenttypename"`
}

type powerFlowAction struct {
	Type               string `json:"type"`
	SwaggerOperationID string `json:"swaggerOperationId"`
	API                struct {
		Name string `json:"name"`
	} `json:"api"`
}

type powerFlow struct {
	Name       string `json:"name"`
	Properties struct {
		DisplayName          string         `json:"displayName"`
		State                string         `json:"state"`
		ConnectionReferences map[string]any `json:"connectionReferences"`
		DefinitionSummary    struct {
			Actions []powerFlowAction `json:"actions"`
		} `json:"definitionSummary"`
	} `json:"properties"`
}

type n8nWorkflow struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Active *bool  `json:"active"`
	Nodes  []struct {
		Type       string         `json:"type"`
		Name       string         `json:"name"`
		Parameters map[string]any `json:"parameters"`
	} `json:"nodes"`
}

type n8nExport struct {
	Data []n8nWorkflow `json:"data"`
}

func scanLowcode(root string) (Result, error) {
	result := newResult()
	found := false
	if data, present, err := readOptional(root, "power-platform/bots.json"); err != nil {
		result.issue("read Power Platform bots: %v", err)
	} else if present {
		found = true
		result.ScannedFiles = append(result.ScannedFiles, "power-platform/bots.json")
		if err := scanPowerBots(root, data, &result); err != nil {
			result.issue("parse Power Platform bots: %v", err)
		}
	}
	if data, present, err := readOptional(root, "power-platform/flows.json"); err != nil {
		result.issue("read Power Automate flows: %v", err)
	} else if present {
		found = true
		result.ScannedFiles = append(result.ScannedFiles, "power-platform/flows.json")
		if err := scanPowerFlows(data, &result); err != nil {
			result.issue("parse Power Automate flows: %v", err)
		}
	}
	if data, present, err := readOptional(root, "n8n/workflows.json"); err != nil {
		result.issue("read n8n workflows: %v", err)
	} else if present {
		found = true
		result.ScannedFiles = append(result.ScannedFiles, "n8n/workflows.json")
		if err := scanN8NWorkflows(data, &result); err != nil {
			result.issue("parse n8n workflows: %v", err)
		}
	}
	if !found {
		result.issue("low-code export contains no supported Power Platform or n8n files")
	}
	return result.finish(), nil
}

func scanPowerBots(root string, data []byte, result *Result) error {
	var collection genericCollection[powerBot]
	if err := decodeJSON(data, &collection); err != nil {
		return err
	}
	actions := make(map[string]bool)
	triggers := make(map[string]bool)
	if componentData, present, err := readOptional(root, "power-platform/botcomponents.json"); err != nil {
		return err
	} else if present {
		var components genericCollection[powerBotComponent]
		if err := decodeJSON(componentData, &components); err != nil {
			return err
		}
		for _, component := range components.Value {
			if strings.EqualFold(component.ComponentName, "Action") || component.ComponentType == 9 {
				actions[lowerTrim(component.ParentBotID)] = true
			}
			if strings.EqualFold(component.ComponentName, "Trigger") || component.ComponentType == 15 {
				triggers[lowerTrim(component.ParentBotID)] = true
			}
		}
	}
	for _, bot := range collection.Value {
		var config struct {
			Settings map[string]any `json:"settings"`
		}
		if err := json.Unmarshal([]byte(bot.Configuration), &config); err != nil {
			continue
		}
		settings := config.Settings
		orchestration := strings.EqualFold(stringValue(settings["GenerativeOrchestration"]), "Enabled") ||
			boolValue(settings["GenerativeActionsEnabled"])
		answers := boolValue(settings["GenerativeAnswersEnabled"])
		hasAction := actions[lowerTrim(bot.BotID)]
		hasTrigger := triggers[lowerTrim(bot.BotID)]
		label, evidence := "", ""
		if orchestration && (hasAction || hasTrigger) {
			label, evidence = LabelAgent, "generative orchestration with action or trigger components"
		} else if answers {
			label, evidence = LabelLLM, "generative answers without orchestration or action components"
		}
		if label != "" {
			result.add(Entity{
				Key: "bot:" + bot.BotID, Kind: "bot", Label: label, Name: bot.Name,
				Platform: "power-platform", Evidence: evidence,
			})
		}
	}
	return nil
}

func scanPowerFlows(data []byte, result *Result) error {
	var collection genericCollection[powerFlow]
	if err := decodeJSON(data, &collection); err != nil {
		return err
	}
	for _, flow := range collection.Value {
		agentEvidence, llmEvidence := "", ""
		for _, action := range flow.Properties.DefinitionSummary.Actions {
			apiName := lowerTrim(action.API.Name)
			operation := lowerTrim(action.SwaggerOperationID)
			switch {
			case strings.Contains(apiName, "microsoftcopilotstudio") && strings.Contains(operation, "invokeagent"):
				agentEvidence = "Power Automate InvokeAgent on Copilot Studio connector"
			case strings.Contains(apiName, "microsoftcopilotstudio"):
				llmEvidence = "Copilot Studio connector action without agent invocation"
			case strings.Contains(apiName, "openai") || strings.Contains(apiName, "azureopenai") || strings.Contains(apiName, "aibuilder"):
				llmEvidence = "AI model connector action without agent orchestration"
			}
		}
		if agentEvidence != "" {
			result.add(Entity{
				Key: "flow:" + flow.Name, Kind: "flow", Label: LabelAgent,
				Name: flow.Properties.DisplayName, Platform: "power-platform", Evidence: agentEvidence,
			})
		} else if llmEvidence != "" {
			result.add(Entity{
				Key: "flow:" + flow.Name, Kind: "flow", Label: LabelLLM,
				Name: flow.Properties.DisplayName, Platform: "power-platform", Evidence: llmEvidence,
			})
		}
	}
	return nil
}

func scanN8NWorkflows(data []byte, result *Result) error {
	var export n8nExport
	if err := decodeJSON(data, &export); err != nil {
		return err
	}
	for _, workflow := range export.Data {
		agentEvidence, llmEvidence := "", ""
		for _, node := range workflow.Nodes {
			nodeType := lowerTrim(node.Type)
			switch {
			case strings.Contains(nodeType, "langchain.agent"):
				agentEvidence = "n8n LangChain agent node with bound tools"
			case strings.HasSuffix(nodeType, ".mcptrigger"):
				agentEvidence = "n8n MCP trigger exposes workflow tools"
			case strings.HasSuffix(nodeType, ".mcpclienttool"):
				agentEvidence = "n8n MCP client tool bound to an agent"
			case strings.Contains(nodeType, "chainllm"), strings.Contains(nodeType, "openai"), strings.Contains(nodeType, "languagemodel"), strings.Contains(nodeType, "lmchat"):
				llmEvidence = "n8n model node without agent orchestration"
			case strings.HasSuffix(nodeType, "n8n-nodes-base.httprequest"):
				if urlValue, ok := node.Parameters["url"].(string); ok {
					host := hostname(urlValue)
					if identityLLMDomains[host] || host == "api.openai.com" || host == "api.anthropic.com" || strings.Contains(host, "openai") || strings.Contains(host, "anthropic") || strings.Contains(host, "googleapis.com") {
						llmEvidence = "n8n HTTP request directly invokes a model endpoint"
					}
				}
			}
		}
		label := ""
		if agentEvidence != "" {
			label = LabelAgent
		} else if llmEvidence != "" {
			label = LabelLLM
		}
		if label != "" {
			result.add(Entity{
				Key: "workflow:" + workflow.ID, Kind: "workflow", Label: label,
				Name: workflow.Name, Platform: "n8n", Evidence: firstNonEmpty(agentEvidence, llmEvidence),
			})
		}
	}
	return nil
}

func stringValue(value any) string {
	if typed, ok := value.(string); ok {
		return typed
	}
	return ""
}

func boolValue(value any) bool {
	if typed, ok := value.(bool); ok {
		return typed
	}
	return false
}
