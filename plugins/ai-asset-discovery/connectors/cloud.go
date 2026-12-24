package connectors

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func scanCloud(root string) (Result, error) {
	result := newResult()
	found := false
	awsRoot := filepath.Join(root, "aws")
	if info, err := os.Stat(awsRoot); err == nil && info.IsDir() {
		found = true
		if err := scanAWS(awsRoot, &result); err != nil {
			result.issue("scan AWS export: %v", err)
		}
	}
	if err := scanCloudAudit(root, &result); err != nil {
		result.issue("scan CloudTrail export: %v", err)
	}
	containerFiles := []struct {
		path    string
		surface string
	}{
		{"kubernetes/workloads.json", "kubernetes"},
		{"docker/containers.json", "docker"},
		{"docker/images.json", "docker"},
		{"podman/containers.json", "podman"},
		{"podman/images.json", "podman"},
	}
	for _, item := range containerFiles {
		data, present, err := readOptional(root, item.path)
		if err != nil {
			result.issue("read %s: %v", item.path, err)
			continue
		}
		if !present {
			continue
		}
		found = true
		result.ScannedFiles = append(result.ScannedFiles, filepath.ToSlash(item.path))
		if err := scanContainerExport(item.surface, data, &result); err != nil {
			result.issue("parse %s: %v", item.path, err)
		}
	}
	if !found {
		result.issue("cloud export contains no supported AWS, Kubernetes, Docker or Podman files")
	}
	return result.finish(), nil
}

func scanAWS(root string, result *Result) error {
	context := cloudContext(root)
	agents := make(map[string]string)
	knowledgeBases := make(map[string]string)
	runtimes := make(map[string]string)
	gateways := make(map[string]string)
	if err := visitAWSJSON(root, result, "bedrock-agent/list-agents.json", func(item map[string]any) {
		arn := stringField(item, "agentArn")
		if arn == "" {
			if id := stringField(item, "agentId"); id != "" {
				arn = fmt.Sprintf("arn:aws:bedrock:%s:%s:agent/%s", context.Region, context.Account, id)
			}
		}
		if arn != "" {
			agents[arn] = stringField(item, "agentName")
		}
	}); err != nil {
		return err
	}
	if err := visitAWSJSON(root, result, "bedrock-agent/list-knowledge-bases.json", func(item map[string]any) {
		arn := stringField(item, "knowledgeBaseArn")
		if arn == "" {
			arn = stringField(item, "knowledgeBaseId")
		}
		if arn != "" && !strings.HasPrefix(arn, "arn:") {
			arn = "arn:aws:bedrock:us-east-1:123456789012:knowledge-base/" + arn
		}
		knowledgeBases[arn] = stringField(item, "name")
	}); err != nil {
		return err
	}
	if err := visitAWSJSON(root, result, "bedrock-agentcore-control/list-agent-runtimes.json", func(item map[string]any) {
		if arn := stringField(item, "agentRuntimeArn"); arn != "" {
			runtimes[arn] = stringField(item, "agentRuntimeName")
		}
	}); err != nil {
		return err
	}
	if err := visitAWSJSON(root, result, "bedrock-agentcore-control/list-gateways.json", func(item map[string]any) {
		if arn := stringField(item, "gatewayArn"); arn != "" {
			gateways[arn] = stringField(item, "name")
		}
	}); err != nil {
		return err
	}
	for arn, name := range agents {
		result.add(Entity{Key: "resource:" + arn, Kind: "resource", Label: LabelAgent, Name: name, Platform: "aws", Evidence: "Bedrock managed agent"})
	}
	for arn, name := range knowledgeBases {
		result.add(Entity{Key: "resource:" + arn, Kind: "resource", Label: LabelLLM, Name: name, Platform: "aws", Evidence: "Bedrock knowledge base backed by an embedding model"})
	}
	for arn, name := range runtimes {
		result.add(Entity{Key: "resource:" + arn, Kind: "resource", Label: LabelAgent, Name: name, Platform: "aws", Evidence: "AgentCore managed agent runtime"})
	}
	for arn, name := range gateways {
		result.add(Entity{Key: "resource:" + arn, Kind: "resource", Label: LabelAgent, Name: name, Platform: "aws", Evidence: "AgentCore gateway exposing MCP tools"})
	}
	if data, present, err := readOptional(root, "lambda/list-functions.json"); err != nil {
		return err
	} else if present {
		result.ScannedFiles = append(result.ScannedFiles, "aws/lambda/list-functions.json")
		var collection struct {
			Functions []struct {
				FunctionName string `json:"FunctionName"`
				FunctionARN  string `json:"FunctionArn"`
				Environment  struct {
					Variables map[string]string `json:"Variables"`
				} `json:"Environment"`
			} `json:"Functions"`
		}
		if err := decodeJSON(data, &collection); err != nil {
			return err
		}
		for _, function := range collection.Functions {
			label, evidence := classifyLambda(function.Environment.Variables)
			if label != "" {
				result.add(Entity{Key: "resource:" + function.FunctionARN, Kind: "resource", Label: label, Name: function.FunctionName, Platform: "aws", Evidence: evidence})
			}
		}
	}
	return scanSageMaker(root, result)
}

// scanCloudAudit aggregates CloudTrail management events by principal. It
// reads both raw event JSON/JSONL and LookupEvents wrapper entries. The export
// contract intentionally projects only operation names, model IDs and a
// bounded user-agent name; request parameters, response bodies and credentials
// are never retained.
func scanCloudAudit(root string, result *Result) error {
	data, present, err := readOptional(root, "aws/cloudtrail/lookup-events.json")
	if err != nil || !present {
		return err
	}
	result.ScannedFiles = append(result.ScannedFiles, "aws/cloudtrail/lookup-events.json")
	type caller struct {
		events int
		models map[string]bool
		ops    map[string]bool
		agents map[string]bool
		errors int
	}
	callers := make(map[string]*caller)
	visit := func(raw map[string]any) {
		event := raw
		if detail, ok := raw["CloudTrailEvent"].(string); ok && strings.TrimSpace(detail) != "" {
			var decoded map[string]any
			if json.Unmarshal([]byte(detail), &decoded) != nil {
				return
			}
			event = decoded
		}
		name := strings.TrimSpace(stringField(event, "eventName"))
		source := strings.TrimSpace(stringField(event, "eventSource"))
		if !cloudAIEvent(name, source) {
			return
		}
		identity, _ := event["userIdentity"].(map[string]any)
		principal := firstNonEmpty(stringField(identity, "arn"), stringField(identity, "principalId"), stringField(event, "principal"))
		if principal == "" {
			return
		}
		request, _ := event["requestParameters"].(map[string]any)
		model := firstNonEmpty(stringField(request, "modelId"), stringField(request, "agentId"), stringField(event, "modelId"))
		userAgent := strings.TrimSpace(stringField(event, "userAgent"))
		state := callers[principal]
		if state == nil {
			state = &caller{models: make(map[string]bool), ops: make(map[string]bool), agents: make(map[string]bool)}
			callers[principal] = state
		}
		state.events++
		if model != "" {
			state.models[model] = true
		}
		state.ops[name] = true
		if userAgent != "" && len(userAgent) <= 256 {
			state.agents[userAgent] = true
		}
		if stringField(event, "errorCode") != "" {
			state.errors++
		}
	}
	var document any
	if json.Unmarshal(data, &document) == nil {
		switch value := document.(type) {
		case []any:
			for _, item := range value {
				if mapped, ok := item.(map[string]any); ok {
					visit(mapped)
				}
			}
		case map[string]any:
			if items, ok := value["Events"].([]any); ok {
				for _, item := range items {
					if mapped, ok := item.(map[string]any); ok {
						visit(mapped)
					}
				}
			} else {
				visit(value)
			}
		default:
			result.issue("CloudTrail export is not an event object or array")
			return nil
		}
	} else {
		if _, err := decodeJSONLines(data, func(raw json.RawMessage) error {
			var item map[string]any
			if json.Unmarshal(raw, &item) == nil {
				visit(item)
			}
			return nil
		}); err != nil {
			return err
		}
	}
	for principal, state := range callers {
		if state.events == 0 {
			continue
		}
		agent := LabelLLM
		evidence := fmt.Sprintf("%d AI API event(s)", state.events)
		for op := range state.ops {
			if strings.HasPrefix(op, "InvokeAgent") || op == "InvokeFlow" || op == "InvokeInlineAgent" || op == "InvokeAgentRuntime" {
				agent = LabelAgent
				break
			}
		}
		result.add(Entity{
			Key: "caller:" + principal, Kind: "caller", Label: agent,
			Name: principal, Platform: "aws",
			Evidence: evidence,
			Details: map[string]string{
				"events":      itoa(state.events),
				"models":      strings.Join(sortedKeys(state.models), ","),
				"operations":  strings.Join(sortedKeys(state.ops), ","),
				"user_agents": strings.Join(sortedKeys(state.agents), ","),
				"errors":      itoa(state.errors),
				"liveness":    "active",
			},
		})
	}
	return nil
}

func cloudAIEvent(name, source string) bool {
	name = strings.TrimSpace(name)
	if name == "" {
		return false
	}
	if source == "" {
		return cloudAIOperation(name)
	}
	service := strings.ToLower(strings.SplitN(source, ".", 2)[0])
	switch service {
	case "bedrock", "sagemaker", "q", "qbusiness", "lex", "kendra", "codewhisperer":
		return cloudAIOperation(name) || service == "bedrock" || service == "sagemaker"
	}
	return false
}

func cloudAIOperation(name string) bool {
	switch name {
	case "InvokeModel", "InvokeModelWithResponseStream", "Converse", "ConverseStream",
		"InvokeAgent", "InvokeFlow", "InvokeInlineAgent", "InvokeAgentRuntime",
		"RetrieveAndGenerate", "InvokeEndpoint", "ChatSync", "RecognizeText", "StartConversation", "Query":
		return true
	}
	return false
}

func scanSageMaker(root string, result *Result) error {
	entries, err := os.ReadDir(filepath.Join(root, "sagemaker"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	type modelInfo struct {
		Image string
		Env   map[string]string
	}
	models := make(map[string]modelInfo)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasPrefix(entry.Name(), "describe-model.") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(root, "sagemaker", entry.Name()))
		if err != nil {
			return err
		}
		var model struct {
			ModelName        string `json:"ModelName"`
			ModelARN         string `json:"ModelArn"`
			PrimaryContainer struct {
				Image       string            `json:"Image"`
				Environment map[string]string `json:"Environment"`
			} `json:"PrimaryContainer"`
		}
		if err := json.Unmarshal(data, &model); err != nil {
			return err
		}
		models[model.ModelName] = modelInfo{Image: model.PrimaryContainer.Image, Env: model.PrimaryContainer.Environment}
	}
	if len(models) == 0 {
		return nil
	}
	data, present, err := readOptional(root, "sagemaker/list-endpoints.json")
	if err != nil || !present {
		return err
	}
	var endpoints struct {
		Endpoints []struct {
			EndpointARN        string `json:"EndpointArn"`
			EndpointName       string `json:"EndpointName"`
			EndpointConfigName string `json:"EndpointConfigName"`
		} `json:"Endpoints"`
	}
	if err := decodeJSON(data, &endpoints); err != nil {
		return err
	}
	type endpointConfig struct {
		Models []string `json:"Models"`
	}
	configs := make(map[string]endpointConfig)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasPrefix(entry.Name(), "describe-endpoint-config.") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(root, "sagemaker", entry.Name()))
		if err != nil {
			continue
		}
		var config struct {
			EndpointConfigName string `json:"EndpointConfigName"`
			ProductionVariants []struct {
				ModelName string `json:"ModelName"`
			} `json:"ProductionVariants"`
		}
		if json.Unmarshal(data, &config) != nil {
			continue
		}
		names := make([]string, 0, len(config.ProductionVariants))
		for _, variant := range config.ProductionVariants {
			names = append(names, variant.ModelName)
		}
		configs[config.EndpointConfigName] = endpointConfig{Models: names}
	}
	for _, endpoint := range endpoints.Endpoints {
		evidence := ""
		config := configs[endpoint.EndpointConfigName]
		for _, modelName := range config.Models {
			model := models[modelName]
			image := strings.ToLower(model.Image + " " + model.Env["HF_MODEL_ID"])
			if strings.Contains(image, "huggingface") || strings.Contains(image, "text-generation-inference") || strings.Contains(image, "vllm") || strings.Contains(image, "tgi") || model.Env["HF_MODEL_ID"] != "" {
				evidence = "SageMaker endpoint serves a generative model runtime"
				break
			}
		}
		if evidence != "" {
			result.add(Entity{Key: "resource:" + endpoint.EndpointARN, Kind: "resource", Label: LabelLLM, Name: endpoint.EndpointName, Platform: "aws", Evidence: evidence})
		}
	}
	return nil
}

type inferredCloudContext struct {
	Account string
	Region  string
}

func cloudContext(root string) inferredCloudContext {
	context := inferredCloudContext{Account: "123456789012", Region: "us-east-1"}
	if data, present, err := readOptional(root, "sts/get-caller-identity.json"); err == nil && present {
		var identity struct {
			Account string `json:"Account"`
		}
		if json.Unmarshal(data, &identity) == nil && identity.Account != "" {
			context.Account = identity.Account
		}
	}
	_ = filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		parts := strings.Split(string(data), "arn:aws:")
		for _, part := range parts[1:] {
			fields := strings.SplitN(part, ":", 4)
			if len(fields) >= 2 && fields[1] != "" {
				context.Region = fields[1]
				return filepath.SkipAll
			}
		}
		return nil
	})
	return context
}

func classifyLambda(variables map[string]string) (string, string) {
	has := func(keys ...string) bool {
		for _, key := range keys {
			for name := range variables {
				if strings.EqualFold(name, key) {
					return true
				}
			}
		}
		return false
	}
	if has("BEDROCK_AGENT_ID", "BEDROCK_AGENT_ALIAS_ID", "AGENT_RUNTIME_ARN", "OPENAI_AGENTS_DISABLE_TRACING") {
		return LabelAgent, "Lambda environment binds a managed agent"
	}
	// Framework tracing and telemetry variables are emitted by the app's
	// orchestration runtime. They only establish an agent when paired with a
	// model-provider credential; either signal alone remains ambiguous.
	framework := has("LANGCHAIN_TRACING_V2", "LANGCHAIN_PROJECT", "CREWAI_TELEMETRY_OPT_OUT", "CREWAI_DISABLE_TELEMETRY", "LANGGRAPH_TRACING")
	provider := has("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY", "AWS_BEDROCK_MODEL_ID")
	if framework && provider {
		return LabelAgent, "Lambda environment combines an agent framework with a model provider"
	}
	if has("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY", "AWS_BEDROCK_MODEL_ID", "MODEL") {
		return LabelLLM, "Lambda environment invokes a model provider without agent binding"
	}
	return "", ""
}

func visitAWSJSON(root string, result *Result, relative string, visit func(map[string]any)) error {
	data, present, err := readOptional(root, relative)
	if err != nil || !present {
		return err
	}
	result.ScannedFiles = append(result.ScannedFiles, "aws/"+relative)
	var object map[string]any
	if err := json.Unmarshal(data, &object); err != nil {
		return err
	}
	for _, value := range object {
		items, ok := value.([]any)
		if !ok {
			continue
		}
		for _, item := range items {
			if mapped, ok := item.(map[string]any); ok {
				visit(mapped)
			}
		}
	}
	return nil
}

func stringField(item map[string]any, key string) string {
	value, _ := item[key].(string)
	return strings.TrimSpace(value)
}

// scanContainerExport reads Kubernetes list exports and Docker/Podman inspect
// arrays through one conservative classifier. Only image, command/args and
// environment variable names are inspected; a container name alone is never
// evidence of AI use.
func scanContainerExport(surface string, data []byte, result *Result) error {
	switch surface {
	case "kubernetes":
		return scanKubernetes(data, result)
	case "docker", "podman":
		return scanContainerInspect(surface, data, result)
	default:
		return fmt.Errorf("unsupported container surface %q", surface)
	}
}

func scanKubernetes(data []byte, result *Result) error {
	var list struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(data, &list); err != nil {
		return err
	}
	for _, workload := range list.Items {
		metadata, _ := workload["metadata"].(map[string]any)
		namespace := stringField(metadata, "namespace")
		name := stringField(metadata, "name")
		kind := stringField(workload, "kind")
		spec, _ := workload["spec"].(map[string]any)
		template, _ := spec["template"].(map[string]any)
		podSpec, _ := template["spec"].(map[string]any)
		containers, _ := podSpec["containers"].([]any)
		label, evidence := "", ""
		for _, raw := range containers {
			container, _ := raw.(map[string]any)
			if candidate, reason := classifyContainerUsage(container); candidate != "" && priority(candidate, label) {
				label, evidence = candidate, reason
			}
		}
		if label != "" {
			result.add(Entity{Key: "k8s:" + namespace + "/" + kind + "/" + name, Kind: "workload", Label: label, Name: name, Platform: "kubernetes", Evidence: evidence})
		}
	}
	return nil
}

func scanContainerInspect(surface string, data []byte, result *Result) error {
	var items []map[string]any
	if err := json.Unmarshal(data, &items); err != nil {
		// Docker image inspect may be a single object rather than an array.
		var single map[string]any
		if json.Unmarshal(data, &single) == nil && single != nil {
			items = []map[string]any{single}
		} else {
			return err
		}
	}
	for _, item := range items {
		id := stringField(item, "Id")
		if id == "" {
			id = stringField(item, "ID")
		}
		if id == "" {
			id = stringField(item, "IDName")
		}
		name := stringField(item, "Name")
		if name == "" {
			names := stringSlice(item["RepoTags"])
			if len(names) > 0 {
				name = names[0]
			}
		}
		if name == "" {
			name = id
		}
		if id == "" && name == "" {
			continue
		}
		config, _ := item["Config"].(map[string]any)
		if config == nil {
			config = item
		}
		image := firstStringField(config, "Image")
		if image == "" {
			image = firstStringField(item, "Image", "RepoTags")
		}
		container := map[string]any{
			"image":   image,
			"command": config["Entrypoint"],
			"args":    config["Cmd"],
			"env":     envObjects(config["Env"]),
		}
		label, evidence := classifyContainerUsage(container)
		if label == "" {
			continue
		}
		key := surface + ":" + firstNonEmpty(name, id)
		result.add(Entity{Key: key, Kind: "workload", Label: label, Name: firstNonEmpty(name, id), Platform: surface, Evidence: evidence})
	}
	return nil
}

func classifyContainerUsage(container map[string]any) (string, string) {
	image := lowerTrim(firstStringField(container, "image"))
	command := strings.ToLower(strings.Join(append(stringSlice(container["command"]), stringSlice(container["args"])...), " "))
	env := envNames(container)
	switch {
	case strings.Contains(image, "langflow"), strings.Contains(image, "flowise"), strings.Contains(image, "openclaw"), strings.Contains(image, "dify-api"):
		return LabelAgent, "agent builder or personal agent gateway image"
	case strings.Contains(image, "mcp-server") || strings.Contains(image, "mcp_server"):
		return LabelAgent, "MCP server image"
	case strings.Contains(command, "modelcontextprotocol") || strings.Contains(command, "mcp"):
		return LabelAgent, "container command runs an MCP server"
	case strings.Contains(command, "langgraph") || strings.Contains(command, "crewai") || containsFold(env, "OPENAI_AGENTS_DISABLE_TRACING"):
		return LabelAgent, "agent framework command or environment"
	case strings.Contains(image, "ollama") || strings.Contains(image, "vllm") || strings.Contains(image, "tgi") || strings.Contains(image, "text-generation-inference") || strings.Contains(image, "open-webui") || strings.Contains(image, "litellm"):
		return LabelLLM, "model runtime or chat UI image"
	}
	return "", ""
}

func priority(candidate, current string) bool {
	if candidate == LabelAgent {
		return current != LabelAgent
	}
	return current == ""
}

func firstStringField(item map[string]any, keys ...string) string {
	for _, key := range keys {
		switch value := item[key].(type) {
		case string:
			if strings.TrimSpace(value) != "" {
				return strings.TrimSpace(value)
			}
		case []any:
			for _, raw := range value {
				if text, ok := raw.(string); ok && strings.TrimSpace(text) != "" {
					return strings.TrimSpace(text)
				}
			}
		}
	}
	return ""
}

func envObjects(value any) []any {
	if items, ok := value.([]any); ok {
		return items
	}
	return nil
}

func stringSlice(value any) []string {
	items, _ := value.([]any)
	values := make([]string, 0, len(items))
	for _, item := range items {
		if text, ok := item.(string); ok {
			values = append(values, text)
		}
	}
	return values
}

func envNames(container map[string]any) []string {
	env, _ := container["env"].([]any)
	names := make([]string, 0, len(env))
	for _, raw := range env {
		switch item := raw.(type) {
		case map[string]any:
			names = append(names, stringField(item, "name"))
		case string:
			name := strings.TrimSpace(strings.SplitN(item, "=", 2)[0])
			if name != "" {
				names = append(names, name)
			}
		}
	}
	return names
}
