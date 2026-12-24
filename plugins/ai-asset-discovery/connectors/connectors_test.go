package connectors

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFixture(t *testing.T, root, relative, body string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(relative))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func entityLabels(result Result) map[string]string {
	labels := make(map[string]string, len(result.Entities))
	for _, entity := range result.Entities {
		labels[entity.Key] = entity.Label
	}
	return labels
}

func TestIdentityUsesDelegationAndVendorEvidenceNotNames(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "okta/apps.json", `[
 {"id":"agent-vendor","label":"Sierra","status":"ACTIVE","settings":{"oauthClient":{"application_type":"web","grant_types":["authorization_code"],"redirect_uris":["https://sierra.ai/oauth/okta/callback"]}}},
 {"id":"llm-vendor","label":"ChatGPT Enterprise","status":"ACTIVE","settings":{"oauthClient":{"application_type":"web","grant_types":["authorization_code"],"redirect_uris":["https://chatgpt.com/oauth/okta/callback"]}}},
 {"id":"exchange","label":"ticket-triage","status":"ACTIVE","settings":{"oauthClient":{"application_type":"service","grant_types":["client_credentials","urn:ietf:params:oauth:grant-type:token-exchange"],"redirect_uris":[]}}},
 {"id":"decoy","label":"MCP Partner Center","status":"ACTIVE","settings":{"oauthClient":{"application_type":"web","grant_types":["authorization_code"],"redirect_uris":["https://partner.microsoft.com/callback"]}}},
 {"id":"agentforce","label":"Salesforce Agentforce","status":"ACTIVE","settings":{"oauthClient":{"application_type":"web","grant_types":["authorization_code"],"redirect_uris":["https://salesforce.com/callback"]}}},
 {"id":"plain-salesforce","label":"Salesforce","status":"ACTIVE","settings":{"oauthClient":{"application_type":"web","grant_types":["authorization_code"],"redirect_uris":["https://salesforce.com/callback"]}}}
]`)
	result, err := Scan("identity", root)
	if err != nil {
		t.Fatal(err)
	}
	labels := entityLabels(result)
	if labels["app:agent-vendor"] != LabelAgent || labels["app:llm-vendor"] != LabelLLM ||
		labels["app:exchange"] != LabelAgent || labels["app:agentforce"] != LabelAgent {
		t.Fatalf("identity labels = %#v", labels)
	}
	if _, found := labels["app:decoy"]; found {
		t.Fatal("name-only MCP decoy was classified")
	}
	if _, found := labels["app:plain-salesforce"]; found {
		t.Fatal("plain Salesforce was classified")
	}
}

func TestIdentityEntraAgentIdentityAndManagedIdentityDecoy(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "entra/servicePrincipals.json", `{"value":[
 {"id":"sp-agent","appId":"app-agent","displayName":"Ops","servicePrincipalType":"Application","tags":["AgentIdentity"],"agentIdentityBlueprintId":"blueprint"},
 {"id":"sp-managed","appId":"app-managed","displayName":"copilot-agent-runner","servicePrincipalType":"ManagedIdentity","tags":[]},
 {"id":"sp-framework","appId":"app-framework","displayName":"triage","servicePrincipalType":"Application","notes":"LangGraph agent"}
]}`)
	writeFixture(t, root, "entra/appRoleAssignments.json", `{"value":[{"principalId":"sp-framework","appRoleId":"role-1"}]}`)
	result, err := Scan("identity", root)
	if err != nil {
		t.Fatal(err)
	}
	labels := entityLabels(result)
	if labels["app:app-agent"] != LabelAgent || labels["app:app-framework"] != LabelAgent {
		t.Fatalf("Entra labels = %#v", labels)
	}
	if _, found := labels["app:app-managed"]; found {
		t.Fatal("managed identity name decoy was classified")
	}
}

func TestGatewayDistinguishesToolLoopsFrameworksAndPlainUse(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "litellm/spend_logs.jsonl", `
{"api_key_alias":"loop","call_type":"acompletion","metadata":{"user_agent":"OpenAI/Python"},"proxy_server_request":{"body":{"messages":[],"tools":[{"type":"function"}],"tool_choice":"auto"}},"response":{"choices":[{"finish_reason":"tool_calls"}]}}
{"api_key_alias":"framework","call_type":"acompletion","metadata":{"user_agent":"langgraph/0.6"},"proxy_server_request":{"body":{"messages":[]}},"response":{"choices":[{"finish_reason":"stop"}]}}
{"api_key_alias":"plain","call_type":"acompletion","metadata":{"user_agent":"OpenAI/Python"},"proxy_server_request":{"body":{"messages":[]}},"response":{"choices":[{"finish_reason":"stop"}]}}
{"api_key_alias":"embed","call_type":"aembedding","metadata":{"user_agent":"OpenAI/Python"},"proxy_server_request":{"body":{}},"response":{"choices":[]}}
`)
	result, err := Scan("gateway", root)
	if err != nil {
		t.Fatal(err)
	}
	labels := entityLabels(result)
	if labels["caller:loop"] != LabelAgent || labels["caller:framework"] != LabelAgent ||
		labels["caller:plain"] != LabelLLM || labels["caller:embed"] != LabelLLM {
		t.Fatalf("gateway labels = %#v", labels)
	}
}

func TestLowcodeRequiresActionsAndRecognizesMCPNode(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "n8n/workflows.json", `{"data":[
 {"id":"agent","nodes":[{"type":"@n8n/n8n-nodes-langchain.mcpClientTool"}]},
 {"id":"llm","nodes":[{"type":"@n8n/n8n-nodes-langchain.openAi"}]},
 {"id":"decoy","name":"MCP partner sync","nodes":[{"type":"n8n-nodes-base.httpRequest","parameters":{"url":"https://partner.example/api"}}]}
]}`)
	result, err := Scan("lowcode", root)
	if err != nil {
		t.Fatal(err)
	}
	labels := entityLabels(result)
	if labels["workflow:agent"] != LabelAgent || labels["workflow:llm"] != LabelLLM {
		t.Fatalf("low-code labels = %#v", labels)
	}
	if _, found := labels["workflow:decoy"]; found {
		t.Fatal("name-only workflow decoy was classified")
	}
}

func TestSaaSUsesPermissionAndVendorEvidence(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "slack/admin.apps.approved.list.json", `{"approved_apps":[
 {"app":{"id":"A-agent","name":"Zapier AI Agents","app_homepage_url":"https://zapier.com"},"scopes":[{"name":"files:write"}]},
 {"app":{"id":"A-claude","name":"Claude","app_homepage_url":"https://claude.ai"},"scopes":[{"name":"chat:write"}]},
 {"app":{"id":"A-claude-read","name":"Claude","app_homepage_url":"https://claude.ai"},"scopes":[{"name":"channels:read"}]},
 {"app":{"id":"A-llm","name":"Otter.ai","app_homepage_url":"https://otter.ai"},"scopes":[{"name":"files:read"}]},
 {"app":{"id":"A-decoy","name":"Field Agent Dispatch","app_homepage_url":"https://fieldops.acme.example"},"scopes":[{"name":"chat:write"}]}
]}`)
	writeFixture(t, root, "github/installations.json", `{"installations":[
 {"app_slug":"sweep-ai","permissions":{"contents":"write"}},
 {"app_slug":"greptile-apps","permissions":{"contents":"read"}},
 {"app_slug":"agent-health-monitor","permissions":{"contents":"read"}}
]}`)
	result, err := Scan("saas", root)
	if err != nil {
		t.Fatal(err)
	}
	labels := entityLabels(result)
	if labels["app:A-agent"] != LabelAgent || labels["app:A-claude"] != LabelAgent ||
		labels["app:A-claude-read"] != LabelLLM || labels["app:A-llm"] != LabelLLM ||
		labels["app:sweep-ai"] != LabelAgent || labels["app:greptile-apps"] != LabelLLM {
		t.Fatalf("SaaS labels = %#v", labels)
	}
	for _, key := range []string{"app:A-decoy", "app:agent-health-monitor"} {
		if _, found := labels[key]; found {
			t.Fatalf("decoy %s was classified", key)
		}
	}
}

func TestCloudClassifiesFromConfigurationAndIgnoresNames(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "aws/lambda/list-functions.json", `{"Functions":[
 {"FunctionName":"agent","FunctionArn":"arn:aws:lambda:us-east-1:1:function:agent","Environment":{"Variables":{"BEDROCK_AGENT_ID":"x"}}},
 {"FunctionName":"framework-agent","FunctionArn":"arn:aws:lambda:us-east-1:1:function:framework-agent","Environment":{"Variables":{"OPENAI_API_KEY":"x","CREWAI_TELEMETRY_OPT_OUT":"true"}}},
 {"FunctionName":"llm","FunctionArn":"arn:aws:lambda:us-east-1:1:function:llm","Environment":{"Variables":{"OPENAI_API_KEY":"x"}}},
 {"FunctionName":"agent-name-decoy","FunctionArn":"arn:aws:lambda:us-east-1:1:function:agent-name-decoy","Environment":{"Variables":{"TABLE":"x"}}}
]}`)
	writeFixture(t, root, "kubernetes/workloads.json", `{"items":[
 {"kind":"Deployment","metadata":{"name":"tgi","namespace":"ai"},"spec":{"template":{"spec":{"containers":[{"image":"ghcr.io/huggingface/text-generation-inference:3"}]}}}},
 {"kind":"Deployment","metadata":{"name":"mcp-decoy","namespace":"tools"},"spec":{"template":{"spec":{"containers":[{"image":"nginx:alpine","args":["--port","8080"]}]}}}}
]}`)
	result, err := Scan("cloud", root)
	if err != nil {
		t.Fatal(err)
	}
	labels := entityLabels(result)
	if labels["resource:arn:aws:lambda:us-east-1:1:function:agent"] != LabelAgent ||
		labels["resource:arn:aws:lambda:us-east-1:1:function:framework-agent"] != LabelAgent ||
		labels["resource:arn:aws:lambda:us-east-1:1:function:llm"] != LabelLLM ||
		labels["k8s:ai/Deployment/tgi"] != LabelLLM {
		t.Fatalf("cloud labels = %#v", labels)
	}
	for _, key := range []string{"resource:arn:aws:lambda:us-east-1:1:function:agent-name-decoy", "k8s:tools/Deployment/mcp-decoy"} {
		if _, found := labels[key]; found {
			t.Fatalf("decoy %s was classified", key)
		}
	}
}

func TestReadRejectsEscapingPath(t *testing.T) {
	if _, err := safeJoin(t.TempDir(), "../outside"); err == nil {
		t.Fatal("escaping path was accepted")
	}
}

func TestCloudContainerExportsShareEvidenceClassifier(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "docker/containers.json", `[
 {"Id":"agent-1","Name":"/triage","Config":{"Image":"ghcr.io/acme/crew-agent:1","Cmd":["python","agent.py"],"Env":["OPENAI_AGENTS_DISABLE_TRACING=1"]}},
 {"Id":"llm-1","Name":"/ollama","Config":{"Image":"ollama/ollama:0.12","Env":["OLLAMA_HOST=0.0.0.0"]}},
 {"Id":"decoy-1","Name":"/agent-portal","Config":{"Image":"nginx:alpine","Env":["AGENT_NAME=portal"]}},
 {"Id":"mcp-1","Name":"/mcp","Config":{"Image":"node:22","Cmd":["npx","-y","@modelcontextprotocol/server-filesystem","/data"]}}
]`)
	writeFixture(t, root, "podman/images.json", `[
 {"Id":"img-agent","RepoTags":["acme/langflow:1"],"Config":{"Entrypoint":["langflow","run"]}},
 {"Id":"img-decoy","RepoTags":["acme/agent-dashboard:1"],"Config":{"Entrypoint":["nginx"]}}
]`)
	result, err := Scan("cloud", root)
	if err != nil {
		t.Fatal(err)
	}
	labels := entityLabels(result)
	if labels["docker:/triage"] != LabelAgent || labels["docker:/ollama"] != LabelLLM ||
		labels["docker:/mcp"] != LabelAgent || labels["podman:acme/langflow:1"] != LabelAgent {
		t.Fatalf("container labels = %#v", labels)
	}
	for _, key := range []string{"docker:/agent-portal", "podman:acme/agent-dashboard:1"} {
		if _, found := labels[key]; found {
			t.Fatalf("container name decoy %s was classified", key)
		}
	}
	if _, found := labels["docker:/triage"]; !found {
		t.Fatal("docker container was omitted")
	}
}

func TestCloudTrailAggregatesWrappedAndRawEventsWithoutSecrets(t *testing.T) {
	root := t.TempDir()
	wrapped := `{"Events":[
 {"EventName":"InvokeModel","CloudTrailEvent":"{\"eventName\":\"InvokeModel\",\"eventSource\":\"bedrock.amazonaws.com\",\"userIdentity\":{\"arn\":\"arn:aws:iam::123456789012:role/analyst\"},\"requestParameters\":{\"modelId\":\"anthropic.claude-3\",\"body\":\"secret prompt\"},\"userAgent\":\"boto3/1.0\",\"errorCode\":\"\"}"},
 {"EventName":"DescribeInstances","CloudTrailEvent":"{\"eventName\":\"DescribeInstances\",\"eventSource\":\"ec2.amazonaws.com\",\"userIdentity\":{\"arn\":\"arn:aws:iam::123456789012:role/analyst\"}}"}
]}`
	writeFixture(t, root, "aws/cloudtrail/lookup-events.json", wrapped)
	result, err := Scan("cloud", root)
	if err != nil {
		t.Fatal(err)
	}
	labels := entityLabels(result)
	caller := "caller:arn:aws:iam::123456789012:role/analyst"
	if labels[caller] != LabelLLM {
		t.Fatalf("cloudtrail labels = %#v", labels)
	}
	for _, entity := range result.Entities {
		if entity.Key != caller {
			continue
		}
		if strings.Contains(entity.Evidence+fmt.Sprint(entity.Details), "secret prompt") {
			t.Fatal("request body leaked into audit evidence")
		}
		if entity.Details["events"] != "1" || !strings.Contains(entity.Details["models"], "anthropic.claude-3") {
			t.Fatalf("audit details = %#v", entity.Details)
		}
	}
}

func TestCloudTrailAgentOperationAndJSONL(t *testing.T) {
	root := t.TempDir()
	body := `{"eventName":"Converse","eventSource":"bedrock.amazonaws.com","userIdentity":{"arn":"arn:aws:sts::123456789012:assumed-role/app/session"},"requestParameters":{"modelId":"amazon.nova"},"userAgent":"langgraph/1"}
{"eventName":"InvokeAgent","eventSource":"bedrock.amazonaws.com","userIdentity":{"arn":"arn:aws:sts::123456789012:assumed-role/app/session"},"requestParameters":{"agentId":"agent-1"},"userAgent":"langgraph/1"}
`
	writeFixture(t, root, "aws/cloudtrail/lookup-events.json", body)
	result, err := Scan("cloud", root)
	if err != nil {
		t.Fatal(err)
	}
	labels := entityLabels(result)
	key := "caller:arn:aws:sts::123456789012:assumed-role/app/session"
	if labels[key] != LabelAgent {
		t.Fatalf("cloudtrail JSONL labels = %#v", labels)
	}
	for _, entity := range result.Entities {
		if entity.Key == key && entity.Details["events"] != "2" {
			t.Fatalf("event count = %#v", entity.Details)
		}
	}
}
