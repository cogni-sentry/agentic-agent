package connectors

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func writeCodeFixture(t *testing.T, root, relative, body string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(relative))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func codeKeys(result Result) []string {
	keys := make([]string, 0, len(result.Entities))
	for _, entity := range result.Entities {
		keys = append(keys, entity.Key)
	}
	sort.Strings(keys)
	return keys
}

func TestCodeScannerExtractsTaxonomyFacts(t *testing.T) {
	root := t.TempDir()
	writeCodeFixture(t, root, "pyproject.toml", `[project]
dependencies = ["langgraph>=0.2", "langchain-openai", "mcp"]`)
	writeCodeFixture(t, root, "src/agent.py", `from langgraph.graph import StateGraph
from mcp.server.fastmcp import FastMCP
server = FastMCP("demo")
import os
api_key = os.environ["OPENAI_API_KEY"]
`)
	writeCodeFixture(t, root, "AGENTS.md", "instructions")
	writeCodeFixture(t, root, ".claude/skills/review/SKILL.md", "---\nname: review\n---\n")
	writeCodeFixture(t, root, ".mcp.json", `{"mcpServers":{"demo":{"command":"npx"}}}`)
	writeCodeFixture(t, root, "README.md", "agent-config documentation in docs")
	result, err := Scan("code", root)
	if err != nil {
		t.Fatal(err)
	}
	keys := codeKeys(result)
	for _, want := range []string{
		"agent-config:agents-md", "agent-config:claude-dir", "agent-config:skills",
		"framework:langchain", "framework:langgraph", "mcp-client-config:claude-code",
		"mcp:sdk", "mcp:server", "provider:openai",
	} {
		found := false
		for _, key := range keys {
			if key == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing %s in %v", want, keys)
		}
	}
	for _, entity := range result.Entities {
		if entity.Key == "provider:openai" && entity.Label != LabelLLM {
			t.Errorf("provider labeled %q", entity.Label)
		}
		if entity.Key == "framework:langchain" && entity.Label != LabelAgent {
			t.Errorf("framework labeled %q", entity.Label)
		}
	}
}

func TestCodeScannerControlAndNearMissDoNotProduceFacts(t *testing.T) {
	root := t.TempDir()
	writeCodeFixture(t, root, "pyproject.toml", `[project]
dependencies = ["requests", "flask"]`)
	writeCodeFixture(t, root, "app.py", `import requests
def handler():
    return {"agents": 3, "model": "ordinary-resource"}
`)
	writeCodeFixture(t, root, "package.json", `{"dependencies":{"express":"1.0"}}`)
	writeCodeFixture(t, root, "main.go", `package main
func main() {}
`)
	result, err := Scan("code", root)
	if err != nil {
		t.Fatal(err)
	}
	if keys := codeKeys(result); len(keys) != 0 {
		t.Fatalf("control produced facts: %v", keys)
	}
}

func TestCodeScannerToleratesDocsAndTestOnlyEvidence(t *testing.T) {
	root := t.TempDir()
	writeCodeFixture(t, root, "docs/example.md", "pip install langchain")
	writeCodeFixture(t, root, "tests/test_example.py", "import langchain\n")
	result, err := Scan("code", root)
	if err != nil {
		t.Fatal(err)
	}
	if keys := codeKeys(result); len(keys) != 1 || keys[0] != "framework:langchain" {
		t.Fatalf("test-only evidence should remain a possible LLM dependency: %v", keys)
	}
	if result.Entities[0].Details["confidence"] != "possible" {
		t.Fatalf("test-only confidence = %#v", result.Entities[0].Details)
	}
}

func TestCodeScannerInventoryAndStructuredAgentEvidence(t *testing.T) {
	root := t.TempDir()
	writeCodeFixture(t, root, ".bash_history", "ls\nclaude \"fix tests\"\naider --model claude-sonnet-4-5\n")
	writeCodeFixture(t, root, ".npm-global/lib/node_modules/@anthropic-ai/claude-code/package.json", `{"name":"@anthropic-ai/claude-code"}`)
	writeCodeFixture(t, root, ".npm-global/lib/node_modules/@modelcontextprotocol/server-filesystem/package.json", `{"name":"@modelcontextprotocol/server-filesystem"}`)
	writeCodeFixture(t, root, "agent.py", "import openai\ntools=[{\"name\":\"search\"}]\nwhile True:\n  reply=client.chat.completions.create(tools=tools)\n  if reply.tool_calls: break\n")
	result, err := Scan("code", root)
	if err != nil {
		t.Fatal(err)
	}
	keys := codeKeys(result)
	for _, want := range []string{"agent-config:aider", "agent-config:claude-md", "framework:claude-agent-sdk", "mcp:sdk", "agent:native-tool-loop"} {
		found := false
		for _, key := range keys {
			if key == want {
				found = true
			}
		}
		if !found {
			t.Errorf("missing %s in %v", want, keys)
		}
	}
	for _, entity := range result.Entities {
		if entity.Key == "agent-config:aider" || entity.Key == "agent-config:claude-md" ||
			entity.Key == "framework:claude-agent-sdk" || entity.Key == "mcp:sdk" {
			if entity.Details["confidence"] != "possible" || entity.Details["liveness"] != "declared_only" {
				t.Errorf("%s inventory details = %#v", entity.Key, entity.Details)
			}
		}
	}
}

func TestCodeScannerRecognizesToolInterfaceWithoutLoop(t *testing.T) {
	root := t.TempDir()
	writeCodeFixture(t, root, "src/swarm.ts", `import OpenAI from "openai";
interface Agent { name: string; functions: any[]; }
const client = new OpenAI();
client.chat.completions.create({ tools: agent.functions.map(f => f) });
`)
	result, err := Scan("code", root)
	if err != nil {
		t.Fatal(err)
	}
	keys := codeKeys(result)
	for _, want := range []string{"agent:tool-interface", "provider:openai"} {
		found := false
		for _, key := range keys {
			if key == want {
				found = true
			}
		}
		if !found {
			t.Errorf("missing %s in %v", want, keys)
		}
	}
	if len(keys) != 2 {
		t.Fatalf("unexpected facts: %v", keys)
	}
}

func TestCodeScannerDoesNotTreatGraphQLToolsFieldAsAgent(t *testing.T) {
	root := t.TempDir()
	writeCodeFixture(t, root, "schema.graphql", `type Query { agents: [Agent!]! }
type Agent { id: ID!  tools: [String!]! }
`)
	result, err := Scan("code", root)
	if err != nil {
		t.Fatal(err)
	}
	for _, entity := range result.Entities {
		if entity.Key == "agent:tool-interface" || entity.Label == LabelAgent {
			t.Fatalf("ordinary GraphQL schema produced agent evidence: %#v", entity)
		}
	}
}

func TestCodeScannerRustSignatureAndDifyConfig(t *testing.T) {
	root := t.TempDir()
	writeCodeFixture(t, root, "Cargo.toml", `[package]
name = "ai-bot"
[dependencies]
async-openai = "0.25"
`)
	writeCodeFixture(t, root, "src/main.rs", `use async_openai::Client;
fn main() { let _ = Client::new(); }
`)
	writeCodeFixture(t, root, "dify.yml", "kind: app\nmode: agent-chat\n")
	result, err := Scan("code", root)
	if err != nil {
		t.Fatal(err)
	}
	keys := codeKeys(result)
	for _, want := range []string{"signature:async-openai", "provider:openai", "lowcode:dify"} {
		found := false
		for _, key := range keys {
			if key == want {
				found = true
			}
		}
		if !found {
			t.Errorf("missing %s in %v", want, keys)
		}
	}
}

func TestCodeScannerPolicyAndTestOnlyPromotion(t *testing.T) {
	root := t.TempDir()
	writeCodeFixture(t, root, "blocklist.yaml", "name: ai-egress\ndomains: [api.openai.com, api.anthropic.com]\naction: DENY\n")
	writeCodeFixture(t, root, "tests/test_client.py", "from openai import OpenAI\n")
	result, err := Scan("code", root)
	if err != nil {
		t.Fatal(err)
	}
	for _, entity := range result.Entities {
		if entity.Key == "provider:openai" && entity.Details["confidence"] != "possible" {
			t.Fatalf("test-only provider confidence = %#v", entity.Details)
		}
	}
}

func TestCodeScannerRecognizesMCPConfigAndIaC(t *testing.T) {
	root := t.TempDir()
	writeCodeFixture(t, root, ".cursor/mcp.json", `{"mcpServers":{"github":{}}}`)
	writeCodeFixture(t, root, ".github/copilot-instructions.md", "policy")
	writeCodeFixture(t, root, "infra/main.tf", `resource "aws_bedrock_agent" "example" {}`)
	result, err := Scan("code", root)
	if err != nil {
		t.Fatal(err)
	}
	keys := codeKeys(result)
	for _, want := range []string{"iac:bedrock", "mcp-client-config:cursor", "agent-config:copilot-instructions"} {
		found := false
		for _, key := range keys {
			if key == want {
				found = true
			}
		}
		if !found {
			t.Errorf("missing %s in %v", want, keys)
		}
	}
	for _, entity := range result.Entities {
		if entity.Key == "iac:bedrock" && entity.Label != LabelAgent {
			t.Fatalf("managed Bedrock IaC label = %q, want agent", entity.Label)
		}
	}
}

func TestCodeScannerLabelsVertexAgentPlatformIaCAsAgent(t *testing.T) {
	root := t.TempDir()
	writeCodeFixture(t, root, "infra/agent.tf", `resource "google_vertex_ai_reasoning_engine" "agent" {}`)
	result, err := Scan("code", root)
	if err != nil {
		t.Fatal(err)
	}
	for _, entity := range result.Entities {
		if entity.Key == "iac:vertex-ai" && entity.Label != LabelAgent {
			t.Fatalf("Vertex agent platform IaC label = %q, want agent", entity.Label)
		}
	}
}

func TestCodeScannerMatchesHostsAndIdiomsAsSubstrings(t *testing.T) {
	root := t.TempDir()
	writeCodeFixture(t, root, "examples/provider.py", `#!/usr/bin/env python
# uv run examples/provider.py --model openrouter/anthropic/claude-4.5-sonnet
base_url = "http://localhost:11434/v1"
`)
	result, err := Scan("code", root)
	if err != nil {
		t.Fatal(err)
	}
	keys := codeKeys(result)
	for _, want := range []string{"provider:anthropic", "provider:ollama", "provider:openrouter"} {
		found := false
		for _, key := range keys {
			if key == want {
				found = true
			}
		}
		if !found {
			t.Errorf("missing %s in %v", want, keys)
		}
	}
}

func TestCodeScannerIgnoresProseForHostAndIdiomEvidence(t *testing.T) {
	root := t.TempDir()
	writeCodeFixture(t, root, "README.md", "Use openrouter/anthropic and gpt-4 with http://localhost:11434/v1")
	writeCodeFixture(t, root, "docs/guide.md", "Provider: mistral.ai; model: deepseek-r1")
	result, err := Scan("code", root)
	if err != nil {
		t.Fatal(err)
	}
	if keys := codeKeys(result); len(keys) != 0 {
		t.Fatalf("prose produced provider facts: %v", keys)
	}
}

func TestCodeScannerFindsManifestOnlyProviders(t *testing.T) {
	root := t.TempDir()
	writeCodeFixture(t, root, "requirements.txt", "anthropic[bedrock]>=0.37\nlangchain-perplexity\n")
	result, err := Scan("code", root)
	if err != nil {
		t.Fatal(err)
	}
	keys := codeKeys(result)
	for _, want := range []string{"provider:anthropic", "provider:bedrock", "provider:perplexity"} {
		found := false
		for _, key := range keys {
			if key == want {
				found = true
			}
		}
		if !found {
			t.Errorf("missing %s in %v", want, keys)
		}
	}
}

func TestCodeScanPropagatesLocalWorkspaceDependency(t *testing.T) {
	root := t.TempDir()
	write := func(relative, body string) {
		t.Helper()
		path := filepath.Join(root, filepath.FromSlash(relative))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("apps/app/package.json", `{"name":"app","dependencies":{"shared-agent":"file:../../packages/agent"}}`)
	write("packages/agent/package.json", `{"name":"shared-agent","dependencies":{"@langchain/openai":"1.0.0"}}`)
	result, err := Scan("code", root)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, entity := range result.Entities {
		if entity.Key == "provider:openai" {
			found = true
			if !strings.Contains(entity.Evidence, "workspace:") {
				t.Fatalf("workspace evidence missing: %#v", entity)
			}
		}
	}
	if !found {
		t.Fatal("local workspace dependency did not propagate provider evidence")
	}
}

func TestCodeScanDoesNotInventRegistryTransitiveDependency(t *testing.T) {
	root := t.TempDir()
	write := func(relative, body string) {
		t.Helper()
		path := filepath.Join(root, filepath.FromSlash(relative))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("package.json", `{"name":"app","dependencies":{"shared-agent":"file:../missing"}}`)
	result, err := Scan("code", root)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Entities) != 0 {
		t.Fatalf("unresolved local dependency produced facts: %#v", result.Entities)
	}
}

func TestCodeScannerExampleToolSchemaDoesNotCreateAgentAsset(t *testing.T) {
	root := t.TempDir()
	writeCodeFixture(t, root, "pyproject.toml", `[project]
name = "ordinary-app"
dependencies = ["openai"]`)
	writeCodeFixture(t, root, "examples/tools.py", `import openai
client = openai.OpenAI()
client.chat.completions.create(tools=[{"type": "function", "function": {"name": "lookup"}}])
`)
	result, err := Scan("code", root)
	if err != nil {
		t.Fatal(err)
	}
	for _, entity := range result.Entities {
		if entity.Key == "agent:tool-interface" || entity.Key == "agent:native-tool-loop" {
			t.Fatalf("example plumbing produced an agent asset: %#v", entity)
		}
	}
}

func TestCodeScannerAgentFrameworkProductPlumbingIsOneAsset(t *testing.T) {
	root := t.TempDir()
	writeCodeFixture(t, root, "pyproject.toml", `[project]
name = "openai-agents"`)
	writeCodeFixture(t, root, "src/runtime.py", `import openai
tools = [{"name": "lookup"}]
client.chat.completions.create(tools=tools)
if response.tool_calls:
    execute_tools(response.tool_calls)
`)
	result, err := Scan("code", root)
	if err != nil {
		t.Fatal(err)
	}
	for _, entity := range result.Entities {
		if entity.Key == "agent:native-tool-loop" || entity.Key == "agent:tool-interface" {
			t.Fatalf("framework product internals duplicated its agent asset: %#v", entity)
		}
	}
}

func TestCodeScannerEnvironmentPlaceholdersDoNotCreateProviders(t *testing.T) {
	root := t.TempDir()
	writeCodeFixture(t, root, ".env", `OPENAI_API_KEY=
ANTHROPIC_API_KEY=${ANTHROPIC_KEY}
MISTRAL_API_KEY=changeme
`)
	result, err := Scan("code", root)
	if err != nil {
		t.Fatal(err)
	}
	if keys := codeKeys(result); len(keys) != 0 {
		t.Fatalf("empty or placeholder env values produced providers: %v", keys)
	}
}

func TestCodeScannerOpenCodeAndFlowiseInventory(t *testing.T) {
	root := t.TempDir()
	writeCodeFixture(t, root, "opencode.json", `{"$schema":"https://opencode.ai/config.json","model":"openai/gpt-4o"}`)
	writeCodeFixture(t, root, "flowise.json", `{"nodes":[{"data":{"category":"Agents","name":"toolAgent"}}]}`)
	result, err := Scan("code", root)
	if err != nil {
		t.Fatal(err)
	}
	keys := codeKeys(result)
	for _, want := range []string{"agent-config:opencode", "lowcode:flowise"} {
		found := false
		for _, key := range keys {
			if key == want {
				found = true
			}
		}
		if !found {
			t.Errorf("missing %s in %v", want, keys)
		}
	}
}
