import { describe, expect, it } from "vitest";
import {
  aggregateSessionState,
  aiFormatLabel,
  aiProtocolBlockLabel,
  aiRoleLabel,
  aiTransportLabel,
  parseAIContentPreview,
  primaryAIMessage,
} from "./aiContent";

describe("structured AI content", () => {
  it("shows developer-role messages as system messages", () => {
    expect(aiRoleLabel("developer")).toBe("系统");
  });

  it("uses backend role messages instead of rendering raw JSON", () => {
    const parsed = parseAIContentPreview({
      format: "responses",
      stream: true,
      messages: [
        { role: "developer", content: "long context", truncated: true },
        { role: "user", content: "检查终端网络策略" },
      ],
      tools: ["search"],
    }, `{"messages":[]}`, "request", "gpt-test");
    expect(parsed).toMatchObject({ format: "responses", stream: true, source: "structured" });
    expect(primaryAIMessage(parsed)?.content).toBe("检查终端网络策略");
  });

  it("recovers structured roles and text from a legacy truncated preview", () => {
    const raw = `{"model":"deepseek-flash","stream":true,"input":[{"type":"message","id":"msg-1","role":"developer","content":[{"type":"input_text","text":"You are Codex and this legacy preview is cut`;
    const parsed = parseAIContentPreview(undefined, raw, "request");
    expect(parsed).toMatchObject({ format: "responses", stream: true, source: "legacy" });
    expect(parsed?.messages[0]).toMatchObject({
      role: "developer",
      content: expect.stringContaining("You are Codex"),
      truncated: true,
    });
  });

  it("parses the legacy flattened role preview", () => {
    const parsed = parseAIContentPreview(undefined, "user: 检查终端网络策略\nassistant: 已检查策略", "request");
    expect(parsed?.messages.map(message => message.role)).toEqual(["user", "assistant"]);
    expect(primaryAIMessage(parsed)?.content).toBe("检查终端网络策略");
  });

  it("renders Doubao content blocks as role-aware messages instead of ACK metadata", () => {
    const raw = [
      "id: 0\nevent: SSE_ACK\ndata: {\"ack_client_meta\":{\"image\":{\"url\":\"https://private.example/avatar\"}}}",
      "id: 0\nevent: FULL_MSG_NOTIFY\ndata: {\"message\":{\"message_id\":\"u1\",\"user_type\":1,\"content_block\":[{\"content\":{\"text_block\":{\"text\":\"人生有多少天？\"}}}]}}",
      "id: 1\nevent: SSE\ndata: {\"downlinkBody\":{\"message_body\":{\"message_id\":\"a1\",\"sender_id\":\"42\",\"content_block\":[{\"content\":{\"text_block\":{\"text\":\"人生约有\"}}}]}}}",
      "id: 1\nevent: SSE\ndata: {\"downlinkBody\":{\"message_body\":{\"message_id\":\"a1\",\"sender_id\":\"42\",\"content_block\":[{\"content\":{\"text_block\":{\"text\":\"人生约有不到三万天。\"}}}]}}}",
    ].join("\n\n");
    const parsed = parseAIContentPreview(undefined, raw, "response");
    expect(parsed?.format).toBe("sse");
    expect(parsed?.messages).toEqual([
      { role: "assistant", content: "人生约有不到三万天。" },
    ]);
  });

  it("merges legacy streaming deltas into one reasoning and one answer message", () => {
    const parsed = parseAIContentPreview({
      format: "sse",
      stream: true,
      messages: [
        { role: "user", content: "duplicated prompt echo" },
        { role: "assistant", event: "response.reasoning_text.delta", content: "先分析" },
        { role: "assistant", event: "response.reasoning_text.delta", content: "问题" },
        { role: "assistant", event: "response.output_text.delta", content: "最终" },
        { role: "assistant", event: "response.output_text.delta", content: "最终回答" },
        { role: "assistant", event: "response.output_text.done", content: "最终回答" },
      ],
    }, undefined, "response");
    expect(parsed?.messages).toEqual([
      { role: "assistant", event: "response.reasoning_text.delta", content: "先分析问题" },
      { role: "assistant", event: "response.output_text.delta", content: "最终回答" },
    ]);
  });

  it("renders an HTTP 200 Doubao SSE rejection as a visible server error", () => {
    const raw = "id: 0\nevent: SSE_HEARTBEAT\ndata: {}\n\n" +
      "id: 0\nevent: STREAM_ERROR\ndata: {\"error_code\":710022002,\"error_msg\":\"当前服务访问频繁，请稍后重试\"}";
    const parsed = parseAIContentPreview(undefined, raw, "response");
    expect(parsed).toMatchObject({ format: "error", stream: true });
    expect(parsed?.messages[0]).toMatchObject({
      role: "system",
      content: "当前服务访问频繁，请稍后重试（错误码 710022002）",
    });
  });

  it("renders a heartbeat-only Doubao timeout as a visible server error", () => {
    const raw = "event: SSE_HEARTBEAT\ndata: {}\n\n" +
      "event: STREAM_TIMEOUT_CONTROL\ndata: {\"next_chunk_pending\":120000}";
    const parsed = parseAIContentPreview(undefined, raw, "response");
    expect(parsed).toMatchObject({ format: "error", stream: true });
    expect(parsed?.messages[0].content).toBe("豆包流式响应超时，未生成模型回复");
  });

  it("does not turn a mostly successful grouped session into an error", () => {
    expect(aggregateSessionState([
      ...Array.from({ length: 20 }, () => ({ state: "closed" })),
      { state: "error" },
    ])).toEqual({ state: "closed", errorCount: 1 });
    expect(aggregateSessionState([{ state: "error" }])).toEqual({ state: "error", errorCount: 1 });
  });

  it("keeps protocol-only MCP analysis visible without inventing chat messages", () => {
    const protocol = {
      api: "mcp",
      request_api: "mcp",
      transport: "http_json",
      confidence: "confirmed",
      tools: [{ name: "read_file", kind: "function" }],
      blocks: [{ direction: "request", role: "client", kind: "tool_call", name: "read_file" }],
      tool_call_count: 1,
    };
    const parsed = parseAIContentPreview({ format: "json", protocol }, undefined, "request");
    expect(parsed).toMatchObject({
      format: "mcp",
      tools: ["read_file"],
      messages: [],
      protocol,
      source: "structured",
    });
    expect(aiFormatLabel(parsed?.format)).toBe("MCP JSON-RPC");
    expect(aiTransportLabel(protocol.transport)).toBe("HTTP JSON");
    expect(aiProtocolBlockLabel(protocol.blocks[0].kind)).toBe("工具调用");
  });

  it("preserves both request and response dialects in a timeline", () => {
    const request = { api: "anthropic_messages", transport: "http_json", request_api: "anthropic_messages" };
    const response = { api: "openai_chat_completions", transport: "sse", response_api: "openai_chat_completions" };
    const parsed = parseAIContentPreview(
      { format: "timeline", stream: true },
      undefined,
      "request",
      undefined,
      { request, response },
    );
    expect(parsed?.protocols).toEqual({ request, response });
    expect(parsed?.stream).toBe(true);
  });
});
