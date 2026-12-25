import type {
  AIContentStructure,
  AIMessagePreview,
  AIProtocolAnalysis,
  Session,
} from "./types";

export type ParsedAIContent = {
  format: string;
  stream: boolean;
  messages: AIMessagePreview[];
  tools: string[];
  source: "structured" | "legacy" | "text";
  raw?: string;
  protocol?: AIProtocolAnalysis;
  protocols?: {
    request?: AIProtocolAnalysis;
    response?: AIProtocolAnalysis;
  };
};

function streamingMessageFamily(message: AIMessagePreview, stream: boolean): string {
  if (message.role !== "assistant" || !message.content?.trim() ||
      message.tool_calls?.length || message.tool_call_details?.length) return "";
  const event = (message.event || "").toLowerCase();
  if (event.includes("reasoning") || event === "thinking") return "reasoning";
  if (event.includes("delta") || event.includes("stream_") ||
      event.includes("content_block") || event.includes("output_text") ||
      event.endsWith(".done") || event.endsWith(".completed")) {
    return "output";
  }
  return stream && (!event || event === "message" || event === "response") ? "output" : "";
}

function mergeStreamingContent(
  existing: AIMessagePreview,
  incoming: AIMessagePreview,
): AIMessagePreview {
  const before = existing.content || "";
  const after = incoming.content || "";
  const snapshot = /\.(?:done|completed)$/i.test(incoming.event || "");
  let merged = before;
  if (after === before || before.startsWith(after)) {
    merged = before;
  } else if (after.startsWith(before) || snapshot) {
    merged = after;
  } else {
    merged = before + after;
  }
  const truncated = Boolean(existing.truncated || incoming.truncated);
  const result: AIMessagePreview = { ...existing, content: merged };
  if (truncated) result.truncated = true;
  else delete result.truncated;
  return result;
}

// Older terminal builds persisted every SSE delta as a separate assistant
// message. Normalize both those records and current captures into one final
// answer per contiguous output/reasoning segment.
export function normalizeAIMessageTimeline(
  messages: AIMessagePreview[],
  kind: "request" | "response",
  stream: boolean,
): AIMessagePreview[] {
  const result: AIMessagePreview[] = [];
  for (const raw of messages) {
    const message = { ...raw };
    if (kind === "response" && (message.role === "user" || message.role === "message")) {
      // Browser responses can echo the prompt. The request timeline already
      // owns that text, so it must not appear as an assistant reply.
      continue;
    }
    if (kind === "request" && message.role === "message") message.role = "user";
    const family = streamingMessageFamily(message, stream);
    const previous = result[result.length - 1];
    if (family && previous &&
        streamingMessageFamily(previous, stream) === family) {
      result[result.length - 1] = mergeStreamingContent(previous, message);
      continue;
    }
    result.push(message);
  }
  return result;
}

type DecodedString = { value: string; end: number; complete: boolean };
type SSEFrame = { event: string; data: string };

function parseSSEFrames(text: string): SSEFrame[] {
  const frames: SSEFrame[] = [];
  for (const block of text.replace(/\r\n/g, "\n").split(/\n\n+/)) {
    let event = "";
    const data: string[] = [];
    for (const rawLine of block.split("\n")) {
      const line = rawLine.trim();
      if (line.startsWith("event:")) event = line.slice(6).trim();
      if (line.startsWith("data:")) {
        const value = line.slice(5).trim();
        if (value) data.push(value);
      }
    }
    if (data.length) frames.push({ event, data: data.join("\n") });
  }
  return frames;
}

function doubaoNodeText(node: Record<string, unknown>): string {
  const rawBlocks = node.content_block;
  const blocks = Array.isArray(rawBlocks) ? rawBlocks : rawBlocks && typeof rawBlocks === "object" ? [rawBlocks] : [];
  const parts: string[] = [];
  for (const raw of blocks) {
    if (!raw || typeof raw !== "object") continue;
    const block = raw as Record<string, unknown>;
    const content = block.content && typeof block.content === "object"
      ? block.content as Record<string, unknown> : {};
    for (const key of ["text_block", "reasoning_block", "code_block"]) {
      const value = content[key];
      if (!value || typeof value !== "object") continue;
      const text = (value as Record<string, unknown>).text ?? (value as Record<string, unknown>).code;
      if (typeof text === "string" && text.trim()) {
        parts.push(text);
        break;
      }
    }
    if (typeof block.text === "string" && block.text.trim()) parts.push(block.text);
  }
  return parts.join("\n");
}

function collectDoubaoMessageNodes(value: unknown, depth: number, nodes: Record<string, unknown>[]) {
  if (!value || typeof value !== "object" || depth > 8) return;
  if (Array.isArray(value)) {
    for (const item of value) collectDoubaoMessageNodes(item, depth + 1, nodes);
    return;
  }
  const object = value as Record<string, unknown>;
  const blocks = object.content_block ?? object.content_blocks;
  if (blocks) nodes.push({ ...object, content_block: blocks });
  if (!blocks && typeof object.content === "string" && object.content.trim().startsWith("[")) {
    try {
      const blocks = JSON.parse(object.content);
      if (Array.isArray(blocks)) nodes.push({ ...object, content_block: blocks });
    } catch {
      // A bounded preview can end inside a stringified content array.
    }
  }
  for (const key of ["message", "message_body", "messages", "v", "data", "response", "delta", "downlinkBody", "downlink_body", "chunk", "chunks"]) {
    if (key in object) collectDoubaoMessageNodes(object[key], depth + 1, nodes);
  }
}

function parseDoubaoSSE(text: string): ParsedAIContent | undefined {
  if (!/^(?:id:|event:|data:)/m.test(text)) return undefined;
  const frames = parseSSEFrames(text);
  if (!frames.length) return undefined;
  for (const frame of frames) {
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(frame.data) as Record<string, unknown>;
    } catch {
      continue;
    }
    const error = parsed.error && typeof parsed.error === "object" ? parsed.error as Record<string, unknown> : undefined;
    const isError = /(?:stream_)?error|response\.failed/i.test(frame.event) || Boolean(error);
    if (!isError) continue;
    const message = String(
      parsed.error_msg ?? parsed.message ?? error?.message ?? error?.msg ?? "AI 服务端拒绝了本次请求",
    );
    const code = parsed.error_code ?? parsed.code ?? error?.code;
    return {
      format: "error",
      stream: true,
      messages: [{
        role: "system",
        content: `${message}${code !== undefined && code !== "" ? `（错误码 ${String(code)}）` : ""}`,
      }],
      tools: [],
      source: "structured",
      raw: text,
    };
  }

  const messages: AIMessagePreview[] = [];
  const byID = new Map<string, number>();
  for (const frame of frames) {
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(frame.data) as Record<string, unknown>;
    } catch {
      continue;
    }
    const nodes: Record<string, unknown>[] = [];
    collectDoubaoMessageNodes(parsed, 0, nodes);
    for (const node of nodes) {
      const content = doubaoNodeText(node);
      if (!content) continue;
      const userType = String(node.user_type ?? "");
      const sender = String(node.sender_id ?? "");
      const role = userType === "1" || (userType !== "" && sender === "0") ? "user" : "assistant";
      const id = String(node.message_id ?? node.local_message_id ?? node.id ?? `${role}:${content}`);
      const index = byID.get(id);
      if (index !== undefined) {
        const existing = messages[index].content || "";
        if (content !== existing && !existing.includes(content)) {
          messages[index].content = content.startsWith(existing) ? content : existing + content;
        }
        continue;
      }
      byID.set(id, messages.length);
      messages.push({ role, content });
    }
  }
  if (!messages.length) {
    if (frames.some(frame => frame.event === "STREAM_TIMEOUT_CONTROL")) {
      return {
        format: "error",
        stream: true,
        messages: [{ role: "system", content: "豆包流式响应超时，未生成模型回复" }],
        tools: [],
        source: "structured",
        raw: text,
      };
    }
    return undefined;
  }
  return {
    format: "sse",
    stream: true,
    messages: messages.filter(message => message.role === "assistant"),
    tools: [],
    source: "structured",
    raw: text,
  };
}

function decodeJSONStringAt(text: string, quote: number): DecodedString | undefined {
  if (text[quote] !== '"') return undefined;
  let value = "";
  for (let index = quote + 1; index < text.length; index += 1) {
    const character = text[index];
    if (character === '"') return { value, end: index + 1, complete: true };
    if (character !== "\\") {
      value += character;
      continue;
    }
    index += 1;
    if (index >= text.length) break;
    const escaped = text[index];
    const simple: Record<string, string> = {
      '"': '"', "\\": "\\", "/": "/", b: "\b", f: "\f", n: "\n", r: "\r", t: "\t",
    };
    if (escaped in simple) {
      value += simple[escaped];
      continue;
    }
    if (escaped === "u" && index + 4 < text.length && /^[0-9a-f]{4}$/i.test(text.slice(index + 1, index + 5))) {
      value += String.fromCharCode(Number.parseInt(text.slice(index + 1, index + 5), 16));
      index += 4;
      continue;
    }
    if (index === text.length - 1) break;
    value += escaped;
  }
  return { value: value.replace(/…$/, ""), end: text.length, complete: false };
}

function stringField(text: string, key: string, from = 0): DecodedString | undefined {
  const expression = new RegExp(`"${key.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}"\\s*:\\s*`, "gi");
  expression.lastIndex = from;
  const match = expression.exec(text);
  if (!match) return undefined;
  return decodeJSONStringAt(text, expression.lastIndex);
}

function partialJSONContent(text: string, fallbackModel?: string): ParsedAIContent | undefined {
  const rolePattern = /"role"\s*:\s*"/gi;
  const roles: Array<{ role: string; start: number; end: number }> = [];
  for (let match = rolePattern.exec(text); match; match = rolePattern.exec(text)) {
    const decoded = decodeJSONStringAt(text, rolePattern.lastIndex - 1);
    if (decoded?.value) roles.push({ role: decoded.value.toLowerCase(), start: match.index, end: decoded.end });
  }
  const model = stringField(text, "model")?.value || fallbackModel || "";
  const stream = /"stream"\s*:\s*true/i.test(text);
  if (!roles.length && !model) return undefined;

  const messages: AIMessagePreview[] = roles.slice(0, 8).map((item, index) => {
    const segment = text.slice(item.end, roles[index + 1]?.start ?? text.length);
    const values: string[] = [];
    const textPattern = /"(text|content|output|delta)"\s*:\s*/gi;
    for (let match = textPattern.exec(segment); match; match = textPattern.exec(segment)) {
      const decoded = decodeJSONStringAt(segment, textPattern.lastIndex);
      if (decoded?.value && !values.includes(decoded.value)) values.push(decoded.value);
    }
    const toolCalls: string[] = [];
    const name = stringField(segment, "name")?.value;
    if (/tool|function/i.test(item.role) && name && !toolCalls.includes(name)) toolCalls.push(name);
    return {
      role: item.role,
      content: values.join("\n"),
      tool_calls: toolCalls,
      truncated: !/"(?:content|text|output)"\s*:\s*"[^"\\]*(?:\\.[^"\\]*)*(?<!\\)"/.test(segment),
    };
  }).filter(item => item.content || item.tool_calls?.length);

  return {
    format: /"input"\s*:\s*\[/i.test(text) ? "responses" : /"messages"\s*:\s*\[/i.test(text) ? "messages" : "json",
    stream,
    messages,
    tools: [],
    source: "legacy",
    raw: text,
  };
}

export function parseAIContentPreview(
  structure: AIContentStructure | undefined,
  preview: string | undefined,
  kind: "request" | "response",
  fallbackModel?: string,
  protocols?: ParsedAIContent["protocols"],
): ParsedAIContent | undefined {
  const protocol = structure?.protocol;
  if (protocol || protocols?.request || protocols?.response ||
      structure?.messages?.length || structure?.tools?.length) {
    const tools = structure?.tools?.length
      ? structure.tools
      : (protocol?.tools || []).map(tool => tool.name).filter(Boolean);
    return {
      format: protocol?.api || structure?.format || (kind === "response" ? "response" : "json"),
      stream: Boolean(structure?.stream || protocol?.transport === "sse"),
      messages: normalizeAIMessageTimeline(
        structure?.messages || [],
        kind,
        Boolean(structure?.stream),
      ),
      tools,
      source: "structured",
      raw: preview,
      ...(protocol ? { protocol } : {}),
      ...(protocols ? { protocols } : {}),
    };
  }
  const text = preview?.trim();
  if (!text) return undefined;
  if (kind === "response") {
    const sse = parseDoubaoSSE(text);
    if (sse) return sse;
  }

  if (text.startsWith("{") || text.startsWith("[")) {
    try {
      const parsed = JSON.parse(text) as Record<string, unknown>;
      const rawMessages = Array.isArray(parsed.messages) ? parsed.messages
        : Array.isArray(parsed.input) ? parsed.input
          : Array.isArray(parsed.contents) ? parsed.contents : [];
      const messages: AIMessagePreview[] = rawMessages.flatMap(item => {
        if (typeof item === "string") return [{ role: "user", content: item }];
        if (!item || typeof item !== "object") return [];
        const object = item as Record<string, unknown>;
        const role = String(object.role || object.type || "message").toLowerCase();
        const content = typeof object.content === "string" ? object.content
          : typeof object.text === "string" ? object.text
            : JSON.stringify(object.content || object.parts || "").replace(/^"|"$/g, "");
        return content ? [{ role: role === "model" ? "assistant" : role, content }] : [];
      });
      return {
        format: Array.isArray(parsed.input) ? "responses" : Array.isArray(parsed.contents) ? "gemini" : Array.isArray(parsed.messages) ? "messages" : "json",
        stream: parsed.stream === true,
        messages,
        tools: [],
        source: "legacy",
        raw: text,
      };
    } catch {
      const partial = partialJSONContent(text, fallbackModel);
      if (partial) return partial;
    }
  }

  const lines = text.split(/\r?\n/);
  const lineMessages: AIMessagePreview[] = [];
  for (const line of lines) {
    const match = line.match(/^\s*(system|developer|user|assistant|tool|function|model):\s*(.*)$/i);
    if (match) lineMessages.push({
      role: match[1].toLowerCase() === "model" ? "assistant" : match[1].toLowerCase(),
      content: match[2],
    });
  }
  if (lineMessages.length) {
    return {
      format: "messages",
      stream: /\bstream(?:ing)?\b/i.test(text),
      messages: lineMessages,
      tools: [],
      source: "legacy",
      raw: text,
    };
  }
  return {
    format: kind === "response" ? "response" : "text",
    stream: false,
    messages: [{ role: kind === "response" ? "assistant" : "message", content: text }],
    tools: [],
    source: "text",
    raw: text,
  };
}

export function parseSessionAIContent(
  session: Session,
  kind: "request" | "response",
): ParsedAIContent | undefined {
  const content = session.ai_content;
  if (!content) return undefined;
  return parseAIContentPreview(
    kind === "request" ? content.request_structure : content.response_structure,
    kind === "request" ? content.request_preview : content.response_preview,
    kind,
    content.model,
  );
}

export function primaryAIMessage(content: ParsedAIContent | undefined): AIMessagePreview | undefined {
  if (!content?.messages.length) return undefined;
  const users = content.messages.filter(message => ["user", "human"].includes(message.role) && message.content);
  if (users.length) return users[users.length - 1];
  return [...content.messages].reverse().find(message => message.content) || content.messages[content.messages.length - 1];
}

export function aiFormatLabel(format?: string): string {
  return ({
    timeline: "完整调用时序",
    openai_chat_completions: "OpenAI Chat Completions",
    openai_responses: "OpenAI Responses",
    anthropic_messages: "Anthropic Messages",
    gemini_generate_content: "Gemini GenerateContent",
    responses: "Responses API",
    messages: "Messages API",
    gemini: "Gemini",
    completion: "Completion",
    mcp: "MCP JSON-RPC",
    a2a: "A2A JSON-RPC",
    "doubao-indexeddb": "豆包本地记录",
    sse: "SSE 流",
    error: "服务端错误",
    response: "模型响应",
    json: "JSON",
    text: "文本",
  } as Record<string, string>)[format || ""] || format || "AI 消息";
}

export function aiTransportLabel(transport?: string): string {
  return ({
    http_json: "HTTP JSON",
    sse: "SSE",
    websocket: "WebSocket",
  } as Record<string, string>)[transport || ""] || transport || "";
}

export function aiProtocolBlockLabel(kind?: string): string {
  return ({
    text: "文本",
    reasoning: "推理",
    tool_call: "工具调用",
    tool_result: "工具结果",
    server_tool_call: "服务端工具调用",
    server_tool_result: "服务端工具结果",
    image: "图像",
    audio: "音频",
    video: "视频",
    file: "文件",
    code: "代码",
    unknown: "协议事件",
  } as Record<string, string>)[kind || ""] || kind || "协议事件";
}

export function aiRoleLabel(role?: string): string {
  return ({
    system: "系统",
    developer: "开发者",
    user: "用户",
    human: "用户",
    assistant: "助手",
    ai: "助手",
    model: "助手",
    tool: "工具",
    function: "函数",
    message: "消息",
  } as Record<string, string>)[role || ""] || role || "消息";
}

export function aggregateSessionState(sessions: Array<{ state: string }>): {
  state: string;
  errorCount: number;
} {
  const errorCount = sessions.filter(session => session.state === "error").length;
  if (sessions.some(session => session.state === "active")) return { state: "active", errorCount };
  if (sessions.some(session => session.state === "closed")) return { state: "closed", errorCount };
  return { state: "error", errorCount };
}
