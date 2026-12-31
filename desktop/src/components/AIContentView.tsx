import type { ParsedAIContent } from "../aiContent";
import {
  aiFormatLabel,
  aiProtocolBlockLabel,
  aiRoleLabel,
  aiTransportLabel,
  primaryAIMessage,
} from "../aiContent";
import { formatBytes } from "../lib";
import type { AIMessagePreview, AIProtocolAnalysis } from "../types";
import { Badge } from "./Primitives";

function roleTone(role: string): "good" | "info" | "warn" | "neutral" | "bad" {
  if (role === "assistant") return "good";
  if (role === "user" || role === "human") return "info";
  if (role === "system" || role === "developer") return "warn";
  if (role === "tool") return "info";
  return "neutral";
}

function messageKind(message: AIMessagePreview): {
  label: string;
  tone: "good" | "info" | "warn" | "neutral" | "bad";
  description: string;
} {
  if (message.event === "reasoning") {
    return { label: "推理内容", tone: "warn", description: `${message.content?.length || 0} 字符` };
  }
  if (message.event === "tool_use" || message.tool_call_details?.length) {
    const names = message.tool_call_details?.map(call => call.name).filter(Boolean) || message.tool_calls || [];
    return {
      label: "工具调用",
      tone: "neutral",
      description: names.length ? names.join(" · ") : message.tool_name || "未记录工具名称",
    };
  }
  if (message.event === "tool_result" || message.role === "tool") {
    return {
      label: "工具结果",
      tone: message.is_error ? "bad" : "info",
      description: message.tool_name || message.tool_use_id || `${message.content?.length || 0} 字符`,
    };
  }
  return {
    label: aiRoleLabel(message.role),
    tone: roleTone(message.role),
    description: `${message.content?.length || 0} 字符`,
  };
}

function MessageBody({ message }: { message: AIMessagePreview }) {
  const details = message.tool_call_details || [];
  const legacyTools = message.tool_calls || [];
  const isToolResult = message.event === "tool_result" || message.role === "tool";
  return (
    <div className="ai-message-body">
      {details.length ? (
        <div className="ai-tool-detail-list">
          {details.map((call, index) => (
            <section className="ai-tool-call-detail" data-testid="ai-tool-call-detail" key={`${call.id || call.name || "call"}-${index}`}>
              <header>
                <div>
                  <span>工具调用 {index + 1}</span>
                  <strong>{call.name || message.tool_name || "未记录工具名称"}</strong>
                </div>
                <Badge tone={message.is_error ? "bad" : "neutral"}>调用参数</Badge>
              </header>
              <dl>
                <div><dt>调用 ID</dt><dd className="mono">{call.id || message.tool_use_id || "未记录"}</dd></div>
                <div><dt>工具名称</dt><dd className="mono">{call.name || message.tool_name || "未记录"}</dd></div>
              </dl>
              {call.arguments ? (
                <div className="ai-tool-payload">
                  <span>参数</span>
                  <pre>{call.arguments}</pre>
                </div>
              ) : <p className="muted">这次调用没有记录参数。</p>}
            </section>
          ))}
        </div>
      ) : legacyTools.length ? (
        <div className="ai-tool-list">
          <span>工具</span>
          {legacyTools.map((tool, index) => <Badge key={`${tool}-${index}`} tone="neutral">{tool}</Badge>)}
          <small className="muted">旧记录只保留了工具名称，未保存调用 ID 和参数。</small>
        </div>
      ) : null}
      {isToolResult ? (
        <div className={`ai-tool-result${message.is_error ? " is-error" : ""}`} data-testid="ai-tool-result">
          <header>
            <div>
              <span>工具结果</span>
              <strong>{message.tool_name || "对应工具名称未保留"}</strong>
            </div>
            <Badge tone={message.is_error ? "bad" : "info"}>{message.is_error ? "执行失败" : "返回内容"}</Badge>
          </header>
          <dl>
            <div><dt>调用 ID</dt><dd className="mono">{message.tool_use_id || "未记录"}</dd></div>
          </dl>
          {message.content ? <pre className="ai-message-text">{message.content}</pre> : <p className="muted">这次工具调用没有返回正文。</p>}
        </div>
      ) : message.content && !(message.event === "tool_use" && details.length) ? (
        <pre className="ai-message-text">{message.content}</pre>
      ) : null}
    </div>
  );
}

function protocolFeatureLabel(feature: string): string {
  return ({
    protocol_translation: "协议转换",
    opaque_reasoning: "加密推理",
    server_tools: "服务端工具",
    chunked_json: "分块 JSON",
    json_rpc: "JSON-RPC",
  } as Record<string, string>)[feature] || "";
}

function ProtocolSummary({ content }: { content: ParsedAIContent }) {
  const request = content.protocols?.request;
  const response = content.protocols?.response;
  const protocols = request || response
    ? [request, response].filter((item): item is AIProtocolAnalysis => Boolean(item))
    : content.protocol ? [content.protocol] : [];
  if (!protocols.length) return null;

  const toolCalls = protocols.reduce((total, item) => total + (item.tool_call_count || 0), 0);
  const toolResults = protocols.reduce((total, item) => total + (item.tool_result_count || 0), 0);
  const serverTools = protocols.reduce((total, item) => total + (item.server_tool_count || 0), 0);
  const transports = Array.from(new Set(protocols.map(item => aiTransportLabel(item.transport)).filter(Boolean)));
  const translated = Boolean(request && response && request.api !== response.api);
  const sameDialect = Boolean(request && response && request.api === response.api);
  const routeProtocols: AIProtocolAnalysis[] = request || response
    ? sameDialect && request
      ? [request]
      : [request, response].filter((item): item is AIProtocolAnalysis => Boolean(item))
    : [];
  const features = Array.from(new Set(protocols.flatMap(item => item.features || [])))
    .map(protocolFeatureLabel)
    .filter(feature => feature && !(translated && feature === "协议转换"));
  const blocks = (request || response
    ? [
        ...(request?.blocks || []).map(block => ({ ...block, direction: block.direction || "request" })),
        ...(response?.blocks || []).map(block => ({ ...block, direction: block.direction || "response" })),
      ]
    : protocols.flatMap(item => item.blocks || []));

  return (
    <div className="ai-protocol-summary" data-testid="ai-protocol-summary">
      {(request || response) ? (
        <div className="ai-protocol-route" aria-label="请求响应协议">
          <strong>{aiFormatLabel(routeProtocols[0]?.api)}</strong>
          {routeProtocols.length > 1 ? (
            <><span aria-hidden="true">→</span><strong>{aiFormatLabel(routeProtocols[1].api)}</strong></>
          ) : null}
        </div>
      ) : null}
      <div className="ai-protocol-metrics">
        {transports.map(transport => <span key={transport}>{transport}</span>)}
        {toolCalls ? <span>调用 {toolCalls}</span> : null}
        {toolResults ? <span>结果 {toolResults}</span> : null}
        {serverTools ? <span>服务端工具 {serverTools}</span> : null}
        {translated ? <span>协议转换</span> : null}
        {features.map(feature => <span key={feature}>{feature}</span>)}
      </div>
      {!content.messages.length && blocks.length ? (
        <div className="ai-protocol-block-list" aria-label="规范化协议事件">
          {blocks.slice(0, 8).map((block, index) => (
            <div className="ai-protocol-block" data-testid="ai-protocol-block" key={`${block.direction}-${block.kind}-${block.id || block.name || index}`}>
              <Badge tone={block.kind === "tool_result" && block.is_error ? "bad" : block.kind === "reasoning" ? "warn" : "neutral"}>
                {aiProtocolBlockLabel(block.kind)}
              </Badge>
              <span>
                <strong>{block.name || block.id || (block.direction === "response" ? "模型响应" : "请求内容")}</strong>
                <small>
                  <span>{block.direction === "response" ? "响应" : "请求"}</span>
                  {block.bytes ? <span>{formatBytes(block.bytes)}</span> : null}
                  {block.opaque ? <span>不透明内容</span> : null}
                </small>
              </span>
            </div>
          ))}
          {blocks.length > 8 ? <small className="muted">另有 {blocks.length - 8} 个协议事件。</small> : null}
        </div>
      ) : null}
    </div>
  );
}

export function AIContentView({
  content,
  compact = false,
  defaultExpanded = false,
  testId = "ai-content-view",
}: {
  content: ParsedAIContent;
  compact?: boolean;
  defaultExpanded?: boolean;
  testId?: string;
}) {
  const message = primaryAIMessage(content);
  const isError = content.format === "error";
  const header = (
    <div className="ai-content-header">
      <Badge tone={isError ? "bad" : "neutral"}>{aiFormatLabel(content.format)}</Badge>
      {content.stream ? <Badge tone="info">流式</Badge> : null}
      {content.messages.length > 1 ? <span>{content.messages.length} 条消息</span> : null}
      {content.tools.length ? <span>{content.tools.length} 个工具</span> : null}
    </div>
  );

  if (compact) {
    return (
      <div className={`ai-content-view compact${isError ? " ai-content-error" : ""}`} data-testid={testId}>
        {header}
        {message ? (
          <div className="ai-message-compact">
            <Badge tone={messageKind(message).tone}>{messageKind(message).label}</Badge>
            <p>{message.content || (message.tool_calls || []).join(" · ")}</p>
          </div>
        ) : content.tools.length ? (
          <div className="ai-tool-list">{content.tools.map(tool => <Badge key={tool} tone="neutral">{tool}</Badge>)}</div>
        ) : <p className="muted">已识别 AI 协议，但本次预览没有可展示的消息文本。</p>}
      </div>
    );
  }

  return (
    <div className={`ai-content-view${isError ? " ai-content-error" : ""}`} data-testid={testId}>
      {header}
      <ProtocolSummary content={content} />
      {content.tools.length ? (
        <div className="ai-tool-list" aria-label="可用工具">
          <span>工具</span>
          {content.tools.map(tool => <Badge key={tool} tone="neutral">{tool}</Badge>)}
        </div>
      ) : null}
      {content.messages.length ? (
        <div className="ai-message-list">
          {content.messages.map((item, index) => {
            const kind = messageKind(item);
            return (
              <details
                className={`ai-message-card role-${item.role}${item.event ? ` event-${item.event}` : ""}`}
                data-testid="ai-message-card"
                data-message-kind={item.event || item.role}
                key={`${item.event || item.role}-${item.tool_use_id || item.tool_call_details?.[0]?.id || index}`}
                open={defaultExpanded || undefined}
              >
                <summary data-testid="ai-message-toggle">
                  <Badge tone={kind.tone}>{kind.label}</Badge>
                  <span>{kind.description}</span>
                  {item.truncated ? <Badge tone="warn">受上限截断</Badge> : null}
                </summary>
                <MessageBody message={item} />
              </details>
            );
          })}
        </div>
      ) : content.protocol || content.protocols ? (
        <p className="muted ai-content-empty">已识别协议和调用事件，但没有可展示的对话正文。</p>
      ) : <p className="muted ai-content-empty">已识别 AI 协议，但本次预览没有可展示的消息文本。</p>}
    </div>
  );
}
