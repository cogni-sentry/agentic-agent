import { parseSessionAIContent } from "./aiContent";
import { aiNetworkEvents, consumerApps, type AINetworkEvent } from "./consumer";
import type { AIMessagePreview, Session, Snapshot } from "./types";

export type AgentTrailStepKind = "request" | "tool-call" | "tool-result" | "response";

export type AgentTrailStep = {
  id: string;
  kind: AgentTrailStepKind;
  title: string;
  detail: string;
  toolName?: string;
};

export type AgentTrail = {
  id: string;
  app: string;
  target: string;
  timestamp: string;
  outcome: AINetworkEvent["outcome"];
  stageLabel: string;
  stageDetail: string;
  steps: AgentTrailStep[];
  availableTools: string[];
  toolStepCount: number;
};

function unique(values: string[]): string[] {
  return Array.from(new Set(values.map(value => value.trim().slice(0, 80)).filter(Boolean)));
}

export function toolDisplayName(name: string): string {
  const normalized = name.trim().toLocaleLowerCase();
  const exact: Record<string, string> = {
    read_policy: "读取保护设置",
    read_file: "读取文件",
    write_file: "写入文件",
    edit_file: "修改文件",
    run_command: "运行命令",
    shell: "运行命令",
    web_search: "搜索网页",
    fetch_url: "打开网页",
  };
  if (exact[normalized]) return exact[normalized];
  if (/^(?:read|get|list)_.*file/.test(normalized)) return "读取文件";
  if (/^(?:write|create|save)_.*file/.test(normalized)) return "写入文件";
  if (/^(?:edit|update|patch)_.*file/.test(normalized)) return "修改文件";
  if (/^(?:web_?search|search_web)$/.test(normalized)) return "搜索网页";
  if (/^(?:fetch|http|browser|open)_/.test(normalized)) return "访问网页";
  if (/^(?:shell|terminal|exec|command|run_command)$/.test(normalized)) return "运行命令";
  return name;
}

function isUser(message: AIMessagePreview): boolean {
  return message.role === "user" || message.role === "human";
}

function isAssistant(message: AIMessagePreview): boolean {
  return ["assistant", "ai", "model"].includes(message.role);
}

function isToolMessage(message: AIMessagePreview): boolean {
  return message.role === "tool" || message.role === "function";
}

function stageFor(event: AINetworkEvent): Pick<AgentTrail, "stageLabel" | "stageDetail"> {
  if (event.route === "local_history") {
    return {
      stageLabel: "本机会话已进入本地安全检查",
      stageDetail: "下方步骤来自本机应用会话日志，并由 Guard 在终端本地解析和检查。它不是网络连接，不能据此判断外部服务收到过这些内容。",
    };
  }
  if (event.route === "local_ai_fallback") {
    return {
      stageLabel: "本地识别与安全检查已完成",
      stageDetail: "Guard 已在本机完成 AI 消息识别和本地规则检查，然后直接访问目标服务；当前管理平台不可达，平台侧综合判断暂不可用。管理平台不可达不代表没有进行识别，也不等于已经发生风险。",
    };
  }
  if (event.outcome === "protected") {
    return {
      stageLabel: "安全连接已记录完整过程",
      stageDetail: "Guard 在这次安全检查中看到了 AI 消息结构，并把工具步骤显示为行动语言。",
    };
  }
  if (event.outcome === "active") {
    return {
      stageLabel: "安全连接正在记录过程",
      stageDetail: "这次 AI 连接仍在进行。下方步骤只代表 Guard 当前已经看到的内容，后续可能继续增加。",
    };
  }
  if (event.outcome === "blocked") {
    return {
      stageLabel: "Guard 结束了这次连接",
      stageDetail: "下方是连接结束前已记录到的内容。阻止结果不等于已经撤回更早发送的数据。",
    };
  }
  if (event.outcome === "failed") {
    return {
      stageLabel: "连接没有完成",
      stageDetail: "Guard 只保留了已经到达本机检查层的内容，不能据此判断 AI 或工具之后做了什么。",
    };
  }
  return {
    stageLabel: "这次连接没有经过完整检查",
    stageDetail: "下方步骤来自已经保留的消息结构，但没有完整安全检查作为背景，因此不能判断风险已排除。",
  };
}

function trailSteps(session: Session): { steps: AgentTrailStep[]; availableTools: string[] } {
  const request = parseSessionAIContent(session, "request");
  const response = parseSessionAIContent(session, "response");
  const requestMessages = request?.messages || [];
  const responseMessages = response?.messages || [];
  const availableTools = unique([
    ...(request?.tools || []),
    ...(response?.tools || []),
    ...requestMessages.flatMap(message => message.tool_calls || []),
    ...responseMessages.flatMap(message => message.tool_calls || []),
  ]);
  const remainingAvailable = [...availableTools];
  const steps: AgentTrailStep[] = [];
  const calledTools = new Set<string>();
  let requestAdded = false;

  const addStep = (kind: AgentTrailStepKind, title: string, detail: string, toolName?: string) => {
    steps.push({
      id: `${session.id}-${steps.length + 1}-${kind}`,
      kind,
      title,
      detail,
      toolName,
    });
  };

  const consumeToolCall = (name: string) => {
    const clean = name.trim();
    if (!clean || calledTools.has(clean)) return;
    calledTools.add(clean);
    const index = remainingAvailable.indexOf(clean);
    if (index >= 0) remainingAvailable.splice(index, 1);
    addStep(
      "tool-call",
      `请求使用「${toolDisplayName(clean)}」`,
      `工具标识：${clean}。这是 AI 在消息中请求调用的工具。`,
      clean,
    );
  };

  for (const message of requestMessages) {
    if (isUser(message) && !requestAdded) {
      requestAdded = true;
      addStep("request", "收到你的请求", "Guard 在本次连接中识别到一条用户请求。普通视图不展开你的原话。");
      continue;
    }
    if (isAssistant(message)) {
      for (const name of message.tool_calls || []) consumeToolCall(name);
      continue;
    }
    if (!isToolMessage(message)) continue;
    const explicitNames = (message.tool_calls || []).filter(Boolean);
    const inferredName = explicitNames[0] || (remainingAvailable.length === 1 ? remainingAvailable[0] : "");
    if (inferredName) consumeToolCall(inferredName);
    const name = inferredName || explicitNames[0];
    addStep(
      "tool-result",
      name ? `「${toolDisplayName(name)}」返回了结果` : "工具返回了结果",
      name
        ? `Guard 在 AI 消息记录中看到了这次工具结果。它能确认记录中出现了结果，但不能凭此核实工具在本机实际做了什么。`
        : "Guard 在 AI 消息记录中看到了一个工具结果，但这条记录没有提供足够信息来对应具体工具。",
      name || undefined,
    );
  }

  for (const message of responseMessages) {
    if (isAssistant(message)) {
      for (const name of message.tool_calls || []) consumeToolCall(name);
      if (message.content && !message.tool_calls?.length) {
        addStep("response", "AI 生成了回答", "具体回答内容保留在高级控制台，普通视图只显示行动步骤。");
      }
      continue;
    }
    if (isToolMessage(message)) {
      const names = message.tool_calls || [];
      const inferredName = names[0] || (remainingAvailable.length === 1 ? remainingAvailable[0] : "");
      if (inferredName) consumeToolCall(inferredName);
      addStep(
        "tool-result",
        inferredName ? `「${toolDisplayName(inferredName)}」返回了结果` : "工具返回了结果",
        "这条结果出现在模型响应中。Guard 只确认消息里有工具结果，不把它当作对真实执行结果的独立证明。",
        inferredName || undefined,
      );
    }
  }

  return { steps, availableTools };
}

export function agentTrails(snapshot: Snapshot): AgentTrail[] {
  const events = aiNetworkEvents(snapshot);
  const sessions = new Map(snapshot.sessions.map(session => [session.id, session]));
  const apps = consumerApps(snapshot);
  return events.flatMap(event => {
    const session = sessions.get(event.id);
    if (!session) return [];
    const app = contextualAppLabel(snapshot, apps, event.app, session.process);
    const { steps, availableTools } = trailSteps(session);
    if (!steps.length) return [];
    return [{
      id: event.id,
      app,
      target: event.target,
      timestamp: event.timestamp,
      outcome: event.outcome,
      ...stageFor(event),
      steps,
      availableTools,
      toolStepCount: steps.filter(step => step.kind === "tool-call" || step.kind === "tool-result").length,
    }];
  });
}

function contextualAppLabel(
  snapshot: Snapshot,
  apps: ReturnType<typeof consumerApps>,
  raw: string,
  process?: Session["process"],
): string {
  const name = raw.trim();
  if (!name) return raw;
  const candidates = new Set([
    name.toLowerCase(),
    (process?.app_id || "").toLowerCase(),
    (process?.executable || "").toLowerCase(),
  ].filter(Boolean));
  const policyIds = new Set(snapshot.assets
    .filter(asset => [
      asset.name,
      asset.display_name,
      asset.process_name,
      asset.app_id,
      asset.executable,
    ].some(value => value && candidates.has(value.toLowerCase())))
    .map(asset => asset.policy_id)
    .filter(Boolean));
  const group = apps.find(app => app.policyId && policyIds.has(app.policyId));
  if (!group || group.name.toLowerCase() === name.toLowerCase()) return name;
  return `${group.name}（${name} 进程）`;
}
