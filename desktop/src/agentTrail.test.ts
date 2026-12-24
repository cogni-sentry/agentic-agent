import { describe, expect, it } from "vitest";
import { agentTrails, toolDisplayName } from "./agentTrail";
import type { Snapshot } from "./types";

function snapshot(route = "gateway"): Snapshot {
  return {
    assets: [],
    processes: [],
    sessions: [{
      id: "session-1",
      route,
      state: "closed",
      traffic_class: "ai",
      process: { name: "Claude" },
      host: "api.anthropic.com",
      destination: "api.anthropic.com:443",
      updated_at: "2026-12-18T08:00:00Z",
      ai_content: {
        request_structure: {
          format: "responses",
          tools: ["read_policy"],
          messages: [
            { role: "developer", content: "internal instructions" },
            { role: "user", content: "检查我的保护设置" },
            { role: "tool", content: "policy payload that must not be shown" },
          ],
        },
        response_structure: {
          messages: [{ role: "assistant", content: "回答正文也不应出现在普通时间线里" }],
        },
      },
    }],
  } as unknown as Snapshot;
}

describe("agent tool-call trail", () => {
  it("turns structured messages into an ordinary-language, ordered trail", () => {
    const [trail] = agentTrails(snapshot());
    expect(trail.steps.map(step => step.kind)).toEqual(["request", "tool-call", "tool-result", "response"]);
    expect(trail.steps[1].title).toContain("读取保护设置");
    expect(trail.steps[2].title).toContain("返回了结果");
    expect(trail.steps[1].detail).toContain("read_policy");
    expect(trail.toolStepCount).toBe(2);
    expect(trail.stageLabel).toBe("安全连接已记录完整过程");
  });

  it("does not expose raw prompts, tool payloads, or model answers", () => {
    const serialized = JSON.stringify(agentTrails(snapshot()));
    expect(serialized).not.toContain("internal instructions");
    expect(serialized).not.toContain("policy payload");
    expect(serialized).not.toContain("回答正文");
  });

  it("explains standalone local inspection without presenting it as an unchecked incident", () => {
    const [trail] = agentTrails(snapshot("local_ai_fallback"));
    expect(trail.outcome).toBe("protected");
    expect(trail.stageLabel).toBe("本地识别与安全检查已完成");
    expect(trail.stageDetail).toContain("管理平台不可达");
    expect(trail.stageDetail).toContain("不代表没有进行识别");
    expect(trail.stageDetail).toContain("不等于已经发生风险");
  });

  it("describes local history as terminal analysis instead of an unchecked network link", () => {
    const [trail] = agentTrails(snapshot("local_history"));
    expect(trail.outcome).toBe("protected");
    expect(trail.stageLabel).toBe("本机会话已进入本地安全检查");
    expect(trail.stageDetail).toContain("不是网络连接");
    expect(trail.stageDetail).not.toContain("没有经过完整检查");
  });

  it("keeps unknown tool names intact instead of inventing their effect", () => {
    expect(toolDisplayName("project_magic")).toBe("project_magic");
    expect(toolDisplayName("read_policy")).toBe("读取保护设置");
  });

  it("uses the grouped host application name for embedded process trails", () => {
    const value = snapshot();
    value.sessions[0].process = { name: "codex", app_id: "com.openai.codex" } as typeof value.sessions[0]["process"];
    value.assets = [
      {
        id: "chatgpt",
        name: "ChatGPT",
        display_name: "ChatGPT Desktop",
        confidence: "confirmed",
        asset_type: "process",
        category: "desktop_app",
        asset_class: "ai_application",
        policy_id: "chatgpt-policy",
        proxy_manageable: true,
        proxy_enabled: true,
        running: true,
        skill_count: 0,
      },
      {
        id: "codex",
        name: "OpenAI Codex CLI",
        display_name: "OpenAI Codex CLI",
        confidence: "confirmed",
        asset_type: "process",
        category: "cli_agent",
        asset_class: "agent",
        policy_id: "chatgpt-policy",
        process_name: "codex",
        app_id: "com.openai.codex",
        proxy_manageable: true,
        proxy_enabled: true,
        running: true,
        skill_count: 0,
      },
    ] as unknown as Snapshot["assets"];
    const [trail] = agentTrails(value);
    expect(trail.app).toBe("ChatGPT Desktop（codex 进程）");
  });
});
