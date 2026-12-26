import { describe, expect, it } from "vitest";
import {
  homeSecurityIssues,
  homeSecurityPosture,
  reviewSignalLabel,
  securityIssues,
  securityNavigationCount,
  securityValue,
} from "./securityOverview";
import type { Asset, Snapshot } from "./types";

function claude(protectedValue = false): Asset {
  return {
    id: "asset-claude",
    name: "claude",
    display_name: "Claude",
    confidence: "confirmed",
    asset_type: "process",
    category: "ai_application",
    asset_class: "agent",
    process_name: "Claude",
    identity: "com.anthropic.claude",
    observed_domains: ["api.anthropic.com"],
    skill_count: 0,
    running: true,
    proxy_manageable: true,
    policy_id: "app-claude",
    proxy_enabled: protectedValue,
    status: protectedValue ? "proxied" : "unproxied",
    last_seen: "2026-12-18T08:00:00Z",
  };
}

function snapshot(overrides: Record<string, unknown> = {}): Snapshot {
  return {
    guard: { proxy_enabled: true, ready: true },
    gateway: { configured: true },
    heartbeat: { healthy: true },
    network_intercept: { configured: true, enabled: true, ready: true, state: "ready" },
    processes: [{ name: "Claude", policy_id: "app-claude", proxy_enabled: false, running: true, observed: true }],
    assets: [claude()],
    domains: [{ pattern: "*.anthropic.com", proxy_enabled: false }],
    sessions: [{
      id: "unprotected",
      route: "local_ai_fallback",
      state: "closed",
      traffic_class: "ai",
      process: { name: "Claude" },
      host: "api.anthropic.com",
      updated_at: "2026-12-18T08:00:00Z",
    }],
    asset_scan: { review_queue: [] },
    skill_scan: { total: 0, scanned: 0, pending: 0, errors: 0 },
    analytics: { traffic: { ai_sessions: 1 } },
    ...overrides,
  } as unknown as Snapshot;
}

describe("ordinary-user security overview", () => {
  it("combines a protection gap with the connections that were not fully checked", () => {
    const [issue] = securityIssues(snapshot());
    expect(issue).toMatchObject({
      tone: "action",
      category: "保护缺口",
      title: "Claude 的 AI 使用还没有受到完整保护",
      actionTarget: "protect",
    });
    expect(issue.summary).toContain("Guard 发现 1 个应用尚未加入保护");
    expect(issue.summary).not.toContain("没有完整检查");
    expect(issue.impact).toContain("不能确认其中的内容经过了安全检查");
    expect(issue.evidence).toContain("应用：Claude");
    expect(issue.evidence).not.toContain("网站：api.anthropic.com");
  });

  it("keeps the home issue count and navigation badge free of the hero protection gap duplicate", () => {
    const full = securityIssues(snapshot());
    const home = homeSecurityIssues(snapshot());
    expect(full[0].id).toBe("protection-gap");
    expect(home.some(issue => issue.id === "protection-gap")).toBe(false);
    expect(home).toHaveLength(full.length - 1);
  });

  it("gives ordinary users a plain-language security posture without treating idle AI as unprotected", () => {
    const protectedSnapshot = snapshot({
      assets: [claude(true)],
      processes: [{ name: "Claude", policy_id: "app-claude", proxy_enabled: true, running: true, observed: true }],
      domains: [{ pattern: "*.anthropic.com", proxy_enabled: true }],
      sessions: [],
    });
    expect(homeSecurityPosture(protectedSnapshot)).toMatchObject({
      kind: "good",
      label: "防护正常",
      title: "你的 AI 使用正在受到保护",
    });

    const paused = homeSecurityPosture(snapshot({
      guard: { proxy_enabled: false, ready: true },
    }));
    expect(paused).toMatchObject({
      kind: "paused",
      label: "保护已暂停",
    });

    const attention = homeSecurityPosture(snapshot());
    expect(attention.kind).toBe("attention");
    expect(attention.label).toContain("需要确认");
    expect(attention.detail).toContain("不等同于已经发生攻击或泄露");
  });

  it("separates sensitive-looking scan evidence from a confirmed leak", () => {
    const issues = securityIssues(snapshot({
      assets: [claude(true)],
      processes: [{ name: "Claude", policy_id: "app-claude", proxy_enabled: true, running: true, observed: true }],
      domains: [{ pattern: "*.anthropic.com", proxy_enabled: true }],
      sessions: [],
      asset_scan: { review_queue: [{ name: "project config", path: "/tmp/project/.env", score: 44, signals: ["ai_secret_exposure"] }] },
    }));
    const review = issues.find(issue => issue.id === "review-discoveries");
    expect(review?.title).toBe("发现一个可能涉及 AI 密钥或凭据的位置");
    expect(review?.summary).toContain("不等于已经确认密钥泄露");
    expect(review?.evidence).toContain("可能包含 AI 密钥、令牌或凭据");
    expect(reviewSignalLabel("model_artifact")).toBe("可能是模型文件或训练产物");
    expect(reviewSignalLabel("workspace-only skill binding")).toBe("只在工作目录中发现 Skill 关联，尚未确认对应宿主应用");
    expect(reviewSignalLabel("host application not observed")).toBe("当前没有观察到使用该工作目录的宿主应用正在运行");
  });

  it("describes pending skills as manual work and does not claim they are scanning", () => {
    const value = snapshot({
      assets: [claude(true)],
      processes: [{ name: "Claude", policy_id: "app-claude", proxy_enabled: true, running: true, observed: true }],
      domains: [{ pattern: "*.anthropic.com", proxy_enabled: true }],
      sessions: [],
      skill_scan: { auto_scan: false, total: 18, scanned: 0, pending: 18, errors: 0 },
    });
    const issues = securityIssues(value);
    const issue = issues.find(item => item.id === "skill-scan-pending");
    expect(issue?.title).toContain("等待手动扫描");
    expect(issue?.summary).toContain("不会自动运行");
    expect(issue?.impact).toContain("点击“立即扫描”");
    expect(issues).toHaveLength(1);
    expect(securityNavigationCount(value)).toBe(0);
  });

  it("counts navigation findings that the Security page can display", () => {
    const value = snapshot({
      assets: [claude(true)],
      processes: [{ name: "Claude", policy_id: "app-claude", proxy_enabled: true, running: true, observed: true }],
      domains: [{ pattern: "*.anthropic.com", proxy_enabled: true }],
      sessions: [],
      skill_scan: {
        auto_scan: true,
        total: 1,
        scanned: 1,
        pending: 0,
        errors: 0,
        items: [{
          skill_id: "skill-risk",
          path: "~/.codex/skills/review-helper/SKILL.md",
          status: "completed",
          risk_level: "medium",
          risk_score: 55,
          summary: "这个技能能够运行本机命令，需要确认用途。",
          updated_at: "2026-12-18T08:00:00Z",
        }],
      },
    });
    expect(securityNavigationCount(value)).toBe(1);
  });

  it("treats standalone local inspection as completed rather than an unchecked security incident", () => {
    const value = snapshot({
      gateway: { configured: false },
      assets: [claude(true)],
      processes: [{ name: "Claude", policy_id: "app-claude", proxy_enabled: true, running: true, observed: true }],
      domains: [{ pattern: "*.anthropic.com", proxy_enabled: true }],
    });
    const issues = securityIssues(value);
    expect(issues.find(issue => issue.id === "unreviewed-connections")).toBeUndefined();
    expect(securityValue(value).inspectedConnections).toBe(1);
    expect(securityValue(value).uncheckedConnections).toBe(0);
  });

  it("keeps generic external URLs and workspace bindings out of security findings", () => {
    const value = snapshot({
      assets: [{
        ...claude(true),
        risk: { audit_signals: ["external_url"], pinned: false, factors: [], env_names: [], header_names: [], transport: "" },
      }],
      processes: [{ name: "Claude", policy_id: "app-claude", proxy_enabled: true, running: true, observed: true }],
      domains: [{ pattern: "*.anthropic.com", proxy_enabled: true }],
      sessions: [],
      asset_scan: {
        review_queue: [{
          name: "Workspace",
          score: 20,
          signals: ["workspace-only skill binding", "host application not observed"],
        }],
      },
    });
    expect(securityIssues(value).find(issue => issue.id === "review-discoveries")).toBeUndefined();
    expect(reviewSignalLabel("external_url")).toContain("仅提示");
  });

  it("does not turn a normal failed connection into an attack warning", () => {
    const issue = securityIssues(snapshot({
      assets: [claude(true)],
      processes: [{ name: "Claude", policy_id: "app-claude", proxy_enabled: true, running: true, observed: true }],
      domains: [{ pattern: "*.anthropic.com", proxy_enabled: true }],
      sessions: [{
        id: "failed",
        route: "gateway",
        state: "error",
        status_code: 503,
        traffic_class: "ai",
        process: { name: "Claude" },
        host: "api.anthropic.com",
        updated_at: "2026-12-18T08:00:00Z",
      }],
    }))[0];
    expect(issue).toMatchObject({ tone: "notice", category: "连接异常" });
    expect(issue.summary).toContain("不是攻击证据");
  });

  it("keeps workspace-only inventory hints out of the security issue count", () => {
    const issue = securityIssues(snapshot({
      assets: [claude(true)],
      processes: [{ name: "Claude", policy_id: "app-claude", proxy_enabled: true, running: true, observed: true }],
      domains: [{ pattern: "*.anthropic.com", proxy_enabled: true }],
      sessions: [],
      asset_scan: {
        review_queue: [{
          name: "AI workspace",
          path: "/tmp/workspace",
          score: 40,
          signals: ["workspace-only skill binding", "host application not observed"],
        }],
      },
    })).find(item => item.id === "review-discoveries");
    expect(issue).toBeUndefined();
  });

  it("reports value only from evidence the terminal actually has", () => {
    const value = securityValue(snapshot({
      assets: [claude(true)],
      processes: [{ name: "Claude", policy_id: "app-claude", proxy_enabled: true, running: true, observed: true }],
      domains: [{ pattern: "*.anthropic.com", proxy_enabled: true }],
      sessions: [{
        id: "checked",
        route: "gateway",
        state: "closed",
        traffic_class: "ai",
        process: { name: "Claude" },
        host: "api.anthropic.com",
        updated_at: "2026-12-18T08:00:00Z",
        ai_content: {
          request_structure: {
            tools: ["read_policy"],
            messages: [{ role: "tool", content: "hidden" }],
          },
        },
      }],
    }));
    expect(value).toMatchObject({
      inspectedConnections: 1,
      uncheckedConnections: 0,
      blockedConnections: 0,
      observedToolSteps: 2,
      protectedApps: 1,
      protectedSites: 1,
    });
  });
});
