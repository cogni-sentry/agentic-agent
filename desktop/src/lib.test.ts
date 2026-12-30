import { describe, expect, it } from "vitest";
import { aggregateActivity, assetKind, assetKindCounts, assetScanModeLabel, assetScanNextLabel, formatBytes, formatClock, formatDuration, formatTime, guardLabel, hostFromDestination, inventoryAssetCount, isUnknownTrafficTarget, localMITMTrustReady, networkCoverage, normalizeTrafficTarget, paginateItems, policySimulation, processLabel, proxyReadiness, relativeTime, sessionActorLabel, sessionClassLabel, sessionModeLabel, sessionRequest, sessionRouteLabel, sessionTarget, sortBy } from "./lib";
import type { Asset, Session, Snapshot } from "./types";

const asset = (category: string, assetClass: string): Asset => ({
  id: category,
  name: category,
  display_name: category,
  confidence: "confirmed",
  asset_type: "process",
  category,
  asset_class: assetClass,
  skill_count: 0,
  running: true,
  proxy_manageable: true,
  proxy_enabled: true,
  status: "proxied",
  last_seen: new Date().toISOString(),
});

describe("desktop view model", () => {
  it("normalizes domain ports without truncating IPv6 targets", () => {
    expect(hostFromDestination("[2001:db8::10]:443")).toBe("2001:db8::10");
    expect(hostFromDestination("2001:db8::10")).toBe("2001:db8::10");
    expect(hostFromDestination("API.DeepSeek.COM.:443")).toBe("api.deepseek.com");
    expect(normalizeTrafficTarget("www.apple.com:443")).toBe("www.apple.com");
    expect(normalizeTrafficTarget("www.apple.com:8443")).toBe("www.apple.com:8443");
    expect(normalizeTrafficTarget("[2001:db8::10]:443")).toBe("[2001:db8::10]:443");
    expect(normalizeTrafficTarget("203.0.113.39:993")).toBe("203.0.113.39:993");
    expect(isUnknownTrafficTarget("目标待识别")).toBe(true);
  });

  it("classifies MCP, Skill, and Agent assets", () => {
    expect(assetKind(asset("mcp_server", "mcp_server"))).toBe("mcp");
    expect(assetKind(asset("skill", "skill"))).toBe("skill");
    expect(assetKind(asset("cli_agent", "agent"))).toBe("agent");
    expect(assetKind(asset("ai_service", "network_service"))).toBe("service");
    expect(assetKind(asset("browser", "software"))).toBe("other");
  });

  it("keeps browser and IDE extensions as host-owned inventory rather than AI agents", () => {
    const extensions = [
      { ...asset("ai_browser_extension", "browser_extension"), asset_type: "browser_extension", confidence: "confirmed" as const },
      { ...asset("browser_extension", "browser_extension"), asset_type: "browser_extension", confidence: "possible" as const },
      { ...asset("ide_extension", "editor_extension"), asset_type: "ide_extension", confidence: "confirmed" as const },
    ];
    for (const extension of extensions) expect(assetKind(extension)).toBe("other");
    const host = { ...asset("browser", "software"), asset_type: "application" };
    expect(assetKindCounts([host, ...extensions])).toEqual({
      agent: 1,
      mcp: 0,
      service: 0,
      other: 3,
      skill: 0,
    });
  });

  it("keeps Skill counts separate from mutually exclusive asset categories", () => {
    const assets = [
      asset("desktop_app", "ai_application"),
      asset("browser", "software"),
      asset("mcp_server", "mcp_server"),
      asset("ai_service", "network_service"),
      asset("skill", "skill"),
    ];
    const counts = assetKindCounts(assets);
    expect(counts).toEqual({ agent: 1, mcp: 1, service: 1, other: 1, skill: 1 });
    expect(counts.agent + counts.mcp + counts.service + counts.other).toBe(4);
    expect(inventoryAssetCount(assets)).toBe(4);
  });

  it("shows a neutral policy simulation until an application is selected", () => {
    const value = {
      guard: { proxy_enabled: true },
      processes: [{ policy_id: "app-codex", proxy_enabled: true }],
    } as unknown as Snapshot;
    expect(policySimulation(value, "")).toEqual({
      tone: "idle",
      label: "等待选择",
      detail: "选择一个应用开始检查",
    });
    expect(policySimulation(value, "app-codex")).toMatchObject({
      tone: "proxy",
      label: "纳入本机审核",
    });
    expect(policySimulation({
      guard: { proxy_enabled: true },
      processes: [{ policy_id: "app-codex", proxy_enabled: false }],
    } as unknown as Snapshot, "app-codex")).toMatchObject({
      tone: "direct",
      label: "停止保护",
      detail: "该应用已被主动停止保护",
    });
  });

  it("formats network values without losing units", () => {
    expect(formatBytes(1536)).toBe("1.5 KiB");
    expect(formatDuration(65_000)).toBe("1 分 5 秒");
    expect(sessionTarget({ host: "api.openai.com", destination: "10.0.0.1:443" } as Session)).toBe("api.openai.com");
    expect(sessionRequest({ method: "POST", path: "/v1/responses" } as Session)).toBe("POST /v1/responses");
    expect(sessionClassLabel("non_ai")).toBe("非 AI");
    expect(sessionClassLabel("uncertain")).toBe("非 AI");
    expect(sessionRouteLabel("local_ai_gateway")).toBe("本地识别·平台审核");
    expect(sessionRouteLabel("local_ai_fallback")).toBe("本地识别完成·管理平台不可达");
    expect(sessionRouteLabel("local_history")).toBe("本地会话安全检查");
    expect(sessionModeLabel("local_history")).toBe("本地会话解析");
    expect(sessionModeLabel("certificate_bypass")).toBe("MITM 不兼容·TLS 透传");
  });

  it("does not invent an asset scan mode or schedule when Guard did not record one", () => {
    expect(assetScanModeLabel()).toBe("未记录");
    expect(assetScanModeLabel("")).toBe("未记录");
    expect(assetScanModeLabel("process-user")).toBe("快速检查");
    expect(assetScanModeLabel("full")).toBe("完整检查");
    expect(assetScanNextLabel(undefined, 0)).toBe("未启用定时检查");
    expect(assetScanNextLabel("full", 0)).toBe("未启用定时检查");
    expect(assetScanNextLabel("process-user", 0)).toBe("由桌面应用按需刷新");
    expect(assetScanNextLabel("full", 60_000)).toBe("1 分 0 秒后");
  });

  it("keeps locale-sensitive display values in canonical Chinese for reversible localization", () => {
    expect(formatDuration(3_725_000)).toBe("1 时 2 分");
    expect(relativeTime(new Date(Date.now() - 16_000).toISOString())).toBe("16 秒前");
    expect(relativeTime("0001-01-01T00:00:00Z")).toBe("从未");
    expect(formatTime("0001-01-01T00:00:00Z")).toBe("—");
    expect(formatClock("0001-01-01T00:00:00Z")).toBe("—");
  });

  it("formats every displayed timestamp with the same second-level pattern", () => {
    const value = new Date(2026, 11, 27, 9, 8, 7, 987).toISOString();
    expect(formatTime(value)).toBe("2026-12-27 09:08:07");
    expect(formatClock(value)).toBe("09:08:07");
  });

  it("uses a readable process name when the display name is missing", () => {
    expect(processLabel({ name: "Codex" })).toBe("Codex");
    expect(processLabel({ executable: "/Applications/ChatGPT.app/Contents/MacOS/codex" })).toBe("codex");
    expect(processLabel({ app_id: "com.google.Chrome" })).toBe("Chrome");
    expect(processLabel({ pid: 999 })).toBe("PID 999");
    expect(processLabel({})).toBe("未识别的应用");
    expect(sessionActorLabel({ process: {} })).toBe("未归属于具体应用");
    expect(sessionActorLabel({ process: { name: "Codex" } })).toBe("Codex");
    expect(sessionActorLabel({ process: { name: "Google Chrome Helper (Renderer)", app_id: "com.google.Chrome.helper" } })).toBe("Google Chrome");
    expect(sessionActorLabel({ process: { name: "Electron", app_id: "com.tencent.workbuddy.mac" } })).toBe("WorkBuddy");
    expect(sessionActorLabel({ process: { name: "WorkBuddy Helper", app_id: "com.tencent.workbuddy.mac.helper" } })).toBe("WorkBuddy");
    expect(sessionActorLabel({ process: { name: "Doubao Browser Helper", app_id: "com.bot.pc.doubao.browser.helper" } })).toBe("豆包");
    expect(sessionActorLabel({ process: { name: "Doubao", app_id: "com.bot.neotix.doubao" } })).toBe("豆包");
    expect(sessionActorLabel({ process: { name: "Qianwen Helper", app_id: "com.alibaba.tongyi.helper" } })).toBe("通义千问");
    expect(sessionActorLabel({ process: { name: "named-local-agent" } })).toBe("named-local-agent");
  });

  it("treats a protected AI app as ready without a second domain switch", () => {
    const snapshot = {
      guard: { proxy_enabled: true },
      network_intercept: { configured: true, enabled: true, ready: true, state: "ready" },
      processes: [
        { proxy_enabled: true, observed: true, running: true },
        { proxy_enabled: true, observed: true, running: false },
        { proxy_enabled: false, observed: true, running: true },
      ],
      domains: [{ proxy_enabled: false }],
    } as unknown as Snapshot;
    expect(proxyReadiness(snapshot)).toMatchObject({ appCount: 1, domainCount: 0, ready: true });
  });

  it("uses normalized assets when raw process rows omit liveness", () => {
    const snapshot = {
      guard: { proxy_enabled: true },
      network_intercept: { configured: true, enabled: true, ready: true, state: "ready" },
      assets: [
        { asset_type: "process", policy_id: "chatgpt", proxy_manageable: true, proxy_enabled: true, running: true },
        { asset_type: "process", policy_id: "chatgpt", proxy_manageable: true, proxy_enabled: true, running: true },
        { asset_type: "process", policy_id: "cursor", proxy_manageable: true, proxy_enabled: true, running: false },
      ],
      processes: [
        { policy_id: "chatgpt", proxy_enabled: true },
        { policy_id: "cursor", proxy_enabled: true },
      ],
      domains: [],
    } as unknown as Snapshot;
    expect(proxyReadiness(snapshot)).toMatchObject({ appCount: 1, ready: true, label: "AI 应用保护运行中" });
  });

  it("does not call selected-but-exited applications an active policy", () => {
    const snapshot = {
      processes: [{ proxy_enabled: true, observed: true, running: false }],
      domains: [{ proxy_enabled: true }],
    } as unknown as Snapshot;
    expect(proxyReadiness(snapshot)).toMatchObject({ appCount: 0, domainCount: 1, ready: false });
  });

  it("reports degraded network interception instead of claiming Guard is fully ready", () => {
    const snapshot = {
      guard: { proxy_enabled: true, ready: true },
      network_intercept: { configured: true, enabled: true, running: false, ready: false, state: "degraded", ipv6: false },
    } as unknown as Snapshot;
    expect(guardLabel(snapshot)).toEqual({ label: "正在接管流量", tone: "warn" });
  });

  it("blocks readiness and surfaces an explicit error when the MITM root is not trusted", () => {
    const snapshot = {
      guard: { proxy_enabled: true, ready: true },
      gateway: { configured: false },
      network_intercept: { configured: true, enabled: true, ready: true, state: "ready" },
      local_mitm: {
        supported: true,
        ready: false,
        certificate_trusted: false,
        state: "untrusted",
        message: "终端 MITM 根证书未受系统信任",
      },
      processes: [{ proxy_enabled: true, observed: true, running: true }],
      domains: [],
    } as unknown as Snapshot;
    expect(localMITMTrustReady(snapshot)).toBe(false);
    expect(proxyReadiness(snapshot)).toMatchObject({ ready: false });
    expect(guardLabel(snapshot)).toEqual({ label: "MITM 证书异常", tone: "bad" });
  });

  it("keeps older snapshots compatible when MITM trust status is absent", () => {
    const snapshot = {
      guard: { proxy_enabled: true, ready: true },
      gateway: { configured: false },
      network_intercept: { configured: true, enabled: true, ready: true, state: "ready" },
      processes: [{ proxy_enabled: true, observed: true, running: true }],
      domains: [],
    } as unknown as Snapshot;
    expect(localMITMTrustReady(snapshot)).toBe(true);
    expect(guardLabel(snapshot)).toEqual({ label: "独立模式 · 本地保护", tone: "good" });
  });

  it("does not call the Guard loopback proxy a working system-wide protection after PF rolls back", () => {
    const snapshot = {
      guard: { proxy_enabled: true, ready: true },
      gateway: { configured: true },
      heartbeat: { healthy: true },
      network_intercept: { configured: false, enabled: false, ready: false, ipv6: false },
      processes: [{ proxy_enabled: true, observed: true, running: true }],
      domains: [],
    } as unknown as Snapshot;
    expect(proxyReadiness(snapshot)).toMatchObject({ appCount: 1, ready: false });
    expect(guardLabel(snapshot)).toEqual({ label: "系统级保护未就绪", tone: "warn" });
  });

  it("shows local protection as healthy when no management platform is configured", () => {
    const snapshot = {
      guard: { proxy_enabled: true, ready: false },
      gateway: { configured: false },
      heartbeat: { healthy: false },
      network_intercept: { configured: true, enabled: true, running: true, ready: true, state: "ready", ipv6: true },
    } as unknown as Snapshot;
    expect(guardLabel(snapshot)).toEqual({ label: "独立模式 · 本地保护", tone: "good" });
  });

  it("reports QUIC downgrade without claiming that QUIC or UDP is inspected", () => {
    const snapshot = {
      guard: { quic_downgrade_enabled: true },
      network_intercept: { configured: true, enabled: true, ready: true, ipv6: true },
      sessions: [
        { state: "active", route: "gateway" },
        { state: "active", route: "direct" },
        { state: "active", route: "direct" },
        { state: "active", route: "local_ai_fallback" },
        { state: "active", route: "local_direct" },
        { state: "closed", route: "gateway" },
      ],
    } as unknown as Snapshot;
    expect(networkCoverage(snapshot)).toMatchObject({
      tcp: true,
      quicDowngrade: true,
      unsupported: ["UDP", "DNS"],
      activeGateway: 1,
      activeDirect: 3,
      activeFallback: 1,
    });
  });

  it("shows the original QUIC path when the downgrade switch is disabled", () => {
    const snapshot = {
      guard: { quic_downgrade_enabled: false },
      network_intercept: { configured: true, enabled: true, ready: true },
      sessions: [],
    } as unknown as Snapshot;
    expect(networkCoverage(snapshot)).toMatchObject({
      tcp: true,
      quicDowngrade: false,
      unsupported: ["UDP", "DNS"],
    });
  });

  it("groups sessions into stable activity buckets", () => {
    const snapshot = {
      sessions: [{
        started_at: new Date().toISOString(),
        request_bytes: 50,
        response_bytes: 100,
      }],
    } as Snapshot;
    const buckets = aggregateActivity(snapshot, 12);
    expect(buckets).toHaveLength(12);
    expect(buckets.reduce((sum, bucket) => sum + bucket.sessions, 0)).toBe(1);
    expect(buckets.reduce((sum, bucket) => sum + bucket.bytes, 0)).toBe(150);
  });

  it("paginates and clamps out-of-range pages", () => {
    const page = paginateItems(Array.from({ length: 23 }, (_, index) => index + 1), 9, 10);
    expect(page).toMatchObject({ total: 23, page: 3, pages: 3, pageSize: 10 });
    expect(page.items).toEqual([21, 22, 23]);
    expect(paginateItems([1, 2], 0, 10).page).toBe(1);
  });

  it("sorts strings, numbers, booleans, and empty values deterministically", () => {
    const items = [
      { name: "beta", count: 2, running: false, note: "" },
      { name: "Alpha", count: 10, running: true, note: "x" },
      { name: "gamma", count: 1, running: false, note: "y" },
    ];
    expect(sortBy(items, "asc", item => item.name).map(item => item.name)).toEqual(["Alpha", "beta", "gamma"]);
    expect(sortBy(items, "desc", item => item.count).map(item => item.count)).toEqual([10, 2, 1]);
    expect(sortBy(items, "asc", item => item.running)[0].running).toBe(false);
    expect(sortBy(items, "asc", item => item.note).map(item => item.note)).toEqual(["x", "y", ""]);
  });
});
