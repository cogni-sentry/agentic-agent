import type { Asset, AssetKind, Session, Snapshot } from "./types";
import { currentLocale } from "./i18n";

export type SortDirection = "asc" | "desc";

export function sortBy<T>(
  items: T[],
  direction: SortDirection,
  value: (item: T) => string | number | boolean | null | undefined,
): T[] {
  const multiplier = direction === "asc" ? 1 : -1;
  return [...items].sort((left, right) => {
    const a = value(left);
    const b = value(right);
    if (a === b) return 0;
    if (a === null || a === undefined || a === "") return 1;
    if (b === null || b === undefined || b === "") return -1;
    if (typeof a === "number" && typeof b === "number") return (a - b) * multiplier;
    if (typeof a === "boolean" && typeof b === "boolean") return (Number(a) - Number(b)) * multiplier;
    return String(a).localeCompare(String(b), currentLocale(), { numeric: true, sensitivity: "base" }) * multiplier;
  });
}

export function formatBytes(value = 0): string {
  const number = Number(value || 0);
  if (number < 1024) return `${number} B`;
  if (number < 1024 ** 2) return `${(number / 1024).toFixed(1)} KiB`;
  if (number < 1024 ** 3) return `${(number / 1024 ** 2).toFixed(1)} MiB`;
  return `${(number / 1024 ** 3).toFixed(2)} GiB`;
}

export function formatDuration(ms = 0): string {
  const number = Number(ms || 0);
  if (number < 1000) return `${Math.round(number)} ms`;
  const seconds = Math.floor(number / 1000);
  // Keep React's render source canonical. The localization layer translates
  // text nodes and can therefore switch back to Chinese without guessing
  // whether an English string came from an app name or a localized value.
  if (seconds < 60) return `${seconds} 秒`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)} 分 ${seconds % 60} 秒`;
  const hours = Math.floor(seconds / 3600);
  return `${hours} 时 ${Math.floor((seconds % 3600) / 60)} 分`;
}

// Returns a host suitable for domain matching. Bracketed IPv6 keeps the
// complete address while its port is removed; bare IPv6 is never split at a
// colon as if that colon introduced a port.
export function hostFromDestination(value?: string): string {
  const input = (value || "").trim().toLowerCase();
  if (!input) return "";
  if (input.startsWith("[")) {
    const closing = input.indexOf("]");
    if (closing > 1) return input.slice(1, closing);
  }
  const lastColon = input.lastIndexOf(":");
  const port = lastColon > 0 ? input.slice(lastColon + 1) : "";
  const beforePort = input.slice(0, lastColon);
  if (lastColon > 0 && /^\d{1,5}$/.test(port) && !beforePort.includes(":")) {
    return beforePort.replace(/\.$/, "");
  }
  if ((input.match(/:/g)?.length || 0) >= 2) return input;
  return input.replace(/\.$/, "");
}

// Normalizes representation differences that should not split one target in
// rankings or the Sankey diagram. Domain names drop HTTP(S) default ports;
// direct IP targets retain their port because it can identify a distinct
// service. IPv6 literals remain complete.
export function normalizeTrafficTarget(value?: string): string {
  const input = (value || "").trim().toLowerCase();
  const host = hostFromDestination(input);
  if (!host) return "";
  if (host.includes(":")) {
    const bracketed = input.match(/^\[([^\]]+)\](?::(\d{1,5}))?$/i);
    if (bracketed) return bracketed[2] ? `[${host}]:${bracketed[2]}` : host;
    return host;
  }
  const portMatch = input.match(/^(.*):(\d{1,5})$/);
  const port = portMatch?.[2] || "";
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(host)) return port ? `${host}:${port}` : host;
  return port && port !== "80" && port !== "443" ? `${host}:${port}` : host;
}

export function isUnknownTrafficTarget(value?: string): boolean {
  const normalized = (value || "").trim().toLowerCase();
  return !normalized || ["unknown", "未知目标", "目标待识别"].includes(normalized);
}

export function assetScanModeLabel(mode?: string): string {
  if (!mode) return "未记录";
  return mode.startsWith("process") ? "快速检查" : "完整检查";
}

export function assetScanNextLabel(mode: string | undefined, nextDelayMs: number): string {
  if (mode === "process-user") return "由桌面应用按需刷新";
  if (!Number.isFinite(nextDelayMs) || nextDelayMs <= 0) return "未启用定时检查";
  if (!mode) return "未记录";
  return `${formatDuration(nextDelayMs)}后`;
}

export function formatTime(value?: string): string {
  if (!value) return "—";
  const date = new Date(value);
  if (!Number.isFinite(date.getTime()) || date.getTime() <= 0) return "—";
  return `${formatDatePart(date)} ${formatClockPart(date)}`;
}

export function formatClock(value?: string): string {
  if (!value) return "—";
  const date = new Date(value);
  if (!Number.isFinite(date.getTime()) || date.getTime() <= 0) return "—";
  return formatClockPart(date);
}

function padTimePart(value: number, length = 2): string {
  return String(value).padStart(length, "0");
}

function formatDatePart(date: Date): string {
  return `${padTimePart(date.getFullYear(), 4)}-${padTimePart(date.getMonth() + 1)}-${padTimePart(date.getDate())}`;
}

function formatClockPart(date: Date): string {
  return `${padTimePart(date.getHours())}:${padTimePart(date.getMinutes())}:${padTimePart(date.getSeconds())}`;
}

export function relativeTime(value?: string): string {
  if (!value) return "从未";
  const time = new Date(value).getTime();
  if (!Number.isFinite(time)) return "未知";
  // Go JSON encodes an unset time.Time as year 0001 rather than an omitted
  // field. Treat that sentinel like a missing timestamp instead of rendering
  // it as hundreds of thousands of days ago.
  if (time <= 0) return "从未";
  const seconds = Math.max(0, Math.round((Date.now() - time) / 1000));
  if (seconds < 10) return "刚刚";
  if (seconds < 60) return `${seconds} 秒前`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)} 分钟前`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)} 小时前`;
  return `${Math.floor(seconds / 86400)} 天前`;
}

export function assetKind(asset: Asset): AssetKind {
  const category = `${asset.category || ""} ${asset.asset_class || ""} ${asset.asset_type || ""}`.toLowerCase();
  if (category.includes("mcp")) return "mcp";
  if (category.includes("skill")) return "skill";
  if (category.includes("service") || category.includes("network_session")) return "service";
  // Extensions are capabilities owned by an editor/browser host. They are
  // inventory assets, but never independent AI applications or policy roots.
  if (
    category.includes("ide_extension") ||
    category.includes("editor_extension") ||
    category.includes("browser_extension")
  ) return "other";
  if (
    category.includes("agent") ||
    category.includes("application") ||
    category.includes("extension") ||
    category.includes("runtime") ||
    category.includes("model")
  ) {
    return "agent";
  }
  return "other";
}

export function assetKindCounts(assets: Asset[]): Record<AssetKind, number> {
  const counts: Record<AssetKind, number> = { agent: 0, mcp: 0, service: 0, other: 0, skill: 0 };
  for (const asset of assets) counts[assetKind(asset)] += 1;
  return counts;
}

export function inventoryAssetCount(assets: Asset[]): number {
  const counts = assetKindCounts(assets);
  return counts.agent + counts.mcp + counts.service + counts.other;
}

export function policySimulation(
  snapshot: Snapshot,
  processId: string,
): { tone: "idle" | "proxy" | "direct"; label: string; detail: string } {
  const selected = processId
    ? snapshot.processes.find(process => process.policy_id === processId)
    : undefined;
  if (!selected) {
    return {
      tone: "idle",
      label: "等待选择",
      detail: "选择一个应用开始检查",
    };
  }
  if (!snapshot.guard.proxy_enabled) {
    return {
      tone: "direct",
      label: "停止保护",
      detail: "总保护开关已暂停",
    };
  }
  if (!selected.proxy_enabled) {
    return {
      tone: "direct",
      label: "停止保护",
      detail: "该应用已被主动停止保护",
    };
  }
  return {
    tone: "proxy",
    label: "纳入本机审核",
    detail: "可检查的业务 TCP 进入审核，不能取得明文的连接立即回源",
  };
}

export function assetTypeLabel(asset: Asset): string {
  const kind = assetKind(asset);
  if (kind === "mcp") return "MCP";
  if (kind === "skill") return "Skill";
  if (kind === "service") return "AI 网络服务";
  const category = (asset.category || "").trim().toLowerCase();
  if (category === "ai_configuration") return "AI 配置";
  if (category === "ai_conversation_store") return "AI 会话存储";
  if (category === "ai_database") return "AI 数据库";
  const labels: Record<string, string> = {
    process: "运行进程",
    ide_extension: "IDE 扩展",
    browser_extension: "浏览器扩展",
    file: "文件证据",
    package: "软件包",
    binary: "命令行程序",
    probe: "命令探测",
    config: "配置声明",
    database: "AI 数据存储",
  };
  return labels[asset.asset_type] || asset.category || "AI 资产";
}

type ProcessIdentity = {
  name?: string;
  names?: string[];
  executable?: string;
  app_id?: string;
  policy_id?: string;
  pid?: number;
};

export function hasProcessIdentity(process: ProcessIdentity): boolean {
  return Boolean(
    process.name
    || process.names?.some(Boolean)
    || process.executable
    || process.app_id
    || process.policy_id
    || process.pid,
  );
}

export function processLabel(process: ProcessIdentity): string {
  const explicit = process.name || process.names?.find(Boolean);
  if (explicit) return explicit;
  const executable = process.executable?.split(/[\\/]/).filter(Boolean).pop();
  if (executable) return executable;
  const appID = process.app_id?.split(".").filter(Boolean).pop();
  if (appID) return appID;
  if (process.policy_id) return process.policy_id;
  if (process.pid) return `PID ${process.pid}`;
  return "未识别的应用";
}

function applicationFamilyID(value: string): string {
  const appID = value.trim().toLowerCase();
  // Network-wide interception uses this synthetic identity when the kernel
  // only can associate traffic with the terminal, not an application family.
  // Treating it as a family makes every captured process inherit evidence
  // from every AI session on the machine.
  if (appID === "agenticguard.network-all") {
    return "";
  }
  // Doubao uses separate reverse-DNS families for its shell and browser
  // helpers even though they represent one desktop application.
  if (
    appID === "com.bot.neotix.doubao"
    || appID === "com.bot.pc.doubao"
    || appID.startsWith("com.bot.pc.doubao.")
  ) {
    return "com.bot.pc.doubao";
  }
  return appID;
}

export function applicationsShareFamily(left?: string, right?: string): boolean {
  const leftFamily = applicationFamilyID(left || "");
  const rightFamily = applicationFamilyID(right || "");
  if (!leftFamily || !rightFamily) return false;
  return leftFamily === rightFamily
    || leftFamily.startsWith(`${rightFamily}.`)
    || rightFamily.startsWith(`${leftFamily}.`);
}

export function sessionActorLabel(session: Pick<Session, "process">): string {
  if (!hasProcessIdentity(session.process)) return "未归属于具体应用";
  const appID = (session.process.app_id || "").trim().toLowerCase();
  const application = [
    ["com.google.chrome", "Google Chrome"],
    ["com.apple.safari", "Safari"],
    ["com.microsoft.edgemac", "Microsoft Edge"],
    ["org.mozilla.firefox", "Firefox"],
    ["com.brave.browser", "Brave"],
    ["company.thebrowser.browser", "Arc"],
    ["com.vivaldi.vivaldi", "Vivaldi"],
    ["com.tencent.workbuddy", "WorkBuddy"],
    ["com.bot.pc.doubao", "豆包"],
    ["com.bot.neotix.doubao", "豆包"],
    ["com.alibaba.tongyi", "通义千问"],
  ].find(([family]) => applicationsShareFamily(appID, family));
  return application?.[1] || processLabel(session.process);
}

export function sessionTarget(session: Session): string {
  return session.host || session.destination;
}

export function sessionRequest(session: Session): string {
  return [session.method, session.path].filter(Boolean).join(" ") || "—";
}

export function sessionRouteLabel(route?: string): string {
  return ({ gateway: "安全检查", direct: "直连", learned_direct: "学习直连", learned_fallback_gateway: "学习直连失败·回退网关", fallback: "临时直连", blocked: "已阻止", local_direct: "本地非 AI 直连", local_ai_gateway: "本地识别·平台审核", local_ai_fallback: "本地识别完成·管理平台不可达", local_history: "本地会话安全检查" } as Record<string, string>)[route || ""] || route || "未知";
}

export function sessionModeLabel(mode?: string): string {
  return ({ pf_uid: "UID 透明", local_mitm: "本地 MITM", local_history: "本地会话解析", certificate_bypass: "MITM 不兼容·TLS 透传", transparent_bypass: "透明非 AI 直连", local_bypass: "非 AI 原始 TCP 直连", explicit: "显式代理" } as Record<string, string>)[mode || ""] || mode || "未知";
}

export function sessionClassLabel(value?: string): string {
  return value === "ai" ? "AI 消息" : "非 AI";
}

export function sessionStateLabel(state?: string): string {
  return ({ active: "活动中", closed: "已关闭", error: "异常" } as Record<string, string>)[state || ""] || state || "未知";
}

export function proxyReadiness(snapshot: Snapshot | null): {
  appCount: number;
  domainCount: number;
  ready: boolean;
  label: string;
} {
  const processAssets = (snapshot?.assets || []).filter(asset =>
    asset.asset_type === "process"
    && Boolean(asset.policy_id)
    && asset.proxy_manageable !== false,
  );
  // Current snapshots expose liveness and proxy state on the normalized asset
  // catalog. Raw process rows may omit `running`, so using them here made the
  // overview and policy pages claim protection was not started while the PF
  // data plane, app catalog and Guard all reported it as active.
  const appCount = processAssets.length
    ? new Set(processAssets
      .filter(asset => asset.proxy_enabled && asset.running === true)
      .map(asset => asset.policy_id)).size
    : new Set((snapshot?.processes || [])
      .filter(process => process.proxy_enabled && process.running === true)
      .map((process, index) => process.policy_id || process.program_path || process.executable || process.name || `process-${index}`)).size;
  // Count destinations only as context. A destination rule is no longer a
  // second gate: selecting an AI agent protects all of its eligible TCP.
  const domainCount = snapshot?.domains.filter(domain =>
    domain.proxy_enabled || domain.observed || (domain.total_flows || 0) > 0,
  ).length || 0;
  const network = snapshot?.network_intercept;
  // Older snapshots did not carry network_intercept. Preserve their explicit
  // proxy behavior, but an explicitly unconfigured/fallback capture must never
  // be mistaken for active system-wide protection. Guard can still serve its
  // loopback proxy in that state; other applications are not routed through it.
  const networkReady = network === undefined ||
    (network.configured
      && network.enabled
      && network.ready
      && network.state !== "error");
  const ready = appCount > 0
    && snapshot?.guard.proxy_enabled === true
    && networkReady
    && localMITMTrustReady(snapshot);
  return {
    appCount,
    domainCount,
    ready,
    label: ready ? "AI 应用保护运行中" : "当前未启用 AI 流量保护",
  };
}

export function localMITMTrustReady(snapshot: Snapshot | null): boolean {
  const status = snapshot?.local_mitm;
  return !status?.supported || status.ready;
}

export function guardLabel(snapshot: Snapshot | null): { label: string; tone: "good" | "warn" | "bad" | "neutral" } {
  if (!snapshot) return { label: "正在连接", tone: "neutral" };
  if (!snapshot.guard.proxy_enabled) return { label: "保护已暂停", tone: "warn" };
  if (!localMITMTrustReady(snapshot)) return { label: "MITM 证书异常", tone: "bad" };
  const network = snapshot.network_intercept;
  if (network !== undefined && !network.configured) {
    return { label: "系统级保护未就绪", tone: "warn" };
  }
  if (network?.configured) {
    if (!network.enabled) return { label: "流量接管已暂停", tone: "warn" };
    if (network.state === "error") return { label: "流量接管异常", tone: "bad" };
    if (!network.ready) return { label: "正在接管流量", tone: "warn" };
    if (snapshot.gateway.configured === false) return { label: "独立模式 · 本地保护", tone: "good" };
    if (snapshot.heartbeat.healthy) return { label: "保护运行中", tone: "good" };
    return { label: "平台不可用 · 本地自治", tone: "warn" };
  }
  if (snapshot.gateway.configured === false) return { label: "独立模式 · 本地保护", tone: "good" };
  if (snapshot.guard.ready) return { label: "保护运行中", tone: "good" };
  return { label: "等待平台连接", tone: "warn" };
}

export function networkCoverage(snapshot: Snapshot | null): {
  tcp: boolean;
  dns: boolean;
  quicDowngrade: boolean;
  unsupported: string[];
  activeGateway: number;
  activeDirect: number;
  activeFallback: number;
  activeBlocked: number;
} {
  const network = snapshot?.network_intercept;
  const tcp = network?.configured ? network.ready : false;
  const dns = false;
  // Missing values from older Guard snapshots inherit the product default.
  const quicDowngrade = snapshot?.guard?.quic_downgrade_enabled !== false;
  const unsupported = [
    "UDP",
    dns ? "" : "DNS",
  ].filter(Boolean);
  const active = snapshot?.sessions.filter(session => session.state === "active") || [];
  const activeRoute = (routes: string[]) => active.filter(session => (
    routes.includes(session.route || "")
  )).length;
  return {
    tcp,
    dns,
    quicDowngrade,
    unsupported,
    activeGateway: activeRoute(["gateway", "local_ai_gateway"]),
    activeDirect: activeRoute(["direct", "local_direct", "learned_direct"]),
    activeFallback: activeRoute(["fallback", "local_ai_fallback", "learned_fallback_gateway"]),
    activeBlocked: activeRoute(["blocked"]),
  };
}

export function aggregateActivity(snapshot: Snapshot, buckets = 12): Array<{ label: string; sessions: number; bytes: number }> {
  const now = Date.now();
  const windowMs = 12 * 60 * 60 * 1000;
  const width = windowMs / buckets;
  const result = Array.from({ length: buckets }, (_, index) => {
    const date = new Date(now - windowMs + index * width);
    return { label: `${String(date.getHours()).padStart(2, "0")}:00`, sessions: 0, bytes: 0 };
  });
  for (const session of snapshot.sessions) {
    const time = new Date(session.started_at).getTime();
    if (!Number.isFinite(time) || time < now - windowMs) continue;
    const index = Math.min(buckets - 1, Math.max(0, Math.floor((time - (now - windowMs)) / width)));
    result[index].sessions += 1;
    result[index].bytes += session.request_bytes + session.response_bytes;
  }
  return result;
}

export function selectedAssetDomains(asset: Asset): string[] {
  return Array.from(new Set([...(asset.observed_domains || []), ...(asset.domain_observations || []).map(item => item.host)])).filter(Boolean);
}

export function riskTone(asset: Asset): "good" | "warn" | "bad" | "neutral" {
  const signals = asset.risk?.audit_signals || [];
  if (signals.length > 0 || asset.risk?.pinned === false) return "bad";
  if (asset.confidence === "possible" || !asset.proxy_enabled) return "warn";
  return "good";
}

export function paginateItems<T>(items: T[], page: number, pageSize: number): {
  items: T[];
  total: number;
  page: number;
  pageSize: number;
  pages: number;
} {
  const total = items.length;
  const pages = Math.max(1, Math.ceil(total / pageSize));
  const safePage = Math.min(Math.max(1, page), pages);
  const start = (safePage - 1) * pageSize;
  return {
    items: items.slice(start, start + pageSize),
    total,
    page: safePage,
    pageSize,
    pages,
  };
}
