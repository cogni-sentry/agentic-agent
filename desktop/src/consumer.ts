import {
  applicationsShareFamily,
  assetKind,
  hostFromDestination,
  isUnknownTrafficTarget,
  localMITMTrustReady,
  normalizeTrafficTarget,
  proxyReadiness,
  selectedAssetDomains,
} from "./lib";
import type { Asset, DomainSummary, Session, SkillScanItem, Snapshot } from "./types";

export type ProtectionKind = "good" | "recommend" | "incomplete" | "paused" | "unavailable";

export type ConsumerProtectionState = {
  kind: ProtectionKind;
  label: string;
  title: string;
  detail: string;
};

export type ProtectionGaps = {
  apps: Asset[];
  domains: string[];
};

export type ConsumerApp = {
  id: string;
  name: string;
  description: string;
  isBrowser: boolean;
  services: string[];
  running: boolean;
  protected: boolean;
  manageable: boolean;
  policyId?: string;
  domains: Array<{
    host: string;
    service?: string;
    protected: boolean | null;
    rule?: string;
  }>;
  skills: Array<{
    name: string;
    tools: string[];
    path: string;
    skillId?: string;
    scanStatus?: string;
    riskLevel?: string;
    riskScore?: number;
    scanSummary?: string;
    scanError?: string;
    scannedAt?: string;
  }>;
  plugins: Array<{
    name: string;
    path: string;
    client?: string;
    skillCount?: number;
    scannedCount?: number;
    pendingCount?: number;
    riskCount?: number;
    riskLevel?: string;
    riskScore?: number;
  }>;
  storage: Array<{
    name: string;
    path: string;
    kind: string;
    category: string;
    assetType: string;
    client?: string;
  }>;
  localComponents: string[];
  reviewSignals: string[];
  lastSeen?: string;
  networkRequests: number;
  historyFilters: {
    appIds: string[];
    browserFamilies: string[];
    processNames: string[];
    processExecutables: string[];
  };
  asset: Asset;
};

// A zero asset count is not meaningful until the first complete user-session
// inventory has been submitted. A failed scan is not complete even if Guard
// still carries coverage from the previous successful pass.
export function assetInventoryComplete(snapshot: Snapshot): boolean {
  const scan = snapshot.asset_scan;
  return scan?.coverage?.complete === true && !scan.error?.trim();
}

// A bounded scan can finish with explicit coverage limitations. Those
// limitations are durable, so treating them as an in-progress scan leaves the
// UI permanently waiting even though no scan is running.
export function assetInventoryScanSettled(snapshot: Snapshot): boolean {
  const scan = snapshot.asset_scan;
  return Boolean(scan?.last_scan?.trim()) &&
    !scan.error?.trim() &&
    !scan.sync_error?.trim();
}

export type BrowserAIUse = {
  id: string;
  browserAssetId: string;
  browserName: string;
  serviceName: string;
  hosts: string[];
  requestCount: number;
  lastSeen?: string;
};

export type AINetworkEvent = {
  id: string;
  app: string;
  target: string;
  timestamp: string;
  state: string;
  outcome: "protected" | "active" | "unreviewed" | "blocked" | "failed";
  headline: string;
  detail: string;
  route?: string;
};

export type AIActivityGroup = AINetworkEvent & {
  count: number;
  firstTimestamp: string;
  lastTimestamp: string;
  events: AINetworkEvent[];
};

export function recommendedProtection(snapshot: Snapshot): ProtectionGaps {
  const activeApps = consumerApps(snapshot).filter(app =>
    app.manageable
    && app.running
    && app.asset.asset_type === "process"
    && app.asset.category !== "browser",
  );
  const apps = activeApps.filter(app => !app.protected).map(app => app.asset);
  // Agent protection is selected independently from individual destinations.
  // Keeping domain rules as a second required switch made protected apps look
  // incomplete and exposed controls that could not actually change their
  // network route.
  return { apps, domains: [] };
}

export function consumerProtectionState(snapshot: Snapshot): ConsumerProtectionState {
  const readiness = proxyReadiness(snapshot);
  const network = snapshot.network_intercept;
  const gaps = recommendedProtection(snapshot);

  if (!snapshot.guard.proxy_enabled) {
    return {
      kind: "paused",
      label: "保护已暂停",
      title: "本机保护已暂停",
      detail: "AI 应用仍然可以联网，但新的连接不再接受检查。需要时可以从这里重新开启。",
    };
  }
  if (!localMITMTrustReady(snapshot)) {
    return {
      kind: "incomplete",
      label: "MITM 证书异常",
      title: "终端证书未能通过系统信任检查",
      detail: "为避免浏览器出现证书风险，Guard 已暂停透明流量接管并保持业务网络直连。请先修复 AgenticGuard MITM Root CA 的系统信任。",
    };
  }
  if (network?.configured && (!network.enabled || network.state === "error" || !network.ready)) {
    return {
      kind: "incomplete",
      label: "检查未生效",
      title: "AI 自动检查暂时没生效",
      detail: "你的 AI 应用可以照常使用，但自动检查目前没有覆盖相关连接。你可以查看原因，稍后再试。",
    };
  }
  // A direct-mode Guard keeps a loopback listener available, but it does not
  // route other applications through that listener. This is incomplete even
  // in standalone mode: the missing management credentials must not turn an
  // explicit network-capture rollback into a reassuring "protected" state.
  if (network?.configured === false) {
    return {
      kind: "incomplete",
      label: "检查未开启",
      title: "AI 自动检查暂时没开启",
      detail: "你的 AI 应用可以照常使用，但自动检查目前没有覆盖这些连接。常见原因是网络代理或 VPN 设置。",
    };
  }
  if (snapshot.gateway.configured === false) {
    if (!snapshot.guard.ready && !network?.configured) {
      return {
        kind: "unavailable",
        label: "状态待确认",
        title: "暂时无法确认保护状态",
        detail: "本机安全服务尚未就绪，这不代表你的 AI 应用已经受到保护。",
      };
    }
    return {
      kind: "good",
      label: "本机守护中",
      title: "正在本机守护你的 AI 应用",
      detail: "没有连接管理平台。Guard 仍会接管业务 TCP、识别 AI 与非 AI 流量；不能取得明文的协议会立即从本机回源。",
    };
  }
  if (!snapshot.heartbeat.healthy) {
    if (!snapshot.guard.ready) {
      return {
        kind: "unavailable",
        label: "状态待确认",
        title: "暂时无法确认保护状态",
        detail: "本机安全服务尚未就绪，这不代表你的 AI 应用已经受到保护。",
      };
    }
    return {
      kind: "incomplete",
      label: "本地保护中",
      title: "本机保护持续运行",
      detail: "管理平台暂时不可达，本地 TCP 接管和 AI/非 AI 识别保持生效；已确认的 AI 连接由终端本地回源，平台恢复后自动补报。",
    };
  }
  if (!snapshot.guard.ready) {
    return {
      kind: "unavailable",
      label: "状态待确认",
      title: "暂时无法确认保护状态",
      detail: "本机安全服务尚未就绪，这不代表你的 AI 应用已经受到保护。",
    };
  }
  if (gaps.apps.length || gaps.domains.length) {
    const detail = `发现 ${gaps.apps.length} 个正在使用的 AI 应用尚未加入保护。你仍然可以使用它们，不过相关连接不会接受完整检查。`;
    return {
      kind: "recommend",
      label: "可以更完整",
      title: "还有 AI 使用可以加入保护",
      detail,
    };
  }
  if (!readiness.ready) {
    return {
      kind: "good",
      label: "防护已就绪",
      title: "AI 应用开始使用后会立即接受保护",
      detail: "Guard 已运行，网络检查也已就绪；当前没有正在运行的受保护 AI 应用。你也可以随时在“我的 AI 应用”中查看保护范围。",
    };
  }
  return {
    kind: "good",
    label: "正在保护",
    title: "正在保护你的 AI 应用",
    detail: "识别到的 AI 应用默认受保护，业务 TCP 都会进入本机审核；不能识别或无法取得明文的协议会立即回源。",
  };
}

function normalized(value?: string): string {
  return (value || "").trim().toLocaleLowerCase();
}

const KNOWN_AI_SERVICE_DOMAINS: Array<{ suffix: string; name: string }> = [
  { suffix: "deepseek.com", name: "DeepSeek" },
  { suffix: "doubao.com", name: "豆包" },
  { suffix: "qianwen.com", name: "千问" },
  { suffix: "qwen.ai", name: "千问" },
  { suffix: "openai.com", name: "OpenAI" },
  { suffix: "chatgpt.com", name: "ChatGPT" },
  { suffix: "anthropic.com", name: "Claude" },
  { suffix: "claude.ai", name: "Claude" },
  { suffix: "perplexity.ai", name: "Perplexity" },
  { suffix: "gemini.google.com", name: "Gemini" },
  { suffix: "aistudio.google.com", name: "Google AI Studio" },
  { suffix: "copilot.microsoft.com", name: "Copilot" },
];

function cleanHost(host: string): string {
  return hostFromDestination(host);
}

function knownServiceName(host: string): string | undefined {
  const value = cleanHost(host);
  return KNOWN_AI_SERVICE_DOMAINS.find(item => value === item.suffix || value.endsWith(`.${item.suffix}`))?.name;
}

function confirmedAIServiceAsset(asset: Asset): boolean {
  if (assetKind(asset) !== "service" || normalized(asset.confidence) !== "confirmed") return false;
  const identity = normalized(asset.identity);
  const details = asset.details || {};
  const networkEvidence = (asset.evidence_details || []).some(evidence => (
    normalized(evidence.channel) === "network"
    && normalized(evidence.source) === "local_mitm_ai_session"
    && normalized(evidence.confidence) === "confirmed"
  ));
  return identity.startsWith("network-ai|")
    && (networkEvidence || normalized(details.discovery_method) === "local_mitm_ai_session");
}

function confirmedServiceNameForHost(snapshot: Snapshot, host: string): string | undefined {
  const target = cleanHost(host);
  const serviceAsset = snapshot.assets.find(asset =>
    confirmedAIServiceAsset(asset)
    && selectedAssetDomains(asset).some(domain => cleanHost(domain) === target),
  );
  if (!serviceAsset) return undefined;
  // A known provider domain improves the display name only after exact-host
  // traffic evidence has already confirmed that the content is AI traffic.
  // The domain itself is never classification evidence.
  return knownServiceName(host) || serviceAsset.display_name || serviceAsset.name || target;
}

// Direct AI applications and sessions have already been classified from
// traffic content. Their domains may use a known provider name for display.
// Browser clues use confirmedServiceNameForHost so a domain alone can never
// create an AI application or usage record.
function serviceNameForHost(snapshot: Snapshot, host: string): string | undefined {
  return knownServiceName(host) || confirmedServiceNameForHost(snapshot, host);
}

function isBrowserAsset(asset: Asset): boolean {
  const category = normalized(`${asset.category} ${asset.asset_class} ${asset.name} ${asset.display_name}`);
  return category.includes("browser")
    || /\b(safari|chrome|firefox|edge|arc)\b/.test(category);
}

const RECENT_BROWSER_USE_MS = 10 * 60 * 1000;
const ACTIVE_NETWORK_SESSION_MS = 2 * 60 * 1000;

function timestampMs(value?: string): number {
  if (!value) return 0;
  const parsed = new Date(value).getTime();
  return Number.isFinite(parsed) ? parsed : 0;
}

function recentlyObserved(value: string | undefined, windowMs: number): boolean {
  const observed = timestampMs(value);
  return observed > 0 && Date.now() - observed <= windowMs;
}

function latestTimestamp(...values: Array<string | undefined>): string | undefined {
  return values
    .filter((value): value is string => Boolean(value))
    .sort((left, right) => timestampMs(right) - timestampMs(left))[0];
}

function trustworthyBrowserAsset(asset: Asset): boolean {
  if (!isBrowserAsset(asset) || normalized(asset.confidence) === "ghost") return false;
  if (normalized(asset.confidence) !== "possible") return true;
  return asset.proxy_manageable === true && Boolean(
    asset.app_id || asset.executable || asset.install_path || asset.identity || asset.policy_id,
  );
}

function browserServiceAttribution(
  browser: Asset,
  service: Asset,
): "matched" | "unattributed" | "other" {
  const serviceIdentity = normalized(service.app_id);
  const serviceExecutable = normalized(service.executable);
  const servicePolicy = normalized(service.policy_id);
  const serviceProcess = normalized(service.process_name);
  // A concrete bundle ID or executable is authoritative. Older inventories
  // may only retain the same application policy plus the browser process name;
  // require both so an unrelated app with one default field cannot inherit the
  // browser's confirmed network service.
  if (serviceIdentity || serviceExecutable) {
    // Chromium browsers perform network I/O in reverse-DNS helper bundles
    // (for example com.google.Chrome.helper). They are part of the same
    // canonical application family and must not lose confirmed AI services
    // merely because the helper ID differs from the main bundle ID.
    if (serviceIdentity && browser.app_id && applicationsShareFamily(browser.app_id, serviceIdentity)) return "matched";
    if (serviceExecutable && serviceExecutable === normalized(browser.executable)) return "matched";
    return "other";
  }
  const browserNames = [browser.process_name, browser.display_name, browser.name].map(normalized).filter(Boolean);
  if (servicePolicy && servicePolicy === normalized(browser.policy_id)
    && serviceProcess && browserNames.includes(serviceProcess)) {
    return "matched";
  }
  return "unattributed";
}

export function browserAIUsage(snapshot: Snapshot): BrowserAIUse[] {
  const grouped = new Map<string, BrowserAIUse>();
  const confirmedServices = snapshot.assets.filter(confirmedAIServiceAsset);
  for (const asset of snapshot.assets.filter(trustworthyBrowserAsset)) {
    const observedHosts = new Set(selectedAssetDomains(asset).map(cleanHost));
    const serviceByHost = new Map<string, { asset: Asset; attributed: boolean }>();
    for (const service of confirmedServices) {
      const attribution = browserServiceAttribution(asset, service);
      if (attribution === "other") continue;
      for (const rawHost of selectedAssetDomains(service)) {
        const host = cleanHost(rawHost);
        if (!host) continue;
        if (attribution === "unattributed" && !observedHosts.has(host)) continue;
        const current = serviceByHost.get(host);
        if (!current || attribution === "matched") {
          serviceByHost.set(host, { asset: service, attributed: attribution === "matched" });
        }
      }
    }
    for (const [host, source] of serviceByHost) {
      const serviceName = confirmedServiceNameForHost(snapshot, host) || knownServiceName(host);
      if (!serviceName) continue;
      const key = `${asset.id}\u0000${serviceName}`;
      const browserObservation = asset.domain_observations?.find(item => cleanHost(item.host) === host);
      const serviceObservation = source.asset.domain_observations?.find(item => cleanHost(item.host) === host);
      const current = grouped.get(key) || {
        id: key,
        browserAssetId: asset.id,
        browserName: asset.display_name || asset.process_name || asset.name,
        serviceName,
        hosts: [],
        requestCount: 0,
        lastSeen: undefined,
      };
      if (!current.hosts.includes(host)) current.hosts.push(host);
      current.requestCount += source.attributed
        ? (source.asset.network_requests || serviceObservation?.request_count || 0)
        : (browserObservation?.request_count || source.asset.network_requests || 0);
      const seen = source.attributed
        ? latestTimestamp(
          source.asset.last_network_at,
          serviceObservation?.last_seen,
          browserObservation?.last_seen,
        )
        : latestTimestamp(
          browserObservation?.last_seen,
          serviceObservation?.last_seen,
        ) || latestTimestamp(asset.last_network_at, asset.last_seen);
      if (seen && (!current.lastSeen || new Date(seen).getTime() > new Date(current.lastSeen).getTime())) current.lastSeen = seen;
      grouped.set(key, current);
    }
  }
  return Array.from(grouped.values()).map(item => ({
    ...item,
    requestCount: item.requestCount || 1,
    hosts: item.hosts.sort(),
  }));
}

// aiDomainsForAsset is the only source used by asset views labelled "AI
// domains". Ordinary observed SNI/domain metadata is not sufficient: process
// assets need an AI session, browser assets need an exact-host content-
// confirmed use, and network service assets must already be confirmed AI
// services.
export function aiDomainsForAsset(
  snapshot: Snapshot,
  asset: Asset,
  browserUses = browserAIUsage(snapshot),
): string[] {
  if (confirmedAIServiceAsset(asset)) {
    return selectedAssetDomains(asset)
      .map(cleanHost)
      .filter(Boolean)
      .filter((host, index, all) => all.indexOf(host) === index)
      .sort();
  }
  if (isBrowserAsset(asset)) {
    return Array.from(new Set(
      browserUses
        .filter(use => use.browserAssetId === asset.id)
        .flatMap(use => use.hosts),
    )).sort();
  }
  return Array.from(new Set(
    matchingSessions(snapshot, asset)
      .map(session => hostFromDestination(session.host || session.destination))
      .filter(Boolean),
  )).sort();
}

function friendlyAppDescription(asset: Asset, isBrowser: boolean, services: string[]): string {
  if (isBrowser) return services.length
    ? `在 ${asset.display_name || asset.name} 中确认使用了 ${services.join("、")}`
    : "在浏览器中访问的 AI 网站";
  const description = asset.description?.trim() || "";
  if (/[\u3400-\u9fff]/.test(description)) return description;
  const name = normalized(`${asset.name} ${asset.display_name}`);
  if (name.includes("codex") || name.includes("cursor")) return "用来编写和理解代码的本机 AI 应用";
  if (name.includes("claude")) return "用对话处理任务的 AI 应用";
  return "在本机使用的 AI 应用";
}

function matchingSessions(snapshot: Snapshot, asset: Asset): Session[] {
  const names = new Set([
    normalized(asset.name),
    normalized(asset.display_name),
    normalized(asset.process_name),
  ].filter(Boolean));
  const appIDs = Array.from(new Set([
    normalized(asset.identity),
    normalized(asset.app_id),
  ].filter(Boolean)));
  return snapshot.sessions.filter(session => {
    if (!isAISession(session)) return false;
    const processName = normalized(session.process.name);
    const appID = normalized(session.process.app_id);
    return (processName && names.has(processName))
      || (appID && appIDs.some(candidate => applicationsShareFamily(candidate, appID)));
  });
}

function processHasAIEvidence(snapshot: Snapshot, process: Snapshot["processes"][number]): boolean {
  const names = new Set((process.names || []).concat(process.name ? [process.name] : []).map(normalized).filter(Boolean));
  const appIDs = new Set([process.app_id].map(normalized).filter(Boolean));
  const executables = new Set([process.executable].map(normalized).filter(Boolean));
  const pids = new Set([
    ...(process.pid ? [process.pid] : []),
    ...(process.pids || []),
    ...(process.main_pids || []),
  ]);
  return snapshot.sessions.some(session => {
    if (!isAISession(session)) return false;
    const sessionName = normalized(session.process.name);
    const sessionAppID = normalized(session.process.app_id);
    const sessionExecutable = normalized(session.process.executable);
    return (sessionName && names.has(sessionName))
      || (sessionAppID && Array.from(appIDs).some(appID => applicationsShareFamily(appID, sessionAppID)))
      || (sessionExecutable && executables.has(sessionExecutable))
      || (typeof session.process.pid === "number" && pids.has(session.process.pid));
  });
}

function domainRuleFor(domains: DomainSummary[], host: string): DomainSummary | undefined {
  const normalizedHost = normalized(host);
  return domains.find(domain => {
    const pattern = normalized(domain.pattern);
    if (pattern === normalizedHost) return true;
    if (pattern.startsWith("*.")) {
      const suffix = pattern.slice(1);
      return normalizedHost.endsWith(suffix) && normalizedHost.length > suffix.length;
    }
    return false;
  });
}

function applicationAssetRank(asset: Asset): [number, number] {
  return [
    asset.asset_type === "process" ? 0 : 1,
    (asset.executable || asset.install_path || "").length,
  ];
}

function friendlyApplicationName(value?: string): string {
  const name = value?.trim() || "";
  return normalized(name).includes("doubao") || name.includes("豆包") ? "豆包" : name;
}

function isPluginAsset(asset: Asset): boolean {
  const category = normalized(`${asset.category} ${asset.asset_class} ${asset.asset_type}`);
  return normalized(asset.details?.artifact_kind) === "plugin" || category.includes("ai_plugin");
}

function pluginClient(asset: Asset): string {
  const explicit = normalized(asset.details?.client);
  if (explicit) return explicit;
  const path = normalized(asset.install_path || asset.identity);
  if (path.includes("/.codex/")) return "codex";
  if (path.includes("/.claude/")) return "claude code";
  if (path.includes("/.cursor/")) return "cursor";
  if (path.includes("/.gemini/")) return "gemini cli";
  if (path.includes("/.codeium/windsurf/")) return "windsurf";
  return "";
}

function pluginHostTerms(client: string): string[] {
  switch (client) {
    case "codex":
      return ["codex"];
    case "claude code":
      return ["claude"];
    case "gemini cli":
      return ["gemini"];
    default:
      return client ? [client] : [];
  }
}

function groupMatchesClient(group: Asset[], client: string): boolean {
  const terms = pluginHostTerms(client);
  return terms.some(term => group.some(candidate => {
    const identity = normalized([
      candidate.name,
      candidate.display_name,
      candidate.process_name,
      candidate.identity,
      candidate.app_id,
    ].filter(Boolean).join(" "));
    return identity.includes(term);
  }));
}

function pluginBelongsToGroup(plugin: Asset, group: Asset[]): boolean {
  return groupMatchesClient(group, pluginClient(plugin));
}

function isAppStorageAsset(asset: Asset): boolean {
  const assetType = normalized(asset.asset_type);
  const category = normalized(asset.category);
  return (
    assetType === "config" && category === "ai_configuration"
  ) || (
    assetType === "database"
    && (category === "ai_database" || category === "ai_conversation_store")
  );
}

function storageBelongsToGroup(storage: Asset, group: Asset[]): boolean {
  return groupMatchesClient(group, pluginClient(storage));
}

function skillInventoryClient(path: string): string {
  const value = path.replaceAll("\\", "/").toLowerCase();
  if (value.includes("/.codex/")) return "codex";
  if (value.includes("/.claude/")) return "claude code";
  if (value.includes("/.cursor/")) return "cursor";
  if (value.includes("/.gemini/")) return "gemini cli";
  if (value.includes("/.codeium/windsurf/")) return "windsurf";
  return "";
}

function normalizedResourcePath(path: string): string {
  return path.replaceAll("\\", "/").trim();
}

function skillResourceSuffix(path: string): string {
  const value = normalizedResourcePath(path);
  const lower = value.toLowerCase();
  for (const marker of ["/.codex/", "/.claude/", "/.cursor/", "/.gemini/", "/.codeium/windsurf/"]) {
    const index = lower.indexOf(marker);
    if (index >= 0) return value.slice(index + 1);
  }
  return value;
}

function skillScanMetadata(item?: SkillScanItem): Pick<
  ConsumerApp["skills"][number],
  "skillId" | "scanStatus" | "riskLevel" | "riskScore" | "scanSummary" | "scanError" | "scannedAt"
> {
  if (!item) return {};
  return {
    skillId: item.skill_id,
    scanStatus: item.status,
    riskLevel: item.risk_level,
    riskScore: item.risk_score,
    scanSummary: item.summary,
    scanError: item.error,
    scannedAt: item.scanned_at || item.updated_at,
  };
}

export function skillRiskRank(value?: string): number {
  return ({ critical: 4, high: 3, medium: 2, low: 1 } as Record<string, number>)[normalized(value)] || 0;
}

export function skillNeedsAttention(
  skill: Pick<ConsumerApp["skills"][number], "scanStatus" | "riskLevel">,
): boolean {
  const status = normalized(skill.scanStatus);
  if (["failed", "error", "too_large", "partial"].includes(status)) return true;
  return skillRiskRank(skill.riskLevel) >= 2;
}

export function skillScanPending(skill: Pick<ConsumerApp["skills"][number], "scanStatus">): boolean {
  return ["", "unscanned", "pending", "queued", "scanning", "rate_limited"].includes(normalized(skill.scanStatus));
}

export function skillScanStatusLabel(status?: string): string {
  return ({
    completed: "已检查",
    partial: "部分完成",
    failed: "检查失败",
    error: "检查异常",
    too_large: "超过检查上限",
    scanning: "正在检查",
    rate_limited: "限速等待",
    queued: "等待检查",
    pending: "等待检查",
    unscanned: "待检查",
  } as Record<string, string>)[normalized(status)] || "待检查";
}

export function skillRiskLabel(value?: string): string {
  return ({ critical: "严重", high: "高风险", medium: "需确认", low: "低风险" } as Record<string, string>)[normalized(value)] || "";
}

function skillInventoryPlugin(path: string, client: string): { name: string; path: string; client?: string } | undefined {
  const normalizedPath = path.replaceAll("\\", "/");
  const patterns = [
    /^(.*?\/\.codex\/plugins\/cache\/[^/]+\/[^/]+\/[^/]+)(?:\/|$)/i,
    /^(.*?\/\.claude\/plugins\/[^/]+)(?:\/|$)/i,
    /^(.*?\/\.cursor\/plugins\/[^/]+)(?:\/|$)/i,
  ];
  for (const pattern of patterns) {
    const match = normalizedPath.match(pattern);
    if (!match) continue;
    const pluginPath = match[1];
    const parts = pluginPath.split("/");
    const cacheIndex = parts.findIndex((part, index) => part.toLowerCase() === "cache" && parts[index - 1]?.toLowerCase() === "plugins");
    const name = cacheIndex >= 0 ? parts[cacheIndex + 2] : parts[parts.length - 1];
    if (name) return { name, path: pluginPath, client };
  }
  return undefined;
}

function applicationExecutablePath(asset: Asset): string {
  return normalizedResourcePath(
    asset.executable || asset.install_path || asset.binary_path || "",
  );
}

function isWindowsCodexDesktopAsset(asset: Asset): boolean {
  return /\/windowsapps\/openai\.codex_[^/]+\/app\/chatgpt\.exe$/i.test(
    applicationExecutablePath(asset),
  );
}

function isWindowsEmbeddedCodexCliAsset(asset: Asset): boolean {
  const executable = applicationExecutablePath(asset);
  return /\/appdata\/local\/openai\/codex\/bin\/[^/]+\/codex\.exe$/i.test(executable);
}

function applicationGroupKey(asset: Asset, assets: Asset[]): string {
  if (isWindowsEmbeddedCodexCliAsset(asset)) {
    const desktop = assets.find(isWindowsCodexDesktopAsset);
    if (desktop) {
      return desktop.policy_id || desktop.identity || desktop.app_id || desktop.id;
    }
  }
  return asset.policy_id || asset.identity || asset.app_id || asset.id;
}

export function consumerApps(snapshot: Snapshot): ConsumerApp[] {
  const assetApps = snapshot.assets.filter(asset => {
    if (assetKind(asset) !== "agent") return false;
    const assetCategory = normalized(`${asset.asset_type} ${asset.asset_class} ${asset.category}`);
    if (assetCategory.includes("ide_extension") || assetCategory.includes("editor_extension")) {
      return false;
    }
    const confidence = normalized(asset.confidence);
    const identifiable = Boolean(
      asset.executable
      || asset.install_path
      || asset.app_id
      || asset.identity,
    );
    // A filesystem-only hint can be too weak to show. An installed app with a
    // concrete executable/identity and a manageable proxy policy is different:
    // it can be protected without waiting for the user to launch it first.
    // This covers installed agents that are currently quit, while still
    // keeping guess-only directories out of the user-facing app list.
    const trustworthy = (
      confidence !== "possible"
      && confidence !== "ghost"
    ) || (
      confidence === "possible"
      && asset.proxy_manageable === true
      && identifiable
    );
    if (!trustworthy) return false;
    return (
      asset.asset_type === "process"
      || asset.proxy_manageable
      || asset.running
      || (asset.network_requests || 0) > 0
    );
  });
  const browserUses = browserAIUsage(snapshot);
  const skillScanItems = snapshot.skill_scan?.items || [];
  const skillScanByPath = new Map(skillScanItems.map(item => [skillResourceSuffix(item.path), item]));
  const pluginAssets = snapshot.assets.filter(asset =>
    asset.confidence !== "possible" && isPluginAsset(asset),
  );
  const storageAssets = snapshot.assets.filter(isAppStorageAsset);
  const browserApps = snapshot.assets.filter(asset =>
    trustworthyBrowserAsset(asset)
    && browserUses.some(use => use.browserAssetId === asset.id),
  );
  const representedPolicies = new Set([...assetApps, ...browserApps].map(asset => asset.policy_id).filter(Boolean));
  const processApps: Asset[] = snapshot.processes
    .filter(process =>
      process.policy_id
      && !representedPolicies.has(process.policy_id)
      && processHasAIEvidence(snapshot, process),
    )
    .map(process => {
      const displayName = friendlyApplicationName(
        process.name || process.names?.find(Boolean) || "AI 应用",
      );
      return {
        id: `process-${process.policy_id}`,
        name: displayName,
        display_name: displayName,
        confidence: "confirmed",
        asset_type: "process",
        category: "ai_application",
        asset_class: "agent",
        process_name: process.name || process.names?.find(Boolean),
        app_id: process.app_id,
        executable: process.executable,
        identity: process.app_id || process.policy_id,
        skill_count: 0,
        running: process.running === true,
        proxy_manageable: true,
        policy_id: process.policy_id,
        proxy_enabled: process.proxy_enabled,
        status: process.status,
        last_seen: process.last_seen || "",
      };
    });
  const assets = [...assetApps, ...browserApps, ...processApps];
  const groupedAssets = new Map<string, Asset[]>();
  for (const asset of assets) {
    const key = applicationGroupKey(asset, assets);
    const current = groupedAssets.get(key) || [];
    current.push(asset);
    groupedAssets.set(key, current);
  }
  return Array.from(groupedAssets.values()).map(group => {
    const asset = [...group].sort((left, right) => {
      const [leftType, leftLength] = applicationAssetRank(left);
      const [rightType, rightLength] = applicationAssetRank(right);
      return leftType - rightType || leftLength - rightLength;
    })[0];
    const process = snapshot.processes.find(item =>
      (asset.policy_id && item.policy_id === asset.policy_id)
      || normalized(item.name) === normalized(asset.process_name || asset.display_name || asset.name),
    );
    const isBrowser = group.some(isBrowserAsset);
    const appIdSet = new Set(
      group.map(candidate => normalized(candidate.app_id)).filter(Boolean),
    );
    const baseAppIDs = Array.from(appIdSet);
    const processNames = new Set(
      group.flatMap(candidate => [
        normalized(candidate.process_name),
        normalized(candidate.name),
        normalized(candidate.display_name),
      ]).filter(Boolean),
    );
    const processExecutables = new Set(
      group.map(candidate => normalized(candidate.executable)).filter(Boolean),
    );
    const observedProcesses = [
      ...snapshot.processes.map(candidate => ({
        app_id: candidate.app_id,
        name: candidate.name,
        executable: candidate.executable,
      })),
      ...snapshot.assets.map(candidate => ({
        app_id: candidate.app_id,
        name: candidate.process_name,
        executable: candidate.executable,
      })),
      ...snapshot.sessions.map(session => ({
        app_id: session.process.app_id,
        name: session.process.name,
        executable: session.process.executable,
      })),
    ];
    for (const observed of observedProcesses) {
      const appID = normalized(observed.app_id);
      if (!appID || !baseAppIDs.some(baseAppID => applicationsShareFamily(baseAppID, appID))) {
        continue;
      }
      appIdSet.add(appID);
      const processName = normalized(observed.name);
      if (processName) processNames.add(processName);
      const executable = normalized(observed.executable);
      if (executable) processExecutables.add(executable);
    }
    if (Array.from(appIdSet).some(appID => appID.includes("doubao"))) {
      appIdSet.add("com.bot.neotix.doubao");
      appIdSet.add("com.bot.pc.doubao.browser.helper");
    }
    const appIds = Array.from(appIdSet).sort();
    const historyFilters = {
      appIds,
      browserFamilies: isBrowser ? appIds : [],
      processNames: Array.from(processNames).sort(),
      processExecutables: Array.from(processExecutables).sort(),
    };
    const matchingUses = browserUses.filter(use => group.some(candidate => candidate.id === use.browserAssetId));
    const browserHosts = matchingUses.flatMap(use => use.hosts);
    const sessions = Array.from(new Map(
      group.flatMap(candidate => matchingSessions(snapshot, candidate))
        .map(session => [session.id, session]),
    ).values());
    const confirmedHosts = sessions
      .map(session => hostFromDestination(session.host || session.destination))
      .filter(Boolean);
    const hosts = new Set(isBrowser
      ? browserHosts
      : confirmedHosts.length
        ? confirmedHosts
        : group.flatMap(selectedAssetDomains));
    const browserProtected = isBrowser && group.some(candidate => candidate.proxy_enabled === true);
    const domains = Array.from(hosts).sort().map(host => {
      const rule = domainRuleFor(snapshot.domains || [], host);
      return {
        host,
        service: serviceNameForHost(snapshot, host),
        protected: rule ? rule.proxy_enabled : isBrowser ? browserProtected : null,
        rule: rule?.pattern,
      };
    });
    const services = Array.from(new Set([
      ...matchingUses.map(use => use.serviceName),
      ...domains.map(domain => domain.service).filter((value): value is string => Boolean(value)),
    ]));
    const skills = new Map<string, ConsumerApp["skills"][number]>();
    for (const candidate of group) {
      for (const skill of candidate.skills || []) {
        const key = skill.file_path || skill.name;
        if (!skills.has(key)) {
          skills.set(key, {
            name: skill.name,
            tools: skill.tools || [],
            path: skill.file_path,
            ...skillScanMetadata(skillScanByPath.get(skillResourceSuffix(skill.file_path))),
          });
        }
      }
    }
    const plugins = new Map<string, ConsumerApp["plugins"][number]>();
    for (const plugin of pluginAssets) {
      if (!pluginBelongsToGroup(plugin, group)) continue;
      const path = plugin.install_path || plugin.binary_path || plugin.executable || "";
      const name = plugin.display_name || plugin.name || path.split(/[\\/]/).filter(Boolean).pop() || "AI 插件";
      const key = path || name;
      if (!plugins.has(key)) {
        plugins.set(key, { name, path, client: plugin.details?.client || pluginClient(plugin) });
      }
    }
    const storage = Array.from(new Map(
      storageAssets
        .filter(item => storageBelongsToGroup(item, group))
        .map(item => {
          const path = item.install_path || item.binary_path || item.executable || "";
          return [
            `${item.category || ""}\x00${item.asset_type}\x00${path}`,
            {
              name: item.display_name || item.name || path.split(/[\\/]/).filter(Boolean).pop() || "AI 本地数据",
              path,
              kind: item.details?.artifact_kind || "",
              category: item.category || "",
              assetType: item.asset_type,
              client: item.details?.client || pluginClient(item),
            },
          ] as const;
        }),
    ).values()).sort((left, right) => (
      left.category.localeCompare(right.category)
      || left.path.localeCompare(right.path)
    ));
    const localComponents = Array.from(new Set(
      group.flatMap(candidate =>
        (candidate.details?.profile_bundles || "")
          .split(",")
          .map(value => value.trim())
          .filter(Boolean),
      ),
    )).sort((left, right) => left.localeCompare(right, "zh-CN"));
    // Skill-scan state is synchronized independently from the heavier asset
    // catalog. Use its exact paths as an immediate inventory fallback so an
    // upgraded or freshly restarted app does not temporarily claim that it
    // found no skills/plugins while the low-impact filesystem scan is running.
    for (const item of snapshot.skill_scan?.items || []) {
      const path = (item.path || "").trim();
      const client = skillInventoryClient(path);
      if (!path || !client || !groupMatchesClient(group, client)) continue;
      const parts = path.replaceAll("\\", "/").split("/").filter(Boolean);
      const name = parts.length >= 2 && parts[parts.length - 1].toLowerCase() === "skill.md"
        ? parts[parts.length - 2]
        : "";
      if (name && !skills.has(path)) {
        skills.set(path, { name, tools: [], path, ...skillScanMetadata(item) });
      }
      const plugin = skillInventoryPlugin(path, client);
      if (plugin && !plugins.has(plugin.path)) {
        plugins.set(plugin.path, { ...plugin, client: plugin.client ? plugin.client.replace(/\b\w/g, letter => letter.toUpperCase()) : undefined });
      }
    }
    for (const plugin of plugins.values()) {
      const pluginPath = normalizedResourcePath(plugin.path);
      const pluginSkills = Array.from(skills.values()).filter(skill =>
        normalizedResourcePath(skill.path).startsWith(`${pluginPath}/`),
      );
      if (!pluginSkills.length) continue;
      const scanned = pluginSkills.filter(skill => !skillScanPending(skill));
      const riskLevel = pluginSkills
        .map(skill => skill.riskLevel)
        .sort((left, right) => skillRiskRank(right) - skillRiskRank(left))[0];
      plugin.skillCount = pluginSkills.length;
      plugin.scannedCount = scanned.length;
      plugin.pendingCount = pluginSkills.length - scanned.length;
      plugin.riskCount = pluginSkills.filter(skillNeedsAttention).length;
      plugin.riskLevel = riskLevel;
      plugin.riskScore = pluginSkills.reduce((score, skill) => Math.max(score, skill.riskScore || 0), 0);
    }
    const reviewSignals = Array.from(new Set(
      group.flatMap(candidate => candidate.risk?.audit_signals || []),
    ));
    const matchingBrowserUsage = isBrowser
      ? browserUses.filter(use => use.browserAssetId === asset.id)
      : [];
    const recentlyActiveSession = sessions.some(session =>
      session.state === "active"
      || recentlyObserved(session.updated_at || session.started_at, ACTIVE_NETWORK_SESSION_MS),
    );
    const recentlyUsedBrowser = matchingBrowserUsage.some(use =>
      recentlyObserved(use.lastSeen, RECENT_BROWSER_USE_MS),
    );
    // A process row is authoritative while it reports a live process. Browser
    // network I/O runs in WebKit/Chromium helpers, so the browser's process row
    // can remain "exited" while confirmed AI traffic is actively flowing. The
    // same fallback covers any native app whose process inventory lags behind
    // its retained MITM session.
    const running = (process ? process.running === true : asset.running)
      || recentlyActiveSession
      || recentlyUsedBrowser;
    const lastSeen = latestTimestamp(
      ...matchingUses.map(use => use.lastSeen),
      ...sessions.map(session => session.updated_at || session.started_at),
      asset.last_network_at,
      asset.last_seen,
      process?.last_seen,
    );
    return {
      id: asset.id,
      name: friendlyApplicationName(
        asset.display_name || asset.process_name || asset.name || "AI 应用",
      ),
      description: friendlyAppDescription(asset, isBrowser, services),
      isBrowser,
      services,
      running,
      protected: process?.proxy_enabled ?? asset.proxy_enabled,
      manageable: process ? Boolean(process.policy_id) : asset.proxy_manageable,
      policyId: process?.policy_id || asset.policy_id,
      domains,
      skills: Array.from(skills.values()),
      plugins: Array.from(plugins.values()),
      storage,
      localComponents,
      reviewSignals,
      lastSeen,
      networkRequests: Math.max(...group.map(candidate => candidate.network_requests || 0), sessions.length),
      historyFilters,
      asset,
    };
  }).sort((left, right) => {
    if (left.protected !== right.protected) return left.protected ? -1 : 1;
    if (left.running !== right.running) return left.running ? -1 : 1;
    return right.networkRequests - left.networkRequests;
  });
}

// Running user-facing applications shared by the concise and advanced
// protection summaries. Raw process assets can contain several policies for
// one bundled or helper application, so policy IDs overstate active coverage.
export function runningProtectedConsumerApps(
  snapshot: Snapshot,
  apps: ConsumerApp[] = consumerApps(snapshot),
): ConsumerApp[] {
  return apps.filter(app => app.running && app.manageable && app.protected);
}

// usedConsumerApps is the shared "AI applications actually observed in use"
// scope. It includes confirmed direct sessions, observed network requests and
// browser AI clues, so the concise, apps and activity pages cannot disagree.
export function usedConsumerApps(snapshot: Snapshot): ConsumerApp[] {
  return consumerApps(snapshot)
    .filter(app => app.networkRequests > 0 || app.isBrowser)
    .sort((left, right) => (
      (right.networkRequests - left.networkRequests)
      || Number(right.running) - Number(left.running)
      || left.name.localeCompare(right.name, "zh-CN")
    ));
}

export function isAISession(session: Session): boolean {
  if (session.traffic_class === "ai" || session.traffic_class === "non_ai") {
    return session.traffic_class === "ai";
  }
  // Compatibility for old persisted records that predate explicit binary
  // classification. New records always carry traffic_class.
  return ["gateway", "local_ai_gateway", "local_ai_fallback", "learned_fallback_gateway"].includes(session.route || "");
}

// aiProcesses is the single process scope shared by the consumer summary and
// the advanced network page. A process is included only when an AI asset,
// browser-AI clue, policy, or observed AI session provides evidence that it is
// relevant to AI use.
export function aiProcesses(snapshot: Snapshot): Snapshot["processes"] {
  const apps = consumerApps(snapshot);
  const policies = new Set(apps.map(app => app.policyId).filter((value): value is string => Boolean(value)));
  const names = new Set(apps.flatMap(app => [
    app.name,
    app.asset.process_name,
    app.asset.name,
    app.asset.display_name,
  ]).map(normalized).filter(Boolean));
  const identities = new Set(apps.flatMap(app => [
    app.asset.app_id,
    app.asset.identity,
  ]).map(normalized).filter(Boolean));
  return snapshot.processes.filter(process => {
    if (process.policy_id && policies.has(process.policy_id)) return true;
    if (process.app_id && identities.has(normalized(process.app_id))) return true;
    const processNames = [process.name, ...(process.names || [])].map(normalized).filter(Boolean);
    if (processNames.some(name => names.has(name))) return true;
    return processHasAIEvidence(snapshot, process);
  });
}

export type AITrafficSummary = {
  windowHours: number;
  sessions: number;
  retainedSessions: number;
  activeSessions: number;
  bytes: number;
  apps: string[];
};

export function aiTrafficSummary(snapshot: Snapshot): AITrafficSummary {
  const traffic = snapshot.analytics?.traffic;
  const events = aiNetworkEvents(snapshot);
  return {
    windowHours: snapshot.analytics?.window_hours || 24,
    sessions: traffic?.ai_sessions ?? events.length,
    retainedSessions: traffic?.retained_ai_sessions ?? events.length,
    activeSessions: traffic?.flows
      ? traffic.flows
        .filter(flow => flow.traffic_class === "ai" && flow.route !== "local_history")
        .reduce((total, flow) => total + (flow.active_sessions || 0), 0)
      : events.filter(event => event.outcome === "active").length,
    bytes: traffic?.ai_bytes ?? snapshot.sessions.filter(isAISession).reduce(
      (total, session) => total + (session.request_bytes || 0) + (session.response_bytes || 0),
      0,
    ),
    apps: Array.from(new Set(events.map(event => event.app))).sort((left, right) => left.localeCompare(right, "zh-CN")),
  };
}

export type AITrafficTarget = {
  target: string;
  requests: number;
  bytes: number;
};

// Rankings use the same 24-hour analytics window as the headline totals. Flows
// are split by app/route, so the same destination can appear several times and
// must be folded before sorting. Local transcript replay is excluded because
// it is not network traffic.
export function aiTrafficTargets(snapshot: Snapshot, limit = 4): AITrafficTarget[] {
  const traffic = snapshot.analytics?.traffic;
  const targets = new Map<string, AITrafficTarget>();
  const add = (rawTarget: string, requests: number, bytes: number) => {
    if (isUnknownTrafficTarget(rawTarget)) return;
    const normalized = normalizeTrafficTarget(rawTarget);
    if (isUnknownTrafficTarget(normalized)) return;
    const current = targets.get(normalized) || { target: normalized, requests: 0, bytes: 0 };
    current.requests += requests;
    current.bytes += bytes;
    targets.set(normalized, current);
  };
  if (traffic?.flows) {
    for (const flow of traffic.flows) {
      if (flow.traffic_class !== "ai" || flow.route === "local_history") continue;
      add(flow.target, flow.sessions || 0, flow.bytes || 0);
    }
  } else {
    for (const session of snapshot.sessions.filter(isAISession)) {
      if ((session.local_route || session.route) === "local_history") continue;
      add(
        session.host || session.destination,
        1,
        (session.request_bytes || 0) + (session.response_bytes || 0),
      );
    }
  }
  return Array.from(targets.values())
    .sort((left, right) => right.requests - left.requests || right.bytes - left.bytes || left.target.localeCompare(right.target))
    .slice(0, limit);
}

export function aiNetworkEvents(snapshot: Snapshot): AINetworkEvent[] {
  return snapshot.sessions.filter(isAISession).map(session => {
    const app = session.process.name || session.process.executable?.split(/[\\/]/).filter(Boolean).pop() || "未归属于具体应用";
    const target = normalizeTrafficTarget(session.host || session.destination);
    const timestamp = session.updated_at || session.started_at;
    const route = session.route || session.local_route;
    if (route === "blocked") {
      return {
        id: session.id,
        app,
        target,
        timestamp,
        state: session.state,
        outcome: "blocked" as const,
        headline: `${app}的连接已被停止`,
        detail: "Guard 将这次 AI 连接标记为已阻止。这里只能确认连接结果，不能据此判断内容是否已经离开本机。",
        route,
      };
    }
    if (session.state === "error" || (session.status_code && session.status_code >= 400)) {
      const serviceError = Boolean(session.status_code && session.status_code >= 400);
      return {
        id: session.id,
        app,
        target,
        timestamp,
        state: session.state,
        outcome: "failed" as const,
        headline: serviceError ? `${app}连接时收到服务错误` : `${app}的连接没有完成`,
        detail: serviceError
          ? `对方返回了状态码 ${session.status_code}。这表示服务没有正常处理请求，不一定是安全问题。`
          : session.error || "这次连接没有正常完成。",
        route,
      };
    }
    if (route === "local_history") {
      return {
        id: session.id,
        app,
        target,
        timestamp,
        state: session.state,
        outcome: "protected" as const,
        headline: `${app}的本机会话已纳入本地安全检查`,
        detail: "这条记录来自本机应用会话解析，不是网络连接。Guard 已在终端本地检查其中保留的请求、响应与工具内容。",
        route,
      };
    }
    if (route === "gateway" || route === "local_ai_gateway" || route === "learned_fallback_gateway") {
      const active = session.state === "active";
      return {
        id: session.id,
        app,
        target,
        timestamp,
        state: session.state,
        outcome: active ? "active" as const : "protected" as const,
        headline: active ? `正在检查 ${app} 的连接` : `${app}的连接已经过检查`,
        detail: active
          ? "这次 AI 连接正在接受检查，Guard 会继续记录连接结果。"
          : "这次 AI 连接已经交给安全检查，并记录了连接结果。",
        route,
      };
    }
    if (route === "local_ai_fallback") {
      return {
        id: session.id,
        app,
        target,
        timestamp,
        state: session.state,
        outcome: "protected" as const,
        headline: `${app} 已完成本地识别与安全检查`,
        detail: "Guard 已在本机完成 AI 识别和本地规则检查，然后直接访问目标服务。当前管理平台不可达，平台侧综合判断暂不可用；这不表示没有进行识别，也不表示这次使用已经发生风险。",
        route,
      };
    }
    return {
      id: session.id,
      app,
      target,
      timestamp,
      state: session.state,
      outcome: "unreviewed" as const,
      headline: `${app}的连接没有经过检查`,
      detail: "这次 AI 连接没有进入完整检查，可能因为应用保护或总保护被主动停止。",
      route,
    };
  }).sort((left, right) => new Date(right.timestamp).getTime() - new Date(left.timestamp).getTime());
}

function activityDayKey(timestamp: string): string {
  const date = new Date(timestamp);
  if (Number.isNaN(date.getTime())) return "unknown";
  return [
    date.getFullYear(),
    String(date.getMonth() + 1).padStart(2, "0"),
    String(date.getDate()).padStart(2, "0"),
  ].join("-");
}

function groupableActivity(outcome: AINetworkEvent["outcome"]): boolean {
  return outcome === "protected" || outcome === "active";
}

function groupedActivityCopy(events: AINetworkEvent[]): Pick<AINetworkEvent, "headline" | "detail"> {
  const latest = events[0];
  if (events.length === 1) return { headline: latest.headline, detail: latest.detail };
  if (latest.outcome === "active") {
    return {
      headline: `${latest.app} 到 ${latest.target} 有 ${events.length} 次连接正在检查`,
      detail: "这些 AI 连接都正在接受安全检查。展开可查看每次连接的时间、状态和处理方式。",
    };
  }
  return {
    headline: `${latest.app} 到 ${latest.target} 的 ${events.length} 次连接均已检查`,
    detail: "Guard 已为这组 AI 连接完成安全检查并记录了结果。展开可查看每次连接的时间、状态和处理方式。",
  };
}

export function groupAINetworkEvents(events: AINetworkEvent[]): AIActivityGroup[] {
  const ordered = [...events].sort((left, right) => new Date(right.timestamp).getTime() - new Date(left.timestamp).getTime());
  const grouped = new Map<string, AINetworkEvent[]>();
  for (const event of ordered) {
    const key = groupableActivity(event.outcome)
      ? [
        activityDayKey(event.timestamp),
        event.app,
        event.target,
        event.outcome,
        event.route || "",
      ].join("\u0000")
      : `event\u0000${event.id}`;
    const current = grouped.get(key);
    if (current) current.push(event);
    else grouped.set(key, [event]);
  }

  return Array.from(grouped.entries()).map(([key, members]) => {
    const latest = members[0];
    const oldest = members[members.length - 1];
    return {
      ...latest,
      ...groupedActivityCopy(members),
      id: key.startsWith("event\u0000") ? key.slice("event\u0000".length) : `group:${key.replaceAll("\u0000", "|")}`,
      count: members.length,
      firstTimestamp: oldest.timestamp,
      lastTimestamp: latest.timestamp,
      events: members,
    };
  }).sort((left, right) => new Date(right.timestamp).getTime() - new Date(left.timestamp).getTime());
}
