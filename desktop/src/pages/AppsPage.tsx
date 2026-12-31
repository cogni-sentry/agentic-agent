import { useEffect, useMemo, useState } from "react";
import { guardErrorMessage, guardRequest } from "../api";
import { groupAppHistorySessions } from "../appHistory";
import { parseSessionAIContent, type ParsedAIContent } from "../aiContent";
import {
  assetInventoryComplete,
  assetInventoryScanSettled,
  consumerApps,
  skillNeedsAttention,
  skillRiskLabel,
  skillScanPending,
  skillScanStatusLabel,
  type ConsumerApp,
} from "../consumer";
import { formatTime, sessionRouteLabel, sessionStateLabel } from "../lib";
import type { Asset, PageResult, Session, Snapshot } from "../types";
import { AIContentView } from "../components/AIContentView";
import { Pagination, Switch } from "../components/Primitives";
import { handleTabKeyboard } from "../components/tabKeyboard";
import { reviewSignalLabel } from "../securityOverview";

function appIdentity(name: string): { label: string; tone: string } {
  const normalized = name.trim().toLocaleLowerCase();
  const known: Array<[RegExp, string, string]> = [
    [/chatgpt|openai/, "GPT", "forest"],
    [/deepseek/, "DS", "sky"],
    [/workbuddy/, "WB", "warm"],
    [/qianwen|千问|通义/, "千", "teal"],
    [/doubao|豆包/, "豆", "sky"],
    [/qwen\s*code/, "QW", "teal"],
    [/qclaw/, "QC", "warm"],
    [/codex/, "CX", "forest"],
    [/cursor/, "CU", "neutral"],
    [/lingguang|灵光/, "灵", "warm"],
    [/chrome/, "CH", "neutral"],
    [/safari/, "SF", "teal"],
    [/edge/, "ED", "sky"],
  ];
  const matched = known.find(([pattern]) => pattern.test(normalized));
  if (matched) return { label: matched[1], tone: matched[2] };
  const compact = name.trim().replace(/[^\p{L}\p{N}]/gu, "");
  const label = Array.from(compact).slice(0, compact.match(/[\u3400-\u9fff]/) ? 1 : 2).join("").toUpperCase() || "AI";
  const tone = ["forest", "sky", "warm", "teal", "neutral"][
    Array.from(normalized).reduce((sum, character) => sum + character.codePointAt(0)!, 0) % 5
  ];
  return { label, tone };
}

export function AppAvatar({ name }: { name: string }) {
  const identity = appIdentity(name);
  return (
    <span className={`consumer-app-avatar consumer-app-avatar-${identity.tone} ${identity.label.length > 1 ? "consumer-app-avatar-compact" : ""}`} aria-hidden="true">
      {identity.label}
    </span>
  );
}

function localStorageKindLabel(item: { assetType: string; kind: string }): string {
  if (item.assetType === "config") {
    return item.kind === "configuration_store" ? "配置目录" : "配置文件";
  }
  if (item.kind === "conversation_store" || item.kind === "conversation_cache") {
    return "会话数据存储";
  }
  return "应用数据库";
}

function AppProtectionMap({
  app,
  historyTotal,
  historyLoading,
}: {
  app: ConsumerApp;
  historyTotal: number;
  historyLoading: boolean;
}) {
  const tone = !app.manageable
    ? "observe"
    : !app.protected
      ? "unprotected"
      : app.running
        ? "protected"
        : "idle";
  const title = tone === "observe"
    ? "当前仅能查看，不能直接保护连接"
    : tone === "unprotected"
      ? "这个应用的连接暂未检查"
      : tone === "protected"
        ? "应用正在使用，连接正在接受检查"
        : "保护已就绪，等待应用联网";
  const guardDetail = tone === "observe"
    ? "仅记录发现线索"
    : tone === "unprotected"
      ? "连接暂不检查"
      : tone === "protected"
        ? "在本机检查 AI 连接"
        : "下次启动后自动检查";
  const routeDetail = tone === "protected"
    ? historyLoading ? "正在同步会话" : historyTotal ? `${historyTotal} 条统一会话记录` : "实时连接"
    : tone === "idle"
      ? "等待启动"
      : "暂不检查";
  const firstTarget = app.domains[0];
  const target = firstTarget?.service || firstTarget?.host || (app.isBrowser ? "等待 AI 网站" : "等待网络连接");
  const targetTone = firstTarget?.service ? "ai" : firstTarget ? "network" : "pending";
  const targetDetail = firstTarget?.service
    ? app.domains.length > 1 ? `等 ${app.domains.length} 个 AI 服务` : "已确认的 AI 服务"
    : firstTarget
      ? app.domains.length > 1 ? `等 ${app.domains.length} 个连接目标` : "观察到的连接目标"
      : app.isBrowser ? "尚无确认的 AI 网站" : "尚无网络记录";

  return (
    <section className={`app-protection-map app-protection-map-${tone}`} data-testid="app-protection-map" aria-label={`${app.name} 的保护路径`}>
      <header>
        <span>保护路径</span>
        <strong>{title}</strong>
      </header>
      <div className="app-protection-route">
        <div className="app-route-node app-route-app">
          <AppAvatar name={app.name} />
          <div><strong data-i18n-skip>{app.name}</strong><small>{app.running ? "正在使用" : "当前离线"}</small></div>
        </div>
        <div className="app-route-link" aria-hidden="true"><i /><span>AI 连接</span></div>
        <div className="app-route-node app-route-guard">
          <span className="app-route-symbol" aria-hidden="true">G</span>
          <div><strong>{tone === "observe" ? "仅查看" : "AgenticGuard"}</strong><small>{guardDetail}</small></div>
        </div>
        <div className="app-route-link" aria-hidden="true"><i /><span>{routeDetail}</span></div>
        <div className={`app-route-node app-route-target app-route-target-${targetTone}`}>
          <span className="app-route-symbol" aria-hidden="true">{firstTarget?.service ? "AI" : firstTarget ? "NET" : "…"}</span>
          <div><strong>{target}</strong><small>{targetDetail}</small></div>
        </div>
      </div>
      <p>
        {tone === "unprotected"
          ? "应用仍可正常联网；开启上方保护后，新的符合条件的连接才会进入本机检查。"
          : tone === "observe"
            ? "已经发现了这个应用及其使用线索，但当前无法直接保护它的 AI 连接。"
            : "这里显示应用、保护服务和访问网站之间的关系。无法确认的连接会直接放行，不会被当作已检查内容。"}
      </p>
    </section>
  );
}

function SkillStatusBadge({
  scanStatus,
  riskLevel,
  compact = false,
}: {
  scanStatus?: string;
  riskLevel?: string;
  compact?: boolean;
}) {
  const riskRank = ({ critical: 4, high: 3, medium: 2, low: 1 } as Record<string, number>)[(riskLevel || "").toLowerCase()] || 0;
  const pending = skillScanPending({ scanStatus });
  const attention = !pending && (riskRank >= 2 || ["failed", "error", "too_large", "partial"].includes((scanStatus || "").toLowerCase()));
  const label = riskRank >= 2
    ? skillRiskLabel(riskLevel)
    : skillScanStatusLabel(scanStatus);
  const tone = riskRank >= 3 ? "high" : attention ? "attention" : pending ? "pending" : "checked";
  return <span className={`app-skill-status app-skill-status-${tone}`}>{compact ? label : `${label}${!compact && !pending ? ` · ${skillScanStatusLabel(scanStatus)}` : ""}`}</span>;
}

function ObservedDestinations({ app }: {
  app: ConsumerApp;
}) {
  if (!app.domains.length) {
    return (
      <div className="app-domain-empty">
        <strong>{app.isBrowser
          ? "还没有发现 AI 网站访问线索"
          : "还没有连接过的网站"}</strong>
        <span>{app.isBrowser
          ? "在浏览器中访问已知 AI 服务后，相关信息会出现在这里。"
          : "这个应用连接 AI 服务后，相关网站会显示在这里。"}</span>
      </div>
    );
  }
  return (
    <div className="app-domain-list">
      {app.domains.map(domain => (
        <div className="app-domain-row" key={domain.host}>
          <div>
            <strong>{app.isBrowser && domain.service ? domain.service : domain.host}</strong>
            <span>
              {app.isBrowser && domain.service ? `${domain.host} · ` : ""}
              {app.protected
                ? "由应用保护自动覆盖，无需单独设置"
                : "暂未保护；开启保护后会重新检查"}
            </span>
          </div>
          <span className={`app-skill-status app-skill-status-${app.protected ? "checked" : "pending"}`}>
            {app.protected ? "已覆盖" : "暂停中"}
          </span>
        </div>
      ))}
    </div>
  );
}

function historyCaptureLabel(session: Session): string {
  if (session.capture_source === "mitm" || session.mode === "local_mitm") return "实时连接记录";
  if (session.capture_source === "local_history" || session.route === "local_history") return "本机历史记录";
  return "网络记录";
}

function historyTarget(session: Session): string {
  return session.host || session.destination || session.process.name || "AI 服务";
}

function historySessionTitle(app: ConsumerApp, session: Session): string {
  if (session.capture_source === "local_history" || session.route === "local_history") {
    return `${app.name} · ${session.conversation_title?.trim() || "本机会话记录"}`;
  }
  return `${app.name} → ${historyTarget(session)}`;
}

function historyWorkspaceName(path?: string): string {
  return (path || "").split(/[\\/]/).filter(Boolean).pop() || "";
}

function historySessionContent(session: Session): ParsedAIContent | undefined {
  const request = parseSessionAIContent(session, "request");
  const response = parseSessionAIContent(session, "response");
  if (!request && !response) return undefined;
  const seen = new Set<string>();
  const messages = [...(request?.messages || []), ...(response?.messages || [])].filter(message => {
    const key = `${message.role}\u0000${message.content || ""}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  return {
    format: response?.format || request?.format || "timeline",
    stream: Boolean(request?.stream || response?.stream),
    messages,
    tools: Array.from(new Set([...(request?.tools || []), ...(response?.tools || [])])),
    source: request?.source || response?.source || "text",
  };
}

export function AppsPage({
  snapshot,
  selectedId,
  onSelect,
  onToggleAsset,
  onRefresh,
  onOpenAdvanced,
  onOpenSecurity,
  busy,
}: {
  snapshot: Snapshot;
  selectedId: string;
  onSelect: (id: string) => void;
  onToggleAsset: (asset: Asset, enabled: boolean) => Promise<void>;
  onRefresh: () => Promise<void>;
  onOpenAdvanced: () => void;
  onOpenSecurity: () => void;
  busy: boolean;
}) {
  const apps = useMemo(() => consumerApps(snapshot), [snapshot]);
  const inventoryIncomplete = !assetInventoryComplete(snapshot);
  const inventorySettled = assetInventoryScanSettled(snapshot);
  const inventoryError = snapshot.asset_scan.error?.trim() || snapshot.asset_scan.sync_error?.trim();
  const inventoryScanning = !inventorySettled && !inventoryError;
  const [query, setQuery] = useState("");
  const [detailTab, setDetailTab] = useState<"overview" | "history">("overview");
  const [historyPage, setHistoryPage] = useState(1);
  const [historyPageSize, setHistoryPageSize] = useState(10);
  const [history, setHistory] = useState<PageResult<Session> | null>(null);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [historyError, setHistoryError] = useState("");
  const [historyRevision, setHistoryRevision] = useState(0);
  const visible = apps.filter(app => !query.trim() || `${app.name} ${app.description}`.toLocaleLowerCase().includes(query.trim().toLocaleLowerCase()));
  const selected = visible.find(app => app.id === selectedId) || apps.find(app => app.id === selectedId) || apps[0];
  const historyFilterKey = selected ? JSON.stringify(selected.historyFilters) : "";
  const historyItems = history?.items || [];
  const historyGroups = groupAppHistorySessions(historyItems);
  const historyTotal = history?.total ?? 0;
  const historyPages = Math.max(1, history?.pages ?? 1);
  const scan = snapshot.skill_scan;
  const reviewCount = Math.max(snapshot.asset_scan.review_queue?.length || 0, apps.reduce((sum, app) => sum + app.reviewSignals.length, 0));
  const usedServices = Array.from(new Set(apps.flatMap(app => app.services))).sort((left, right) => left.localeCompare(right, "zh-CN"));
  const runningCount = apps.filter(app => app.running).length;
  const protectedCount = apps.filter(app => app.manageable && app.protected).length;
  const unprotectedCount = apps.filter(app => app.manageable && !app.protected).length;
  const manageableCount = protectedCount + unprotectedCount;
  const coveragePercent = manageableCount ? Math.round(protectedCount / manageableCount * 100) : 0;
  const coverageRadius = 23;
  const coverageCircumference = 2 * Math.PI * coverageRadius;
  const skillAttentionCount = apps.reduce((count, app) => count + app.skills.filter(skillNeedsAttention).length, 0);
  const skillPendingCount = apps.reduce((count, app) => count + app.skills.filter(skillScanPending).length, 0);
  const hasScanNotice = scan.errors > 0 || reviewCount > 0 || skillAttentionCount > 0;
  const showScanProgress = !hasScanNotice && (scan.pending > 0 || skillPendingCount > 0);
  const selectedSkillAttention = selected?.skills.filter(skillNeedsAttention) || [];
  const selectedSkillChecked = selected?.skills.filter(skill => !skillScanPending(skill) && !skillNeedsAttention(skill)).length || 0;
  const selectedSkillPending = selected?.skills.filter(skillScanPending).length || 0;

  useEffect(() => {
    if (selected && selected.id !== selectedId) onSelect(selected.id);
  }, [onSelect, selected, selectedId]);
  useEffect(() => {
    setDetailTab("overview");
    setHistoryPage(1);
  }, [selected?.id]);
  useEffect(() => {
    if (!selected) {
      setHistory(null);
      setHistoryError("");
      return;
    }
    const filters = selected.historyFilters;
    if (!filters.appIds.length && !filters.browserFamilies.length &&
      !filters.processNames.length && !filters.processExecutables.length) {
      setHistory({ items: [], total: 0, page: 1, page_size: historyPageSize, pages: 0 });
      setHistoryError("");
      return;
    }
    let active = true;
    setHistoryLoading(true);
    setHistoryError("");
    const params = new URLSearchParams({
      classification: "ai",
      content: "all",
      sort: "started",
      order: "desc",
      page: String(historyPage),
      page_size: String(historyPageSize),
    });
    for (const appID of filters.appIds) params.append("app_id", appID);
    for (const family of filters.browserFamilies) params.append("browser_family", family);
    for (const processName of filters.processNames) params.append("process_name", processName);
    for (const executable of filters.processExecutables) params.append("process_executable", executable);
    void guardRequest<PageResult<Session>>(`/api/sessions?${params}`)
      .then(result => {
        if (!active) return;
        setHistory(result);
        if (result.page !== historyPage) setHistoryPage(result.page);
      })
      .catch(cause => {
        if (!active) return;
        setHistory(null);
        setHistoryError(guardErrorMessage(cause));
      })
      .finally(() => {
        if (active) setHistoryLoading(false);
      });
    return () => {
      active = false;
    };
  }, [selected?.id, historyFilterKey, historyPage, historyPageSize, historyRevision]);

  return (
    <div className="consumer-page apps-page" data-testid="page-apps">
      <header className="consumer-page-heading">
        <div>
          <span className="consumer-kicker">我的 AI 应用</span>
          <h1>默认保护识别到的 AI 应用</h1>
          <p>AgenticGuard 会自动保护发现到的 AI 应用，并检查它们与 AI 服务之间的连接。你可以随时暂停某个应用或全部保护，暂停后应用仍可正常联网。</p>
        </div>
        <button type="button" className="button button-secondary" onClick={() => void onRefresh()} disabled={busy}>重新查找</button>
      </header>

      <section className="app-overview-strip" aria-label="我的 AI 应用概览" data-testid="apps-overview">
        <div><span>发现的 AI 应用</span><strong>{inventoryScanning && !apps.length ? "…" : apps.length}</strong><small>{inventoryScanning && !apps.length ? "本机完整清点尚未完成" : "包括本机应用和浏览器中的 AI 使用"}</small></div>
        <div><span>正在使用</span><strong>{inventoryScanning && !apps.length ? "…" : runningCount}</strong><small>{inventoryScanning && !apps.length ? "等待清点结果" : `${protectedCount} 个应用正在受保护`}</small></div>
        <div><span>用过的 AI 服务</span><strong>{inventoryScanning && !apps.length ? "…" : usedServices.length}</strong><small>{inventoryScanning && !apps.length ? "等待完整清点" : usedServices.slice(0, 4).join("、") || "等待应用联网后补充"}</small></div>
        <div className={`app-overview-coverage ${unprotectedCount ? "warn" : "good"}`}>
          <div className="app-overview-metric-copy">
            <span>暂未保护</span>
            <strong>{unprotectedCount}</strong>
            <small>{unprotectedCount
              ? `${protectedCount} 个已保护；其余应用仍可正常使用，但暂不检查连接`
              : "可管理的 AI 应用都已受到保护"}</small>
          </div>
          <div
            className="app-coverage-dial"
            data-testid="apps-coverage"
            role="img"
            aria-label={`${protectedCount} / ${manageableCount} 个可管理 AI 应用正在受保护`}
          >
            <svg viewBox="0 0 56 56" aria-hidden="true">
              <circle className="app-coverage-track" cx="28" cy="28" r={coverageRadius} />
              <circle
                className="app-coverage-value"
                cx="28"
                cy="28"
                r={coverageRadius}
                strokeDasharray={coverageCircumference.toFixed(1)}
                strokeDashoffset={(coverageCircumference * (1 - coveragePercent / 100)).toFixed(1)}
                transform="rotate(-90 28 28)"
              />
            </svg>
            <span>{manageableCount ? `${coveragePercent}%` : "—"}</span>
          </div>
        </div>
      </section>

      {hasScanNotice ? (
        <div className={`apps-notice ${reviewCount ? "apps-notice-review" : ""}`}>
          <span aria-hidden="true">i</span>
          <div>
            <strong>{skillAttentionCount > 0
              ? `有 ${skillAttentionCount} 个 AI 扩展需要确认`
              : reviewCount > 0
                ? `有 ${reviewCount} 条扫描线索需要你确认`
                : `${scan.errors} 项插件检查没有完成`}</strong>
            <span>
              {scan.errors > 0 ? `${scan.errors} 项需要重新检查。` : ""}
              {skillAttentionCount > 0
                ? "请查看风险级别、扫描结论和建议；扫描风险表示需要复核，不等于已经发生泄露或攻击。"
                : reviewCount > 0
                  ? "请核对来源、证据和建议；扫描线索不等于已经发生泄露或攻击。"
                  : "在检查完成前，不能把这些插件视为已经确认安全。"}
            </span>
            {reviewCount > 0 || skillAttentionCount > 0
              ? <button type="button" className="text-action" onClick={onOpenSecurity}>到安全检查查看详情</button>
              : null}
            {(snapshot.asset_scan.review_queue?.length || 0) > 0 ? (
              <details className="apps-review-details">
                <summary>查看需要确认的具体线索</summary>
                <div className="apps-review-list">
                  {(snapshot.asset_scan.review_queue || []).map(item => (
                    <div key={`${item.name}-${item.path || ""}`}>
                      <strong data-i18n-skip>{item.name}</strong>
                      <span>{(item.signals || []).map(reviewSignalLabel).join("；") || "扫描发现了需要人工确认的内容"}。这不等于已经确认存在风险。</span>
                      {item.path ? <code>{item.path}</code> : null}
                      <small>扫描评分 {item.score} 只用于排列复核顺序，不是危险概率。</small>
                    </div>
                  ))}
                </div>
              </details>
            ) : null}
          </div>
        </div>
      ) : showScanProgress ? (
        <div className="apps-notice apps-notice-quiet">
          <span aria-hidden="true">i</span>
          <div>
            <strong>{scan.auto_scan
              ? `后台正在检查 ${Math.max(scan.pending, skillPendingCount)} 个 AI 技能`
              : `${Math.max(scan.pending, skillPendingCount)} 个 AI 技能等待手动扫描`}</strong>
            <span>{scan.auto_scan
              ? "插件和技能已显示在所属应用中；能力与风险结论会在扫描完成后补充。"
              : snapshot.gateway.configured === false
                ? "Skill 扫描默认不会自动运行。请在“检查与修复”配置扫描引擎后点击“立即扫描”。"
                : "Skill 扫描默认不会自动运行。请在管理平台选择需要检查的 Skill 并触发扫描。"}</span>
          </div>
        </div>
      ) : null}

      {inventoryIncomplete && apps.length ? (
        <div className="apps-notice apps-notice-quiet">
          <span aria-hidden="true">i</span>
          <div>
            <strong>{inventoryScanning
              ? "本机完整清点尚未完成"
              : inventoryError
                ? "本机清点失败"
                : "本机清点已完成，但有未覆盖位置"}</strong>
            <span>{inventoryScanning
              ? "当前列表只包含已经确认的应用，后续可能继续补充；完成清点后会自动更新。"
              : inventoryError
                ? "请打开诊断查看失败原因；当前列表仅保留上一次可用的清点结果。"
                : "当前列表只包含已经确认的应用；扫描预算或目录深度未覆盖的内容已记为限制，可在诊断中查看。"}</span>
          </div>
        </div>
      ) : null}

      {apps.length ? (
        <div className="app-workspace">
          <aside className="app-list-panel" aria-label="AI 应用列表">
            <label className="app-search">
              <svg viewBox="0 0 20 20" aria-hidden="true"><circle cx="8.5" cy="8.5" r="5.5" /><path d="M12.7 12.7L17 17" /></svg>
              <span className="sr-only">搜索 AI 应用</span>
              <input value={query} onChange={event => setQuery(event.target.value)} placeholder="搜索应用" />
            </label>
            <div className="app-list">
              {visible.map(app => (
                <button
                  type="button"
                  className={`app-list-item ${selected?.id === app.id ? "active" : ""}`}
                  onClick={() => onSelect(app.id)}
                  key={app.id}
                  aria-current={selected?.id === app.id ? "true" : undefined}
                >
                  <AppAvatar name={app.name} />
                  <span>
                    <strong data-i18n-skip>{app.name}</strong>
                    <small>{app.isBrowser
                      ? `确认使用 ${app.services.join("、") || "AI 服务"}`
                      : `${app.running ? "正在使用" : "当前未运行"} · ${app.domains.length
                        ? `${app.domains.length} 个网站`
                        : "会话在详情中查看"}`}</small>
                  </span>
                  <i className={`${app.manageable ? (app.protected ? "protected" : "unprotected") : "observing"}${app.running ? " running" : ""}`} aria-hidden="true" />
                </button>
              ))}
              {!visible.length ? <div className="app-list-empty">没有匹配的应用</div> : null}
            </div>
          </aside>

          {selected ? (
            <section className="app-detail-panel" aria-labelledby="selected-app-title" data-testid="app-detail">
              <div className="app-detail-tabs" role="tablist" aria-label={`${selected.name} 详情视图`}>
                <button
                  type="button"
                  role="tab"
                  id="app-detail-tab-overview"
                  aria-selected={detailTab === "overview"}
                  aria-controls="app-detail-panel-overview"
                  tabIndex={detailTab === "overview" ? 0 : -1}
                  className={detailTab === "overview" ? "active" : ""}
                  onClick={() => setDetailTab("overview")}
                  onKeyDown={event => handleTabKeyboard(
                    event, ["overview", "history"] as const, detailTab, setDetailTab,
                  )}
                  data-testid="app-detail-tab-overview"
                >
                  <span>应用概览</span>
                  <small>访问的网站和扩展</small>
                </button>
                <button
                  type="button"
                  role="tab"
                  id="app-detail-tab-history"
                  aria-selected={detailTab === "history"}
                  aria-controls="app-detail-panel-history"
                  tabIndex={detailTab === "history" ? 0 : -1}
                  className={detailTab === "history" ? "active" : ""}
                  onClick={() => setDetailTab("history")}
                  onKeyDown={event => handleTabKeyboard(
                    event, ["overview", "history"] as const, detailTab, setDetailTab,
                  )}
                  data-testid="app-detail-tab-history"
                >
                  <span>会话历史</span>
                  <em>{historyLoading ? "…" : historyTotal}</em>
                  <small>实时连接优先 · 历史记录补充</small>
                </button>
              </div>

              <header className="app-detail-head">
                <AppAvatar name={selected.name} />
                <div>
                  <h2 id="selected-app-title" data-i18n-skip>{selected.name}</h2>
                  <p>{selected.description}</p>
                </div>
                <span className={`app-status-badge ${selected.manageable ? (selected.protected ? "good" : "warn") : "neutral"}`}>
                  {selected.manageable ? (selected.protected ? "保护中" : "暂未保护") : "仅查看"}
                </span>
              </header>

              {detailTab === "overview" ? <div
                id="app-detail-panel-overview"
                role="tabpanel"
                aria-labelledby="app-detail-tab-overview"
                data-testid="app-detail-overview"
              >
              <AppProtectionMap app={selected} historyTotal={historyTotal} historyLoading={historyLoading} />

              <div className="app-protection-control">
                <div>
                  <h3>{selected.isBrowser ? `保护 ${selected.name} 中的 AI 使用` : "保护这个 AI 应用"}</h3>
                  <p>{selected.manageable
                    ? selected.isBrowser
                      ? "开启后，会检查这个浏览器与 AI 网站之间的连接；无法确认的连接会直接放行，不上报内容。"
                      : "开启后，会检查这个应用与 AI 服务之间的连接；无法确认的连接会直接放行，不上报内容。"
                    : "已经发现了这个应用，但当前无法直接保护它的 AI 连接。"}</p>
                </div>
                {selected.manageable ? (
                  <Switch
                    checked={selected.protected}
                    disabled={busy}
                    label={`${selected.protected ? "暂停" : "开启"} ${selected.name} 的 AI 连接保护`}
                    onChange={enabled => void onToggleAsset(selected.asset, enabled)}
                    testId="consumer-app-protection"
                  />
                ) : null}
              </div>

              <div className="app-session-summary" aria-label="这个应用的会话与安全检查摘要" data-testid="app-session-summary">
                <div><span>统一会话历史</span><strong>{historyLoading ? "…" : historyTotal}</strong></div>
                <div><span>当前页记录</span><strong>{historyLoading ? "…" : historyItems.length}</strong></div>
                <div><span>连接过的网站</span><strong>{selected.domains.length}</strong></div>
                <div><span>插件 / 技能</span><strong>{selected.plugins.length} / {selected.skills.length}</strong></div>
                <div><span>配置 / 数据</span><strong>{selected.storage.length}</strong></div>
                <div className={selectedSkillAttention.length ? "warn" : ""}><span>Skill 待确认</span><strong>{selectedSkillAttention.length}</strong></div>
              </div>

              {selected.storage.length ? (
                <section className="app-detail-section" aria-labelledby="app-local-storage-title" data-testid="app-local-storage">
                  <div className="app-detail-section-head">
                    <div>
                      <h3 id="app-local-storage-title">本机配置与数据存储</h3>
                      <p>统一清点这个应用使用的配置文件、数据库和本地会话存储。这里只展示位置与用途，不读取或上传文件正文。</p>
                    </div>
                    <span>{selected.storage.length} 项</span>
                  </div>
                  <div className="app-skill-list">
                    {selected.storage.map(item => (
                      <div key={`storage-${item.assetType}-${item.category}-${item.path}`}>
                        <span className="skill-symbol" aria-hidden="true">{item.assetType === "config" ? "CFG" : "DB"}</span>
                        <div>
                          <strong data-i18n-skip>{item.name}</strong>
                          <small>
                            {localStorageKindLabel(item)}
                            {item.client ? ` · 属于 ${item.client}` : ""}
                          </small>
                          <code>{item.path}</code>
                        </div>
                      </div>
                    ))}
                  </div>
                </section>
              ) : null}
              <section className="app-detail-section" aria-labelledby="app-sites-title">
                <div className="app-detail-section-head">
                  <div>
                    <h3 id="app-sites-title">{selected.isBrowser ? "已确认的 AI 网站" : "连接过的网站"}</h3>
                    <p>{selected.isBrowser
                      ? "这里只显示浏览器流量结构已经确认的 AI 服务。仅访问域名不会被当作 AI 使用，也不会把同一公司域名下的其他网站混进来。"
                      : "这些是已经发现的访问目标，由上方应用保护统一覆盖，不需要逐个设置。"}</p>
                  </div>
                  <span>{selected.domains.length} 个</span>
                </div>
                <ObservedDestinations app={selected} />
              </section>

              {!selected.isBrowser ? <section className="app-detail-section" aria-labelledby="app-skills-title">
                <div className="app-detail-section-head">
                  <div>
                    <h3 id="app-skills-title">相关的 AI 插件与技能</h3>
                    <p>这里把已安装插件、Skill 定义和风险扫描结果放在一起，便于判断 AI 可以使用哪些能力。</p>
                  </div>
                  <span>{selected.plugins.length} 个插件 · {selected.skills.length} 个技能</span>
                </div>
                {selected.skills.length ? (
                  <div className="app-skill-security-summary" aria-label="插件与技能安全检查摘要">
                    <div><span>需要确认</span><strong>{selectedSkillAttention.length}</strong></div>
                    <div><span>已检查</span><strong>{selectedSkillChecked}</strong></div>
                    <div><span>待检查</span><strong>{selectedSkillPending}</strong></div>
                    <button type="button" className="text-action" onClick={onOpenSecurity}>查看安全检查</button>
                  </div>
                ) : null}
                {selected.localComponents.length ? (
                  <div className="app-local-components" data-testid="app-local-components">
                    <div>
                      <strong>本机 Profile 配置</strong>
                      <span>{selected.localComponents.length} 个已声明的模块</span>
                    </div>
                    <div>
                      {selected.localComponents.map(component => (
                        <code key={component}>{component}</code>
                      ))}
                    </div>
                  </div>
                ) : null}
                {selected.reviewSignals.length ? (
                  <div className="app-review-signal">
                    <strong>这个应用有需要确认的扫描线索</strong>
                    <span>{selected.reviewSignals.map(reviewSignalLabel).join("；")}。这只是待确认线索，不等于已经发生泄露。</span>
                  </div>
                ) : null}
                {selected.plugins.length || selected.skills.length ? (
                  <div className="app-skill-list">
                    {selected.plugins.length ? <div className="app-resource-heading"><strong>已安装插件</strong><span>{selected.plugins.length} 个</span></div> : null}
                    {selected.plugins.map(plugin => (
                      <div key={`plugin-${plugin.path}-${plugin.name}`}>
                        <span className="skill-symbol" aria-hidden="true">PLG</span>
                        <div>
                          <strong data-i18n-skip>{plugin.name}</strong>
                          <small>
                            插件{plugin.client ? ` · 来自 ${plugin.client}` : ""}
                            {plugin.skillCount ? ` · ${plugin.skillCount} 个技能` : ""}
                            {plugin.riskCount ? ` · ${plugin.riskCount} 项需确认` : plugin.pendingCount ? ` · ${plugin.pendingCount} 项待检查` : ""}
                          </small>
                          <code>{plugin.path}</code>
                          {plugin.riskLevel || plugin.pendingCount ? (
                            <SkillStatusBadge
                              compact
                              scanStatus={plugin.riskCount ? "partial" : plugin.pendingCount ? "pending" : "completed"}
                              riskLevel={plugin.riskCount ? plugin.riskLevel : undefined}
                            />
                          ) : null}
                        </div>
                      </div>
                    ))}
                    {selected.skills.length ? <div className="app-resource-heading"><strong>技能与风险</strong><span>{selected.skills.length} 个</span></div> : null}
                    {selected.skills.map(skill => (
                      <div key={`${skill.path}-${skill.name}`}>
                        <span className="skill-symbol" aria-hidden="true">{"{ }"}</span>
                        <div>
                          <strong><span data-i18n-skip>{skill.name}</span><SkillStatusBadge scanStatus={skill.scanStatus} riskLevel={skill.riskLevel} /></strong>
                          <small>
                            {skill.scanSummary
                              ? skill.scanSummary
                              : skill.scanError
                                ? `检查未完成：${skill.scanError}`
                                : skillScanPending(skill)
                                  ? "能力与可调用工具待扫描"
                                  : skill.tools.length
                                    ? `可使用的工具：${skill.tools.join("、")}`
                                    : "扫描完成，未声明可调用工具"}
                          </small>
                          <code>{skill.path}</code>
                        </div>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="app-domain-empty">
                    <strong>没有发现相关插件或技能</strong>
                    <span>这不表示应用没有其他能力，只是当前本机清点没有找到对应内容。</span>
                  </div>
                )}
                <button type="button" className="text-action" onClick={onOpenAdvanced}>查看扫描依据和原始清单</button>
              </section> : null}
              </div> : <div
                id="app-detail-panel-history"
                role="tabpanel"
                aria-labelledby="app-detail-tab-history"
                data-testid="app-detail-history"
              >
                <section className="app-detail-section app-history-section" aria-labelledby="app-session-history-title" data-testid="app-session-history">
                  <div className="app-detail-section-head">
                    <div>
                      <h3 id="app-session-history-title">会话历史</h3>
                      <p>优先显示实际连接记录；没有连接内容时，再从本机保存的会话历史中补充。</p>
                    </div>
                    <span>{historyLoading ? "正在同步" : `${historyTotal} 条记录`}</span>
                  </div>
                  {historyError ? (
                    <div className="app-domain-empty" role="alert">
                      <strong>暂时无法读取统一会话历史</strong>
                      <span>{historyError}</span>
                      <button type="button" className="button button-secondary" onClick={() => setHistoryRevision(value => value + 1)}>重新加载</button>
                    </div>
                  ) : historyLoading && !historyItems.length ? (
                    <div className="app-domain-empty" role="status">
                      <strong>正在同步会话历史</strong>
                      <span>正在读取这个应用的连接记录和本机历史记录。</span>
                    </div>
                  ) : historyItems.length ? (
                    <>
                      <div className="app-local-session-list">
                        {historyGroups.map(group => {
                          const { latest, sessions } = group;
                          const parsedTurns = sessions.map(session => ({
                            session,
                            content: historySessionContent(session),
                          }));
                          const messageCount = parsedTurns.reduce(
                            (total, turn) => total + (turn.content?.messages.length || 0),
                            0,
                          );
                          const captureLabel = historyCaptureLabel(latest);
                          const localFallback = captureLabel === "本地回退";
                          const workspace = historyWorkspaceName(latest.workspace);
                          const multipleTurns = sessions.length > 1;
                          const contentTurns = parsedTurns.filter(
                            (turn): turn is { session: Session; content: ParsedAIContent } =>
                              Boolean(turn.content),
                          );
                          return (
                            <div className="app-local-session-entry" key={group.key} data-testid="app-session-entry">
                              <div className="app-local-session-row">
                                <span className="skill-symbol" aria-hidden="true">{localFallback ? "LOG" : "NET"}</span>
                                <div>
                                  <strong title={latest.id}>{historySessionTitle(selected, latest)}</strong>
                                  <small>
                                    {latest.updated_at ? `最近活动 ${formatTime(latest.updated_at)}` : "时间未知"}
                                    {" · "}
                                    {sessionRouteLabel(latest.route)} · {sessions.some(session => session.state === "active")
                                      ? "进行中"
                                      : sessionStateLabel(latest.state)}
                                    {" · "}
                                    {multipleTurns ? `${sessions.length} 轮 · ` : ""}
                                    {messageCount ? `${messageCount} 条消息` : "没有可展示消息"}
                                  </small>
                                  <code>
                                    {latest.process.name || latest.process.app_id || "进程身份尚未解析"}
                                    {workspace ? ` · ${workspace}` : ""}
                                  </code>
                                </div>
                                <span className={`app-skill-status app-skill-status-${localFallback ? "pending" : "checked"}`}>
                                  {captureLabel}
                                </span>
                              </div>
                              {contentTurns.length ? (
                                <details className="app-local-session-content">
                                  <summary data-testid={`app-session-summary-${latest.id}`}>
                                    {multipleTurns ? "查看完整对话" : "查看规范化会话"}
                                    <span>
                                      {multipleTurns ? `${contentTurns.length} 轮 · ` : ""}
                                      {messageCount} 条 · 网络与本机采集共用角色结构
                                    </span>
                                  </summary>
                                  {contentTurns.some(turn => turn.session.ai_content?.truncated) ? (
                                    <p className="cell-sub">内容已按终端本地存储上限截断。</p>
                                  ) : null}
                                  {contentTurns.map((turn, index) => (
                                    <section className="app-history-turn" key={turn.session.id} data-testid="app-history-turn">
                                      {multipleTurns ? (
                                        <div className="app-history-turn-head">
                                          <strong>第 {index + 1} 轮</strong>
                                          <span>{turn.session.started_at ? formatTime(turn.session.started_at) : "时间未知"}</span>
                                        </div>
                                      ) : null}
                                      <AIContentView
                                        content={turn.content}
                                        defaultExpanded={messageCount <= 8}
                                        testId={`app-session-content-${turn.session.id}`}
                                      />
                                    </section>
                                  ))}
                                </details>
                              ) : null}
                            </div>
                          );
                        })}
                      </div>
                      <Pagination
                        page={history?.page || historyPage}
                        pages={historyPages}
                        total={historyTotal}
                        pageSize={historyPageSize}
                        pageSizes={[10, 20, 50]}
                        onPageChange={setHistoryPage}
                        onPageSizeChange={size => {
                          setHistoryPageSize(size);
                          setHistoryPage(1);
                        }}
                        testId="app-history-pagination"
                        noun="条记录"
                      />
                    </>
                  ) : (
                    <div className="app-domain-empty">
                      <strong>暂无会话记录</strong>
                      <span>确认到 AI 对话内容后会显示在这里；没有实际连接记录时，也会从本机保存的会话历史中补充。</span>
                    </div>
                  )}
                </section>
              </div>}

              <footer className="app-detail-foot">
                <span>最近一次观察：{selected.lastSeen ? formatTime(selected.lastSeen) : "时间未知"}</span>
              </footer>
            </section>
          ) : null}
        </div>
      ) : (
        <div className="consumer-empty consumer-empty-card">
          <strong>{inventoryScanning
            ? "本机 AI 应用正在清点"
            : inventoryError
              ? "本机 AI 应用清点失败"
            : inventoryIncomplete
              ? "本机清点已完成，但有未覆盖位置"
              : "暂时没有找到可以管理的 AI 应用"}</strong>
          <span>{inventoryScanning
            ? "完整清点尚未完成，当前显示 0 不代表本机没有 AI 应用。清点结束后结果会自动更新。"
            : inventoryError
              ? "请打开诊断查看失败原因；当前显示 0 不代表本机没有 AI 应用。"
            : inventoryIncomplete
              ? "已检查到的位置没有确认出可管理的 AI 应用；未覆盖位置已记录，可在诊断中查看。"
            : "标准位置已经检查完成。继续正常使用 AI 应用后，AgenticGuard 会在下一次清点时更新这里。"}</span>
          <button type="button" className="button button-primary" onClick={() => void onRefresh()}>再次查找</button>
        </div>
      )}
    </div>
  );
}
