import { useEffect, useMemo, useRef, useState } from "react";
import { guardErrorMessage, guardRequest } from "../api";
import { parseAIContentPreview, parseSessionAIContent, type ParsedAIContent } from "../aiContent";
import { assetKind, formatBytes, formatDuration, formatTime, hasProcessIdentity, paginateItems, processLabel, sessionActorLabel, sessionClassLabel, sessionModeLabel, sessionRequest, sessionRouteLabel, sessionStateLabel, sessionTarget, sortBy, type SortDirection } from "../lib";
import { aiProcesses, aiTrafficSummary, aiTrafficTargets, browserAIUsage } from "../consumer";
import type { AIContentPage, PageResult, Session, Snapshot } from "../types";
import { AIContentView } from "../components/AIContentView";
import { CoverageMeters, TrafficMixDonut, TrafficTrendChart, TrafficVolumeChart } from "../components/AnalyticsCharts";
import { Badge, EmptyState, Pagination, Section, Segmented, SortableHeader, Spinner, Switch } from "../components/Primitives";
import { useModalFocus } from "../components/useModalFocus";

const BROWSER_APPLICATION_FAMILIES = [
  "com.google.chrome",
  "com.apple.safari",
  "com.microsoft.edgemac",
  "org.mozilla.firefox",
  "com.brave.browser",
  "company.thebrowser.browser",
  "com.vivaldi.vivaldi",
];

function canonicalBrowserApplicationID(value: string): string {
  const normalized = value.trim().toLowerCase();
  return BROWSER_APPLICATION_FAMILIES.find(family =>
    normalized === family || normalized.startsWith(`${family}.`),
  ) || normalized;
}

type RuntimeView = "agents" | "sessions";
type SessionGroup = {
  key: string;
  primary: Session;
  sessions: Session[];
  count: number;
  requestBytes: number;
  responseBytes: number;
  startedAt: string;
  updatedAt: string;
  durationMs: number;
  state: string;
  errorCount: number;
};

export function RuntimePage({
  snapshot,
  initialView,
  assetFilterId,
  notify,
  refresh,
  onProcessToggle,
  busy,
}: {
  snapshot: Snapshot;
  initialView: RuntimeView;
  assetFilterId: string;
  notify: (message: string, tone?: "success" | "error") => void;
  refresh: () => Promise<void>;
  onProcessToggle: (policyId: string, enabled: boolean) => Promise<void>;
  busy: boolean;
}) {
  const browserUsage = browserAIUsage(snapshot);
  const [view, setView] = useState<RuntimeView>(initialView);
  const [query, setQuery] = useState("");
  const [state, setState] = useState("");
  const [route, setRoute] = useState("");
  const [contentEvidence, setContentEvidence] = useState("substantive");
  const classification = "ai";
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);
  const [processPage, setProcessPage] = useState(1);
  const [processPageSize, setProcessPageSize] = useState(10);
  const [processSort, setProcessSort] = useState<{ key: string; direction: SortDirection }>({ key: "", direction: "asc" });
  const [sessionSort, setSessionSort] = useState<{ key: string; direction: SortDirection }>({ key: "started", direction: "desc" });
  const [sessionRefresh, setSessionRefresh] = useState(0);
  const [sessions, setSessions] = useState<PageResult<SessionGroup> | null>(null);
  const [sessionsForKey, setSessionsForKey] = useState("");
  const [sessionHistories, setSessionHistories] = useState<Record<string, PageResult<Session>>>({});
  const [selectedSession, setSelectedSession] = useState<SessionGroup | null>(null);
  const [loading, setLoading] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const loadedSessions = useRef(false);
  const pendingHistories = useRef<Set<string>>(new Set());
  const historyRequestVersions = useRef<Map<string, number>>(new Map());
  const [error, setError] = useState("");
  const sessionRequestVersion = useRef(0);
  const sessionQueryKey = JSON.stringify({
    query, state, route, classification, contentEvidence,
    sort: sessionSort.key, direction: sessionSort.direction, page, pageSize,
  });

  useEffect(() => setView(initialView), [initialView]);
  useEffect(() => {
    const timer = window.setInterval(() => setSessionRefresh(value => value + 1), 30000);
    return () => window.clearInterval(timer);
  }, []);

  const selectedAsset = snapshot.assets.find(asset => asset.id === assetFilterId);
  useEffect(() => {
    if (selectedAsset && assetKind(selectedAsset) === "agent") {
      setQuery(selectedAsset.process_name || selectedAsset.display_name || selectedAsset.name);
      setView("sessions");
    }
    // Snapshot polling recreates every asset object. Depend on the selected
    // identity and its displayed values so a refresh cannot overwrite a query
    // the user is actively editing.
  }, [assetFilterId, selectedAsset?.process_name, selectedAsset?.display_name, selectedAsset?.name]);

  useEffect(() => {
    if (view !== "sessions") return;
    let mounted = true;
    const generation = ++sessionRequestVersion.current;
    const requestKey = sessionQueryKey;
    if (!loadedSessions.current) setLoading(true);
    else setRefreshing(true);
    setError("");
    const params: Record<string, string> = {
      q: query,
      state,
      route,
      classification,
      content: contentEvidence,
      sort: sessionSort.key,
      order: sessionSort.direction,
      summary: "1",
    };
    // SQLite filters, sorts and paginates first. Only the bounded current
    // page is grouped in the window, so large histories are never loaded.
    const request = guardRequest<PageResult<Session>>(
      `/api/sessions?${new URLSearchParams({ ...params, page: String(page), page_size: String(pageSize) })}`,
    ).then(result => {
      const items = aggregateAISessions(result.items);
      if (result.total === result.items.length) {
        return {
          ...result,
          items,
          total: items.length,
          pages: Math.max(1, Math.ceil(items.length / result.page_size)),
        };
      }
      return { ...result, items };
    });
    request
      .then(result => {
        if (!mounted || generation !== sessionRequestVersion.current) return;
        loadedSessions.current = true;
        setSessions(result);
        setSessionsForKey(requestKey);
        setSelectedSession(current => {
          if (!current) return current;
          return result.items.find(group => group.key === current.key) || current;
        });
      })
      .catch(cause => {
        if (mounted && generation === sessionRequestVersion.current) setError(guardErrorMessage(cause));
      })
      .finally(() => {
        if (!mounted || generation !== sessionRequestVersion.current) return;
        setLoading(false);
        setRefreshing(false);
      });
    return () => { mounted = false; };
  }, [view, page, pageSize, query, state, route, classification, contentEvidence, sessionSort, sessionRefresh, sessionQueryKey]);
  const visibleSessions = sessionsForKey === sessionQueryKey ? sessions : null;

  const loadSessionHistory = (group: SessionGroup, nextPage = 1, nextPageSize = 100, preferResponse = false) => {
    const historyKey = `${group.key}:${contentEvidence}`;
    const requestKey = `${historyKey}:${nextPage}:${nextPageSize}:${preferResponse}`;
    if (pendingHistories.current.has(requestKey)) return;
    const requestVersion = (historyRequestVersions.current.get(historyKey) || 0) + 1;
    historyRequestVersions.current.set(historyKey, requestVersion);
    pendingHistories.current.add(requestKey);
    const params = new URLSearchParams({
      page: String(nextPage),
      page_size: String(nextPageSize),
      summary: "1",
    });
    if (contentEvidence) params.set("content", contentEvidence);
    if (preferResponse) params.set("preferred", "response");
    void guardRequest<PageResult<Session>>(
      `/api/sessions/${encodeURIComponent(group.primary.id)}/history?${params}`,
    )
      .then(result => {
        // A completion refresh can race the history request opened while the
        // connection was still active. Only the newest request may replace the
        // displayed rows; otherwise an older response can put the dialog back
        // into its stale in-progress state after the completed response appears.
        if (historyRequestVersions.current.get(historyKey) !== requestVersion) return;
        const items = Array.isArray(result.items) ? [...result.items] : [];
        setSessionHistories(current => ({
          ...current,
          [historyKey]: {
            ...result,
            items: items.sort((left, right) => (
              new Date(left.started_at).getTime() - new Date(right.started_at).getTime()
            )),
          },
        }));
      })
      .catch(cause => {
        if (historyRequestVersions.current.get(historyKey) === requestVersion) {
          setError(guardErrorMessage(cause));
        }
      })
      .finally(() => pendingHistories.current.delete(requestKey));
  };

  useEffect(() => {
    if (!selectedSession || selectedSession.state !== "closed") return;
    loadSessionHistory(selectedSession, 1, 100, true);
  }, [
    selectedSession?.key,
    selectedSession?.state,
    selectedSession?.count,
    selectedSession?.updatedAt,
    contentEvidence,
  ]);

  const activeSessionExpanded = selectedSession?.state === "active";
  useEffect(() => {
    if (!activeSessionExpanded) return;
    const timer = window.setInterval(() => setSessionRefresh(value => value + 1), 2000);
    return () => window.clearInterval(timer);
  }, [activeSessionExpanded]);

  const scopedProcesses = useMemo(() => aiProcesses(snapshot), [snapshot]);
  const runningAgents = scopedProcesses.filter(process => process.running);
  const agentRows = useMemo(() => scopedProcesses.filter(process => {
    if (!query.trim()) return true;
    return JSON.stringify(process).toLowerCase().includes(query.trim().toLowerCase());
  }), [scopedProcesses, query]);
  const sortedProcesses = processSort.key
    ? sortBy(agentRows, processSort.direction, process => processSortValue(process, processSort.key))
    : agentRows;
  const processPages = paginateItems(sortedProcesses, processPage, processPageSize);
  const traffic = snapshot.analytics?.traffic;
  const trafficSummary = aiTrafficSummary(snapshot);
  const protectedProcesses = scopedProcesses.filter(process => process.proxy_enabled).length;
  const runningProcesses = scopedProcesses.filter(process => process.running).length;
  const errorProcesses = scopedProcesses.filter(process => process.status === "error" || process.error_flows > 0 || process.last_error).length;
  const topTargets = aiTrafficTargets(snapshot);
  const targetPeak = Math.max(1, ...topTargets.map(value => value.requests));

  useEffect(() => {
    if (processPage > processPages.pages) setProcessPage(processPages.pages);
  }, [processPage, processPages.pages]);

  const closeSession = async (id: string) => {
    if (!window.confirm("确认断开这个活动网络连接？该 App 可能需要重新建立连接。")) return;
    try {
      await guardRequest(`/api/sessions/${encodeURIComponent(id)}`, "DELETE");
      notify("网络连接已断开", "success");
      await refresh();
    } catch (cause) {
      notify(guardErrorMessage(cause), "error");
    }
  };

  return (
    <div className="page-stack" data-testid="page-runtime">
      <header className="page-header">
        <div>
          <span className="eyebrow">AI 网络与进程</span>
          <h1>AI 连接与进程</h1>
          <p>这里只展示有证据与本机 AI 使用相关的应用、进程和网络连接；普通办公、系统更新和其他非 AI 流量不在这里出现。</p>
        </div>
        <div className="header-split">
          <div><strong>{snapshot.program_scan_at ? runningAgents.length : "—"}</strong><span>运行中的 AI 进程</span></div>
          <div><strong>{trafficSummary.activeSessions}</strong><span>活动 AI 连接</span></div>
        </div>
      </header>

      {browserUsage.length ? (
        <Section
          title="浏览器中已确认的 AI 使用"
          description="只有精确主机上的流量内容结构已经确认属于 AI，并且能关联到浏览器访问时才显示。仅看到域名不会被判定为 AI 使用。"
          testId="browser-ai-usage"
        >
          <div className="browser-ai-usage-list">
            {browserUsage.map(item => (
              <div className="browser-ai-usage-row" key={item.id}>
                <Badge tone="good">内容已确认</Badge>
                <div>
                  <strong>{item.browserName} → {item.serviceName}</strong>
                  <span>{item.hosts.join("、")} · 最近 {formatTime(item.lastSeen)}</span>
                </div>
                <small>{item.requestCount} 次请求 · 内容结构已确认</small>
              </div>
            ))}
          </div>
        </Section>
      ) : null}

      {view === "sessions" ? (
        <div className="overview-grid runtime-analytics-grid" data-testid="runtime-session-analytics">
          <Section title="AI 连接概览" description="按已确认的 AI 网络会话统计；同一对话可包含多次连接，流量为 HTTP 请求体与响应体之和。" className="span-4" testId="runtime-traffic-mix">
            <TrafficMixDonut ai={trafficSummary.sessions} nonAI={0} bytes={traffic?.ai_bytes || 0} aiBytes={traffic?.ai_bytes || 0} aiOnly />
            <div className="runtime-mix-facts">
              <div><span>当前活动</span><strong>{trafficSummary.activeSessions}</strong><small>实时 AI 连接</small></div>
              <div><span>平均每次请求</span><strong>{formatBytes(trafficSummary.sessions ? (traffic?.ai_bytes || 0) / trafficSummary.sessions : 0)}</strong><small>HTTP 请求 + 响应</small></div>
              <div><span>AI 数据量</span><strong>{formatBytes(trafficSummary.bytes)}</strong><small>{trafficSummary.windowHours} 小时 HTTP 载荷</small></div>
            </div>
            <div className="runtime-target-ranking" data-testid="runtime-target-ranking">
              <header><strong>热门访问目标</strong><span>{trafficSummary.windowHours} 小时累计</span></header>
              {topTargets.length ? topTargets.map((value, index) => (
                <div className="target-rank-row" key={value.target}>
                  <span>{String(index + 1).padStart(2, "0")}</span>
                  <div><strong>{value.target}</strong><i><b style={{ width: `${value.requests / targetPeak * 100}%` }} /></i></div>
                  <small>{value.requests} 次 · {formatBytes(value.bytes)}</small>
                </div>
              )) : <div className="target-rank-empty">等待会话数据</div>}
            </div>
          </Section>
          <Section title="AI 流量与连接趋势" description="按连接开始时间归集 AI 数据量和 AI 网络会话次数。" className="span-8">
            <TrafficVolumeChart values={traffic?.series || []} aiOnly />
            <TrafficTrendChart values={traffic?.series || []} aiOnly />
          </Section>
        </div>
      ) : (
        <Section
          title="AI 应用保护画像"
          description="从进程运行状态、策略选择和异常情况观察当前保护覆盖。"
          className="span-12 runtime-agent-analytics"
          testId="agent-protection-chart"
        >
          <div className="agent-protection-grid">
            <div className="agent-protection-summary">
              <div><span>AI 相关进程</span><strong>{scopedProcesses.length}</strong><small>有 AI 证据的进程</small></div>
              <div><span>正在运行</span><strong>{runningProcesses}</strong><small>实时 AI 进程</small></div>
              <div className={errorProcesses ? "warn" : "good"}><span>策略已选</span><strong>{protectedProcesses}</strong><small>{errorProcesses ? `${errorProcesses} 项需关注` : "无异常 AI 进程"}</small></div>
            </div>
            <CoverageMeters
              title="进程治理覆盖"
              items={[
                { label: "当前运行占比", value: runningProcesses, total: scopedProcesses.length, detail: "当前活跃 AI 进程", tone: "good" },
                { label: "策略覆盖率", value: protectedProcesses, total: scopedProcesses.length, detail: "允许进入安全检查", tone: "info" },
                { label: "异常进程", value: errorProcesses, total: scopedProcesses.length, detail: "错误或最近失败", tone: errorProcesses ? "warn" : "good" },
              ]}
            />
          </div>
        </Section>
      )}

      <div className="assets-toolbar">
        <Segmented<RuntimeView>
          value={view}
          onChange={setView}
          label="运行视图"
          options={[
            { value: "agents", label: "AI 进程", count: scopedProcesses.length },
            { value: "sessions", label: "AI 网络会话", count: visibleSessions?.total ?? sessions?.total ?? trafficSummary.retainedSessions },
          ]}
        />
        <div className="toolbar-right">
          <label className="search-box">
            <span aria-hidden="true">⌕</span>
            <input
              value={query}
              onChange={event => { setQuery(event.target.value); setPage(1); setProcessPage(1); }}
              placeholder={view === "agents" ? "搜索 AI 进程、路径或 App" : "搜索 AI 进程、网站、地址或状态"}
              aria-label="搜索运行数据"
              data-testid="runtime-search"
            />
          </label>
          {view === "sessions" ? (
            <>
              <select aria-label="会话状态" value={state} onChange={event => { setState(event.target.value); setPage(1); }}>
                <option value="">全部状态</option><option value="active">活动中</option><option value="closed">已关闭</option><option value="error">异常</option>
              </select>
              <select aria-label="AI 内容证据" value={contentEvidence} onChange={event => { setContentEvidence(event.target.value); setPage(1); }}>
                <option value="substantive">有消息或协议内容</option>
                <option value="">包含仅连接证据</option>
              </select>
              <select aria-label="路由结果" value={route} onChange={event => { setRoute(event.target.value); setPage(1); }}>
                <option value="">全部路由</option><option value="gateway">网关</option><option value="direct">直连</option><option value="local_direct">本地识别·直连</option><option value="local_ai_gateway">本地识别·平台审核</option><option value="local_ai_fallback">本地识别完成·管理平台不可达</option><option value="local_history">本地会话安全检查</option><option value="learned_direct">已识别直连</option><option value="learned_fallback_gateway">直连失败·回退网关</option><option value="fallback">降级直连</option><option value="blocked">阻断</option>
              </select>
            </>
          ) : null}
        </div>
      </div>

      {view === "sessions" ? (
        <div className="session-class-tabs">
          <Badge tone="good">仅 AI 会话</Badge>
          <span>列表固定只读取 AI 会话。非 AI 流量可能用于本机识别和策略执行，但不会显示在此页面。</span>
        </div>
      ) : null}

      {view === "agents" ? (
        <Section title="AI 相关进程" description="仅显示由 AI 应用资产、已确认的浏览器 AI 使用或 AI 会话证明与该电脑上的 AI 使用有关的进程。" testId="process-table-section">
          {processPages.items.length ? (
            <>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <SortableHeader label="程序" sortKey="name" activeKey={processSort.key} direction={processSort.direction} onSort={(key, direction) => { setProcessSort({ key, direction }); setProcessPage(1); }} />
                      <SortableHeader label="运行 / 代理状态" sortKey="status" activeKey={processSort.key} direction={processSort.direction} onSort={(key, direction) => { setProcessSort({ key, direction }); setProcessPage(1); }} />
                      <SortableHeader label="保护" sortKey="proxy" activeKey={processSort.key} direction={processSort.direction} onSort={(key, direction) => { setProcessSort({ key, direction }); setProcessPage(1); }} />
                      <SortableHeader label="PID" sortKey="pid" activeKey={processSort.key} direction={processSort.direction} onSort={(key, direction) => { setProcessSort({ key, direction }); setProcessPage(1); }} />
                      <SortableHeader label="活动 / 累计" sortKey="flows" activeKey={processSort.key} direction={processSort.direction} onSort={(key, direction) => { setProcessSort({ key, direction }); setProcessPage(1); }} />
                      <SortableHeader label="流量" sortKey="bytes" activeKey={processSort.key} direction={processSort.direction} onSort={(key, direction) => { setProcessSort({ key, direction }); setProcessPage(1); }} />
                      <SortableHeader label="错误" sortKey="errors" activeKey={processSort.key} direction={processSort.direction} onSort={(key, direction) => { setProcessSort({ key, direction }); setProcessPage(1); }} />
                    </tr>
                  </thead>
                  <tbody>
                    {processPages.items.map(process => (
                    <tr key={process.policy_id || process.program_path || process.executable || processLabel(process)} data-testid="process-row">
                      <td>
                        <div className="cell-primary">{processLabel(process)}</div>
                        <span className="cell-sub mono truncate">{process.executable || process.program_path || process.policy_id || "—"}</span>
                      </td>
                      <td>
                        <strong>{process.running == null ? "状态不可用" : process.running ? "运行中" : "未运行"}</strong>
                        <div><Badge tone={process.status === "proxied" ? "good" : process.status === "error" ? "bad" : "warn"}>{process.status === "proxied" ? "策略已选" : process.status === "error" ? "异常" : "未选择"}</Badge></div>
                      </td>
                      <td>
                        {process.policy_id ? (
                          <Switch
                            checked={process.proxy_enabled}
                            disabled={busy}
                            label={`${processLabel(process)} 流量保护`}
                            onChange={enabled => void onProcessToggle(process.policy_id!, enabled)}
                            testId={`process-switch-${process.policy_id}`}
                          />
                        ) : "—"}
                      </td>
                      <td className="mono">{displayedProcessPIDs(process)?.join(", ") || "—"}
                        <small className="cell-sub">最后观察 {formatTime(process.last_seen)}</small>
                      </td>
                      <td><strong>{process.active_flows}</strong><span className="cell-sub">累计 {process.total_flows}</span></td>
                      <td className="mono">{formatBytes(process.request_bytes)} / {formatBytes(process.response_bytes)}</td>
                      <td className={process.last_error ? "text-bad" : "muted"}>
                        {process.last_error
                          ? "未恢复"
                          : process.error_flows
                            ? `历史错误 ${process.error_flows}`
                            : process.interrupted_flows
                              ? `重启中断 ${process.interrupted_flows}`
                              : "—"}
                      </td>
                    </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <Pagination
                page={processPages.page}
                pages={processPages.pages}
                total={processPages.total}
                pageSize={processPageSize}
                onPageChange={setProcessPage}
                onPageSizeChange={size => { setProcessPageSize(size); setProcessPage(1); }}
                testId="process-pagination"
                noun="个进程"
              />
            </>
          ) : <EmptyState title="没有观察到 AI 相关进程" detail="Guard 只有在找到 AI 应用、浏览器 AI 使用或 AI 会话证据后才会把进程放到这里。" />}
        </Section>
      ) : (
        <Section
          title="网络会话"
          description="同一智能体的网络连接聚合展示；详情按会话分组，再按实际采集时间展示每轮请求、回复、工具调用和工具结果。"
          actions={
            <div className="session-section-status" aria-live="polite">
              {refreshing ? <span>正在后台更新</span> : null}
              <Badge tone={snapshot.heartbeat.healthy ? "good" : "warn"}>{snapshot.heartbeat.healthy ? "上游正常" : "上游降级"}</Badge>
            </div>
          }
          testId="session-table-section"
        >
          {(loading || refreshing || (sessions && !visibleSessions)) && !visibleSessions ? <div className="panel-loading"><Spinner label="按当前筛选读取会话" /></div> : error && !visibleSessions ? <div className="inline-error">{error}</div> : visibleSessions?.items.length ? (
            <>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <SortableHeader label="开始" sortKey="started" activeKey={sessionSort.key} direction={sessionSort.direction} onSort={(key, direction) => { setSessionSort({ key, direction }); setPage(1); }} />
                      <SortableHeader label="AI 资产 / 应用" sortKey="process" activeKey={sessionSort.key} direction={sessionSort.direction} onSort={(key, direction) => { setSessionSort({ key, direction }); setPage(1); }} />
                      <SortableHeader label="目标" sortKey="target" activeKey={sessionSort.key} direction={sessionSort.direction} onSort={(key, direction) => { setSessionSort({ key, direction }); setPage(1); }} />
                      <th>分类</th>
                      <SortableHeader label="AI 内容" sortKey="request" activeKey={sessionSort.key} direction={sessionSort.direction} onSort={(key, direction) => { setSessionSort({ key, direction }); setPage(1); }} />
                      <SortableHeader label="路由" sortKey="route" activeKey={sessionSort.key} direction={sessionSort.direction} onSort={(key, direction) => { setSessionSort({ key, direction }); setPage(1); }} />
                      <SortableHeader label="状态" sortKey="state" activeKey={sessionSort.key} direction={sessionSort.direction} onSort={(key, direction) => { setSessionSort({ key, direction }); setPage(1); }} />
                      <SortableHeader label="时长" sortKey="duration" activeKey={sessionSort.key} direction={sessionSort.direction} onSort={(key, direction) => { setSessionSort({ key, direction }); setPage(1); }} />
                      <SortableHeader label="流量" sortKey="bytes" activeKey={sessionSort.key} direction={sessionSort.direction} onSort={(key, direction) => { setSessionSort({ key, direction }); setPage(1); }} />
                      <th>操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    {visibleSessions.items.map(group => {
                      const summary = group.primary;
                      const history = sessionHistories[`${group.key}:${contentEvidence}`];
                      const session = summary;
                      const connectionCount = Math.max(history?.total || 0, group.count);
                      const mitmIncompatible = session.mode === "certificate_bypass";
                      return (
                      <tr key={group.key} data-testid="session-row">
                        <td className="mono session-start-time"><time dateTime={group.startedAt}>{formatTime(group.startedAt)}</time></td>
                        <td>
                          {sessionActorLabel(session)}
                          {connectionCount > 1 ? (
                            <small className="cell-sub">
                              {connectionCount} 个请求 · 同智能体
                            </small>
                          ) : session.chat_session_id ? (
                            <small className="cell-sub">对话 {shortSessionID(session.chat_session_id)}</small>
                          ) : (
                            <small className="cell-sub">独立连接</small>
                          )}
                        </td>
                        <td><div className="cell-primary">{sessionTarget(session)}</div><span className="cell-sub mono truncate">{session.destination}</span></td>
                        <td>
                          {mitmIncompatible
                            ? <Badge tone="warn">MITM 不兼容</Badge>
                            : (
                              <Badge tone={session.traffic_class === "ai" ? "good" : "neutral"}>
                                {sessionClassLabel(session.traffic_class)}
                              </Badge>
                            )}
                          <div className="cell-sub truncate max-220" title={[...(session.classification_evidence || []), session.classification_reason].filter(Boolean).join(" · ")}>
                            {session.classification_reason || session.local_route || "—"}
                          </div>
                        </td>
                        <td className="session-content-cell">
                          {mitmIncompatible ? (
                            <>
                              <div className="cell-primary truncate max-220">原生 TLS 透传</div>
                              <span className="cell-sub">客户端拒绝终端 CA，正文不可见；仅保留连接元数据</span>
                            </>
                          ) : session.traffic_class === "ai" ? (
                            <>
                              <div className="cell-primary truncate max-220">{session.ai_content?.model || "AI 请求"}</div>
                              <span className="cell-sub">消息正文、工具调用和格式统一在“查看详情”中展示</span>
                            </>
                          ) : (
                            <>
                              <div className="mono truncate max-220">{sessionRequest(session)}</div>
                              <span className="cell-sub truncate max-220">{session.classification_reason || "仅保存会话元数据"}</span>
                            </>
                          )}
                        </td>
                        <td><Badge tone={session.route === "gateway" ? "good" : session.route === "blocked" ? "bad" : "neutral"}>{sessionRouteLabel(session.route)}</Badge></td>
                        <td>
                          <Badge tone={group.state === "active" ? "info" : group.state === "error" ? "bad" : "neutral"}>{sessionStateLabel(group.state)}</Badge>
                        </td>
                        <td>{formatDuration(group.durationMs)}{session.latency_ms ? <small className="cell-sub">首包 {session.latency_ms} ms</small> : null}</td>
                        <td className="mono">{formatBytes(group.requestBytes)} / {formatBytes(group.responseBytes)}</td>
                        <td className="session-actions-cell">
                          <button type="button" className="button-link" onClick={() => {
                            loadSessionHistory(
                              group,
                              group.state === "active" ? Math.max(1, Math.ceil(group.count / 100)) : 1,
                              100,
                              group.state !== "active",
                            );
                            setSelectedSession(group);
                          }}>查看详情</button>
                          {session.state === "active" ? <button type="button" className="danger-link" onClick={() => void closeSession(session.id)}>断开</button> : null}
                        </td>
                      </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
              <Pagination
                page={visibleSessions.page}
                pages={visibleSessions.pages || 1}
                total={visibleSessions.total}
                pageSize={pageSize}
                onPageChange={setPage}
                onPageSizeChange={size => { setPageSize(size); setPage(1); }}
                testId="session-pagination"
                noun="条记录"
              />
            </>
          ) : <EmptyState title="暂无匹配会话" detail="默认只展示解析到消息或协议内容的 AI 会话；如需查看仅有连接证据的记录，请选择“包含仅连接证据”，或调整其他筛选条件。" />}
          {error && visibleSessions ? <div className="inline-error session-refresh-error">后台刷新失败：{error}。当前列表已保留。</div> : null}
        </Section>
      )}
      {selectedSession ? (
        <SessionDetail
          group={selectedSession}
          history={sessionHistories[`${selectedSession.key}:${contentEvidence}`]}
          onHistoryPageChange={(nextPage, nextPageSize) => loadSessionHistory(selectedSession, nextPage, nextPageSize)}
          onClose={() => setSelectedSession(null)}
        />
      ) : null}
    </div>
  );
}

type AIContentPageState = {
  data?: AIContentPage;
  content?: ParsedAIContent;
  loading: boolean;
  error: string;
};

function usePagedAIContent(
  session: Session,
  direction: "request" | "response" | "timeline",
  page: number,
  pageSize: number,
): AIContentPageState {
  const [state, setState] = useState<AIContentPageState>({
    content: direction === "timeline" ? undefined : parseSessionAIContent(session, direction),
    loading: true,
    error: "",
  });

  useEffect(() => {
    let mounted = true;
    const params = new URLSearchParams({
      direction,
      page: String(page),
      page_size: String(pageSize),
    });
    setState(current => current.data?.session_id === session.id
      ? { ...current, loading: true, error: "" }
      : {
          content: direction === "timeline" ? undefined : parseSessionAIContent(session, direction),
          loading: true,
          error: "",
        });
    void guardRequest<AIContentPage>(
      `/api/sessions/${encodeURIComponent(session.id)}/ai-content?${params}`,
    )
      .then(data => {
        if (!mounted) return;
        const messages = Array.isArray(data.messages) ? data.messages : [];
        const tools = Array.isArray(data.tools) ? data.tools : [];
        const protocols = direction === "timeline"
          ? { request: data.request_protocol, response: data.response_protocol }
          : undefined;
        const structured = messages.length || tools.length || data.protocol ||
            protocols?.request || protocols?.response
          ? {
              format: data.format,
              stream: data.stream,
              messages,
              tools,
              protocol: data.protocol,
            }
          : undefined;
        setState({
          data,
          content: parseAIContentPreview(
            structured,
            data.preview,
            direction === "response" ? "response" : "request",
            data.model,
            protocols,
          ),
          loading: false,
          error: "",
        });
      })
      .catch(cause => {
        if (!mounted) return;
        setState(current => ({
          ...current,
          loading: false,
          error: guardErrorMessage(cause),
        }));
      });
    return () => { mounted = false; };
  }, [session.id, session.state, session.updated_at, direction, page, pageSize]);

  return state;
}

function PagedAIHistory({
  session,
  timelineTestId,
  showHeader = false,
  turnLabel,
}: {
  session: Session;
  timelineTestId: string;
  showHeader?: boolean;
  turnLabel?: string;
}) {
  const [timelinePage, setTimelinePage] = useState(1);
  const [timelinePageSize, setTimelinePageSize] = useState(20);
  useEffect(() => {
    setTimelinePage(1);
  }, [session.id]);
  const timeline = usePagedAIContent(session, "timeline", timelinePage, timelinePageSize);
  useEffect(() => {
    if (timeline.data?.pages && timelinePage > timeline.data.pages) setTimelinePage(timeline.data.pages);
  }, [timeline.data?.pages, timelinePage]);

  const hasMessages = (content?: ParsedAIContent) =>
    Boolean(
      content?.messages?.some(message => message.content?.trim() || message.tool_calls?.length)
      || content?.protocol?.blocks?.length
      || content?.protocols?.request?.blocks?.length
      || content?.protocols?.response?.blocks?.length,
    );
  const requestCount = timeline.data?.request_total ?? 0;
  const responseCount = timeline.data?.response_total ?? 0;
  const complete = Boolean(timeline.data && responseCount > 0);
  const capturedAt = timeline.data?.captured_at || session.ai_content?.captured_at;
  const summary = [
    timeline.data?.model || session.ai_content?.model || "模型未识别",
    requestCount ? `${requestCount} 条请求上下文` : "",
    timeline.data?.tools?.length ? `${timeline.data.tools.length} 个工具` : "",
    responseCount
      ? `${responseCount} 条模型响应`
      : session.state === "active"
        ? "模型响应生成中"
        : "无模型响应",
  ].filter(Boolean).join(" · ");

  return (
    <>
      {showHeader ? (
        <>
          <header className="session-ai-header">
            <div>
              <strong>完整调用时序</strong>
              <small>{summary}</small>
            </div>
            <span>{capturedAt ? `采集于 ${formatTime(capturedAt)}` : timeline.loading ? "正在加载" : "受限保存"}</span>
          </header>
          <div className="ai-message-disclosure-body">
            <dl className="detail-grid">
              <div><dt>模型</dt><dd>{timeline.data?.model || session.ai_content?.model || "未识别"}</dd></div>
              <div><dt>内容状态</dt><dd>{timeline.data?.truncated ? "已按终端上限截断" : timeline.data ? "已采集" : "未采集"}</dd></div>
            </dl>
          </div>
        </>
      ) : null}
      <div className="ai-history-pairs">
        <article
          className={`ai-message-pair ${complete ? "complete" : "partial"}`}
          data-testid="ai-message-pair"
          data-complete={complete ? "true" : "false"}
          data-session-id={session.id}
          data-request-messages={requestCount}
          data-response-messages={responseCount}
        >
          <div className="ai-history-pair-head">
            <strong>{turnLabel || "当前连接"}</strong>
            <span>{formatTime(session.started_at)}{session.error ? ` · ${session.error}` : ""}</span>
          </div>
          <div className="session-ai-section session-ai-timeline">
            <label>完整调用 · 请求、工具调用与模型响应</label>
            {timeline.loading && !timeline.content ? <p className="muted">正在加载完整调用时序…</p> : timeline.content && hasMessages(timeline.content) ? (
              <AIContentView content={timeline.content} testId={timelineTestId} />
            ) : <p className="muted">{session.state === "active" ? "模型响应仍在生成，完成后会自动加入当前调用时序。" : "本轮未采集到可展示的调用时序。"}</p>}
            {timeline.error ? <p className="inline-error">调用时序加载失败：{timeline.error}</p> : null}
            {timeline.data && timeline.data.pages > 1 ? (
              <Pagination
                page={timeline.data.page}
                pages={timeline.data.pages}
                total={timeline.data.total}
                pageSize={timeline.data.page_size}
                onPageChange={setTimelinePage}
                onPageSizeChange={size => { setTimelinePageSize(size); setTimelinePage(1); }}
                testId={`${timelineTestId}-pagination`}
                noun="条时序消息"
              />
            ) : null}
          </div>
        </article>
      </div>
    </>
  );
}

type SessionConversationGroup = {
  key: string;
  label: string;
  connections: Session[];
  latestAt: string;
};

function sessionConversationKey(connection: Session): string {
  const chatSessionID = (connection.chat_session_id || "").trim();
  return chatSessionID ? `conversation:${chatSessionID.toLowerCase()}` : `connection:${connection.id}`;
}

// A cached or stale history page can contain several conversations in a
// different order from the agent row the user opened. Start with the
// conversation that owns that row instead of whichever conversation happens
// to sort first in the cached page.
export function preferredSessionConversationKey(
  opened: Session,
  conversations: SessionConversationGroup[],
): string {
  const openedKey = sessionConversationKey(opened);
  return conversations.some(conversation => conversation.key === openedKey)
    ? openedKey
    : conversations[0]?.key || "";
}

// The list row is one installed agent. Inside its detail, provider chat
// sessions remain distinct and every turn is ordered by its actual capture
// time instead of by transport request/response creation order.
export function groupSessionConversations(connections: Session[]): SessionConversationGroup[] {
  const grouped = new Map<string, SessionConversationGroup>();
  for (const connection of connections) {
    const chatSessionID = (connection.chat_session_id || "").trim();
    const key = sessionConversationKey(connection);
    const current = grouped.get(key);
    if (current) {
      current.connections.push(connection);
      if (new Date(connection.started_at).getTime() > new Date(current.latestAt).getTime()) {
        current.latestAt = connection.started_at;
      }
    } else {
      grouped.set(key, {
        key,
        label: chatSessionID ? `会话 ${shortSessionID(chatSessionID)}` : "独立轮次",
        connections: [connection],
        latestAt: connection.started_at,
      });
    }
  }
  const result = [...grouped.values()];
  for (const conversation of result) {
    conversation.connections.sort((left, right) => {
      const delta = new Date(left.started_at).getTime() - new Date(right.started_at).getTime();
      return delta || left.id.localeCompare(right.id);
    });
  }
  result.sort((left, right) => {
    const delta = new Date(right.latestAt).getTime() - new Date(left.latestAt).getTime();
    return delta || left.label.localeCompare(right.label, "zh-CN");
  });
  return result;
}

function SessionDetail({
  group,
  history,
  onHistoryPageChange,
  onClose,
}: {
  group: SessionGroup;
  history?: PageResult<Session>;
  onHistoryPageChange: (page: number, pageSize: number) => void;
  onClose: () => void;
}) {
  const dialogRef = useModalFocus<HTMLElement>({ onEscape: onClose });
  const groupedConnections = group.sessions.length ? group.sessions : [group.primary];
  const connections = history && history.items.length >= groupedConnections.length
    ? history.items
    : groupedConnections;
  const conversations = useMemo(
    () => groupSessionConversations(connections),
    [history?.items, group.primary],
  );
  const [activeConversationKey, setActiveConversationKey] = useState(() =>
    preferredSessionConversationKey(group.primary, conversations),
  );
  const [activeConnectionID, setActiveConnectionID] = useState("");
  const userSelectedTurn = useRef(false);
  useEffect(() => {
    if (conversations.some(conversation => conversation.key === activeConversationKey)) return;
    userSelectedTurn.current = false;
    setActiveConversationKey(preferredSessionConversationKey(group.primary, conversations));
  }, [activeConversationKey, conversations, group.primary]);
  const activeConversation = conversations.find(conversation => conversation.key === activeConversationKey)
    || conversations[0];
  useEffect(() => {
    if (!activeConversation) return;
    if (
      userSelectedTurn.current &&
      activeConversation.connections.some(connection => connection.id === activeConnectionID)
    ) return;
    setActiveConnectionID(activeConversation.connections[activeConversation.connections.length - 1]?.id || "");
  }, [activeConversation, activeConnectionID, history?.items]);
  const activeConnection = activeConversation?.connections.find(connection => connection.id === activeConnectionID)
    || activeConversation?.connections[activeConversation.connections.length - 1]
    || group.primary;
  const activeConnectionIndex = activeConversation?.connections.findIndex(connection => connection.id === activeConnection.id) ?? 0;
  const session = activeConnection;
  const connectionCount = Math.max(history?.total || 0, group.count, connections.length);
  const processName = sessionActorLabel(session);
  const processPath = session.process.executable || session.process.app_id || "—";
  const target = session.host || session.destination || "—";
  const requestPath = [session.method, session.path].filter(Boolean).join(" ") || "—";
  const evidence = session.classification_evidence?.filter(Boolean).join(" · ") || "—";
  const started = formatTime(session.started_at);
  const updated = formatTime(session.updated_at);
  const ended = session.ended_at ? formatTime(session.ended_at) : "尚未结束";
  return (
    <div className="dialog-backdrop" role="presentation" onMouseDown={event => event.target === event.currentTarget && onClose()}>
      <section ref={dialogRef} tabIndex={-1} className="dialog session-detail-dialog" role="dialog" aria-modal="true" aria-labelledby="session-detail-title" data-testid="session-detail-dialog">
        <header className="dialog-head">
          <div>
            <span className="eyebrow">网络会话</span>
            <h2 id="session-detail-title">{processName} → {target}</h2>
            <p>同一智能体按会话分组；每个会话内按实际轮次排列请求、回复、工具调用和工具结果。</p>
          </div>
          <button type="button" className="button button-ghost" onClick={onClose} aria-label="关闭会话详情">关闭</button>
        </header>
        <div className="session-detail-body">
          <dl className="detail-grid session-detail-grid">
            {connectionCount > 1 ? (
              <div className="wide session-group-summary">
                <dt>会话聚合</dt>
                <dd>
                  该智能体包含 <strong>{conversations.length}</strong> 个会话、<strong>{connectionCount}</strong> 次网络连接，累计请求 {formatBytes(group.requestBytes)}、响应 {formatBytes(group.responseBytes)}。
                </dd>
              </div>
            ) : null}
            <div className="wide"><dt>会话 ID</dt><dd className="mono wrap">{session.id}</dd></div>
            <div><dt>AI 资产 / 发起应用</dt><dd>{processName}</dd></div>
            <div><dt>进程或 App 标识</dt><dd className="mono wrap">{processPath}</dd></div>
            <div><dt>目标</dt><dd className="mono wrap">{target}</dd></div>
            <div><dt>目的地址</dt><dd className="mono wrap">{session.destination || "—"}</dd></div>
            <div><dt>请求</dt><dd className="mono wrap">{requestPath}</dd></div>
            <div><dt>协议 / 状态码</dt><dd>{session.protocol || "—"} · {session.status_code ?? "—"}</dd></div>
            <div><dt>最终路由</dt><dd>{sessionRouteLabel(session.route)}</dd></div>
            <div><dt>连接状态</dt><dd>{sessionStateLabel(session.state)}</dd></div>
            <div>
              <dt>传输可见性</dt>
              <dd>
                {session.mode === "certificate_bypass"
                  ? "MITM 不兼容 · 已降级原生 TLS 透传（正文不可见）"
                  : `${sessionModeLabel(session.mode)} · 可按本地检查结果展示`}
              </dd>
            </div>
            <div><dt>流量分类</dt><dd>{sessionClassLabel(session.traffic_class)} · {session.classification_confidence || "未标注置信度"}</dd></div>
            <div><dt>开始时间</dt><dd>{started}</dd></div>
            <div><dt>最近更新</dt><dd>{updated}</dd></div>
            <div><dt>结束时间</dt><dd>{ended}</dd></div>
            <div><dt>持续时间 / 首包</dt><dd>{formatDuration(session.duration_ms)} · {session.latency_ms ? `${session.latency_ms} ms` : "—"}</dd></div>
            <div><dt>聚合请求 / 响应流量</dt><dd>{formatBytes(group.requestBytes)} / {formatBytes(group.responseBytes)}</dd></div>
            <div><dt>来源地址</dt><dd className="mono wrap">{session.source || "—"}</dd></div>
            <div><dt>本地入口</dt><dd className="mono wrap">{session.guard_endpoint || "—"}</dd></div>
            <div className="wide"><dt>识别原因</dt><dd>{session.classification_reason || "—"}</dd></div>
            <div className="wide"><dt>识别证据</dt><dd>{evidence}</dd></div>
            <div className="wide"><dt>本地决策路由</dt><dd className="mono wrap">{session.local_route || "—"}</dd></div>
            {session.error ? <div className="wide"><dt>错误</dt><dd className="text-bad wrap">{session.error}</dd></div> : null}
          </dl>
          <section className="session-detail-content">
            {history && history.pages > 1 ? (
              <Pagination
                page={history.page}
                pages={history.pages}
                total={history.total}
                pageSize={history.page_size}
                onPageChange={page => onHistoryPageChange(page, history.page_size)}
                onPageSizeChange={size => onHistoryPageChange(1, size)}
                pageSizes={[50, 100]}
                testId="session-connection-pagination"
                noun="次网络连接"
              />
            ) : null}
            <div className="session-conversation-layout">
              <aside className="session-conversation-list" aria-label="该智能体的会话" data-testid="session-conversation-list">
                <div className="session-conversation-list-head">
                  <strong>不同会话</strong>
                  <span>{conversations.length} 个</span>
                </div>
                {conversations.map(conversation => (
                  <button
                    type="button"
                    key={conversation.key}
                    className={conversation.key === activeConversation?.key ? "active" : ""}
                    aria-pressed={conversation.key === activeConversation?.key}
                    data-testid="session-conversation-item"
                    onClick={() => {
                      userSelectedTurn.current = false;
                      setActiveConversationKey(conversation.key);
                      setActiveConnectionID(conversation.connections[conversation.connections.length - 1]?.id || "");
                    }}
                  >
                    <strong>{conversation.label}</strong>
                    <span>{conversation.connections.length} 轮 · {formatTime(conversation.latestAt)}</span>
                  </button>
                ))}
              </aside>
              <div className="session-conversation-timeline">
                <header>
                  <div>
                    <span>当前会话</span>
                    <strong>{activeConversation?.label || "未标记会话"}</strong>
                  </div>
                  <small>按采集时间从早到晚排列</small>
                </header>
                {activeConversation && activeConversation.connections.length > 1 ? (
                  <div className="session-turn-list" aria-label="会话轮次" data-testid="session-turn-list">
                    {activeConversation.connections.map((connection, index) => (
                      <button
                        type="button"
                        key={connection.id}
                        className={connection.id === activeConnection.id ? "active" : ""}
                        aria-pressed={connection.id === activeConnection.id}
                        onClick={() => {
                          userSelectedTurn.current = true;
                          setActiveConnectionID(connection.id);
                        }}
                      >
                        <span>第 {index + 1} 轮</span>
                        <small>{formatTime(connection.started_at)}</small>
                      </button>
                    ))}
                  </div>
                ) : null}
                <PagedAIHistory
                  key={activeConnection.id}
                  session={activeConnection}
                  timelineTestId="detail-ai-timeline"
                  showHeader
                  turnLabel={activeConversation
                    ? `${activeConversation.label} · 第 ${activeConnectionIndex + 1} / ${activeConversation.connections.length} 轮`
                    : undefined}
                />
              </div>
            </div>
          </section>
          {connectionCount > 1 ? (
            <details className="session-connection-disclosure" data-testid="session-connection-details">
              <summary>连接明细 · {connectionCount} 次网络连接</summary>
              <div className="session-connection-list">
                {connections.map((connection, index) => (
                  <div key={connection.id}>
                    <span>#{history?.page || index + 1} · {formatTime(connection.started_at)}</span>
                    <strong>{sessionStateLabel(connection.state)} · {sessionRouteLabel(connection.route)}</strong>
                    <small className="mono">{formatBytes(connection.request_bytes)} / {formatBytes(connection.response_bytes)}{connection.error ? ` · ${connection.error}` : ""}</small>
                  </div>
                ))}
              </div>
            </details>
          ) : null}
        </div>
        <footer className="dialog-actions">
          <span className="session-detail-id">连接 ID：{session.id}</span>
          <div>
            <button type="button" className="button button-primary" onClick={onClose}>关闭</button>
          </div>
        </footer>
      </section>
    </div>
  );
}

// Show only confirmed main instances for app bundles, including when an older Guard omits them.
function displayedProcessPIDs(process: Snapshot["processes"][number]): number[] | undefined {
  if (!process.running) return undefined;
  return process.program_path?.endsWith(".app") ? process.main_pids : process.pids;
}

function processSortValue(process: Snapshot["processes"][number], key: string): string | number | boolean | undefined {
  switch (key) {
    case "name": return processLabel(process);
    case "status": return [process.running == null ? 0 : process.running ? 2 : 1, process.status].join("-");
    case "proxy": return process.proxy_enabled;
    case "pid": return displayedProcessPIDs(process)?.[0] || 0;
    case "flows": return process.active_flows * 1_000_000 + process.total_flows;
    case "bytes": return process.request_bytes + process.response_bytes;
    case "errors": return process.error_flows;
    default: return undefined;
  }
}

function rawSessionGroup(session: Session): SessionGroup {
  const summary = session.group;
  return {
    key: summary?.key || session.id,
    primary: session,
    sessions: [session],
    count: summary?.count || 1,
    requestBytes: summary?.request_bytes ?? session.request_bytes,
    responseBytes: summary?.response_bytes ?? session.response_bytes,
    startedAt: summary?.started_at || session.started_at,
    updatedAt: summary?.updated_at || session.updated_at,
    durationMs: summary?.duration_ms ?? session.duration_ms,
    state: summary?.state || session.state,
    errorCount: summary?.error_count ?? (session.state === "error" ? 1 : 0),
  };
}

function shortSessionID(value: string): string {
  const clean = value.trim();
  if (clean.length <= 12) return clean;
  return `${clean.slice(0, 8)}…${clean.slice(-4)}`;
}

// Newer Guard responses already carry SQLite group summaries. The fallback
// regroup below merges repeated legacy rows within the bounded current page.
export function aggregateAISessions(sessions: Session[]): SessionGroup[] {
  const groups = new Map<string, SessionGroup>();
  for (const session of sessions) {
    if (session.traffic_class !== "ai") {
      const raw = rawSessionGroup(session);
      groups.set(raw.key, raw);
      continue;
    }
    const raw = rawSessionGroup(session);
    const appID = canonicalBrowserApplicationID(session.process.app_id || "");
    const executable = (session.process.executable || "").trim().toLowerCase();
    const provider = (session.host || session.destination || "").trim().toLowerCase();
    const processName = (session.process.name || "").trim().toLowerCase();
    const browser = ["safari", "google chrome", "chrome", "chromium", "microsoft edge", "edge", "firefox", "mozilla firefox", "arc", "brave", "brave browser"].includes(processName);
    const agentIdentity = appID
      ? `app:${appID}`
      : browser && provider
        ? `provider:${provider}`
        : executable
          ? `exe:${executable}`
          : provider
          ? `provider:${provider}`
          : processName
            ? `name:${processName}`
            : `session:${session.id.toLowerCase()}`;
    const fallbackKey = `ai|${agentIdentity}`;
    const key = session.group?.key || fallbackKey;
    const existing = groups.get(key);
    if (!existing) {
      groups.set(key, { ...raw, key });
      continue;
    }
    existing.sessions.push(session);
    if (!hasProcessIdentity(existing.primary.process) && hasProcessIdentity(session.process)) {
      existing.primary = session;
      existing.key = key;
    }
    existing.count += raw.count;
    existing.requestBytes += raw.requestBytes;
    existing.responseBytes += raw.responseBytes;
    if (new Date(raw.startedAt) < new Date(existing.startedAt)) existing.startedAt = raw.startedAt;
    if (new Date(raw.updatedAt) > new Date(existing.updatedAt)) existing.updatedAt = raw.updatedAt;
    existing.durationMs = Math.max(existing.durationMs, raw.durationMs);
    existing.errorCount += raw.errorCount;
    existing.state = existing.state === "active" || raw.state === "active"
      ? "active"
      : existing.state === "closed" || raw.state === "closed"
        ? "closed"
        : "error";
  }
  return [...groups.values()];
}
