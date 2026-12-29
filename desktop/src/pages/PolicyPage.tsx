import { useEffect, useState } from "react";
import { guardErrorMessage, guardRequest } from "../api";
import { runningProtectedConsumerApps } from "../consumer";
import { formatBytes, paginateItems, policySimulation, processLabel, proxyReadiness, sortBy, type SortDirection } from "../lib";
import type { DomainSummary, PageResult, Snapshot } from "../types";
import { Badge, EmptyState, Pagination, Section, Spinner, Switch } from "../components/Primitives";

export function PolicyPage({
  snapshot,
  notify,
  refresh,
  busy,
  onProcessToggle,
  onGlobalToggle,
  onQUICDowngradeToggle,
  onReproxy,
}: {
  snapshot: Snapshot;
  notify: (message: string, tone?: "success" | "error") => void;
  refresh: () => Promise<void>;
  busy: boolean;
  onProcessToggle: (policyId: string, enabled: boolean) => Promise<void>;
  onGlobalToggle: (enabled: boolean) => Promise<void>;
  onQUICDowngradeToggle: (enabled: boolean) => Promise<void>;
  onReproxy: () => Promise<void>;
}) {
  const [domains, setDomains] = useState<PageResult<DomainSummary> | null>(null);
  const [domainQuery, setDomainQuery] = useState("");
  const [domainPage, setDomainPage] = useState(1);
  const [domainPageSize, setDomainPageSize] = useState(10);
  const [domainLoading, setDomainLoading] = useState(false);
  const [domainError, setDomainError] = useState("");
  const [processQuery, setProcessQuery] = useState("");
  const [processPage, setProcessPage] = useState(1);
  const [processPageSize, setProcessPageSize] = useState(10);
  const [processSort, setProcessSort] = useState<{ key: string; direction: SortDirection }>({ key: "name", direction: "asc" });
  const [domainSort, setDomainSort] = useState<{ key: string; direction: SortDirection }>({ key: "pattern", direction: "asc" });
  const [domainRefresh, setDomainRefresh] = useState(0);
  const [simulateProcess, setSimulateProcess] = useState("");
  const [quickBusy, setQuickBusy] = useState(false);
  const readiness = proxyReadiness(snapshot);
  const protectedAppCount = runningProtectedConsumerApps(snapshot).length;
  const recommendedAssets = Array.from(new Map(
    snapshot.assets
      .filter(asset => asset.running && asset.proxy_manageable && asset.policy_id && asset.asset_type === "process" && asset.category !== "browser")
      .map(asset => [asset.policy_id, asset]),
  ).values());
  const recommendedApps = recommendedAssets.filter(asset => !asset.proxy_enabled);
  const globallyPaused = !snapshot.guard.proxy_enabled;
  const quickMode = globallyPaused ? "paused" : recommendedApps.length ? "recommend" : "complete";

  useEffect(() => {
    let mounted = true;
    setDomainLoading(true);
    setDomainError("");
    const params: Record<string, string> = {
      q: domainQuery,
      sort: domainSort.key,
      order: domainSort.direction,
    };
    const request = guardRequest<PageResult<DomainSummary>>(
      `/api/domains?${new URLSearchParams({ ...params, page: String(domainPage), page_size: String(domainPageSize) })}`,
    );
    request
      .then(result => mounted && setDomains(result))
      .catch(cause => mounted && setDomainError(cause instanceof Error ? cause.message : String(cause)))
      .finally(() => mounted && setDomainLoading(false));
    return () => { mounted = false; };
  }, [domainPage, domainPageSize, domainQuery, domainSort, domainRefresh]);

  useEffect(() => {
    const timer = window.setInterval(() => setDomainRefresh(value => value + 1), 10000);
    return () => window.clearInterval(timer);
  }, []);

  const processes = snapshot.processes.filter(process => !processQuery.trim() || JSON.stringify(process).toLowerCase().includes(processQuery.toLowerCase()));
  const sortedProcesses = sortBy(processes, processSort.direction, process => policyProcessSortValue(process, processSort.key));
  const processPages = paginateItems(sortedProcesses, processPage, processPageSize);
  const simulation = policySimulation(snapshot, simulateProcess);

  const applyRecommendedProtection = async () => {
    if (!recommendedApps.length) {
      notify("当前正在使用的 AI 应用已经全部保护", "success");
      return;
    }
    setQuickBusy(true);
    try {
      for (const asset of recommendedApps) {
        await guardRequest(`/api/processes/${encodeURIComponent(asset.policy_id!)}`, "PUT", { enabled: true });
      }
      notify(`保护已开启：${recommendedApps.length} 个应用`, "success");
      await refresh();
      setDomainRefresh(value => value + 1);
    } catch (cause) {
      notify(guardErrorMessage(cause), "error");
    } finally {
      setQuickBusy(false);
    }
  };

  const checkGateway = async () => {
    try {
      await guardRequest("/api/gateway/check", "POST");
      notify("管理平台连接正常", "success");
      await refresh();
    } catch (cause) {
      notify(`连接检查失败：${guardErrorMessage(cause)}`, "error");
    }
  };

  useEffect(() => {
    if (processPage > processPages.pages) setProcessPage(processPages.pages);
  }, [processPage, processPages.pages]);

  return (
    <div className="page-stack" data-testid="page-policy">
      <header className="page-header">
        <div>
          <span className="eyebrow">本机保护</span>
          <h1>保护设置</h1>
          <p>AI 应用默认受到保护。你可以随时暂停或恢复保护，暂停不会影响正常联网。</p>
        </div>
        <div className="page-actions">
          <button type="button" className="button button-secondary" onClick={() => void checkGateway()}>重新检查</button>
          <button
            type="button"
            className={snapshot.guard.proxy_enabled ? "button button-secondary" : "button button-primary"}
            disabled={busy}
            onClick={() => void onGlobalToggle(!snapshot.guard.proxy_enabled)}
            data-testid="global-proxy-toggle"
          >
            {snapshot.guard.proxy_enabled ? "暂停保护" : "恢复保护"}
          </button>
        </div>
      </header>

      <div className={`quick-protect ${quickMode}`} data-testid="quick-protect" data-state={quickMode}>
        <span className="quick-protect-mark" aria-hidden="true">
          {globallyPaused ? "Ⅱ" : recommendedApps.length ? "→" : "✓"}
        </span>
        <div>
          <strong>
            {globallyPaused
              ? "保护已暂停"
              : recommendedApps.length ? "有应用需要恢复保护" : "正在使用的 AI 已全部保护"}
          </strong>
          <p>
            {globallyPaused
              ? "AI 应用仍可正常联网。恢复后，新识别到的 AI 连接会重新接受安全检查。"
              : recommendedApps.length
              ? "这些应用之前被暂停了检查。恢复后，新的 AI 连接会重新接受安全检查。"
              : "继续正常使用即可。新识别到的 AI 应用会自动加入保护。"}
          </p>
          <div className="quick-protect-facts">
            {globallyPaused ? (
              <>
                <span>本机保护总开关已关闭</span>
                <span>当前没有连接接受安全检查</span>
              </>
            ) : (
              <>
                <span><strong>{protectedAppCount}</strong> 个应用正在受保护</span>
                <span>{recommendedApps.length ? `${recommendedApps.length} 个应用暂停了检查` : "保护已开启"}</span>
              </>
            )}
          </div>
        </div>
        <button
          type="button"
          className="button button-primary"
          disabled={busy || quickBusy || quickMode === "complete"}
          onClick={() => void (globallyPaused ? onGlobalToggle(true) : applyRecommendedProtection())}
          data-testid="quick-protect-button"
        >
          {quickBusy
            ? "正在开启…"
            : globallyPaused ? "恢复保护" : recommendedApps.length ? "一键恢复保护" : "保护已就绪"}
        </button>
      </div>

      <Section
        title="QUIC 连接降级"
        description="对目标 UDP/443 返回 ICMP 端口不可达，促使支持回退的应用改用 TCP/TLS，再接受明文检查。关闭后 UDP/443 恢复原始路径。"
        actions={(
          <Switch
            checked={snapshot.guard.quic_downgrade_enabled !== false}
            disabled={busy}
            label="QUIC 强制降级到 TLS"
            onChange={enabled => void onQUICDowngradeToggle(enabled)}
            testId="quic-downgrade-toggle"
          />
        )}
        testId="quic-downgrade-section"
      >
        <div className="policy-row">
          <div>
            <strong>默认开启</strong>
            <span>管理平台下发的新策略可更新此设置；在终端上的修改也会立即持久化并热更新网络规则。</span>
          </div>
          <Badge tone={snapshot.guard.quic_downgrade_enabled !== false ? "good" : "neutral"}>
            {snapshot.guard.quic_downgrade_enabled !== false ? "TLS 降级已启用" : "QUIC 原始路径"}
          </Badge>
        </div>
      </Section>

      <details className="advanced-panel" data-testid="advanced-policy">
        <summary data-testid="advanced-policy-summary">
          <div><strong>更多设置</strong><span>单独控制某个应用、查看访问的网站，或测试一次连接。</span></div>
          <span>展开</span>
        </summary>
        <div className="advanced-panel-body">
      <Section title="连接去向测试" description="选择应用，看看它连接 AI 服务时会怎样处理。" className="policy-simulator">
        <div className="simulator-grid">
          <label><span>AI 应用</span><select value={simulateProcess} onChange={event => setSimulateProcess(event.target.value)} aria-label="检查应用"><option value="">选择一个应用</option>{snapshot.processes.filter(process => process.policy_id).map(process => <option value={process.policy_id} key={process.policy_id}>{processLabel(process)}</option>)}</select></label>
          <div className={`simulation-result ${simulation.tone}`} data-testid="simulation-result">
            <small>预计结果</small>
            <strong>{simulation.label}</strong>
            <span>{simulation.detail}</span>
          </div>
        </div>
      </Section>

      <div className="policy-columns">
        <Section
          title="按应用控制"
          description="暂停某个应用后，它仍可正常联网，只是不再接受安全检查。"
          actions={
            <div className="section-filter-group">
              <label className="search-box compact"><input value={processQuery} onChange={event => { setProcessQuery(event.target.value); setProcessPage(1); }} placeholder="搜索应用或路径" aria-label="搜索应用" /></label>
              <select aria-label="应用排序" value={`${processSort.key}:${processSort.direction}`} onChange={event => {
                const [key, direction] = event.target.value.split(":") as [string, SortDirection];
                setProcessSort({ key, direction });
                setProcessPage(1);
              }}>
                <option value="name:asc">名称升序</option><option value="name:desc">名称降序</option>
                <option value="status:asc">状态升序</option><option value="flows:desc">会话最多</option>
                <option value="bytes:desc">流量最高</option>
              </select>
            </div>
          }
          testId="app-policy-section"
        >
          {processPages.items.length ? (
            <>
              <div className="policy-list">
                {processPages.items.map(process => (
                <div className="policy-row" key={process.policy_id || process.program_path || processLabel(process)}>
                  <div><strong>{processLabel(process)}</strong><span className="mono truncate">{process.executable || process.program_path || process.app_id || "—"}</span></div>
                  <div className="policy-row-meta"><Badge tone={process.status === "error" ? "bad" : process.status === "proxied" ? "good" : "neutral"}>{process.status === "error" ? "连接异常" : process.proxy_enabled ? "保护中" : "未保护"}</Badge></div>
                  {process.policy_id ? <Switch checked={process.proxy_enabled} disabled={busy} label={`${processLabel(process)} 流量保护`} onChange={enabled => void onProcessToggle(process.policy_id!, enabled)} testId={`policy-process-${process.policy_id}`} /> : <span className="muted">不可保护</span>}
                </div>
                ))}
              </div>
              <Pagination
                page={processPages.page}
                pages={processPages.pages}
                total={processPages.total}
                pageSize={processPageSize}
                onPageChange={setProcessPage}
                onPageSizeChange={size => { setProcessPageSize(size); setProcessPage(1); }}
                testId="policy-process-pagination"
                noun="个 App"
              />
            </>
          ) : <EmptyState title="没有匹配的应用" detail="AI 应用开始联网后会自动出现在这里。" />}
        </Section>

        <Section
          title="访问过的网站"
          description="这些网站由上方应用保护统一覆盖，无需逐个设置。"
          actions={
            <div className="section-filter-group">
              <label className="search-box compact"><input value={domainQuery} onChange={event => { setDomainQuery(event.target.value); setDomainPage(1); }} placeholder="搜索网站" aria-label="搜索网站" /></label>
              <select aria-label="网站排序" value={`${domainSort.key}:${domainSort.direction}`} onChange={event => {
                const [key, direction] = event.target.value.split(":") as [string, SortDirection];
                setDomainSort({ key, direction });
                setDomainPage(1);
              }}>
                <option value="pattern:asc">域名升序</option><option value="pattern:desc">域名降序</option>
                <option value="status:desc">历史规则优先</option><option value="flows:desc">会话最多</option>
                <option value="bytes:desc">流量最高</option><option value="last_seen:desc">最近活动</option>
              </select>
            </div>
          }
          testId="domain-policy-section"
        >
          {domainLoading && !domains ? <div className="panel-loading"><Spinner label="读取域名规则" /></div> : domainError ? <div className="inline-error">{domainError}</div> : domains?.items.length ? (
            <>
              <div className="policy-list domain-list">
                {domains.items.map(domain => (
                  <div className="policy-row" key={domain.pattern} data-testid="domain-row">
                    <div><strong className="mono">{domain.pattern}</strong><span>{domain.match_type === "wildcard" ? "通配后缀" : domain.match_type === "exact" ? "精确域名" : "已观察域名"} · {domain.total_flows} 个会话</span></div>
                    <div className="policy-row-meta"><Badge tone="neutral">{domain.proxy_enabled ? "历史兼容规则" : "观察记录"}</Badge><span className="cell-sub">{formatBytes(domain.request_bytes)} ↑ / {formatBytes(domain.response_bytes)} ↓</span></div>
                  </div>
                ))}
              </div>
              <Pagination
                page={domains.page}
                pages={domains.pages || 1}
                total={domains.total}
                pageSize={domainPageSize}
                onPageChange={setDomainPage}
                onPageSizeChange={size => { setDomainPageSize(size); setDomainPage(1); }}
                testId="domain-pagination"
                noun="条域名"
              />
            </>
          ) : <EmptyState title="还没有访问记录" detail="AI 应用联网后，访问过的网站会显示在这里。" />}
        </Section>
      </div>
          <div className="advanced-actions">
            <button type="button" className="button button-secondary" onClick={() => void onReproxy()} disabled={busy} data-testid="reproxy-existing">
              重新检查当前连接
            </button>
          </div>
        </div>
      </details>
    </div>
  );
}

function policyProcessSortValue(process: Snapshot["processes"][number], key: string): string | number | boolean | undefined {
  switch (key) {
    case "name": return processLabel(process);
    case "status": return process.status;
    case "proxy": return process.proxy_enabled;
    case "flows": return process.active_flows * 1_000_000 + process.total_flows;
    case "bytes": return process.request_bytes + process.response_bytes;
    default: return undefined;
  }
}
