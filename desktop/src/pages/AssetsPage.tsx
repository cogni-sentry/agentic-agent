import { Fragment, useEffect, useMemo, useRef, useState } from "react";
import { guardAllPages, guardRequest } from "../api";
import { aiDomainsForAsset, browserAIUsage } from "../consumer";
import { assetKind, assetKindCounts, assetTypeLabel, formatBytes, formatTime, inventoryAssetCount, paginateItems, sortBy, type SortDirection } from "../lib";
import type { Asset, AssetKind, PageResult, SkillSummary, Snapshot } from "../types";
import { AssetDonut, CoverageMeters } from "../components/AnalyticsCharts";
import { AssetInspector } from "../components/AssetInspector";
import { Badge, EmptyState, Pagination, Section, Segmented, SortableHeader, Spinner, type Tone } from "../components/Primitives";
import { SkillPreviewDialog } from "../components/SkillPreviewDialog";

type AssetFilter = "all" | Exclude<AssetKind, "skill"> | "skill";

export function AssetsPage({
  snapshot,
  selectedId,
  onSelect,
  onToggleProxy,
  actionBusy,
  onOpenSessionsForAsset,
}: {
  snapshot: Snapshot;
  selectedId: string;
  onSelect: (id: string) => void;
  onToggleProxy: (asset: Asset, enabled: boolean) => Promise<void>;
  actionBusy: boolean;
  onOpenSessionsForAsset: (asset: Asset) => void;
}) {
  const [filter, setFilter] = useState<AssetFilter>("all");
  const [query, setQuery] = useState("");
  const [showRunning, setShowRunning] = useState(false);
  const [assetPage, setAssetPage] = useState(1);
  const [assetPageSize, setAssetPageSize] = useState(10);
  const [assetSort, setAssetSort] = useState<{ key: string; direction: SortDirection }>({ key: "", direction: "asc" });
  const [skills, setSkills] = useState<PageResult<SkillSummary> | null>(null);
  const [skillPage, setSkillPage] = useState(1);
  const [skillPageSize, setSkillPageSize] = useState(10);
  const [skillSort, setSkillSort] = useState<{ key: string; direction: SortDirection }>({ key: "agent", direction: "asc" });
  const [skillLoading, setSkillLoading] = useState(false);
  const [skillError, setSkillError] = useState("");
  const [previewId, setPreviewId] = useState("");

  const countedAssets = useMemo(
    () => snapshot.assets.filter(asset => assetKind(asset) !== "skill"),
    [snapshot.assets],
  );
  const aiDomainsByAsset = useMemo(() => {
    const browserUses = browserAIUsage(snapshot);
    return new Map(snapshot.assets.map(asset => [
      asset.id,
      aiDomainsForAsset(snapshot, asset, browserUses),
    ]));
  }, [snapshot]);
  const skillScanRevision = useMemo(
    () => (snapshot.skill_scan.items || [])
      .map(item => `${item.skill_id}:${item.status}:${item.updated_at}`)
      .join("|"),
    [snapshot.skill_scan.items],
  );
  const counts = useMemo(() => {
    const result = assetKindCounts(snapshot.assets);
    result.skill = Math.max(result.skill, snapshot.skill_scan.total);
    return result;
  }, [snapshot.assets, snapshot.skill_scan.total]);
  const assetTotal = inventoryAssetCount(snapshot.assets);

  const governance = useMemo(() => {
    const domains = new Set<string>();
    let networked = 0;
    let protectedAssets = 0;
    const protectedPolicies = new Set<string>();
    let risky = 0;
    for (const asset of countedAssets) {
      const assetDomains = aiDomainsByAsset.get(asset.id) || [];
      assetDomains.forEach(domain => domains.add(domain));
      if (assetDomains.length) networked += 1;
      if (asset.proxy_enabled) {
        protectedAssets += 1;
        protectedPolicies.add(asset.policy_id || asset.id);
      }
      if (asset.risk?.audit_signals?.length || asset.risk?.pinned === false) risky += 1;
    }
    return {
      domains: domains.size,
      networked,
      protectedAssets,
      protectedPolicies: protectedPolicies.size,
      risky,
      cpu: snapshot.asset_scan.cpu_percent || 0,
      budget: snapshot.asset_scan.cpu_budget_percent || 10,
      userScan: snapshot.asset_scan.last_mode === "full-user",
    };
  }, [aiDomainsByAsset, countedAssets, snapshot.asset_scan]);
  const composition = [
    { label: "AI Agents", count: counts.agent, tone: "agent" },
    { label: "MCP", count: counts.mcp, tone: "mcp" },
    { label: "AI 服务", count: counts.service, tone: "service" },
    { label: "其他资产", count: counts.other, tone: "other" },
  ];

  const selected = snapshot.assets.find(asset => asset.id === selectedId) || null;

  useEffect(() => {
    if (filter !== "skill") return;
    let mounted = true;
    setSkillLoading(true);
    setSkillError("");
    const params: Record<string, string> = {
      q: query,
      sort: skillSort.key,
      order: skillSort.direction,
    };
    const completeSort = skillSort.key !== "agent" || skillSort.direction !== "asc";
    const request = completeSort
      ? guardAllPages<SkillSummary>("/api/skills", params).then(all => {
          const sorted = sortBy(all.items, skillSort.direction, skill => skillSortValue(skill, skillSort.key));
          const page = paginateItems(sorted, skillPage, skillPageSize);
          return {
            items: page.items,
            total: page.total,
            page: page.page,
            page_size: page.pageSize,
            pages: page.pages,
          };
        })
      : guardRequest<PageResult<SkillSummary>>(`/api/skills?${new URLSearchParams({ ...params, page: String(skillPage), page_size: String(skillPageSize) })}`);
    request
      .then(result => mounted && setSkills(result))
      .catch(cause => mounted && setSkillError(cause instanceof Error ? cause.message : String(cause)))
      .finally(() => mounted && setSkillLoading(false));
    return () => { mounted = false; };
  }, [filter, query, skillPage, skillPageSize, skillSort, skillScanRevision]);

  const filteredAssets = countedAssets.filter(asset => {
    if (filter !== "all" && filter !== "skill" && assetKind(asset) !== filter) return false;
    if (filter === "skill") return false;
    if (showRunning && !asset.running) return false;
    if (!query.trim()) return true;
    return JSON.stringify(asset).toLowerCase().includes(query.trim().toLowerCase());
  });
  const sortedAssets = assetSort.key
    ? sortBy(filteredAssets, assetSort.direction, asset => assetSortValue(asset, assetSort.key))
    : filteredAssets;
  const assetsPage = paginateItems(sortedAssets, assetPage, assetPageSize);

  useEffect(() => {
    if (assetPage > assetsPage.pages) setAssetPage(assetsPage.pages);
  }, [assetPage, assetsPage.pages]);

  return (
    <div className="page-stack" data-testid="page-assets">
      <header className="page-header">
        <div>
          <span className="eyebrow">LOCAL INVENTORY</span>
          <h1>AI 资产</h1>
          <p>资产与独立 Skill 分开统计，运行状态和网络证据都来自当前终端 Guard。</p>
        </div>
        <div className="header-stat"><strong>{assetTotal}</strong><span>个资产</span></div>
      </header>

      <div className="asset-governance-strip" aria-label="AI 资产治理摘要">
        <div><span>运行资产</span><strong>{countedAssets.filter(asset => asset.running).length}</strong><small>动态清点</small></div>
        <div><span>正在保护</span><strong>{governance.protectedPolicies}</strong><small>个策略 · 覆盖 {governance.protectedAssets} 项</small></div>
        <div><span>已确认 AI 域名</span><strong>{governance.domains}</strong><small>{governance.networked} 个资产有内容确认证据</small></div>
        <div className={governance.risky || snapshot.asset_scan.review_queue?.length ? "warn" : ""}><span>风险 / 复核</span><strong>{Math.max(governance.risky, snapshot.asset_scan.review_queue?.length || 0)}</strong><small>{snapshot.asset_scan.review_queue?.length || 0} 项待复核</small></div>
        <div className={governance.cpu > governance.budget ? "warn" : "good"}>
          <span>{governance.userScan ? "本次清点 CPU" : "进程刷新 CPU"}</span>
          <strong>{governance.cpu.toFixed(1)}%</strong>
          <small>{governance.userScan ? `预算 ≤ ${governance.budget.toFixed(0)}%，清点进程及子进程平均值` : `预算 ≤ ${governance.budget.toFixed(0)}%，Guard 进程平均值`}</small>
        </div>
      </div>

      <Section
        title="资产结构与治理覆盖"
        description="按资产类别拆分规模，并核对运行、保护、网络证据、风险和 Skill 扫描覆盖。"
        className="span-12 asset-visual-panel"
        testId="asset-coverage-panel"
      >
        <div className="asset-coverage-layout">
          <div className="asset-donut-column">
            <AssetDonut values={composition} />
            <div className="asset-skill-summary" data-testid="asset-skill-summary">
              <span>独立 Skill</span>
              <strong>{counts.skill}</strong>
              <small>附属配置对象，不计入资产总数</small>
            </div>
          </div>
          <CoverageMeters
            title="资产治理进度"
            description={`${snapshot.asset_scan.last_scan ? `最近清点 ${formatTime(snapshot.asset_scan.last_scan)}` : "等待首次清点"}`}
            items={[
              { label: "运行中的资产", value: countedAssets.filter(asset => asset.running).length, total: assetTotal, detail: "当前可观测", tone: "good" },
              { label: "受策略覆盖资产", value: governance.protectedAssets, total: assetTotal, detail: `${governance.protectedPolicies} 个程序策略已开启`, tone: "good" },
              { label: "网络证据覆盖", value: governance.networked, total: assetTotal, detail: "关联到已确认 AI 域名", tone: "info" },
              { label: "风险 / 待复核", value: Math.max(governance.risky, snapshot.asset_scan.review_queue?.length || 0), total: assetTotal, detail: "需要进一步确认", tone: governance.risky ? "warn" : "good" },
              { label: "Skill 扫描完成", value: snapshot.skill_scan.scanned, total: snapshot.skill_scan.total, detail: "含部分完成项", tone: snapshot.skill_scan.errors ? "warn" : "info" },
            ]}
          />
        </div>
      </Section>

      <div className="assets-toolbar">
        <div className="asset-type-controls">
          <Segmented<AssetFilter>
            value={filter === "skill" ? "all" : filter}
            onChange={value => { setFilter(value); setAssetPage(1); setSkillPage(1); onSelect(""); }}
            label="资产类型"
            options={[
              { value: "all", label: "全部资产", count: assetTotal },
              { value: "agent", label: "Agents", count: counts.agent },
              { value: "mcp", label: "MCP", count: counts.mcp },
              { value: "service", label: "AI 服务", count: counts.service },
              { value: "other", label: "其他", count: counts.other },
            ]}
          />
          <button
            type="button"
            className={`asset-skill-tab ${filter === "skill" ? "active" : ""}`}
            aria-pressed={filter === "skill"}
            onClick={() => { setFilter("skill"); setSkillPage(1); onSelect(""); }}
            data-testid="asset-skill-tab"
          >
            独立 Skills <span>{counts.skill}</span>
          </button>
        </div>
        <div className="toolbar-right">
          <label className="search-box">
            <span aria-hidden="true">⌕</span>
            <input value={query} onChange={event => { setQuery(event.target.value); setAssetPage(1); setSkillPage(1); }} placeholder="搜索名称、路径、工具或域名" aria-label="搜索 AI 资产" data-testid="asset-search" />
          </label>
          <label className="check-control"><input type="checkbox" checked={showRunning} onChange={event => { setShowRunning(event.target.checked); setAssetPage(1); }} />仅运行中</label>
        </div>
      </div>

      <div className="assets-layout">
        <Section
          title={filter === "skill" ? "独立 Skill 清点" : `${filterLabel(filter)} 资产`}
          description={filter === "mcp" ? "已配置与已验证的 Model Context Protocol Server。" : filter === "skill" ? "独立 Skill 目录、宿主 Agent 与扫描状态；不计入资产总数。" : filter === "all" ? "资产分类互斥且合计等于资产总数；独立 Skill 单独统计。" : "点击一行查看本地证据和关联网络目标。"}
          className="assets-table-section"
          testId="asset-table-section"
        >
          {filter === "skill" ? (
            <>
              <SkillTable
                skills={skills?.items || []}
                loading={skillLoading}
                error={skillError}
                onPreview={setPreviewId}
                sort={skillSort}
                onSort={(key, direction) => { setSkillSort({ key, direction }); setSkillPage(1); }}
              />
              {!skillLoading && !skillError && skills ? (
                <Pagination
                  page={skills.page}
                  pages={skills.pages}
                  total={skills.total}
                  pageSize={skillPageSize}
                  onPageChange={setSkillPage}
                  onPageSizeChange={size => { setSkillPageSize(size); setSkillPage(1); }}
                  testId="skill-pagination"
                  noun="个 Skill"
                />
              ) : null}
            </>
          ) : assetsPage.items.length ? (
            <>
              <div className="table-wrap">
                <table className="asset-table">
                  <thead>
                    <tr>
                      <SortableHeader label="资产" sortKey="name" activeKey={assetSort.key} direction={assetSort.direction} onSort={(key, direction) => { setAssetSort({ key, direction }); setAssetPage(1); }} />
                      <SortableHeader label="运行" sortKey="running" activeKey={assetSort.key} direction={assetSort.direction} onSort={(key, direction) => { setAssetSort({ key, direction }); setAssetPage(1); }} />
                      <SortableHeader label="代理" sortKey="proxy" activeKey={assetSort.key} direction={assetSort.direction} onSort={(key, direction) => { setAssetSort({ key, direction }); setAssetPage(1); }} />
                      <SortableHeader label="网络" sortKey="network" activeKey={assetSort.key} direction={assetSort.direction} onSort={(key, direction) => { setAssetSort({ key, direction }); setAssetPage(1); }} />
                      <th>已确认 AI 域名</th>
                      <SortableHeader label="Skill" sortKey="skills" activeKey={assetSort.key} direction={assetSort.direction} onSort={(key, direction) => { setAssetSort({ key, direction }); setAssetPage(1); }} />
                      <SortableHeader label="最近发现" sortKey="last_seen" activeKey={assetSort.key} direction={assetSort.direction} onSort={(key, direction) => { setAssetSort({ key, direction }); setAssetPage(1); }} />
                    </tr>
                  </thead>
                  <tbody>
                    {assetsPage.items.map(asset => {
                      const kind = assetKind(asset);
                      return (
                        <tr
                          key={asset.id}
                          className={selectedId === asset.id ? "selected" : ""}
                          onClick={() => onSelect(asset.id)}
                          tabIndex={0}
                          onKeyDown={event => event.key === "Enter" && onSelect(asset.id)}
                          data-testid={`asset-row-${kind}`}
                        >
                          <td>
                            <div className="asset-cell">
                              <span className={`asset-icon ${kind}`}>{kind === "mcp" ? "M" : kind === "service" ? "服" : kind === "skill" ? "S" : "A"}</span>
                              <div>
                                <strong data-i18n-skip>{asset.display_name || asset.name}</strong>
                                <span>
                                  {assetTypeLabel(asset)} ·{" "}
                                  <span data-i18n-skip>{asset.version || asset.confidence}</span>
                                </span>
                              </div>
                            </div>
                          </td>
                          <td><Badge tone={asset.running ? "good" : "neutral"}>{asset.running ? "运行中" : "未运行"}</Badge></td>
                          <td><Badge tone={asset.proxy_enabled ? "good" : asset.proxy_manageable ? "warn" : "neutral"}>{asset.proxy_enabled ? "已选择" : asset.proxy_manageable ? "未选择" : "不可代理"}</Badge></td>
                          <td><strong className="tabular">{asset.network_requests || 0}</strong><span className="cell-sub">{formatBytes(asset.network_bytes)}</span></td>
                          <td>
                            <div className="domain-chip-list">
                              {(aiDomainsByAsset.get(asset.id) || []).slice(0, 2).map(domain => <span className="domain-chip" key={domain} data-i18n-skip>{domain}</span>)}
                              {(aiDomainsByAsset.get(asset.id)?.length || 0) > 2 ? <span className="domain-chip more">+{(aiDomainsByAsset.get(asset.id)?.length || 0) - 2}</span> : null}
                              {!aiDomainsByAsset.get(asset.id)?.length ? <span className="muted">—</span> : null}
                            </div>
                          </td>
                          <td><strong className="tabular">{asset.skill_count}</strong></td>
                          <td><span>{formatTime(asset.last_seen)}</span><span className="cell-sub truncate" data-i18n-skip>{asset.executable || asset.identity || asset.install_path || "—"}</span></td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
              <Pagination
                page={assetsPage.page}
                pages={assetsPage.pages}
                total={assetsPage.total}
                pageSize={assetPageSize}
                onPageChange={setAssetPage}
                onPageSizeChange={size => { setAssetPageSize(size); setAssetPage(1); }}
                testId="asset-pagination"
                noun="个资产"
              />
            </>
          ) : (
            <EmptyState title="没有匹配的资产" detail="调整类型、运行状态或搜索条件后重试。" />
          )}
        </Section>
          <AssetInspector
          asset={selected}
            domains={selected ? aiDomainsByAsset.get(selected.id) || [] : []}
          onClose={() => onSelect("")}
          busy={actionBusy}
          onToggleProxy={(asset, enabled) => void onToggleProxy(asset, enabled)}
        />
      </div>
      {selected ? <button className="mobile-inspector-action" type="button" onClick={() => onOpenSessionsForAsset(selected)}>查看该资产的网络会话</button> : null}
      {previewId ? <SkillPreviewDialog skillId={previewId} onClose={() => setPreviewId("")} /> : null}
    </div>
  );
}

function SkillTable({
  skills,
  loading,
  error,
  onPreview,
  sort,
  onSort,
}: {
  skills: SkillSummary[];
  loading: boolean;
  error: string;
  onPreview: (id: string) => void;
  sort: { key: string; direction: SortDirection };
  onSort: (key: string, direction: SortDirection) => void;
}) {
  const [expandedId, setExpandedId] = useState("");
  const tableWrap = useRef<HTMLDivElement>(null);
  if (loading) return <div className="panel-loading"><Spinner label="读取 Skill 清点" /></div>;
  if (error) return <div className="inline-error">{error}</div>;
  if (!skills.length) return <EmptyState title="尚未发现 Skill" detail="Agent 配置目录中的 SKILL.md 会在完整清点后显示。" />;
  return (
    <div className="table-wrap" ref={tableWrap}>
      <table>
        <thead>
          <tr>
            <SortableHeader label="Skill" sortKey="name" activeKey={sort.key} direction={sort.direction} onSort={onSort} />
            <SortableHeader label="宿主 Agent" sortKey="agent" activeKey={sort.key} direction={sort.direction} onSort={onSort} />
            <SortableHeader label="扫描" sortKey="scan" activeKey={sort.key} direction={sort.direction} onSort={onSort} />
            <SortableHeader label="风险" sortKey="risk" activeKey={sort.key} direction={sort.direction} onSort={onSort} />
            <SortableHeader label="工具" sortKey="tools" activeKey={sort.key} direction={sort.direction} onSort={onSort} />
            <th>操作</th>
          </tr>
        </thead>
        <tbody>
          {skills.map(skill => {
            const expanded = expandedId === skill.id;
            const hasResult = Boolean(skill.scan_id || skill.scan_description || skill.scan_summary || skill.scan_error || skill.primary_confidence !== undefined || skill.alerts?.length);
            return (
              <Fragment key={skill.id}>
                <tr data-testid="skill-row">
                  <td><div className="cell-primary" data-i18n-skip>{skill.name}</div><span className="cell-sub truncate" data-i18n-skip>{skill.file_path}</span></td>
                  <td><span data-i18n-skip>{skill.agent_name || skill.host_name || "—"}</span></td>
                  <td>
                    <Badge tone={scanTone(skill.scan_status)}>{scanLabel(skill.scan_status)}</Badge>
                    <time
                      className="cell-sub skill-scan-time"
                      dateTime={skill.scanned_at}
                      aria-label={skill.scanned_at ? `扫描时间 ${formatTime(skill.scanned_at)}` : "扫描时间未知"}
                    >
                      {formatTime(skill.scanned_at)}
                    </time>
                    {skill.scan_message ? <span className="cell-sub skill-scan-note" data-i18n-skip>{skill.scan_message}</span> : null}
                  </td>
                  <td><Badge tone={riskTone(skill.risk_level)}>{riskLabel(skill.risk_level)}</Badge></td>
                  <td><span className="truncate" data-i18n-skip>{skill.tools?.join(" · ") || "—"}</span></td>
                  <td className="skill-row-actions">
                    {hasResult ? (
                      <button
                        className="text-button"
                        type="button"
                        aria-expanded={expanded}
                        onClick={() => {
                          const next = expanded ? "" : skill.id;
                          setExpandedId(next);
                          if (next) {
                            requestAnimationFrame(() => tableWrap.current?.scrollTo({ left: 0, behavior: "smooth" }));
                          }
                        }}
                      >
                        {expanded ? "收起结果" : "查看结果"}
                      </button>
                    ) : null}
                    <button className="text-button" type="button" onClick={() => onPreview(skill.id)}>预览</button>
                  </td>
                </tr>
                {expanded ? (
                  <tr className="skill-result-row" data-testid="skill-scan-result">
                    <td colSpan={6}><SkillScanResult skill={skill} /></td>
                  </tr>
                ) : null}
              </Fragment>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

export function SkillScanResult({ skill }: { skill: SkillSummary }) {
  const stats = skill.stats;
  return (
    <div className="skill-result">
      <div className="skill-result-head">
        <div>
          <span className="eyebrow">扫描结论</span>
          <strong>{skill.scan_summary || skill.scan_error || "扫描引擎未返回文字结论"}</strong>
          {skill.scan_description && skill.scan_description !== skill.scan_summary ? <p>{skill.scan_description}</p> : null}
        </div>
        <div className="skill-result-badges">
          <Badge tone={riskTone(skill.risk_level)}>{riskLabel(skill.risk_level)}</Badge>
          {skill.primary_confidence !== undefined ? <Badge tone="info">置信度 {formatConfidence(skill.primary_confidence)}</Badge> : null}
          {skill.cache_hit ? <Badge tone="neutral">引擎缓存命中</Badge> : null}
        </div>
      </div>
      <dl className="skill-result-meta">
        <div><dt>执行引擎</dt><dd>{skill.engine === "management_platform" ? "管理平台" : skill.engine ? "第三方引擎" : "本地记录"}</dd></div>
        <div><dt>扫描时间</dt><dd>{formatTime(skill.scanned_at)}</dd></div>
        {skill.scan_id ? <div><dt>扫描 ID</dt><dd className="mono">{skill.scan_id}</dd></div> : null}
        {skill.source ? <div><dt>上传文件</dt><dd className="mono">{skill.source}</dd></div> : null}
      </dl>
      {stats ? (
        <div className="skill-scan-stats">
          {typeof stats.files === "number" ? <span><strong>{stats.files}</strong>文件</span> : null}
          {typeof stats.iocs === "number" ? <span><strong>{stats.iocs}</strong>IOC</span> : null}
          {typeof stats.llm_requests === "number" ? <span><strong>{stats.llm_requests}</strong>模型请求</span> : null}
          {typeof stats.segments === "number" ? <span><strong>{stats.segments}</strong>内容分段</span> : null}
          {typeof stats.discovered_units === "number" ? <span><strong>{stats.scanned_units ?? stats.discovered_units}/{stats.discovered_units}</strong>已扫描单元</span> : null}
          {typeof stats.risk_units === "number" ? <span><strong>{stats.risk_units}</strong>风险单元</span> : null}
        </div>
      ) : null}
      <div className="skill-alert-list">
        <div className="skill-alert-heading">
          <strong>风险告警</strong>
          <span>{skill.alerts?.length ? `${skill.alerts.length} 项` : "未发现需要展示的告警"}</span>
        </div>
        {skill.alerts?.length ? skill.alerts.map((alert, index) => (
          <article key={`${alert.id || alert.file || "alert"}-${alert.line || index}`} className={`skill-alert severity-${alert.severity || "unknown"}`}>
            <div className="skill-alert-top">
              <Badge tone={alertTone(alert.severity)}>{severityLabel(alert.severity)}</Badge>
              <strong data-i18n-skip>{alert.description}</strong>
            </div>
            <div className="skill-alert-location">
              <span>{alert.stage || "扫描分析"}</span>
              {alert.file ? <code>{alert.file}{alert.line ? `:${alert.line}` : ""}</code> : null}
            </div>
            {alert.evidence ? <pre>{alert.evidence}</pre> : null}
            {alert.recommendation ? <p>{alert.recommendation}</p> : null}
          </article>
        )) : <p className="muted">本次结果没有附加告警详情。</p>}
      </div>
    </div>
  );
}

function filterLabel(filter: AssetFilter): string {
  return ({ all: "全部", agent: "Agent", skill: "Skill", mcp: "MCP", service: "AI 服务", other: "其他" } as Record<AssetFilter, string>)[filter];
}

function scanLabel(status: string): string {
  return ({ completed: "已完成", queued: "排队中", scanning: "扫描中", rate_limited: "限速等待", partial: "部分完成", too_large: "超过限制", failed: "失败", error: "异常", unscanned: "未扫描" } as Record<string, string>)[status] || status || "未扫描";
}

function scanTone(status: string): Tone {
  if (status === "completed") return "good";
  if (status === "partial") return "warn";
  if (["failed", "error", "too_large"].includes(status)) return "bad";
  if (status === "rate_limited") return "info";
  return "neutral";
}

function riskLabel(level?: string): string {
  return ({ normal: "正常", low: "低风险", suspicious: "可疑", medium: "中风险", malicious: "恶意", high: "高风险", unknown: "未知" } as Record<string, string>)[level || ""] || level || "待扫描";
}

function riskTone(level?: string): Tone {
  if (["malicious", "high"].includes(level || "")) return "bad";
  if (["suspicious", "medium"].includes(level || "")) return "warn";
  if (level === "normal") return "good";
  if (["low", "unknown"].includes(level || "")) return "info";
  return "neutral";
}

function formatConfidence(value: number): string {
  const normalized = value <= 1 ? value * 100 : value;
  return `${Math.round(normalized)}%`;
}

function alertTone(severity?: string): Tone {
  if (["critical", "high"].includes(severity || "")) return "bad";
  if (severity === "medium") return "warn";
  if (severity === "low") return "info";
  return "neutral";
}

function severityLabel(severity?: string): string {
  return ({ critical: "严重", high: "高", medium: "中", low: "低", info: "提示" } as Record<string, string>)[severity || ""] || severity || "提示";
}

function assetSortValue(asset: Asset, key: string): string | number | boolean | undefined {
  switch (key) {
    case "name": return asset.display_name || asset.name;
    case "running": return asset.running;
    case "proxy": return asset.proxy_enabled;
    case "network": return asset.network_requests || 0;
    case "skills": return asset.skill_count;
    case "last_seen": return asset.last_seen ? new Date(asset.last_seen).getTime() : 0;
    default: return undefined;
  }
}

function skillSortValue(skill: SkillSummary, key: string): string | number | undefined {
  switch (key) {
    case "name": return skill.name;
    case "agent": return skill.agent_name || skill.host_name;
    case "scan": return ({ completed: 0, partial: 1, unscanned: 2, queued: 3, rate_limited: 4, scanning: 5, too_large: 6, failed: 7, error: 8 } as Record<string, number>)[skill.scan_status] ?? 9;
    case "risk": return ({ malicious: 5, high: 5, suspicious: 4, medium: 4, low: 2, normal: 1, unknown: 3 } as Record<string, number>)[skill.risk_level || ""] || 0;
    case "tools": return skill.tools?.length || 0;
    default: return undefined;
  }
}
