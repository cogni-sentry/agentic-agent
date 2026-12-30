import { assetKind, assetKindCounts, formatBytes, formatDuration, formatTime, guardLabel, inventoryAssetCount, networkCoverage, processLabel, proxyReadiness } from "../lib";
import { consumerApps, runningProtectedConsumerApps, usedConsumerApps } from "../consumer";
import type { Snapshot } from "../types";
import { AssetDonut, CoverageMeters, ResourceGaugeStrip, ResourceTrendChart, TrafficMixDonut, TrafficTrendChart, TrafficVolumeChart } from "../components/AnalyticsCharts";
import { TrafficSankeyChart } from "../components/TrafficSankeyChart";
import { Badge, EmptyState, Metric, Section } from "../components/Primitives";

const TERMINAL_CPU_LIMIT_PERCENT = 20;
const TERMINAL_MEMORY_LIMIT_BYTES = 500 * 1024 * 1024;
const TERMINAL_DISK_LIMIT_BYTES = 1024 ** 3;

export function OverviewPage({
  snapshot,
  onOpenAsset,
  onOpenSessions,
  onOpenPolicy,
  onOpenDiagnostics,
}: {
  snapshot: Snapshot;
  onOpenAsset: (id: string) => void;
  onOpenSessions: () => void;
  onOpenPolicy: () => void;
  onOpenDiagnostics: () => void;
}) {
  const guard = guardLabel(snapshot);
  const readiness = proxyReadiness(snapshot);
  const canonicalApps = consumerApps(snapshot);
  const protectedAppCount = runningProtectedConsumerApps(snapshot, canonicalApps).length;
  const runningCanonicalAppCount = canonicalApps.filter(app => app.running).length;
  const coverage = networkCoverage(snapshot);
  const countedAssets = snapshot.assets.filter(asset => assetKind(asset) !== "skill");
  const kindCounts = assetKindCounts(snapshot.assets);
  const agents = countedAssets.filter(asset => assetKind(asset) === "agent");
  const runningAssets = countedAssets.filter(asset => asset.running);
  // The overview, home and apps pages must use the same application grouping.
  // Raw endpoint rows can split ChatGPT Desktop and its embedded Codex runtime
  // or show zero traffic after a lightweight refresh even while retained AI
  // sessions are present.
  const focus = usedConsumerApps(snapshot).slice(0, 5);
  const risks = countedAssets.filter(asset => (asset.risk?.audit_signals || []).length > 0);
  const protectedAssets = countedAssets.filter(asset => asset.proxy_enabled);
  const protectedPolicies = new Set(protectedAssets.map(asset => asset.policy_id || asset.id)).size;
  const analytics = snapshot.analytics;
  const traffic = analytics?.traffic;
  const resourceSeries = analytics?.resources?.series || [];
  const memoryLimit = snapshot.resources.memory_limit_bytes || TERMINAL_MEMORY_LIMIT_BYTES;
  const memoryPercent = memoryLimit > 0
    ? snapshot.resources.resident_bytes / memoryLimit * 100
    : 0;
  const diskLimit = snapshot.resources.disk_total_bytes || TERMINAL_DISK_LIMIT_BYTES;
  const diskPercent = diskLimit > 0
    ? snapshot.resources.disk_used_bytes / diskLimit * 100
    : 0;
  const cpuQuotaPercent = snapshot.resources.cpu_percent / TERMINAL_CPU_LIMIT_PERCENT * 100;
  const standalone = snapshot.gateway.configured === false;
  const platformIssue = !standalone && !snapshot.heartbeat.healthy;
  const localMITMTrustIssue = Boolean(snapshot.local_mitm?.supported && !snapshot.local_mitm.ready);
  const systemProtectionReady = readiness.ready && snapshot.guard.proxy_enabled;
  const captureRolledBack = snapshot.network_intercept?.configured === false && snapshot.guard.proxy_enabled;
  const summaryTone = localMITMTrustIssue ? "warn" : captureRolledBack ? "warn" : platformIssue ? "warn" : (standalone || readiness.ready) && snapshot.guard.proxy_enabled ? "good" : "neutral";
  let summaryTitle = "等待本机保护就绪";
  let summaryDetail = "识别到的 AI 应用会自动进入保护；也可以由你主动停止或恢复。";
  if (localMITMTrustIssue) {
    summaryTitle = "MITM 证书信任异常";
    summaryDetail = "为避免浏览器出现证书风险，透明流量接管已暂停并保持业务直连。请修复 AgenticGuard MITM Root CA 的系统信任。";
  } else if (captureRolledBack) {
    summaryTitle = "系统级保护未就绪";
    summaryDetail = "流量接管已安全回退为直连，其他应用目前不会经过 Guard；本机代理仍可用，但请勿把当前状态当作完整保护。";
  } else if (standalone) {
    summaryTitle = "独立保护运行中";
    summaryDetail = "未连接管理平台；本机继续接管业务 TCP、识别 AI 与非 AI 会话，不能取得明文的协议立即从本机回源。";
  } else if (platformIssue) {
    summaryTitle = "本机保护运行中，平台审计待恢复";
    summaryDetail = "本地 TCP 接管、AI 应用保护和内容识别保持生效；已确认的 AI 连接由终端本地回源，平台恢复后自动补报。";
  } else if (systemProtectionReady) {
    summaryTitle = "AI 应用保护已生效";
    summaryDetail = `${protectedAppCount} 个 AI 应用默认受保护；规则不依赖逐项维护网站。`;
  }
  const classCounts = [
    { label: "AI Agents", count: kindCounts.agent, tone: "agent" },
    { label: "MCP", count: kindCounts.mcp, tone: "mcp" },
    { label: "AI 服务", count: kindCounts.service, tone: "service" },
    { label: "其他资产", count: kindCounts.other, tone: "other" },
  ];
  const assetTotal = inventoryAssetCount(snapshot.assets);
  const skillTotal = Math.max(kindCounts.skill, snapshot.skill_scan.total);

  return (
    <div className="page-stack" data-testid="page-overview">
      <header className="page-header">
        <div>
          <span className="eyebrow">本机安全</span>
          <h1>AI 使用安全概览</h1>
          <p>看清正在使用的 AI 应用，并在不影响工作的前提下自动保护。</p>
        </div>
        <div className={`guard-pill guard-${guard.tone}`} data-testid="guard-status">
          <span />
          {guard.label}
          <small>本机</small>
        </div>
      </header>

      <div className={`protection-summary ${summaryTone}`} data-testid="protection-summary">
        <span className="protection-summary-mark" aria-hidden="true">{summaryTone === "good" ? "✓" : summaryTone === "warn" ? "!" : "→"}</span>
        <div><strong>{summaryTitle}</strong><p>{summaryDetail}</p></div>
        <button
          type="button"
          className="button button-primary"
          onClick={localMITMTrustIssue || captureRolledBack || platformIssue ? onOpenDiagnostics : onOpenPolicy}
        >
          {localMITMTrustIssue || captureRolledBack ? "查看原因" : platformIssue ? "检查连接" : readiness.ready ? "管理保护" : "开始保护"}
        </button>
      </div>

      <div className="metric-strip">
        <Metric
          label="AI 连接 · 24h"
          value={traffic?.ai_sessions ?? 0}
          detail={`${formatBytes(traffic?.ai_bytes ?? 0)} AI 流量`}
          tone={traffic?.ai_sessions ? "good" : "neutral"}
          testId="metric-running-agents"
        />
        <Metric
          label="非 AI 连接 · 24h"
          value={traffic?.non_ai_sessions ?? 0}
          detail="仅展示识别阶段的会话元数据"
          testId="metric-active-sessions"
        />
        <Metric label="AI 资产" value={assetTotal} detail={`${protectedAssets.length} 项受策略覆盖`} tone="info" testId="metric-mcp" />
        <Metric label="网络活动" value={snapshot.guard.active_flows} detail={`24h 共 ${traffic?.sessions ?? 0} 条会话`} testId="metric-policy-readiness" />
        <Metric
          label="运行影响"
          value={`${(snapshot.resources.cpu_percent / 100).toFixed(3)} 核`}
          detail={`内存 ${formatBytes(snapshot.resources.resident_bytes)} · 终端数据 ${formatBytes(snapshot.resources.disk_used_bytes)}`}
          testId="metric-resources"
        />
      </div>

      <Section
        title="AI 资产统计"
        description="资产类别互斥统计 Agent、MCP、AI 服务与其他资产；独立 Skill 单独计数，不计入资产总数。"
        className="span-12"
        testId="ai-asset-analytics"
        actions={<button className="text-button" type="button" onClick={() => onOpenAsset(focus[0]?.id || "")}>查看资产明细</button>}
      >
        <div className="asset-analytics-hero">
          <AssetDonut values={classCounts} />
          <div className="asset-analytics-facts">
            <div className="asset-total"><span>AI 资产总数</span><strong>{assetTotal}</strong><small>本机应用、AI 能力与网络服务</small></div>
            <div className="asset-fact-grid">
              <div><strong>{runningAssets.length}</strong><span>正在运行</span></div>
              <div><strong>{protectedAssets.length}</strong><span>受策略覆盖 · {protectedPolicies} 个策略</span></div>
              <div><strong>{skillTotal}</strong><span>独立 Skill</span></div>
              <div className={risks.length ? "warn" : ""}><strong>{risks.length}</strong><span>待复核风险</span></div>
            </div>
          </div>
        </div>
      </Section>

      <div className="overview-grid">
        <Section
          title="正在使用的 AI"
          description="按最近网络活动和使用中的能力排序。"
          className="span-7"
          testId="overview-focus-assets"
          actions={<button className="text-button" type="button" onClick={() => onOpenAsset(focus[0]?.id || "")}>查看资产</button>}
        >
          {focus.length ? (
            <div className="focus-list">
              {focus.map((app, index) => (
                <button type="button" className="focus-row" key={app.id} onClick={() => onOpenAsset(app.asset.id)}>
                  <span className="focus-rank">{String(index + 1).padStart(2, "0")}</span>
                  <span className="focus-main">
                    <strong data-i18n-skip>{app.name}</strong>
                    <small data-i18n-skip>{app.asset.process_name || app.asset.executable || app.asset.identity || app.description}</small>
                  </span>
                  <span className="focus-stats">
                    <strong>{app.skills.length}</strong>
                    <small>Skill</small>
                  </span>
                  <Badge tone={app.protected ? "good" : app.manageable ? "warn" : "neutral"}>
                    {app.protected ? "策略已选" : app.manageable ? "未选择" : "不可代理"}
                  </Badge>
                </button>
              ))}
            </div>
          ) : (
            <EmptyState title="尚未发现正在使用的 AI" detail="继续正常使用 AI 应用，Guard 识别到网络会话后会显示在这里。" />
          )}
        </Section>

        <Section title="终端资源消耗" className="span-5" testId="resource-analytics">
          <ResourceGaugeStrip
            values={[
              { label: "CPU", value: cpuQuotaPercent, display: `${(snapshot.resources.cpu_percent / 100).toFixed(3)} 核`, detail: "产品预算 0.2 核", tone: "cpu" },
              { label: "内存", value: memoryPercent, display: formatBytes(snapshot.resources.resident_bytes), detail: `产品预算 ${formatBytes(memoryLimit)}`, tone: "memory" },
              { label: "终端数据", value: diskPercent, display: formatBytes(snapshot.resources.disk_used_bytes), detail: `产品预算 ${formatBytes(diskLimit)}`, tone: "disk" },
            ]}
          />
          <ResourceTrendChart values={resourceSeries} memoryLimitBytes={memoryLimit} />
        </Section>

        <Section title="保护范围" description="网络层接管全部业务 TCP，只排除 SSH、RDP 和管理平台。" className="span-5" testId="proxy-chain">
          <div className="proxy-chain">
            <div className={protectedAppCount ? "chain-node ready" : "chain-node"}>
              <small>接管</small>
              <strong>{snapshot.network_intercept?.ready ? "全端口" : "等待"}</strong>
              <span>业务 TCP</span>
            </div>
            <i aria-hidden="true">+</i>
            <div className={protectedAppCount ? "chain-node ready" : "chain-node"}>
              <small>识别</small>
              <strong>{protectedAppCount}</strong>
              <span>AI 应用</span>
            </div>
            <i aria-hidden="true">→</i>
            <div className={readiness.ready || standalone ? "chain-node outcome ready" : "chain-node outcome"}>
              <small>结果</small>
              <strong>{standalone ? "本地保护" : platformIssue ? "本地回源" : readiness.ready ? "已保护" : "等待就绪"}</strong>
              <span>{standalone ? "独立模式" : platformIssue ? "平台补报待恢复" : snapshot.guard.proxy_enabled ? "安全检查开启" : "保护已暂停"}</span>
            </div>
          </div>
          <p className={`chain-note ${standalone || readiness.ready && !platformIssue ? "good" : "warn"}`}>
            {standalone
              ? "终端不依赖管理平台即可完成 TCP 接管、本地识别、内容预览与 AI/非 AI 分流。"
              : platformIssue
                ? "管理平台暂时不可达，本地网络代理仍保持运行；恢复后自动继续审核和补报。"
              : readiness.ready
                ? `已保护 ${protectedAppCount} 个 AI 应用。仅 SSH 22、RDP 3389 和管理平台不代理；不能取得明文时立即回源。`
                : "Guard 会在识别到正在使用的 AI 应用后自动保护，不需要先选择网站规则。"}
          </p>
          <div className="coverage-foot">
            <span><strong>{coverage.activeGateway}</strong> 条平台审核</span>
            <span><strong>{coverage.activeDirect}</strong> 条本地分流</span>
            {coverage.activeFallback ? <span><strong>{coverage.activeFallback}</strong> 条本地 AI 回源</span> : null}
          </div>
          <CoverageMeters
            title="当前保护覆盖"
            items={[
              { label: "运行 AI 应用", value: protectedAppCount, total: Math.max(runningCanonicalAppCount, protectedAppCount), detail: "已启用流量保护", tone: "good" },
              { label: "业务 TCP 端口", value: snapshot.network_intercept?.ready ? 65535 : 0, total: 65535, detail: "22、3389 和管理平台例外", tone: "info" },
              { label: "AI 连接占比", value: traffic?.ai_sessions || 0, total: traffic?.sessions || 0, detail: "过去 24 小时", tone: "info" },
            ]}
          />
        </Section>

        <Section
          title="网络会话与流量分析"
          description="同时观察网络会话构成、按连接开始时间归集的 24 小时流量体量和 AI/非 AI 增量趋势。"
          className="span-7"
          actions={<button className="text-button" type="button" onClick={onOpenSessions}>查看全部会话</button>}
        >
          <div className="activity-insight-grid">
            <TrafficMixDonut
              ai={traffic?.ai_sessions || 0}
              nonAI={traffic?.non_ai_sessions || 0}
              bytes={traffic?.bytes || 0}
              aiBytes={traffic?.ai_bytes || 0}
            />
            <TrafficVolumeChart values={traffic?.series || []} />
          </div>
          <TrafficTrendChart values={traffic?.series || []} />
          <div className="activity-summary">
            <span><strong>{traffic?.ai_sessions ?? 0}</strong> AI 会话</span>
            <span><strong>{traffic?.non_ai_sessions ?? 0}</strong> 非 AI 会话</span>
            <span><strong>{traffic?.active_sessions ?? snapshot.guard.active_flows}</strong> 当前活动</span>
            <span>Guard 运行 <strong>{formatDuration(snapshot.guard.uptime_ms)}</strong></span>
          </div>
        </Section>
      </div>

      <Section
        title="全流量桑基图"
        description="近 24 小时全部网络会话按“本地应用 → 实际路由 → 站点 / 智能体 / MCP / RAG / 模型服务”汇聚展示，宽度代表连接开始以来的字节量，可切换为会话数。"
        actions={<div className="section-badges"><Badge tone={standalone || snapshot.heartbeat.healthy ? "good" : "warn"}>{standalone ? "独立模式 · 本地识别" : snapshot.heartbeat.healthy ? "安全检查正常" : "平台不可用 · 本地自治"}</Badge><Badge tone="neutral">代理持续运行</Badge></div>}
        testId="overview-traffic-sankey"
      >
        <TrafficSankeyChart flows={traffic?.flows || []} />
      </Section>

      <div className="health-line">
        <span>最近同步 {snapshot.generated_at ? formatTime(snapshot.generated_at) : "未知"}</span>
        <span>{snapshot.processes.filter(process => process.observed).map(processLabel).slice(0, 4).join(" · ") || "暂无进程观察"}</span>
      </div>
    </div>
  );
}
