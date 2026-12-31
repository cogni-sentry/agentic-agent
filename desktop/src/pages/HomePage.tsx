import { useState } from "react";
import {
  aiNetworkEvents,
  aiTrafficSummary,
  assetInventoryComplete,
  assetInventoryScanSettled,
  consumerApps,
  consumerProtectionState,
  groupAINetworkEvents,
  recommendedProtection,
  usedConsumerApps,
} from "../consumer";
import { TrafficTrendChart } from "../components/AnalyticsCharts";
import { formatTime } from "../lib";
import { securityCenter, securityLevelLabel } from "../securityCenter";
import {
  homeSecurityIssues,
  homeSecurityPosture,
  securityValue,
  type HomeSecurityPosture,
  type SecurityIssue,
} from "../securityOverview";
import type { Snapshot } from "../types";

function StatusMark({ kind }: { kind: HomeSecurityPosture["kind"] | "recommend" }) {
  return (
    <span className={`consumer-status-mark consumer-status-${kind}`} aria-hidden="true">
      <svg viewBox="0 0 32 32">
        {kind === "good" ? <path d="M8 16.5l5 5L24 10.8" /> : null}
        {kind === "recommend" || kind === "attention" || kind === "risk" ? <><path d="M16 8v9" /><circle cx="16" cy="23" r="1.4" /></> : null}
        {kind === "incomplete" || kind === "unavailable" ? <><path d="M9 9l14 14M23 9L9 23" /></> : null}
        {kind === "paused" ? <><path d="M12 9v14M20 9v14" /></> : null}
      </svg>
    </span>
  );
}

function ActivityGlyph({ outcome }: { outcome: string }) {
  return (
    <span className={`activity-glyph activity-glyph-${outcome}`} aria-hidden="true">
      <svg viewBox="0 0 20 20">
        {outcome === "blocked" ? <path d="M5 5l10 10M15 5L5 15" /> : null}
        {outcome === "failed" ? <><path d="M10 5v6" /><circle cx="10" cy="14.5" r=".8" /></> : null}
        {outcome === "unreviewed" ? <path d="M10 4l7 12H3z" /> : null}
        {outcome === "active" ? <><circle cx="10" cy="10" r="5" /><path d="M10 10v5" /></> : null}
        {outcome === "protected" ? <path d="M5 10.5l3.2 3.2L15 6.8" /> : null}
      </svg>
    </span>
  );
}

function IssueGlyph({ tone }: { tone: SecurityIssue["tone"] }) {
  return (
    <span className={`security-issue-glyph security-issue-${tone}`} aria-hidden="true">
      <svg viewBox="0 0 24 24">
        {tone === "action" ? <><path d="M12 5v8" /><circle cx="12" cy="18" r="1" /></> : null}
        {tone === "review" ? <><circle cx="11" cy="11" r="5.5" /><path d="M15.2 15.2L20 20" /></> : null}
        {tone === "notice" ? <><circle cx="12" cy="12" r="7.5" /><path d="M12 10.5V16M12 7.8v.4" /></> : null}
      </svg>
    </span>
  );
}

export function HomePage({
  snapshot,
  busy,
  accessPending,
  onProtectRecommended,
  onToggleGlobal,
  onOpenApps,
  onOpenActivity,
  onOpenSecurity,
  onOpenDiagnostics,
  onOpenAccess,
}: {
  snapshot: Snapshot;
  busy: boolean;
  accessPending: boolean;
  onProtectRecommended: () => Promise<void>;
  onToggleGlobal: (enabled: boolean) => Promise<void>;
  onOpenApps: () => void;
  onOpenActivity: () => void;
  onOpenSecurity: () => void;
  onOpenDiagnostics: () => void;
  onOpenAccess: () => void;
}) {
  const state = consumerProtectionState(snapshot);
  const gaps = recommendedProtection(snapshot);
  const showRecommendation = state.kind === "recommend" && (gaps.apps.length > 0 || gaps.domains.length > 0);
  const issues = homeSecurityIssues(snapshot, { accessPending });
  const posture = homeSecurityPosture(snapshot, { accessPending });
  const value = securityValue(snapshot);
  const center = securityCenter(snapshot);
  const traffic = aiTrafficSummary(snapshot);
  const usedApps = usedConsumerApps(snapshot);
  const events = aiNetworkEvents(snapshot);
  const apps = consumerApps(snapshot);
  const inventoryIncomplete = !assetInventoryComplete(snapshot);
  const inventorySettled = assetInventoryScanSettled(snapshot);
  const inventoryError = snapshot.asset_scan.error?.trim() || snapshot.asset_scan.sync_error?.trim();
  const inventoryScanning = !inventorySettled && !inventoryError;
  const manageableApps = apps.filter(app => app.manageable);
  const protectedApps = manageableApps.filter(app => app.protected);
  const runningApps = apps.filter(app => app.running);
  const activeConnections = events.filter(event => event.outcome === "active").length;
  const coveragePercent = manageableApps.length
    ? Math.round(protectedApps.length / manageableApps.length * 100)
    : 0;
  const coverageDisplay = accessPending
    ? "待授权"
    : inventoryScanning
      ? "清点中"
      : inventoryError
        ? "待修复"
      : manageableApps.length
        ? `${coveragePercent}%`
        : "待发现";
  const coverageRadius = 34;
  const coverageCircumference = 2 * Math.PI * coverageRadius;
  const showProtectionVisual = state.kind !== "incomplete" && state.kind !== "unavailable";
  const groupedRecent = groupAINetworkEvents(events);
  const attentionRecent = groupedRecent.filter(event => event.outcome === "blocked" || event.outcome === "failed" || event.outcome === "unreviewed");
  const recent = (attentionRecent.length ? attentionRecent : groupedRecent).slice(0, 3);
  const checkedConnections = value.inspectedConnections + value.blockedConnections;
  const [showAllIssues, setShowAllIssues] = useState(false);
  const visibleIssues = showAllIssues ? issues : issues.slice(0, 2);
  const skillSource = center.sources.find(source => source.source === "skill");
  const skillFindings = center.findings.filter(finding => finding.source === "skill");
  const skillRisks = skillFindings.filter(finding => finding.level === "high" || finding.level === "medium").length;
  const skillIncomplete = skillFindings.filter(finding => finding.level === "attention").length;
  const skillPending = Math.max(0, (skillSource?.total || 0) - (skillSource?.checked || 0));
  const skillManualScanPending = skillPending > 0 && !snapshot.skill_scan.auto_scan;
  const markKind = posture.kind === "risk"
    ? "unavailable"
    : posture.kind === "attention"
      ? "recommend"
      : posture.kind;

  const runIssueAction = (issue: SecurityIssue) => {
    if (issue.actionTarget === "protect") void onProtectRecommended();
    if (issue.actionTarget === "activity") onOpenActivity();
    if (issue.actionTarget === "apps") onOpenApps();
    if (issue.actionTarget === "access") onOpenAccess();
    if (issue.actionTarget === "security") onOpenSecurity();
  };

  let primaryAction = null;
  if (state.kind === "paused") {
    primaryAction = <button type="button" className="button button-primary consumer-primary" disabled={busy} onClick={() => void onToggleGlobal(true)}>恢复保护</button>;
  } else if (state.kind === "unavailable" || state.kind === "incomplete") {
    primaryAction = <button type="button" className="button button-primary consumer-primary" onClick={onOpenDiagnostics}>查看原因</button>;
  } else if (state.kind === "recommend") {
    primaryAction = showRecommendation
      ? <button type="button" className="button button-primary consumer-primary" disabled={busy} onClick={() => void onProtectRecommended()}>{busy ? "正在开启…" : "完善保护"}</button>
      : <button type="button" className="button button-primary consumer-primary" onClick={onOpenApps}>选择 AI 应用</button>;
  }

  return (
    <div
      className={`consumer-page home-page home-posture-${posture.kind} consumer-state-${state.kind}`}
      data-testid="page-home"
    >
      <header className="consumer-page-heading">
        <div>
          <span className="consumer-kicker">AI 安全总览</span>
          <h1>本机 AI 安全状态</h1>
        </div>
        <span className={`consumer-status-pill consumer-status-${posture.kind}`}>
          <i aria-hidden="true" />
          {posture.label}
        </span>
      </header>

      <section className={`home-hero ${state.kind === "incomplete" ? "home-hero-compact" : ""}`} aria-labelledby="home-protection-title" data-testid="protection-summary">
        <div className="home-hero-copy">
          <StatusMark kind={markKind} />
          <div>
            <h2 id="home-protection-title">{posture.title}</h2>
            <p>{posture.detail}</p>
          </div>
        </div>
        <div className="home-hero-actions">
          {primaryAction}
          <button type="button" className="button button-secondary" onClick={onOpenSecurity}>查看安全检查</button>
          {state.kind === "good" || state.kind === "recommend" ? (
            <button type="button" className="button button-secondary" onClick={onOpenApps}>查看我的 AI 应用</button>
          ) : null}
        </div>
        {showProtectionVisual ? (
          <div className="home-protection-visual" data-testid="home-protection-visual" aria-label="本机 AI 应用保护覆盖">
            <div className="home-coverage-orbit">
              <svg
                viewBox="0 0 88 88"
                role="img"
                aria-label={accessPending
                    ? "需要完全磁盘访问授权后才能完成本机 AI 应用清点"
                    : inventoryScanning
                      ? "本机 AI 应用正在清点"
                      : inventoryError
                        ? `本机 AI 应用清点失败：${inventoryError}`
                        : inventoryIncomplete
                          ? `${protectedApps.length} / ${manageableApps.length} 个可管理 AI 应用已开启连接检查；部分位置超出扫描预算或深度`
                          : `${protectedApps.length} / ${manageableApps.length} 个可管理 AI 应用已开启连接检查`}
              >
                <circle className="home-coverage-track" cx="44" cy="44" r={coverageRadius} />
                <circle
                  className="home-coverage-value"
                  cx="44"
                  cy="44"
                  r={coverageRadius}
                  strokeDasharray={coverageCircumference.toFixed(1)}
                  strokeDashoffset={(coverageCircumference * (1 - coveragePercent / 100)).toFixed(1)}
                  transform="rotate(-90 44 44)"
                />
              </svg>
              <div>
                <strong>{coverageDisplay}</strong>
                <span>应用保护率</span>
              </div>
            </div>
            <div className="home-coverage-facts">
              <div><span><i className="coverage-dot coverage-dot-protected" aria-hidden="true" />已保护 AI 应用</span><strong>{inventoryScanning ? "…" : protectedApps.length}</strong></div>
              <div className={issues.length ? "warn" : ""}><span><i className="coverage-dot coverage-dot-pending" aria-hidden="true" />需要你确认</span><strong>{issues.length}</strong></div>
              <div><span><i className="coverage-dot coverage-dot-active" aria-hidden="true" />正在运行的 AI</span><strong>{inventoryScanning ? "…" : runningApps.length}</strong></div>
            </div>
            <div className="home-protection-live">
              <i aria-hidden="true" />
              <span>AgenticGuard 正在保护</span>
              <strong>{activeConnections} 条活跃 AI 连接</strong>
            </div>
          </div>
        ) : null}
        <div className="home-hero-meta">
          <span>检查数据和命中原文仅保存在这台设备</span>
        </div>
      </section>

      <section className="security-triage" aria-labelledby="security-triage-title" data-testid="security-issues">
        <header className="security-section-head">
          <div>
            <span className="consumer-kicker">安全检查与待办</span>
            <h2 id="security-triage-title">{issues.length ? `有 ${issues.length} 项安全问题需要了解` : "目前没有发现需要你处理的安全问题"}</h2>
            <p>{issues.length
              ? "请优先看“建议处理”，再确认“需要确认”的事项；“了解即可”只是提示。普通连接失败或尚未检查不会被直接当成攻击。"
              : "这是指当前已经完成检查和清点的范围内没有待处理问题，不代表任何情况下都绝对安全。"}</p>
          </div>
          {issues.length ? <span className="security-triage-count">{issues.length}</span> : <span className="security-clear-mark" aria-hidden="true">✓</span>}
        </header>

        {issues.length ? (
          <div className="security-issue-list">
            {visibleIssues.map((issue, index) => (
              <article className={`security-issue-card security-issue-card-${issue.tone}`} key={issue.id} data-testid="security-issue-card">
                <div className="security-issue-head">
                  <IssueGlyph tone={issue.tone} />
                  <div>
                    <span className="security-issue-category">{index + 1}. {issue.category}</span>
                    <h3>{issue.title}</h3>
                  </div>
                  <span className={`security-issue-tone security-issue-tone-${issue.tone}`}>
                    {issue.tone === "action" ? "建议处理" : issue.tone === "review" ? "需要确认" : "了解即可"}
                  </span>
                </div>
                <div className="security-issue-story">
                  <div>
                    <span>发生了什么</span>
                    <p>{issue.summary}</p>
                  </div>
                  <div>
                    <span>对你意味着什么</span>
                    <p>{issue.impact}</p>
                  </div>
                </div>
                <div className="security-issue-evidence">
                  <span>发现的依据</span>
                  <ul>{issue.evidence.map(item => <li key={item}>{item}</li>)}</ul>
                </div>
                <button
                  type="button"
                  className={`button ${issue.tone === "action" ? "button-primary" : "button-secondary"}`}
                  disabled={busy && issue.actionTarget === "protect"}
                  onClick={() => runIssueAction(issue)}
                >
                  {busy && issue.actionTarget === "protect" ? "正在开启…" : issue.actionLabel}
                </button>
              </article>
            ))}
            {issues.length > 2 ? (
              <button
                type="button"
                className="security-issue-more"
                aria-expanded={showAllIssues}
                onClick={() => setShowAllIssues(current => !current)}
              >
                {showAllIssues ? "收起后续问题" : `显示其余 ${issues.length - 2} 项问题`}
              </button>
            ) : null}
          </div>
        ) : (
          <div className="security-clear-card">
            <span className="security-clear-mark" aria-hidden="true">✓</span>
            <div>
              <strong>保护范围内没有保护缺口、未完整检查的连接或待确认的扫描线索</strong>
              <p>继续正常使用即可。新的可疑结果、未检查连接或扫描问题会显示在这里。</p>
            </div>
          </div>
        )}
      </section>

      {skillSource?.total ? (
        <section
          className={`home-skill-security ${skillRisks || skillIncomplete ? "has-attention" : ""}`}
          aria-labelledby="home-skill-security-title"
          data-testid="home-skill-security"
        >
          <header>
            <div>
              <span className="consumer-kicker">AI 插件与技能</span>
              <h2 id="home-skill-security-title">
                {skillRisks
                  ? `有 ${skillRisks} 个 AI 插件需要确认`
                  : skillIncomplete
                    ? `有 ${skillIncomplete} 个 AI 插件没有完成检查`
                    : skillPending
                      ? `${skillPending} 个 AI 插件等待风险检查`
                      : "AI 插件已完成风险检查"}
              </h2>
              <p>
                {skillRisks || skillIncomplete
                  ? "有些扩展可以读取文件、执行命令或连接外部服务。请先查看发现的依据，再决定是否继续使用。"
                  : skillPending
                    ? skillManualScanPending
                      ? "这些插件已经找到，但还没有手动触发扫描，所以暂时不能判断是否安全。"
                      : "正在后台检查这些扩展；检查完成前不会把“待检查”当作安全。"
                    : "当前检查范围内暂未发现需要确认的插件，这不代表所有外部内容绝对安全。"}
              </p>
            </div>
            <div className="home-skill-actions">
              <button type="button" className="button button-secondary" onClick={onOpenApps}>查看应用中的插件</button>
              {skillManualScanPending ? <button type="button" className="button button-primary" onClick={onOpenDiagnostics}>查看扫描设置</button> : null}
              {skillRisks || skillIncomplete ? <button type="button" className="button button-primary" onClick={onOpenSecurity}>查看风险详情</button> : null}
            </div>
          </header>
          <div className="home-skill-stats">
            <div><span>已发现插件</span><strong>{skillSource.total}</strong><small>包含内置扩展和独立技能</small></div>
            <div className={skillRisks ? "warn" : ""}><span>需要确认</span><strong>{skillRisks}</strong><small>中高风险项目</small></div>
            <div className={skillIncomplete ? "warn" : ""}><span>检查未完成</span><strong>{skillIncomplete}</strong><small>失败、异常或超限</small></div>
            <div className={skillPending ? "pending" : "good"}><span>检查完成</span><strong>{skillSource.checked}</strong><small>{skillPending ? `${skillPending} 项待检查` : "当前清单已完成"}</small></div>
          </div>
          {skillFindings.length ? (
            <div className="home-skill-findings">
              {skillFindings.slice(0, 2).map(finding => (
                <button type="button" key={finding.id} onClick={onOpenSecurity}>
                  <span className={`security-issue-tone security-issue-tone-${finding.level === "high" ? "action" : "review"}`}>{securityLevelLabel(finding.level)}</span>
                  <span>
                    <strong>{finding.title}</strong>
                    <small>{finding.subject} · {finding.summary}</small>
                  </span>
                </button>
              ))}
            </div>
          ) : null}
        </section>
      ) : null}

      <section className="home-usage-card" aria-labelledby="home-usage-title" data-testid="ai-usage-overview">
        <header>
          <div>
            <span className="consumer-kicker">AI 使用一览</span>
            <h2 id="home-usage-title">最近 {traffic.windowHours} 小时，你在怎样使用 AI</h2>
            <p>先告诉你用了哪些 AI、连接是否经过检查，以及有没有需要确认的结果。</p>
          </div>
          <button type="button" className="text-action" onClick={onOpenApps}>管理我的 AI 应用</button>
        </header>
        <div className="home-usage-metrics">
          <div><span>AI 连接</span><strong>{traffic.sessions}</strong><small>完整分析汇总 · 最近 {traffic.windowHours} 小时（同一对话可有多次连接）</small></div>
          <div>
            <span>用过的 AI 应用</span><strong>{usedApps.length}</strong>
            <small>
              {usedApps.length
                ? <span data-i18n-skip>{usedApps.slice(0, 3).map(app => app.name).join("、")}</span>
                : "等待首次使用"}
            </small>
          </div>
          <div className={value.uncheckedConnections ? "warn" : "good"}>
            <span>安全检查结果</span>
            <strong>{checkedConnections} 次已检查</strong>
            <small>
              {value.blockedConnections
                ? `本机保留连接中，${value.blockedConnections} 次被阻止`
                : value.uncheckedConnections
                  ? `本机保留连接中，还有 ${value.uncheckedConnections} 次未完整检查`
                  : "本机保留连接均已完成处理"}
            </small>
          </div>
        </div>
        <div className="home-usage-visual" data-testid="home-ai-traffic-chart">
          <div>
            <span>AI 会话时间分布</span>
            <small>每根柱代表一个时段的已确认 AI 连接数</small>
          </div>
          <TrafficTrendChart values={snapshot.analytics?.traffic.series || []} aiOnly />
        </div>
      </section>

      <section className="home-activity-card" aria-labelledby="recent-title">
        <header>
          <div>
            <span className="consumer-kicker">最近发生了什么</span>
            <h2 id="recent-title">{attentionRecent.length ? "最近需要注意的连接" : "最近的 AI 连接"}</h2>
          </div>
          <button type="button" className="text-action" onClick={onOpenActivity}>查看行动轨迹与全部动态</button>
        </header>
        {recent.length ? (
          <div className="home-activity-list">
            {recent.map(event => (
              <button type="button" className="home-activity-row" onClick={onOpenActivity} key={event.id}>
                <ActivityGlyph outcome={event.outcome} />
                <span className="home-activity-copy">
                  <strong>{event.headline}</strong>
                  <small>{event.target}</small>
                </span>
                <time dateTime={event.timestamp}>{formatTime(event.timestamp)}</time>
              </button>
            ))}
          </div>
        ) : (
          <div className="consumer-empty">
            <strong>还没有可显示的 AI 网络活动</strong>
            <span>继续正常使用 AI 应用。有新记录时，它会出现在这里。</span>
          </div>
        )}
      </section>
    </div>
  );
}
