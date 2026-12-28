import { useMemo, useState } from "react";
import { agentTrails } from "../agentTrail";
import {
  aiNetworkEvents,
  aiTrafficSummary,
  groupAINetworkEvents,
  type AIActivityGroup,
  type AINetworkEvent,
  usedConsumerApps,
} from "../consumer";
import { AgentTrailStory, AvailableToolChips } from "../components/AgentTrailView";
import { formatTime, sessionRouteLabel, sessionStateLabel } from "../lib";
import { currentLocale, translateText } from "../i18n";
import { securityCenter } from "../securityCenter";
import type { Snapshot } from "../types";

type ActivityFilter = "all" | "reviewed" | "attention";

function translateWithProtectedValues(value: string, values: string[], locale: ReturnType<typeof currentLocale>): string {
  const protectedValues = Array.from(new Set(values.filter(Boolean))).sort((left, right) => right.length - left.length);
  const replacements = protectedValues.map((entity, index) => ({
    entity,
    marker: `\uE000${String.fromCharCode(0xE100 + index)}\uE001`,
  }));
  let source = value;
  for (const replacement of replacements) source = source.replaceAll(replacement.entity, replacement.marker);
  let translated = translateText(source, locale);
  for (const replacement of replacements) translated = translated.replaceAll(replacement.marker, replacement.entity);
  return translated;
}

function dayLabel(timestamp: string): string {
  const labeled = formatTime(timestamp);
  return labeled === "—" ? "时间未知" : labeled.slice(0, 10);
}

function matchesFilter(event: AINetworkEvent, filter: ActivityFilter): boolean {
  if (filter === "reviewed") return event.outcome === "protected" || event.outcome === "active";
  if (filter === "attention") return event.outcome === "blocked" || event.outcome === "failed" || event.outcome === "unreviewed";
  return true;
}

export function ActivityPage({
  snapshot,
  onOpenAdvanced,
  onOpenSecurity,
}: {
  snapshot: Snapshot;
  onOpenAdvanced: () => void;
  onOpenSecurity: () => void;
}) {
  const events = useMemo(() => aiNetworkEvents(snapshot), [snapshot]);
  const traffic = useMemo(() => aiTrafficSummary(snapshot), [snapshot]);
  const center = useMemo(() => securityCenter(snapshot), [snapshot]);
  const usedApps = useMemo(() => usedConsumerApps(snapshot), [snapshot]);
  const trails = useMemo(() => agentTrails(snapshot), [snapshot]);
  const trailByEvent = useMemo(() => new Map(trails.map(trail => [trail.id, trail])), [trails]);
  const featuredTrail = trails.find(trail => trail.toolStepCount > 0) || trails[0];
  const groupedEvents = useMemo(() => groupAINetworkEvents(events), [events]);
  const [filter, setFilter] = useState<ActivityFilter>("all");
  const [appFilter, setAppFilter] = useState("all");
  const [expanded, setExpanded] = useState("");
  const appNames = Array.from(new Set(events.map(event => event.app))).sort((left, right) => left.localeCompare(right, "zh-CN"));
  const visible = groupedEvents.filter(event => matchesFilter(event, filter) && (appFilter === "all" || event.app === appFilter));
  const groups = Array.from(visible.reduce((map, event) => {
    const label = dayLabel(event.timestamp);
    const current = map.get(label) || [];
    current.push(event);
    map.set(label, current);
    return map;
  }, new Map<string, AIActivityGroup[]>()).entries());
  const reviewed = groupedEvents.filter(event => matchesFilter(event, "reviewed")).length;
  const attention = groupedEvents.filter(event => matchesFilter(event, "attention")).length;
  const missingFromSnapshot = Math.max(0, traffic.sessions - events.length);
  const locale = currentLocale();

  return (
    <div className="consumer-page activity-page" data-testid="page-activity">
      <header className="consumer-page-heading">
        <div>
          <span className="consumer-kicker">近期动态</span>
          <h1>AI 最近在做什么</h1>
          <p>这里把实际使用的 AI 应用、访问目标和检查结果放在一起，不会显示对话正文。</p>
        </div>
      </header>

      <section className="activity-overview" aria-label="近期 AI 使用概览" data-testid="activity-overview">
        <div>
          <span data-i18n-skip>{translateText(`近 ${traffic.windowHours} 小时 AI 连接`, locale)}</span>
          <strong>{traffic.sessions}</strong>
          <small>
            {missingFromSnapshot
              ? `本页可浏览 ${events.length} 条，其余请查看高级控制台`
              : "同一对话可能连接多次"}
          </small>
        </div>
        <div><span>正在使用</span><strong>{traffic.activeSessions}</strong><small>当前仍活动的 AI 连接</small></div>
        <div>
          <span>使用的 AI 应用</span><strong>{usedApps.length}</strong>
          <small>
            {usedApps.length
              ? <span data-i18n-skip>{usedApps.slice(0, 4).map(app => app.name).join("、")}</span>
              : "等待新的 AI 使用"}
          </small>
        </div>
        <div className={center.stats.attention ? "warn activity-overview-risk" : "good activity-overview-risk"}>
          <span>需要确认的安全线索</span>
          <strong>{center.stats.attention}</strong>
          <small>
            {center.stats.attention ? "先看依据和建议，再决定是否处理" : "当前线索中暂无待确认项"}
            <button type="button" className="text-action" onClick={onOpenSecurity}>查看安全检查</button>
          </small>
        </div>
      </section>
      <p className="activity-scope-note" data-testid="activity-scope-note" data-i18n-skip>
        {translateText(
          missingFromSnapshot
            ? `上方统计最近 ${traffic.windowHours} 小时共 ${traffic.sessions} 条 AI 连接；本页快照仅可浏览 ${events.length} 条，另有 ${missingFromSnapshot} 条未载入下方列表。可前往高级控制台查看完整记录。`
            : `上方统计的是最近 ${traffic.windowHours} 小时的 AI 连接；下方会把相同应用、网站和结果合并显示，所以数量可能不同。`,
          locale,
        )}
        {missingFromSnapshot ? (
          <>
            {" "}
            <button type="button" className="text-action" onClick={onOpenAdvanced}>查看高级控制台</button>
          </>
        ) : null}
      </p>

      {featuredTrail ? (
        <section className={`agent-trail-showcase trail-outcome-${featuredTrail.outcome}`} aria-labelledby="featured-trail-title" data-testid="agent-trail-showcase">
          <header className="agent-trail-showcase-head">
            <div>
              <span className="consumer-kicker">最近一次操作</span>
              <h2 id="featured-trail-title" data-i18n-skip>
                {translateWithProtectedValues(`${featuredTrail.app} 最近做了什么`, [featuredTrail.app], locale)}
              </h2>
              <p data-i18n-skip>{featuredTrail.stageDetail}</p>
            </div>
            <div className="agent-trail-stage">
              <span>{featuredTrail.toolStepCount ? `${featuredTrail.toolStepCount} 个工具步骤` : "无工具步骤"}</span>
              <time dateTime={featuredTrail.timestamp}>{formatTime(featuredTrail.timestamp)}</time>
            </div>
          </header>
          <div className="agent-trail-body">
            <div>
              <div className="agent-trail-section-label">
                <strong>发生了什么</strong>
                <span>按实际发生顺序展示，帮助理解 AI 做了什么、用了哪些工具</span>
              </div>
              <AgentTrailStory trail={featuredTrail} />
            </div>
            <aside>
              <span className="agent-trail-section-label">能看到什么</span>
              <div className="trail-visibility-list">
                <div><i className="seen" aria-hidden="true" /><span><strong>能看到</strong>工具名称、调用顺序、是否出现工具结果，以及这条 AI 连接是否经过安全检查。</span></div>
                <div><i className="unknown" aria-hidden="true" /><span><strong>不能仅凭这里确认</strong>命令实际修改了哪些文件、工具是否成功执行，以及未经过检查的本机操作。</span></div>
              </div>
              <AvailableToolChips names={featuredTrail.availableTools} />
            </aside>
          </div>
        </section>
      ) : null}

      <div className="activity-section-heading">
        <div>
          <span className="consumer-kicker">连接与处理结果</span>
          <h2>同类连接合并，异常逐条保留</h2>
        </div>
        <p>相同应用、目标和处理结果的普通连接会合并为一组；阻止、失败和未检查的记录逐条展示，展开后仍可核对每次连接。</p>
      </div>

      <div className="activity-toolbar">
        <div className="consumer-segmented" aria-label="按处理结果筛选">
          <button type="button" className={filter === "all" ? "active" : ""} aria-pressed={filter === "all"} onClick={() => setFilter("all")}>全部 <span>{groupedEvents.length}</span></button>
          <button type="button" className={filter === "reviewed" ? "active" : ""} aria-pressed={filter === "reviewed"} onClick={() => setFilter("reviewed")}>已检查 <span>{reviewed}</span></button>
          <button type="button" className={filter === "attention" ? "active" : ""} aria-pressed={filter === "attention"} onClick={() => setFilter("attention")}>需留意 <span>{attention}</span></button>
        </div>
        <label className="consumer-select">
          <span>应用</span>
          <select value={appFilter} onChange={event => setAppFilter(event.target.value)} aria-label="按 AI 应用筛选">
            <option value="all">全部应用</option>
            {appNames.map(name => <option value={name} key={name} data-i18n-skip>{name}</option>)}
          </select>
        </label>
      </div>

      {groups.length ? (
        <div className="activity-groups">
          {groups.map(([label, group]) => (
            <section className="activity-day" key={label} aria-labelledby={`activity-day-${label}`}>
              <h2 id={`activity-day-${label}`}>{label}</h2>
              <div className="activity-feed">
                {group.map(event => {
                  const open = expanded === event.id;
                  const trail = event.events.map(item => trailByEvent.get(item.id)).find(Boolean);
                  const ranged = event.count > 1;
                  return (
                    <article className={`activity-entry activity-${event.outcome}`} key={event.id} data-testid="activity-row">
                      <span className="activity-entry-mark" aria-hidden="true">
                        {event.outcome === "protected" || event.outcome === "active" ? "✓" : event.outcome === "blocked" ? "×" : "!"}
                      </span>
                      <div className="activity-entry-main">
                        <div className="activity-entry-head">
                          <div>
                            <h3 data-i18n-skip>{translateWithProtectedValues(event.headline, [event.app, event.target], locale)}</h3>
                            <p>
                              <span data-i18n-skip>{event.target}</span>
                              {ranged ? <span className="activity-count-badge">{event.count} 次连接</span> : null}
                              {trail ? <span className="activity-trail-hint">{trail.toolStepCount ? `${trail.toolStepCount} 步工具轨迹` : "包含行动结构"}</span> : null}
                            </p>
                          </div>
                          <time dateTime={event.timestamp}>{formatTime(event.timestamp)}</time>
                        </div>
                        <p className="activity-entry-detail">{event.detail}</p>
                        {open ? (
                          <>
                            {ranged ? (
                              <div className="activity-group-summary">
                                <span><strong>{event.count}</strong> 次连接合并展示</span>
                                <span>首次 {formatTime(event.firstTimestamp)}</span>
                                <span>最近 {formatTime(event.lastTimestamp)}</span>
                              </div>
                            ) : null}
                            {trail ? (
                              <div className="activity-inline-trail">
                                {ranged ? <span className="activity-inline-trail-label">最近一条包含行动轨迹的连接</span> : null}
                                <AgentTrailStory trail={trail} compact />
                              </div>
                            ) : null}
                            <dl className="activity-evidence">
                              <div><dt>应用</dt><dd data-i18n-skip>{event.app}</dd></div>
                              <div><dt>网站</dt><dd data-i18n-skip>{event.target}</dd></div>
                              <div><dt>发生时间</dt><dd>{formatTime(event.timestamp)}</dd></div>
                              <div><dt>连接状态</dt><dd>{sessionStateLabel(event.state)}</dd></div>
                              <div><dt>处理方式</dt><dd>{sessionRouteLabel(event.route)}</dd></div>
                              {event.outcome === "blocked" ? (
                                <div className="activity-evidence-note"><dt>说明</dt><dd>“已阻止”只说明这个连接没有继续发送，不能撤回此前已经发送的内容。</dd></div>
                              ) : event.outcome === "failed" ? (
                                <div className="activity-evidence-note"><dt>说明</dt><dd>连接失败通常来自网络或服务状态，本身不是攻击证据。</dd></div>
                              ) : event.outcome === "unreviewed" ? (
                                <div className="activity-evidence-note"><dt>说明</dt><dd>没有经过检查不等于已经发生泄露，但不能把它视为安全检查通过。</dd></div>
                              ) : null}
                            </dl>
                            {ranged ? (
                              <div className="activity-group-members" data-testid="activity-group-members">
                                <div>
                                  <strong>这组包含的连接</strong>
                                  <span>按最近时间排列</span>
                                </div>
                                <ol>
                                  {event.events.map(item => (
                                    <li key={item.id} data-testid="activity-group-member">
                                      <time dateTime={item.timestamp}>{formatTime(item.timestamp)}</time>
                                      <span>{sessionStateLabel(item.state)}</span>
                                      <span>{sessionRouteLabel(item.route)}</span>
                                    </li>
                                  ))}
                                </ol>
                              </div>
                            ) : null}
                          </>
                        ) : null}
                        <button type="button" className="text-action" aria-expanded={open} onClick={() => setExpanded(open ? "" : event.id)}>
                          {open ? "收起证据" : "查看证据"}
                        </button>
                      </div>
                    </article>
                  );
                })}
              </div>
            </section>
          ))}
        </div>
      ) : (
        <div className="consumer-empty consumer-empty-card">
          <strong>{groupedEvents.length ? "没有符合筛选条件的记录" : "还没有可显示的 AI 网络活动"}</strong>
          <span>{groupedEvents.length ? "换一个结果或应用查看。" : "继续正常使用 AI 应用。检测到活动后会显示在这里。"}</span>
        </div>
      )}

      <footer className="consumer-page-footer">
        <div>
          <strong>需要原始会话或正文预览？</strong>
          <span>更完整的连接记录位于“更多工具”，适合需要排查问题时查看。</span>
        </div>
        <button type="button" className="button button-secondary" onClick={onOpenAdvanced}>查看完整网络记录</button>
      </footer>
    </div>
  );
}
