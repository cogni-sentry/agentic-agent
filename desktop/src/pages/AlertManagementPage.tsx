import { useEffect, useMemo, useState } from "react";
import { AlertDispositionActions } from "../components/AlertDispositionActions";
import { Pagination } from "../components/Primitives";
import { formatTime } from "../lib";
import type { AlertDisposition } from "../alertDispositions";
import {
  filterSecurityFindings,
  securityCenter,
  securityLevelLabel,
  securitySourceLabel,
  type SecurityFinding,
  type SecurityLevel,
  type SecuritySource,
} from "../securityCenter";
import type { Snapshot } from "../types";

const pageSizes = [10, 20, 50, 100];
const sourceOptions: Array<[SecuritySource | "all", string]> = [
  ["all", "全部来源"],
  ["regex", "本地正则"],
  ["skill", "插件与技能"],
  ["platform", "管理平台"],
];
type AlertStatus = "all" | "open" | "incomplete" | "info";
const statusOptions: Array<[AlertStatus, string]> = [
  ["all", "全部处置状态"],
  ["open", "待处理"],
  ["incomplete", "待补检查"],
  ["info", "一般提示"],
];

function alertStatus(finding: SecurityFinding): Exclude<AlertStatus, "all"> {
  if (finding.level === "high" || finding.level === "medium") return "open";
  if (finding.level === "attention") return "incomplete";
  return "info";
}

function alertStatusLabel(status: Exclude<AlertStatus, "all">): string {
  return status === "open" ? "待处理" : status === "incomplete" ? "待补检查" : "一般提示";
}

function SourceIcon({ source }: { source: SecuritySource }) {
  const path = source === "regex"
    ? "M8 9 5 12l3 3M16 9l3 3-3 3M14 5l-4 14"
    : source === "skill"
      ? "M5 5h6v6H5zM13 5h6v6h-6zM5 13h6v6H5zM13 13h6v6h-6z"
      : "M7 18h11a4 4 0 0 0 .4-8A6 6 0 0 0 6.2 10.7 3.7 3.7 0 0 0 7 18z";
  return (
    <span className={`alert-source-icon source-${source}`} aria-hidden="true">
      <svg viewBox="0 0 24 24"><path d={path} /></svg>
    </span>
  );
}

function EmptyAlertMark() {
  return (
    <span className="alert-management-empty-mark" aria-hidden="true">
      <svg viewBox="0 0 64 64">
        <path className="empty-mark-ring" d="M32 5a27 27 0 1 1 0 54 27 27 0 0 1 0-54z" />
        <path className="empty-mark-shield" d="M32 14 47 20v11c0 9-5.8 15.4-15 19-9.2-3.6-15-10-15-19V20z" />
        <path className="empty-mark-check" d="m25 32 4.5 4.5L39 27" />
      </svg>
    </span>
  );
}

export function AlertManagementPage({
  snapshot,
  onDispose,
}: {
  snapshot: Snapshot;
  onDispose: (finding: SecurityFinding, status: AlertDisposition) => void;
}) {
  const center = useMemo(() => securityCenter(snapshot), [snapshot]);
  const [query, setQuery] = useState("");
  const [source, setSource] = useState<SecuritySource | "all">("all");
  const [level, setLevel] = useState<SecurityLevel | "all">("all");
  const [status, setStatus] = useState<AlertStatus>("all");
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(pageSizes[0]);
  const [expandedId, setExpandedId] = useState("");

  useEffect(() => setPage(1), [query, source, level, status, pageSize]);

  const sourceFindings = useMemo(() => (
    source === "all"
      ? center.findings
      : center.findings.filter(finding => finding.source === source)
  ), [center.findings, source]);
  const statusFindings = useMemo(() => (
    status === "all"
      ? sourceFindings
      : sourceFindings.filter(finding => alertStatus(finding) === status)
  ), [sourceFindings, status]);
  const filtered = useMemo(
    () => filterSecurityFindings(statusFindings, query, level),
    [level, query, statusFindings],
  );
  const pages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const currentPage = Math.min(page, pages);
  const visible = filtered.slice((currentPage - 1) * pageSize, currentPage * pageSize);
  const openCount = center.findings.filter(finding => alertStatus(finding) === "open").length;
  const incompleteCount = center.stats.incomplete;
  const sourceCount = new Set(center.findings.map(finding => finding.source)).size;
  const hasFilters = Boolean(query.trim()) || source !== "all" || level !== "all" || status !== "all";
  const clearFilters = () => {
    setQuery("");
    setSource("all");
    setLevel("all");
    setStatus("all");
  };

  return (
    <div className="page-stack" data-testid="page-alerts">
      <header className="page-header">
        <div>
          <span className="eyebrow">ALERT MANAGEMENT</span>
          <h1>告警管理</h1>
          <p>集中查看本机安全检查结果，按处置状态、来源和风险检索、过滤并展开核验证据。</p>
        </div>
        <div className="header-stat"><strong>{center.findings.length}</strong><span>条告警</span></div>
      </header>

      <section className="alert-management-summary" aria-label="告警管理摘要">
        <div className={`alert-summary-metric metric-all${center.findings.length ? " is-active" : ""}`}>
          <span>全部告警</span><strong>{center.findings.length}</strong><small>当前终端的安全检查结果</small>
        </div>
        <div className={`alert-summary-metric metric-high${center.stats.high ? " is-active" : ""}`}>
          <span>高风险</span><strong>{center.stats.high}</strong><small>需要优先处理</small>
        </div>
        <div className={`alert-summary-metric metric-open${openCount ? " is-active" : ""}`}>
          <span>待处理</span><strong>{openCount}</strong><small>高风险与需要确认</small>
        </div>
        <div className={`alert-summary-metric metric-incomplete${incompleteCount ? " is-active" : ""}`}>
          <span>待补检查</span><strong>{incompleteCount}</strong><small>不能视为已通过检查</small>
        </div>
        <div className="alert-summary-metric metric-source">
          <span>检查来源</span><strong>{sourceCount}</strong><small>本地正则、技能与平台</small>
        </div>
      </section>

      <section className="alert-management-toolbar" aria-label="告警管理搜索和过滤">
        <div className="search-box alert-management-search">
          <span aria-hidden="true">⌕</span>
          <input
            type="search"
            value={query}
            onChange={event => setQuery(event.target.value)}
            placeholder="搜索告警、应用、目标或证据"
            aria-label="搜索告警"
            data-testid="alert-management-search"
          />
          {query ? <button type="button" className="security-search-clear" onClick={() => setQuery("")} aria-label="清空告警搜索">清除</button> : null}
        </div>
        <label className="security-level-filter">
          <span>处置状态</span>
          <select value={status} onChange={event => setStatus(event.target.value as AlertStatus)} aria-label="按告警处置状态筛选" data-testid="alert-management-status-filter">
            {statusOptions.map(([value, label]) => <option value={value} key={value}>{label}</option>)}
          </select>
        </label>
        <label className="security-level-filter">
          <span>来源</span>
          <select value={source} onChange={event => setSource(event.target.value as SecuritySource | "all")} aria-label="按告警来源筛选" data-testid="alert-management-source-filter">
            {sourceOptions.map(([value, label]) => <option value={value} key={value}>{label}</option>)}
          </select>
        </label>
        <label className="security-level-filter">
          <span>风险级别</span>
          <select value={level} onChange={event => setLevel(event.target.value as SecurityLevel | "all")} aria-label="按告警级别筛选" data-testid="alert-management-level-filter">
            <option value="all">全部级别</option>
            {(["high", "medium", "attention", "low"] as const).map(value => <option value={value} key={value}>{securityLevelLabel(value)}</option>)}
          </select>
        </label>
        {hasFilters ? <button type="button" className="button button-secondary" onClick={clearFilters} data-testid="alert-management-clear-filters">清除条件</button> : null}
        <span className="alert-management-count" data-testid="alert-management-result-count" aria-live="polite">
          {hasFilters ? `筛选后 ${filtered.length} / ${center.findings.length} 条` : `共 ${center.findings.length} 条`}
        </span>
      </section>

      {visible.length ? (
        <>
          <div className="alert-management-list" data-testid="alert-management-list">
            {visible.map(finding => {
              const findingStatus = alertStatus(finding);
              const expanded = expandedId === finding.id;
              return (
                <article className={`alert-management-row level-${finding.level}${expanded ? " is-expanded" : ""}`} key={finding.id} data-testid="alert-management-row">
                  <button
                    type="button"
                    className="alert-management-row-main"
                    onClick={() => setExpandedId(expanded ? "" : finding.id)}
                    aria-expanded={expanded}
                    data-testid="alert-management-row-toggle"
                  >
                    <span className={`security-level-badge level-${finding.level}`}>
                      <i aria-hidden="true" />{securityLevelLabel(finding.level)}
                    </span>
                    <span className="alert-management-row-copy">
                      <span className="alert-management-row-meta">
                        <SourceIcon source={finding.source} />
                        <span>{securitySourceLabel(finding.source)}</span>
                        <i aria-hidden="true">·</i>
                        <time dateTime={finding.timestamp}>{finding.timestamp ? formatTime(finding.timestamp) : "时间未知"}</time>
                      </span>
                      <strong>{finding.title}</strong>
                      <small>{finding.subject}</small>
                      <span>{finding.summary}</span>
                    </span>
                    <span className={`alert-management-status status-${findingStatus} level-${finding.level}`}>{alertStatusLabel(findingStatus)}</span>
                    <span className="alert-management-action">
                      {expanded ? "收起证据" : finding.dispositionable === false ? "查看范围" : "查看证据"}
                      <b aria-hidden="true">⌄</b>
                    </span>
                  </button>
                  {expanded ? (
                    <div className="alert-management-detail" data-testid="alert-management-detail">
                      <div><span>影响</span><p>{finding.impact}</p></div>
                      <div><span>建议</span><p>{finding.recommendation}</p></div>
                      <div className="wide">
                        <span>可核验证据</span>
                        {finding.matchedText ? <pre>{finding.matchedText}</pre> : null}
                        <ul>{finding.evidence.map(item => <li key={item}>{item}</li>)}</ul>
                      </div>
                      {finding.dispositionable === false ? (
                        <div className="wide alert-management-disposition alert-management-coverage-note">
                          <div>
                            <span>如何关闭这条提醒</span>
                            <p>完成扫描后，这条覆盖缺口会自动消失。尚未检查的原因不能标为误报，也不能作为风险告警删除。</p>
                          </div>
                        </div>
                      ) : (
                        <div className="wide alert-management-disposition">
                          <div>
                            <span>处置告警</span>
                            <p>标为误报后，同一问题以后不再提示；删除只移除当前告警，不删除会话或停止保护。</p>
                          </div>
                          <AlertDispositionActions
                            compact
                            onDispose={status => onDispose(finding, status)}
                          />
                        </div>
                      )}
                    </div>
                  ) : null}
                </article>
              );
            })}
          </div>
          <Pagination
            page={currentPage}
            pages={pages}
            total={filtered.length}
            pageSize={pageSize}
            pageSizes={pageSizes}
            onPageChange={setPage}
            onPageSizeChange={setPageSize}
            testId="alert-management-pagination"
          />
        </>
      ) : (
        <section className={`security-empty alert-management-empty${hasFilters ? " is-filtered" : ""}`} data-testid="alert-management-empty">
          {!hasFilters ? <EmptyAlertMark /> : null}
          <div className="alert-management-empty-copy">
            <span>{hasFilters ? "当前筛选条件" : "告警队列"}</span>
            <h2>{hasFilters ? "没有符合搜索或筛选条件的告警" : "当前没有需要管理的告警"}</h2>
            <p>{hasFilters ? "可以更换关键词、处置状态、来源或风险级别后重试。" : "已完成检查没有形成待处置事项，尚未完成的检查会单独列出。没有告警不等于所有检查都已覆盖。"}</p>
            {!hasFilters ? (
              <div className="alert-management-empty-scope" aria-label="当前检查覆盖">
                {center.sources.map(item => (
                  <span className={`scope-${item.source}`} key={item.source}>
                    <i aria-hidden="true" />
                    <strong>{item.label.replace(/^.*· /, "")}</strong>
                    <small>{item.checked} / {item.total}</small>
                  </span>
                ))}
              </div>
            ) : null}
            {hasFilters ? <button type="button" className="button button-secondary security-empty-clear" onClick={clearFilters}>清除搜索和筛选</button> : null}
          </div>
        </section>
      )}
    </div>
  );
}
