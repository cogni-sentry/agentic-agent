import { useEffect, useMemo, useRef, useState, type MouseEvent } from "react";
import { SecurityFindingDetailPage } from "./SecurityFindingDetailPage";
import { Pagination } from "../components/Primitives";
import { handleTabKeyboard } from "../components/tabKeyboard";
import { formatTime } from "../lib";
import type { AlertDisposition } from "../alertDispositions";
import {
  filterSecurityFindings,
  securityCenter,
  securityLevelLabel,
  type SecurityLevelFilter,
  type SecurityFinding,
  type SecuritySource,
} from "../securityCenter";
import type { Snapshot } from "../types";

type SecurityTab = "overview" | SecuritySource;

const securityPageSizes = [10, 20, 50, 100];
const securityTabLabels: Record<SecurityTab, string> = {
  overview: "全部结果",
  regex: "内容检查",
  skill: "AI 扩展检查",
  platform: "综合分析",
};

function pendingSkillCount(snapshot: Snapshot): number {
  const unfinishedStatuses = new Set(["unscanned", "pending", "queued", "scanning"]);
  const unfinishedItems = (snapshot.skill_scan?.items || []).filter(item =>
    unfinishedStatuses.has((item.status || "").trim().toLowerCase()),
  ).length;
  return Math.max(snapshot.skill_scan?.pending || 0, unfinishedItems);
}

function FindingCard({
  finding,
  onOpen,
}: {
  finding: SecurityFinding;
  onOpen: () => void;
}) {
  const open = (event: MouseEvent<HTMLAnchorElement>) => {
    event.preventDefault();
    onOpen();
  };
  return (
    <article className={`security-finding security-finding-${finding.level}`} data-testid={`security-finding-${finding.source}`}>
      <a
        className="security-finding-link"
        href={`/security?alert=${encodeURIComponent(finding.id)}`}
        onClick={open}
        aria-label={`查看告警详细说明：${finding.title}`}
        data-testid="security-finding-open"
        data-security-finding-id={finding.id}
      >
        <header>
          <div className="security-finding-labels">
            <span className={`security-source-badge source-${finding.source}`}>{securityTabLabels[finding.source]}</span>
            <span className={`security-level-badge level-${finding.level}`}>{securityLevelLabel(finding.level)}</span>
          </div>
          <time dateTime={finding.timestamp}>{finding.timestamp ? formatTime(finding.timestamp) : "时间未知"}</time>
        </header>
        <h3>{finding.title}</h3>
        <p className="security-finding-subject">{finding.subject}</p>
        {finding.matchedText ? (
          <div className="security-finding-match">
            <span>
              {finding.source === "platform" ? "综合分析引用的内容" : "本机保存的原始内容"}
              （未脱敏）
            </span>
            <pre>{finding.matchedText}</pre>
          </div>
        ) : null}
        <div className="security-finding-story">
          <div>
            <span>发现什么</span>
            <p>{finding.summary}</p>
          </div>
          <div>
            <span>这意味着什么</span>
            <p>{finding.impact}</p>
          </div>
          <div className="security-finding-action">
            <span>建议</span>
            <p>{finding.recommendation}</p>
          </div>
        </div>
        <div className="security-finding-open-row">
          <span>
            查看完整说明与核验依据
            <i>{finding.evidence.length} 项依据</i>
          </span>
          <strong>查看详情 <b aria-hidden="true">→</b></strong>
        </div>
      </a>
    </article>
  );
}

function SourceCard({
  source,
  snapshot,
}: {
  source: ReturnType<typeof securityCenter>["sources"][number];
  snapshot: Snapshot;
}) {
  let detail = "";
  let syncError = false;
  if (source.source === "regex") {
    detail = source.total
      ? `${source.checked} 段内容完整检查，${source.needsAttention} 条命中，${source.incomplete} 段未完成`
      : "取得完整的 AI 请求或响应后开始检查";
  } else if (source.source === "skill") {
    const waiting = pendingSkillCount(snapshot);
    detail = source.total
      ? `${source.checked} / ${source.total} 个技能已检查，${source.needsAttention} 个需要确认${waiting ? `，${waiting} 个等待检查` : ""}`
      : "当前没有发现可检查的 AI 插件或技能";
  } else if (snapshot.gateway.configured === false) {
    detail = "当前仅在本机运行，尚未连接综合分析服务";
  } else {
    syncError = Boolean(snapshot.platform_audit?.last_error);
    detail = source.total
      ? `${source.checked} 条已有综合判断，${source.needsAttention} 条需要确认${source.incomplete ? `，${source.incomplete} 条未完成` : ""}${syncError ? "；最近一次更新失败，当前保留上次结果" : ""}`
      : "等待返回综合检查结果";
  }
  return (
    <div className={`security-source-card source-${source.source}`}>
      <div>
        <span>{securityTabLabels[source.source]}</span>
        <strong>{syncError
          ? "同步暂时失败"
          : source.needsAttention || source.incomplete
          ? `${source.needsAttention + source.incomplete} 项需留意`
          : source.total > source.checked
            ? `${source.total - source.checked} 项等待检查`
            : source.checked ? "已完成检查" : "等待结果"}</strong>
      </div>
      <p>{detail}</p>
      <small>{source.lastUpdated
        ? <time dateTime={source.lastUpdated}>最近更新 {formatTime(source.lastUpdated)}</time>
        : "尚无更新时间"}</small>
    </div>
  );
}

export function SecurityPage({
  snapshot,
  visibleSnapshot,
  onOpenApps,
  selectedAlertId,
  onOpenAlert,
  onCloseAlert,
  onDisposeAlert,
}: {
  snapshot: Snapshot;
  visibleSnapshot?: Snapshot;
  onOpenApps: () => void;
  selectedAlertId?: string;
  onOpenAlert: (finding: SecurityFinding) => void;
  onCloseAlert: () => void;
  onDisposeAlert: (finding: SecurityFinding, status: AlertDisposition) => void;
}) {
  const center = useMemo(
    () => securityCenter(visibleSnapshot || snapshot),
    [snapshot, visibleSnapshot],
  );
  const selectedFinding = useMemo(
    () => selectedAlertId
      ? securityCenter(snapshot).findings.find(finding => finding.id === selectedAlertId)
      : undefined,
    [selectedAlertId, snapshot],
  );
  const [tab, setTab] = useState<SecurityTab>("overview");
  const [query, setQuery] = useState("");
  const [level, setLevel] = useState<SecurityLevelFilter>("all");
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(securityPageSizes[0]);
  const listRef = useRef<HTMLDivElement>(null);
  const returnFindingID = useRef<string | undefined>(undefined);
  const previousSelectedAlertID = useRef(selectedAlertId);
  useEffect(() => {
    const previous = previousSelectedAlertID.current;
    previousSelectedAlertID.current = selectedAlertId;
    if (!selectedAlertId && previous) {
      const targetID = returnFindingID.current || previous;
      const target = Array.from(
        listRef.current?.querySelectorAll<HTMLElement>("[data-security-finding-id]") || [],
      ).find(element => element.dataset.securityFindingId === targetID);
      target?.focus();
    }
  }, [selectedAlertId]);
  const tabFindings = useMemo(() => (
    tab === "overview"
      ? center.findings
      : center.findings.filter(finding => finding.source === tab)
  ), [center.findings, tab]);
  const filteredFindings = useMemo(
    () => filterSecurityFindings(tabFindings, query, level),
    [level, query, tabFindings],
  );
  const totalPages = Math.max(1, Math.ceil(filteredFindings.length / pageSize));
  const currentPage = Math.min(page, totalPages);
  const visible = filteredFindings.slice((currentPage - 1) * pageSize, currentPage * pageSize);
  const hasFilters = Boolean(query.trim()) || level !== "all";
  const selectedSource = center.sources.find(source => source.source === tab);
  const pendingSkills = tab === "skill" ? pendingSkillCount(snapshot) : 0;

  const emptyTitle = hasFilters && tabFindings.length
    ? "没有符合搜索或筛选条件的线索"
    : tab === "overview"
    ? "目前没有需要你处理的安全线索"
    : tab === "regex"
      ? center.stats.regexHits
        ? "AI 对话内容中的命中会显示在这里"
        : "已经检查的 AI 内容暂未发现风险"
      : tab === "skill"
        ? pendingSkills
          ? snapshot.skill_scan.auto_scan
            ? `还有 ${pendingSkills} 个 AI 扩展等待检查`
            : `还有 ${pendingSkills} 个 AI 扩展等待手动扫描`
          : center.stats.skillTotal
            ? "已经检查的 AI 扩展暂未发现需要确认的风险"
          : "尚未发现可检查的 AI 扩展"
        : snapshot.gateway.configured === false
          ? "当前仅在本机运行"
          : center.stats.platformReviewed
            ? "综合分析已完成，暂未发现需要确认的问题"
            : "等待返回综合分析结果";

  const emptyDetail = hasFilters && tabFindings.length
    ? "可以换一个关键词，或清除风险级别筛选后重试。"
    : tab === "platform" && snapshot.gateway.configured === false
    ? "内容检查和 AI 扩展检查仍可独立工作。连上综合分析服务后，结合上下文得到的判断会显示在这里。"
    : tab === "skill" && pendingSkills > 0
    ? snapshot.skill_scan.auto_scan
      ? "已经找到了 AI 扩展，但还没有完成安全检查。名称、位置和所属应用可在“我的 AI 应用”中查看；检查完成前不能视为安全。"
      : snapshot.gateway.configured === false
        ? "Skill 扫描默认不会自动运行，因此目前只找到了 AI 扩展。请在“检查与修复”配置扫描引擎并点击“立即扫描”；检查完成前不能视为安全。"
        : "Skill 扫描默认不会自动运行，因此目前只找到了 AI 扩展。请在管理平台触发扫描；检查完成前不能视为安全。"
    : "这里只展示有依据的结果。没有结果不等于所有内容都绝对安全，检查范围与未完成项会在上方单独列出。";

  const clearFilters = () => {
    setQuery("");
    setLevel("all");
    setPage(1);
  };

  if (selectedAlertId) {
    return (
      <SecurityFindingDetailPage
        finding={selectedFinding}
        onBack={onCloseAlert}
        onDispose={onDisposeAlert}
      />
    );
  }

  return (
    <div ref={listRef} className="consumer-page activity-page security-page" data-testid="page-security">
      <header className="consumer-page-heading">
        <div>
          <span className="consumer-kicker">安全检查</span>
          <h1>看看 AI 接触的内容有没有风险</h1>
          <p>把发现的风险、原因和建议放在一起，方便你判断是否需要处理。</p>
        </div>
      </header>

      <section className="security-summary" aria-label="检查摘要" data-testid="security-summary">
        <div className={center.stats.attention ? "needs-attention" : ""}><span>需要关注</span><strong>{center.stats.attention}</strong><small>高风险 {center.stats.high} · 待确认 {center.stats.medium} · 未完成 {center.stats.incomplete}</small></div>
        <div><span>发现的风险线索</span><strong>{center.stats.regexHits}</strong><small>来自已经检查过的 AI 内容</small></div>
        <div><span>AI 扩展已检查</span><strong>{center.stats.skillChecked}<i> / {center.stats.skillTotal || 0}</i></strong><small>检查扩展声明的能力和行为</small></div>
        <div><span>综合分析已完成</span><strong>{center.stats.platformReviewed}</strong><small>结合上下文给出的判断</small></div>
      </section>

      <section className="security-source-grid" aria-label="三类安全检查">
        {center.sources.map(source => <SourceCard key={source.source} source={source} snapshot={snapshot} />)}
      </section>

      <div className="security-tabs" role="tablist" aria-label="安全检查来源">
        {([
          ["overview", securityTabLabels.overview, center.findings.length],
          ["regex", securityTabLabels.regex, center.sources.find(source => source.source === "regex")?.findingCount || 0],
          ["skill", securityTabLabels.skill, center.sources.find(source => source.source === "skill")?.findingCount || 0],
          ["platform", securityTabLabels.platform, center.sources.find(source => source.source === "platform")?.findingCount || 0],
        ] as Array<[SecurityTab, string, number]>).map(([value, label, count]) => {
          const skill = value === "skill" ? center.sources.find(source => source.source === "skill") : undefined;
          const waiting = skill ? pendingSkillCount(snapshot) : 0;
          return (
            <button
              type="button"
              role="tab"
              id={`security-tab-${value}`}
              aria-selected={tab === value}
              aria-controls="security-results-panel"
              tabIndex={tab === value ? 0 : -1}
              className={tab === value ? "active" : ""}
              onClick={() => {
                setTab(value);
                setPage(1);
              }}
              onKeyDown={event => handleTabKeyboard(
                event,
                ["overview", "regex", "skill", "platform"] as const,
                tab,
                next => {
                  setTab(next);
                  setPage(1);
                },
              )}
              key={value}
            >
              {label}<span>{count}</span>
              {waiting > 0 ? <em className="security-tab-note">{waiting} 待检查</em> : null}
            </button>
          );
        })}
      </div>

      {selectedSource ? (
        <div className="security-coverage-note">
          <strong>{securityTabLabels[selectedSource.source]}：</strong>
          共 {selectedSource.total} 项，{selectedSource.checked} 项已有结论，{selectedSource.needsAttention} 项命中或需要确认，{selectedSource.incomplete} 项未完成。命中表示值得复核的线索，不自动等于泄露或攻击已经发生。
        </div>
      ) : null}

      <div className="security-list-toolbar" data-testid="security-list-toolbar">
        <div className="security-list-summary" aria-live="polite">
          <strong>{securityTabLabels[tab]}</strong>
          <span data-testid="security-result-count">
            {hasFilters
              ? `筛选后 ${filteredFindings.length} / ${tabFindings.length} 条`
              : `共 ${tabFindings.length} 条`}
          </span>
        </div>
        <div className="security-list-controls">
          <div className="search-box security-search">
            <span aria-hidden="true">⌕</span>
            <input
              type="search"
              value={query}
              onChange={event => {
                setQuery(event.target.value);
                setPage(1);
              }}
              placeholder="搜索应用、目标、线索或依据"
              aria-label="搜索安全线索"
              data-testid="security-search"
            />
            {query ? (
              <button
                type="button"
                className="security-search-clear"
                onClick={() => {
                  setQuery("");
                  setPage(1);
                }}
                aria-label="清空搜索"
              >
                清除
              </button>
            ) : null}
          </div>
          <label className="security-level-filter">
            <span>风险级别</span>
            <select
              value={level}
              onChange={event => {
                setLevel(event.target.value as SecurityLevelFilter);
                setPage(1);
              }}
              aria-label="按风险级别筛选"
              data-testid="security-level-filter"
            >
              <option value="all">全部级别</option>
              {(["high", "medium", "attention", "low"] as const).map(value => (
                <option value={value} key={value}>{securityLevelLabel(value)}</option>
              ))}
            </select>
          </label>
        </div>
      </div>

      <div
        id="security-results-panel"
        role="tabpanel"
        aria-labelledby={`security-tab-${tab}`}
      >
      {visible.length ? (
        <>
          <div className="security-findings">
            {visible.map(finding => (
              <FindingCard
                finding={finding}
                onOpen={() => {
                  returnFindingID.current = finding.id;
                  onOpenAlert(finding);
                }}
                key={finding.id}
              />
            ))}
          </div>
          <div className="security-pagination">
            <Pagination
              page={currentPage}
              pages={totalPages}
              total={filteredFindings.length}
              pageSize={pageSize}
              pageSizes={securityPageSizes}
              onPageChange={setPage}
              onPageSizeChange={size => {
                setPageSize(size);
                setPage(1);
              }}
              testId="security-pagination"
            />
          </div>
        </>
      ) : (
        <section className="security-empty" data-testid="security-empty">
          <h2>{emptyTitle}</h2>
          <p>{emptyDetail}</p>
          {hasFilters ? (
            <button type="button" className="button button-secondary security-empty-clear" onClick={clearFilters}>
              清除搜索和筛选
            </button>
          ) : tab === "skill" && pendingSkills > 0 ? (
            <button
              type="button"
              className="button button-secondary security-empty-clear"
              onClick={onOpenApps}
            >
              查看 {pendingSkills} 个 AI 扩展
            </button>
          ) : null}
        </section>
      )}
      </div>

      <footer className="consumer-page-footer security-footnote">
        <div>
          <strong>如何理解这些结果？</strong>
          <span>内容检查、AI 扩展检查和综合分析使用不同依据，所以分开显示。发现风险线索需要复核，不等于已经发生泄露或攻击。</span>
        </div>
      </footer>
    </div>
  );
}
