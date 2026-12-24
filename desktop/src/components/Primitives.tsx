import type { ReactNode } from "react";
import { currentLocale, translateText } from "../i18n";
import type { SortDirection } from "../lib";

export type Tone = "good" | "warn" | "bad" | "neutral" | "info";

export function Badge({ tone = "neutral", children }: { tone?: Tone; children: ReactNode }) {
  return <span className={`badge badge-${tone}`}>{children}</span>;
}

export function Metric({
  label,
  value,
  detail,
  tone = "neutral",
  testId,
}: {
  label: string;
  value: ReactNode;
  detail?: ReactNode;
  tone?: Tone;
  testId?: string;
}) {
  return (
    <div className={`metric metric-${tone}`} data-testid={testId}>
      <span className="metric-label">{label}</span>
      <strong className="metric-value">{value}</strong>
      {detail ? <span className="metric-detail">{detail}</span> : null}
    </div>
  );
}

export function Section({
  title,
  description,
  actions,
  children,
  className = "",
  testId,
}: {
  title: string;
  description?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
  testId?: string;
}) {
  return (
    <section className={`section ${className}`} data-testid={testId}>
      <header className="section-head">
        <div>
          <h2>{title}</h2>
          {description ? <p>{description}</p> : null}
        </div>
        {actions ? <div className="section-actions">{actions}</div> : null}
      </header>
      {children}
    </section>
  );
}

export function EmptyState({ title, detail, action }: { title: string; detail: string; action?: ReactNode }) {
  return (
    <div className="empty-state">
      <strong>{title}</strong>
      <span>{detail}</span>
      {action}
    </div>
  );
}

export function Spinner({ label = "正在加载" }: { label?: string }) {
  return (
    <span className="spinner-wrap" role="status">
      <span className="spinner" aria-hidden="true" />
      {label}
    </span>
  );
}

export function Switch({
  checked,
  onChange,
  label,
  disabled,
  testId,
}: {
  checked: boolean;
  onChange: (checked: boolean) => void;
  label: string;
  disabled?: boolean;
  testId?: string;
}) {
  return (
    <label className={`switch ${disabled ? "is-disabled" : ""}`} data-testid={testId ? `${testId}-control` : undefined}>
      <input
        type="checkbox"
        checked={checked}
        disabled={disabled}
        aria-label={label}
        onChange={event => onChange(event.target.checked)}
        data-testid={testId}
      />
      <span aria-hidden="true" />
      <em>{checked ? "启用" : "关闭"}</em>
    </label>
  );
}

export function Segmented<T extends string>({
  value,
  options,
  onChange,
  label,
}: {
  value: T;
  options: Array<{ value: T; label: string; count?: number }>;
  onChange: (value: T) => void;
  label: string;
}) {
  return (
    <div className="segmented" aria-label={label}>
      {options.map(option => (
        <button
          type="button"
          className={value === option.value ? "active" : ""}
          aria-pressed={value === option.value}
          onClick={() => onChange(option.value)}
          key={option.value}
          data-testid={`segment-${option.value}`}
        >
          {option.label}
          {typeof option.count === "number" ? <span>{option.count}</span> : null}
        </button>
      ))}
    </div>
  );
}

export function ActivityBars({ values }: { values: Array<{ label: string; sessions: number; bytes: number }> }) {
  const peak = Math.max(1, ...values.map(value => value.sessions));
  return (
    <div className="activity-chart" aria-label="最近十二小时网络会话趋势">
      {values.map(value => (
        <div className="activity-bar-wrap" key={value.label} title={`${value.label} · ${value.sessions} 个会话`}>
          <div className="activity-bar" style={{ height: `${Math.max(5, (value.sessions / peak) * 100)}%` }} />
          <span>{value.label.slice(0, 2)}</span>
        </div>
      ))}
    </div>
  );
}

export function Pagination({
  page,
  pages,
  total,
  pageSize,
  onPageChange,
  onPageSizeChange,
  testId,
  noun = "条",
  pageSizes = [10, 20, 50, 100],
}: {
  page: number;
  pages: number;
  total: number;
  pageSize: number;
  onPageChange: (page: number) => void;
  onPageSizeChange: (pageSize: number) => void;
  testId?: string;
  noun?: string;
  pageSizes?: number[];
}) {
  const safePages = Math.max(1, pages);
  const safePage = Math.min(Math.max(1, page), safePages);
  const locale = currentLocale();
  const totalLabel = locale === "en-US"
    ? `${total} ${translateText(noun, locale).trim()}`
    : `共 ${total} ${noun}`;
  const positionLabel = locale === "en-US"
    ? `Page ${safePage} / ${safePages}`
    : `第 ${safePage} / ${safePages} 页`;
  return (
    <div className="pagination" data-testid={testId}>
      <span className="pagination-total" data-i18n-skip>
        {totalLabel}
      </span>
      <label>
        每页
        <select
          value={pageSize}
          onChange={event => onPageSizeChange(Number(event.target.value))}
          aria-label="每页条数"
        >
          {pageSizes.map(size => <option value={size} key={size}>{size}</option>)}
        </select>
      </label>
      <span className="pagination-position" data-i18n-skip>
        {positionLabel}
      </span>
      <button type="button" className="button button-secondary" disabled={safePage <= 1} onClick={() => onPageChange(1)}>首页</button>
      <button type="button" className="button button-secondary" disabled={safePage <= 1} onClick={() => onPageChange(safePage - 1)}>上一页</button>
      <button type="button" className="button button-secondary" disabled={safePage >= safePages} onClick={() => onPageChange(safePage + 1)}>下一页</button>
      <button type="button" className="button button-secondary" disabled={safePage >= safePages} onClick={() => onPageChange(safePages)}>末页</button>
    </div>
  );
}

export function SortableHeader({
  label,
  sortKey,
  activeKey,
  direction,
  onSort,
}: {
  label: ReactNode;
  sortKey: string;
  activeKey: string;
  direction: SortDirection;
  onSort: (key: string, direction: SortDirection) => void;
}) {
  const active = activeKey === sortKey;
  const ariaSort = active ? (direction === "asc" ? "ascending" : "descending") : "none";
  return (
    <th aria-sort={ariaSort}>
      <button
        type="button"
        className={`sort-header ${active ? "active" : ""}`}
        onClick={() => onSort(sortKey, active && direction === "asc" ? "desc" : "asc")}
        data-testid={`sort-${sortKey}`}
      >
        <span>{label}</span>
        <span className="sort-indicator" aria-hidden="true">{active ? (direction === "asc" ? "↑" : "↓") : "↕"}</span>
      </button>
    </th>
  );
}
