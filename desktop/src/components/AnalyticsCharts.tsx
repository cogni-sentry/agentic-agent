import { useState } from "react";
import { formatBytes } from "../lib";

type TrafficPoint = {
  start: string;
  ai: number;
  non_ai: number;
  bytes: number;
  ai_bytes: number;
};

export function TrafficTrendChart({ values, aiOnly = false }: { values: TrafficPoint[]; aiOnly?: boolean }) {
  const peak = Math.max(1, ...values.map(value => aiOnly ? value.ai : value.ai + value.non_ai));
  return (
    <div className="traffic-chart-wrap" data-testid="traffic-chart">
      <div className="traffic-chart-legend">
        <span><i className="series-ai" />{aiOnly ? "AI 模型请求" : "AI 网络会话"}</span>
        {!aiOnly ? <span><i className="series-non-ai" />非 AI 网络会话</span> : null}
      </div>
      <div className="traffic-chart" aria-label={aiOnly ? "过去 24 小时 AI 网络会话趋势" : "过去 24 小时 AI 与非 AI 网络会话趋势"}>
        {values.length ? values.map((value, index) => {
          const total = aiOnly ? value.ai : value.ai + value.non_ai;
          const height = total ? Math.max(5, total / peak * 100) : 2;
          const label = new Date(value.start).toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit", hour12: false });
          return (
            <div className="traffic-column" key={value.start} title={aiOnly
              ? `${label} · AI ${value.ai} 次 · ${formatBytes(value.ai_bytes)}`
              : `${label} · AI ${value.ai} · 非 AI ${value.non_ai} · ${formatBytes(value.bytes)}`}>
              <div className="traffic-bar" style={{ height: `${height}%` }}>
                {value.ai ? <i className="series-ai" style={{ flexGrow: value.ai }} /> : null}
                {!aiOnly && value.non_ai ? <i className="series-non-ai" style={{ flexGrow: value.non_ai }} /> : null}
              </div>
              {index % 3 === 0 || index === values.length - 1 ? <span>{label.slice(0, 2)}</span> : <span aria-hidden="true">&nbsp;</span>}
            </div>
          );
        }) : <div className="chart-empty">等待首批会话汇总</div>}
      </div>
    </div>
  );
}

export function TrafficMixDonut({
  ai,
  nonAI,
  bytes,
  aiBytes,
  aiOnly = false,
}: {
  ai: number;
  nonAI: number;
  bytes: number;
  aiBytes: number;
  aiOnly?: boolean;
}) {
  const total = aiOnly ? ai : ai + nonAI;
  const items = aiOnly ? [
    { label: "AI 模型请求", value: ai, tone: "ai", color: "var(--accent)" },
  ] : [
    { label: "AI 网络会话", value: ai, tone: "ai", color: "var(--accent)" },
    { label: "非 AI 网络会话", value: nonAI, tone: "non-ai", color: "var(--faint)" },
  ];
  let cursor = 0;
  const stops = items.flatMap(item => {
    const start = total > 0 ? cursor / total * 100 : 0;
    cursor += item.value;
    const end = total > 0 ? cursor / total * 100 : 0;
    return item.value > 0 ? [`${item.color} ${start}% ${end}%`] : [];
  });
  return (
    <div className="traffic-mix" data-testid="traffic-mix">
      <div
        className="mix-donut"
        style={{ background: stops.length ? `conic-gradient(${stops.join(", ")})` : "var(--canvas-deep)" }}
        role="img"
        aria-label={aiOnly
          ? `24 小时共 ${total} 次 AI 模型请求`
          : `24 小时共 ${total} 条网络会话，其中 AI ${ai} 条`}
      >
        <div><strong>{total}</strong><span>{aiOnly ? "AI 模型请求" : "网络会话"}</span></div>
      </div>
      <div className="traffic-mix-legend">
        {items.map(item => (
          <div key={item.tone}>
            <span><i style={{ background: item.color }} />{item.label}</span>
            <strong>{item.value}</strong>
            <small>{total ? `${Math.round(item.value / total * 100)}%` : "0%"}</small>
          </div>
        ))}
        <p>AI 流量 {formatBytes(aiBytes)}{aiOnly ? null : <><span>/</span> 总会话流量 {formatBytes(bytes)}</>}</p>
      </div>
    </div>
  );
}

export function TrafficVolumeChart({ values, aiOnly = false }: { values: TrafficPoint[]; aiOnly?: boolean }) {
  const width = 560;
  const height = 144;
  const top = 14;
  const bottom = 22;
  const usableHeight = height - top - bottom;
  const maximum = Math.max(0, ...values.flatMap(value => aiOnly ? [value.ai_bytes] : [value.bytes, value.ai_bytes]));
  const xFor = (index: number) => values.length > 1 ? 6 + index / (values.length - 1) * (width - 12) : width / 2;
  const yFor = (value: number) => top + usableHeight * (1 - (maximum > 0 ? Math.max(0, value) / maximum : 0));
  const line = (read: (value: TrafficPoint) => number) => values.map((value, index) => (
    `${index === 0 ? "M" : "L"} ${xFor(index).toFixed(1)} ${yFor(read(value)).toFixed(1)}`
  )).join(" ");
  const area = (read: (value: TrafficPoint) => number) => {
    if (!values.length) return "";
    const baseline = top + usableHeight;
    return `${line(read)} L ${xFor(values.length - 1).toFixed(1)} ${baseline} L ${xFor(0).toFixed(1)} ${baseline} Z`;
  };
  const labelIndexes = values.length
    ? [0, Math.floor((values.length - 1) / 2), values.length - 1].filter((value, index, all) => all.indexOf(value) === index)
    : [];
  return (
    <div className="traffic-volume" data-testid="traffic-volume-chart">
      <div className="traffic-volume-head">
        <div className="resource-chart-legend">
          {!aiOnly ? <span><i className="series-total" />全部流量</span> : null}
          <span><i className="series-ai" />AI 流量</span>
        </div>
        <span>峰值 {formatBytes(maximum)}</span>
      </div>
      {maximum > 0 ? (
        <svg className="traffic-volume-chart" viewBox={`0 0 ${width} ${height}`} role="img" aria-label={aiOnly ? "过去 24 小时 AI 流量" : "过去 24 小时总流量与 AI 流量"}>
          {[0, 50, 100].map(percent => {
            const y = top + usableHeight * (1 - percent / 100);
            return <line key={percent} x1="6" x2={width - 6} y1={y} y2={y} className="resource-grid" />;
          })}
          {!aiOnly ? <path d={area(value => value.bytes)} className="volume-area total" /> : null}
          <path d={area(value => value.ai_bytes)} className="volume-area ai" />
          {!aiOnly ? <path d={line(value => value.bytes)} className="volume-line total" /> : null}
          <path d={line(value => value.ai_bytes)} className="volume-line ai" />
          {labelIndexes.map(index => (
            <text key={index} x={xFor(index)} y={height - 4} textAnchor={index === 0 ? "start" : index === values.length - 1 ? "end" : "middle"}>
              {new Date(values[index].start).toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit", hour12: false })}
            </text>
          ))}
        </svg>
      ) : <div className="chart-empty traffic-volume-empty">有流量后生成体量趋势</div>}
    </div>
  );
}

type ResourcePoint = {
  start: string;
  cpu_percent: number;
  memory_bytes: number;
  memory_total_bytes: number;
  disk_used_bytes: number;
  disk_total_bytes: number;
  disk_percent: number;
};

export function ResourceTrendChart({ values, memoryLimitBytes = 500 * 1024 * 1024 }: { values: ResourcePoint[]; memoryLimitBytes?: number }) {
  const [hoverIndex, setHoverIndex] = useState<number | null>(null);
  const width = 560;
  const height = 142;
  const top = 10;
  const bottom = 22;
  const usableHeight = height - top - bottom;
  const xFor = (index: number) => values.length > 1 ? 6 + index / (values.length - 1) * (width - 12) : width / 2;
  const cpuQuotaPercent = (value: ResourcePoint) => value.cpu_percent / 20 * 100;
  const memoryQuotaPercent = (value: ResourcePoint) => value.memory_bytes / memoryLimitBytes * 100;
  const diskQuotaPercent = (value: ResourcePoint) => value.disk_used_bytes / (1024 ** 3) * 100;
  const yFor = (quotaPercent: number) =>
    top + usableHeight * (1 - Math.min(100, Math.max(0, quotaPercent)) / 100);
  const hovered = hoverIndex === null ? undefined : values[hoverIndex];
  const hoverX = hoverIndex === null || !values.length ? 0 : xFor(hoverIndex);
  const pathFor = (read: (value: ResourcePoint) => number) => {
    if (!values.length) return "";
    return values.map((value, index) => (
      `${index === 0 ? "M" : "L"} ${xFor(index).toFixed(1)} ${(top + usableHeight * (1 - Math.min(100, Math.max(0, read(value))) / 100)).toFixed(1)}`
    )).join(" ");
  };
  return (
    <div className="resource-chart-wrap" data-testid="resource-chart">
      <div className="resource-chart-legend">
        <span><i className="series-cpu" />CPU</span>
        <span><i className="series-memory" />内存</span>
        <span><i className="series-disk" />终端数据</span>
      </div>
      {values.length ? (
        <svg
          className="resource-chart"
          viewBox={`0 0 ${width} ${height}`}
          role="img"
          aria-label="最近 24 小时 CPU、内存与终端数据占用趋势"
          onMouseLeave={() => setHoverIndex(null)}
        >
          {[0, 25, 50, 75, 100].map(percent => {
            const y = top + usableHeight * (1 - percent / 100);
            return <line key={percent} x1="6" x2={width - 6} y1={y} y2={y} className="resource-grid" />;
          })}
          <path d={pathFor(cpuQuotaPercent)} className="resource-line series-cpu" />
          <path d={pathFor(memoryQuotaPercent)} className="resource-line series-memory" />
          <path d={pathFor(diskQuotaPercent)} className="resource-line series-disk" />
          {[0, Math.floor((values.length - 1) / 2), values.length - 1].filter((value, index, all) => all.indexOf(value) === index).map(index => (
            <text key={index} x={xFor(index)} y={height - 4} textAnchor={index === 0 ? "start" : index === values.length - 1 ? "end" : "middle"}>
              {new Date(values[index].start).toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit", hour12: false })}
            </text>
          ))}
          {hovered ? (
            <g className="resource-hover-layer" pointerEvents="none">
              <line className="resource-hover-guide" x1={hoverX} x2={hoverX} y1={top} y2={top + usableHeight} />
              <circle cx={hoverX} cy={yFor(cpuQuotaPercent(hovered))} r="3.2" className="resource-hover-dot series-cpu" />
              <circle cx={hoverX} cy={yFor(memoryQuotaPercent(hovered))} r="3.2" className="resource-hover-dot series-memory" />
              <circle cx={hoverX} cy={yFor(diskQuotaPercent(hovered))} r="3.2" className="resource-hover-dot series-disk" />
              <g transform={`translate(${Math.min(width - 196, Math.max(6, hoverX - 92))}, 4)`} data-testid="resource-tooltip">
                <rect width="190" height="50" rx="5" className="resource-tooltip-box" />
                <text x="8" y="14" className="resource-tooltip-time">
                  {new Date(hovered.start).toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit", hour12: false })}
                </text>
                <text x="8" y="26" className="resource-tooltip-cpu">CPU {(hovered.cpu_percent / 100).toFixed(3)} 核</text>
                <text x="8" y="37" className="resource-tooltip-memory">内存 {formatBytes(hovered.memory_bytes)}</text>
                <text x="8" y="48" className="resource-tooltip-disk">终端数据 {formatBytes(hovered.disk_used_bytes)}</text>
              </g>
            </g>
          ) : null}
          <rect
            x="0"
            y="0"
            width={width}
            height={height}
            className="resource-hover-capture"
            onMouseMove={event => {
              const bounds = event.currentTarget.getBoundingClientRect();
              const localX = (event.clientX - bounds.left) / Math.max(1, bounds.width) * width;
              const ratio = Math.min(1, Math.max(0, (localX - 6) / (width - 12)));
              setHoverIndex(Math.round(ratio * (values.length - 1)));
            }}
          />
        </svg>
      ) : <div className="chart-empty resource-empty">Guard 运行后将在此生成资源趋势</div>}
    </div>
  );
}

export function ResourceGaugeStrip({
  values,
}: {
  values: Array<{ label: string; value: number; display: string; detail: string; tone: "cpu" | "memory" | "disk" }>;
}) {
  const radius = 25;
  const circumference = 2 * Math.PI * radius;
  return (
    <div className="resource-gauges" data-testid="resource-gauges">
      {values.map(item => {
        const percent = Math.min(100, Math.max(0, item.value));
        return (
          <div className={`resource-gauge ${item.tone}`} key={item.tone}>
            <svg viewBox="0 0 64 64" role="img" aria-label={`${item.label} ${item.display}`}>
              <circle className="gauge-track" cx="32" cy="32" r={radius} />
              <circle
                className="gauge-value"
                cx="32"
                cy="32"
                r={radius}
                strokeDasharray={circumference.toFixed(1)}
                strokeDashoffset={(circumference * (1 - percent / 100)).toFixed(1)}
              />
              <text x="32" y="35" textAnchor="middle">{Math.round(percent)}%</text>
            </svg>
            <div><span>{item.label}</span><strong>{item.display}</strong>{item.detail ? <small>{item.detail}</small> : null}</div>
          </div>
        );
      })}
    </div>
  );
}

export function AssetDonut({
  values,
}: {
  values: Array<{ label: string; count: number; tone: string }>;
}) {
  const total = values.reduce((sum, item) => sum + item.count, 0);
  const colors: Record<string, string> = {
    agent: "var(--info)",
    mcp: "var(--tool)",
    skill: "var(--warn)",
    service: "var(--sky)",
    other: "var(--faint)",
  };
  let cursor = 0;
  const stops = values.flatMap(item => {
    const start = total > 0 ? cursor / total * 100 : 0;
    cursor += item.count;
    const end = total > 0 ? cursor / total * 100 : 0;
    return item.count > 0 ? [`${colors[item.tone] || colors.other} ${start}% ${end}%`] : [];
  });
  return (
    <div className="asset-donut-layout" data-testid="asset-donut">
      <div
        className="asset-donut"
        style={{ background: stops.length ? `conic-gradient(${stops.join(", ")})` : "var(--canvas-deep)" }}
        role="img"
        aria-label={`AI 资产共 ${total} 项`}
      >
        <div><strong>{total}</strong><span>已识别</span></div>
      </div>
      <div className="asset-donut-legend">
        {values.map(item => (
          <div key={item.tone}>
            <span><i style={{ background: colors[item.tone] || colors.other }} />{item.label}</span>
            <strong>{item.count}</strong>
          </div>
        ))}
      </div>
    </div>
  );
}

export function CoverageMeters({
  title,
  description,
  items,
}: {
  title: string;
  description?: string;
  items: Array<{ label: string; value: number; total: number; detail: string; tone: "good" | "info" | "warn" | "bad" }>;
}) {
  return (
    <div className="coverage-meters">
      <header><strong>{title}</strong>{description ? <span>{description}</span> : null}</header>
      <div className="coverage-meter-list">
        {items.map(item => {
          const percent = item.total > 0 ? Math.min(100, Math.max(0, item.value / item.total * 100)) : 0;
          return (
            <div className={`coverage-meter-item ${item.tone}`} key={item.label}>
              <div><span>{item.label}</span><strong>{item.value}{item.total ? ` / ${item.total}` : ""}</strong></div>
              <div className="coverage-meter-track" role="img" aria-label={`${item.label} ${Math.round(percent)}%`}>
                <i style={{ width: `${percent}%` }} />
              </div>
              <small>{item.detail} · {Math.round(percent)}%</small>
            </div>
          );
        })}
      </div>
    </div>
  );
}
