import { useEffect, useMemo, useState } from "react";
import type { KeyboardEvent as ReactKeyboardEvent } from "react";
import { formatBytes } from "../lib";
import {
  buildTrafficSankey,
  kindColors,
  routeColors,
  trafficKindLabels,
  type TrafficFlowInput,
  type TrafficMetric,
  type TrafficScope,
  type TrafficSankey,
} from "../trafficSankey";
import { layoutTrafficSankey } from "../trafficSankeyLayout";

function shortLabel(value: string, width: number): string {
  return value.length > width ? `${value.slice(0, width - 1)}…` : value;
}

function ScopeControl({
  scope,
  onChange,
}: {
  scope: TrafficScope;
  onChange: (scope: TrafficScope) => void;
}) {
  return (
    <div className="segmented sankey-scope" role="group" aria-label="会话范围">
      <button type="button" aria-pressed={scope === "ai"} className={scope === "ai" ? "active" : ""} onClick={() => onChange("ai")}>AI 网络会话</button>
      <button type="button" aria-pressed={scope === "all"} className={scope === "all" ? "active" : ""} onClick={() => onChange("all")}>全部网络会话</button>
    </div>
  );
}

function AttributionGapNotice({ model }: { model: TrafficSankey }) {
  if (!model.gaps.total) return null;
  const displayValue = (value: number) => model.metric === "bytes" ? formatBytes(value) : `${value} 条`;
  const fields = [
    model.gaps.app ? `来源 ${displayValue(model.gaps.app)}` : "",
    model.gaps.route ? `路由 ${displayValue(model.gaps.route)}` : "",
    model.gaps.target ? `目标 ${displayValue(model.gaps.target)}` : "",
  ].filter(Boolean);
  return (
    <div className="sankey-attribution-gap" role="status">
      <span aria-hidden="true">!</span>
      <div>
        <strong>{displayValue(model.gaps.total)} 缺少完整归属</strong>
        <p>这些记录仍计入总流量，但不参与链路图比较，避免残缺路径造成误导。</p>
      </div>
      <small>{fields.join(" · ")}</small>
    </div>
  );
}

export function TrafficSankeyChart({ flows = [] }: { flows?: TrafficFlowInput[] }) {
  const [scope, setScope] = useState<TrafficScope>("ai");
  const [requestedMetric, setRequestedMetric] = useState<TrafficMetric>("bytes");
  const [selectedFocus, setSelectedFocus] = useState<{ type: "node" | "edge"; id: string } | null>(null);
  const [hoverFocus, setHoverFocus] = useState<{ type: "node" | "edge"; id: string } | null>(null);
  const focus = hoverFocus || selectedFocus;
  const model = useMemo(() => buildTrafficSankey(flows, requestedMetric, scope), [flows, requestedMetric, scope]);
  useEffect(() => {
    if (!selectedFocus) return;
    const exists = selectedFocus.type === "node"
      ? model.nodes.some(node => node.id === selectedFocus.id)
      : model.edges.some(edge => edge.id === selectedFocus.id);
    if (!exists) setSelectedFocus(null);
  }, [model, selectedFocus]);
  const highlight = useMemo(() => {
    if (!focus) return null;
    const journeys = model.journeys.filter(journey => {
      if (focus.type === "node") return journey.app === focus.id || journey.route === focus.id || journey.target === focus.id;
      return `edge:${journey.app}:${journey.route}` === focus.id ||
        `edge:${journey.route}:${journey.target}` === focus.id;
    });
    const nodes = new Set<string>();
    const edges = new Set<string>();
    for (const journey of journeys) {
      nodes.add(journey.app);
      nodes.add(journey.route);
      nodes.add(journey.target);
      edges.add(`edge:${journey.app}:${journey.route}`);
      edges.add(`edge:${journey.route}:${journey.target}`);
    }
    return journeys.length ? { nodes, edges } : null;
  }, [focus, model]);

  const layout = useMemo(() => layoutTrafficSankey(model), [model]);

  const selectedNode = focus?.type === "node" ? layout.nodes.get(focus.id) : undefined;
  const selectedEdge = focus?.type === "edge" ? layout.edges.find(item => item.edge.id === focus.id) : undefined;
  const metricLabel = model.metric === "bytes" ? "总流量" : "总会话";
  const displayValue = (value: number) => model.metric === "bytes" ? formatBytes(value) : `${value} 条`;
  const clearFocus = () => {
    setSelectedFocus(null);
    setHoverFocus(null);
  };
  const toggleFocus = (next: { type: "node" | "edge"; id: string }) => {
    setSelectedFocus(current => (
      current?.type === next.type && current.id === next.id ? null : next
    ));
  };
  const focusKeyDown = (next: { type: "node" | "edge"; id: string }) => (event: ReactKeyboardEvent) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      toggleFocus(next);
    } else if (event.key === "Escape") {
      event.preventDefault();
      clearFocus();
    }
  };
  const kindCounts = useMemo(() => {
    const result: Record<string, number> = {};
    for (const node of model.nodes.filter(item => item.column === "target")) result[node.kind || "other"] = (result[node.kind || "other"] || 0) + node.value;
    return result;
  }, [model.nodes]);

  if (!model.total) {
    return (
      <div className="traffic-sankey" data-testid="traffic-sankey">
        <div className="sankey-toolbar">
          <div><strong>{scope === "ai" ? "AI 网络会话链路" : "全部网络会话链路"}</strong><span>本地应用 → 实际路由 → 网络目标</span></div>
          <div className="sankey-controls">
            <ScopeControl scope={scope} onChange={value => { setScope(value); clearFocus(); }} />
          </div>
        </div>
        <div className="sankey-empty">{scope === "ai" ? "当前没有已确认的 AI 网络会话，可切换到全部网络会话查看全部流量。" : "Guard 记录网络流量后，将在这里显示完整流量图。"}</div>
      </div>
    );
  }

  return (
    <div className="traffic-sankey" data-testid="traffic-sankey">
      <div className="sankey-toolbar">
        <div>
          <strong>{scope === "ai" ? "AI 网络会话链路" : "全部网络会话链路"}</strong>
          <span>{scope === "ai" ? "已确认 AI" : "24 小时全部"} · {metricLabel} {displayValue(model.total)}{model.gaps.total ? ` · 可绘制 ${displayValue(model.chartedTotal)}` : ""}{requestedMetric === "bytes" && model.metric === "sessions" ? " · 暂缺字节记录，已按连接数展示" : ""} · 点击节点锁定完整链路</span>
        </div>
        <div className="sankey-controls">
          <ScopeControl scope={scope} onChange={value => { setScope(value); clearFocus(); }} />
          <div className="segmented sankey-metric" role="group" aria-label="桑基图权重">
            <button type="button" aria-pressed={model.metric === "bytes"} className={model.metric === "bytes" ? "active" : ""} onClick={() => { setRequestedMetric("bytes"); clearFocus(); }}>按流量</button>
            <button type="button" aria-pressed={model.metric === "sessions"} className={model.metric === "sessions" ? "active" : ""} onClick={() => { setRequestedMetric("sessions"); clearFocus(); }}>按连接</button>
          </div>
        </div>
      </div>
      <AttributionGapNotice model={model} />
      {!model.chartedTotal ? (
        <div className="sankey-empty">已采集到流量，但当前记录缺少可绘制的应用、路由或目标归属。</div>
      ) : <>
      <div className={`sankey-focus-strip ${selectedNode || selectedEdge ? "active" : ""}`} aria-live="polite">
        {selectedNode ? (
          <><strong>{selectedNode.node.label}</strong><span>{selectedNode.node.detail} · {displayValue(selectedNode.node.value)}</span></>
        ) : selectedEdge ? (
          <><strong>{layout.nodes.get(selectedEdge.edge.source)?.node.label} → {layout.nodes.get(selectedEdge.edge.target)?.node.label}</strong><span>{displayValue(selectedEdge.edge.value)}</span></>
        ) : (
          <><strong>可绘制链路</strong><span>{model.nodes.filter(node => node.column === "app").length} 个应用 · {model.nodes.filter(node => node.column === "route").length} 条路由 · {model.nodes.filter(node => node.column === "target").length} 类目标</span></>
        )}
      </div>
      <div className="sankey-headings" aria-hidden="true"><span>本地 APP</span><span>路由</span><span>站点 / 智能体 / MCP / RAG</span></div>
      <div className="sankey-canvas">
        <svg className={highlight ? "has-focus" : ""} viewBox={`0 0 ${layout.width} ${layout.height}`} role="group" aria-label="可交互的本地应用、实际路由与网络目标流量桑基图" onMouseLeave={() => setHoverFocus(null)}>
          <g className="sankey-edges">
            {layout.edges.map(item => {
              const active = !highlight || highlight.edges.has(item.edge.id);
              const next = { type: "edge" as const, id: item.edge.id };
              const selected = selectedFocus?.type === "edge" && selectedFocus.id === item.edge.id;
              return (
                <path
                  key={item.edge.id}
                  d={item.d}
                  className={`sankey-flow ${active ? "active" : "dimmed"}`}
                  style={{ stroke: routeColors[item.edge.route] || "var(--muted)", strokeWidth: item.width }}
                  tabIndex={0}
                  role="button"
                  aria-pressed={selected}
                  onMouseEnter={() => setHoverFocus(next)}
                  onFocus={() => setHoverFocus(next)}
                  onBlur={() => setHoverFocus(null)}
                  onClick={() => toggleFocus(next)}
                  onKeyDown={focusKeyDown(next)}
                >
                  <title>{layout.nodes.get(item.edge.source)?.node.label} → {layout.nodes.get(item.edge.target)?.node.label} · {displayValue(item.edge.value)}</title>
                </path>
              );
            })}
          </g>
          <g className="sankey-nodes">
            {[...layout.nodes.values()].map(item => {
              const related = !highlight || highlight.nodes.has(item.node.id);
              const next = { type: "node" as const, id: item.node.id };
              const selected = selectedFocus?.type === "node" && selectedFocus.id === item.node.id;
              const color = item.node.column === "target"
                ? kindColors[item.node.kind || "other"]
                : item.node.column === "route"
                  ? routeColors[item.node.key] || "var(--muted)"
                  : "var(--accent)";
              const labelWidth = item.node.column === "app" ? 20 : item.node.column === "route" ? 17 : 34;
              const labelX = item.node.column === "target"
                ? item.x + item.width + 8
                : item.x - 8;
              return (
                <g
                  key={item.node.id}
                  className={`sankey-node ${related ? "active" : "dimmed"}`}
                  tabIndex={0}
                  role="button"
                  aria-pressed={selected}
                  aria-label={`${item.node.label} ${displayValue(item.node.value)}`}
                  onMouseEnter={() => setHoverFocus(next)}
                  onFocus={() => setHoverFocus(next)}
                  onBlur={() => setHoverFocus(null)}
                  onClick={() => toggleFocus(next)}
                  onKeyDown={focusKeyDown(next)}
                >
                  <rect
                    className="sankey-node-hit"
                    x={item.node.column === "app" ? 0 : item.node.column === "route" ? item.x - 160 : item.x + item.width}
                    y={item.y}
                    width={item.node.column === "app" ? item.x : item.node.column === "route" ? 160 : layout.width - item.x - item.width}
                    height={Math.max(12, item.height)}
                  />
                  <rect x={item.x} y={item.y} width={item.width} height={item.height} rx="3" style={{ fill: color }} />
                  <text
                    x={labelX}
                    y={item.y + item.height / 2 + 3}
                    textAnchor={item.node.column === "target" ? "start" : "end"}
                    className="sankey-node-label"
                  >
                    {shortLabel(item.node.label, labelWidth)}
                  </text>
                  {item.node.column === "target" ? (
                    <text x={layout.width - 8} y={item.y + item.height / 2 + 3} textAnchor="end" className="sankey-node-kind">
                      {trafficKindLabels[item.node.kind || "other"]}
                    </text>
                  ) : null}
                  <title>{item.node.label} · {item.node.detail} · {displayValue(item.node.value)}</title>
                </g>
              );
            })}
          </g>
        </svg>
      </div>
      <div className="sankey-kind-summary" aria-label="目标类别">
        {Object.entries(trafficKindLabels).filter(([kind]) => kindCounts[kind]).map(([kind, label]) => (
          <span key={kind}><i style={{ background: kindColors[kind] }} />{label}<strong>{model.metric === "bytes" ? formatBytes(kindCounts[kind]) : `${kindCounts[kind]} 条`}</strong></span>
        ))}
      </div>
      </>}
    </div>
  );
}
