import { useMemo, useState } from "react";
import { formatBytes } from "../lib";
import {
  buildTrafficSankey,
  kindColors,
  routeColors,
  trafficKindLabels,
  type SankeyEdge,
  type SankeyNode,
  type TrafficFlowInput,
  type TrafficMetric,
  type TrafficScope,
} from "../trafficSankey";

const WIDTH = 1180;
const TOP = 46;
const BOTTOM = 18;
const GAP = 12;
const columns: Record<SankeyNode["column"], { x: number; width: number }> = {
  app: { x: 176, width: 14 },
  route: { x: 512, width: 16 },
  target: { x: 914, width: 18 },
};

type LaidOut = {
  node: SankeyNode;
  x: number;
  y: number;
  width: number;
  height: number;
};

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
      <button type="button" className={scope === "ai" ? "active" : ""} onClick={() => onChange("ai")}>AI 网络会话</button>
      <button type="button" className={scope === "all" ? "active" : ""} onClick={() => onChange("all")}>全部网络会话</button>
    </div>
  );
}

export function TrafficSankeyChart({ flows = [] }: { flows?: TrafficFlowInput[] }) {
  const [scope, setScope] = useState<TrafficScope>("ai");
  const [requestedMetric, setRequestedMetric] = useState<TrafficMetric>("bytes");
  const [focus, setFocus] = useState<{ type: "node" | "edge"; id: string } | null>(null);
  const model = useMemo(() => buildTrafficSankey(flows, requestedMetric, scope), [flows, requestedMetric, scope]);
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
    return { nodes, edges };
  }, [focus, model]);

  const layout = useMemo(() => {
    if (!model.total) return { height: 360, nodes: new Map<string, LaidOut>(), edges: [] as Array<{ edge: SankeyEdge; d: string; width: number }> };
    const maxNodes = Math.max(1, ...(["app", "route", "target"] as const).map(column => model.nodes.filter(node => node.column === column).length));
    const height = Math.max(430, maxNodes * 36 + 76);
    const scale = (height - TOP - BOTTOM - GAP * (maxNodes - 1)) / model.total;
    const laidOut = new Map<string, LaidOut>();
    for (const column of ["app", "route", "target"] as const) {
      const nodes = model.nodes.filter(node => node.column === column);
      const totalHeight = nodes.reduce((sum, node) => sum + node.value * scale, 0) + GAP * Math.max(0, nodes.length - 1);
      let y = TOP + Math.max(0, (height - TOP - BOTTOM - totalHeight) / 2);
      for (const node of nodes) {
        const nodeHeight = Math.max(3, node.value * scale);
        laidOut.set(node.id, {
          node, x: columns[column].x, y, width: columns[column].width, height: nodeHeight,
        });
        y += nodeHeight + GAP;
      }
    }
    const outgoing = new Map<string, SankeyEdge[]>();
    const incoming = new Map<string, SankeyEdge[]>();
    for (const edge of model.edges) {
      outgoing.set(edge.source, [...(outgoing.get(edge.source) || []), edge]);
      incoming.set(edge.target, [...(incoming.get(edge.target) || []), edge]);
    }
    const sourceCursor = new Map<string, number>();
    const targetCursor = new Map<string, number>();
    const nodeY = (id: string) => laidOut.get(id)?.y || TOP;
    const prepared: Array<{ edge: SankeyEdge; width: number; d: string }> = [];
    for (const column of ["app", "route"] as const) {
      const x1 = columns[column].x + columns[column].width;
      const x2 = column === "app" ? columns.route.x : columns.target.x;
      const edges = model.edges.filter(edge => edge.fromColumn === column).sort((left, right) =>
        nodeY(left.target) - nodeY(right.target) || nodeY(left.source) - nodeY(right.source));
      for (const edge of edges) {
        const width = Math.max(1, edge.value * scale);
        const sourceY = sourceCursor.get(edge.source) ?? nodeY(edge.source);
        const targetY = targetCursor.get(edge.target) ?? nodeY(edge.target);
        sourceCursor.set(edge.source, sourceY + width);
        targetCursor.set(edge.target, targetY + width);
        const middle = (x1 + x2) / 2;
        prepared.push({
          edge, width,
          d: `M ${x1} ${sourceY + width / 2} C ${middle} ${sourceY + width / 2}, ${middle} ${targetY + width / 2}, ${x2} ${targetY + width / 2}`,
        });
      }
    }
    return { height, nodes: laidOut, edges: prepared };
  }, [model]);

  const selectedNode = focus?.type === "node" ? layout.nodes.get(focus.id) : undefined;
  const selectedEdge = focus?.type === "edge" ? layout.edges.find(item => item.edge.id === focus.id) : undefined;
  const metricLabel = model.metric === "bytes" ? "总流量" : "总会话";
  const displayValue = (value: number) => model.metric === "bytes" ? formatBytes(value) : `${value} 条`;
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
            <ScopeControl scope={scope} onChange={value => { setScope(value); setFocus(null); }} />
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
          <span>{scope === "ai" ? "已确认 AI" : "全部保留"} · {metricLabel} {model.metric === "bytes" ? formatBytes(model.total) : `${model.total} 条连接`} · 点击节点高亮完整链路</span>
        </div>
        <div className="sankey-controls">
          <ScopeControl scope={scope} onChange={value => { setScope(value); setFocus(null); }} />
          <div className="segmented sankey-metric" role="group" aria-label="桑基图权重">
            <button type="button" className={requestedMetric === "bytes" ? "active" : ""} onClick={() => { setRequestedMetric("bytes"); setFocus(null); }}>按流量</button>
            <button type="button" className={requestedMetric === "sessions" ? "active" : ""} onClick={() => { setRequestedMetric("sessions"); setFocus(null); }}>按连接</button>
          </div>
        </div>
      </div>
      <div className={`sankey-focus-strip ${selectedNode || selectedEdge ? "active" : ""}`} aria-live="polite">
        {selectedNode ? (
          <><strong>{selectedNode.node.label}</strong><span>{selectedNode.node.detail} · {displayValue(selectedNode.node.value)}</span></>
        ) : selectedEdge ? (
          <><strong>{layout.nodes.get(selectedEdge.edge.source)?.node.label} → {layout.nodes.get(selectedEdge.edge.target)?.node.label}</strong><span>{displayValue(selectedEdge.edge.value)}</span></>
        ) : (
          <><strong>全部保留流量</strong><span>{model.nodes.filter(node => node.column === "app").length} 个应用 · {model.nodes.filter(node => node.column === "route").length} 条路由 · {model.nodes.filter(node => node.column === "target").length} 类目标</span></>
        )}
      </div>
      <div className="sankey-headings" aria-hidden="true"><span>本地 APP</span><span>路由</span><span>站点 / 智能体 / MCP / RAG</span></div>
      <div className="sankey-canvas">
        <svg className={focus ? "has-focus" : ""} viewBox={`0 0 ${WIDTH} ${layout.height}`} role="img" aria-label="本地应用经实际路由到达站点和 AI 资产类别的流量桑基图" onMouseLeave={() => setFocus(null)}>
          <g className="sankey-edges">
            {layout.edges.map(item => {
              const active = !highlight || highlight.edges.has(item.edge.id);
              return (
                <path
                  key={item.edge.id}
                  d={item.d}
                  className={`sankey-flow ${active ? "active" : "dimmed"}`}
                  style={{ stroke: routeColors[item.edge.route] || "var(--muted)", strokeWidth: item.width }}
                  tabIndex={0}
                  onMouseEnter={() => setFocus({ type: "edge", id: item.edge.id })}
                  onFocus={() => setFocus({ type: "edge", id: item.edge.id })}
                  onBlur={() => setFocus(null)}
                  onClick={() => setFocus({ type: "edge", id: item.edge.id })}
                >
                  <title>{layout.nodes.get(item.edge.source)?.node.label} → {layout.nodes.get(item.edge.target)?.node.label} · {displayValue(item.edge.value)}</title>
                </path>
              );
            })}
          </g>
          <g className="sankey-nodes">
            {[...layout.nodes.values()].map(item => {
              const related = !highlight || highlight.nodes.has(item.node.id);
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
                  aria-label={`${item.node.label} ${displayValue(item.node.value)}`}
                  onMouseEnter={() => setFocus({ type: "node", id: item.node.id })}
                  onFocus={() => setFocus({ type: "node", id: item.node.id })}
                  onBlur={() => setFocus(null)}
                  onClick={() => setFocus({ type: "node", id: item.node.id })}
                >
                  <rect
                    className="sankey-node-hit"
                    x={item.node.column === "app" ? 0 : item.node.column === "route" ? item.x - 160 : item.x + item.width}
                    y={item.y}
                    width={item.node.column === "app" ? item.x : item.node.column === "route" ? 160 : WIDTH - item.x - item.width}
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
                    <text x={WIDTH - 8} y={item.y + item.height / 2 + 3} textAnchor="end" className="sankey-node-kind">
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
    </div>
  );
}
