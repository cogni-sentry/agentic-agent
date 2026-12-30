import type { Snapshot } from "./types";
import {
  isUnknownTrafficTarget,
  normalizeTrafficTarget,
  sessionRouteLabel,
} from "./lib";

export type TrafficFlowInput = NonNullable<NonNullable<Snapshot["analytics"]>["traffic"]["flows"]>[number];
export type TrafficMetric = "bytes" | "sessions";
export type TrafficScope = "ai" | "all";
export type SankeyColumn = "app" | "route" | "target";

export type SankeyNode = {
  id: string;
  key: string;
  label: string;
  detail: string;
  column: SankeyColumn;
  value: number;
  kind?: string;
};

export type SankeyEdge = {
  id: string;
  source: string;
  target: string;
  fromColumn: SankeyColumn;
  value: number;
  route: string;
};

export type SankeyJourney = {
  app: string;
  route: string;
  target: string;
  value: number;
};

export type TrafficAttributionGap = {
  total: number;
  app: number;
  route: number;
  target: number;
};

export type TrafficSankey = {
  nodes: SankeyNode[];
  edges: SankeyEdge[];
  journeys: SankeyJourney[];
  /** Scoped traffic, including records that cannot be drawn as a complete path. */
  total: number;
  /** Traffic represented by nodes and edges in the diagram. */
  chartedTotal: number;
  gaps: TrafficAttributionGap;
  metric: TrafficMetric;
  scope: TrafficScope;
};

export const trafficKindLabels: Record<string, string> = {
  agent: "智能体",
  mcp: "MCP",
  rag: "RAG",
  model: "模型服务",
  ai_service: "AI 服务",
  ip: "IP 直连",
  site: "站点",
  unknown: "归属待识别",
  other: "其他",
};

export const routeColors: Record<string, string> = {
  local_ai_gateway: "var(--accent)",
  gateway: "var(--accent)",
  local_ai_fallback: "var(--info)",
  fallback: "var(--info)",
  local_history: "var(--tool)",
  local_direct: "var(--faint)",
  direct: "var(--faint)",
  learned_direct: "var(--sky)",
  certificate_bypass: "var(--warn)",
  blocked: "var(--bad)",
};

export const kindColors: Record<string, string> = {
  agent: "var(--accent)",
  mcp: "var(--tool)",
  rag: "var(--warn)",
  model: "var(--info)",
  ai_service: "var(--sky)",
  ip: "var(--sky)",
  site: "var(--faint)",
  unknown: "var(--muted)",
  other: "var(--muted)",
};

function weightOf(flow: TrafficFlowInput, metric: TrafficMetric): number {
  return Math.max(0, Number(metric === "bytes" ? flow.bytes : flow.sessions) || 0);
}

function addWeight(map: Map<string, { label: string; detail?: string; kind?: string; value: number }>, key: string, value: number, label: string, detail?: string, kind?: string) {
  const current = map.get(key);
  if (current) current.value += value;
  else map.set(key, { label, detail, kind, value });
}

export function isIPAddressTarget(value: string): boolean {
  const trimmed = value.trim();
  const ipv4 = /^(\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?$/;
  if (ipv4.test(trimmed)) {
    const host = trimmed.replace(/:\d+$/, "");
    return host.split(".").every(part => Number(part) >= 0 && Number(part) <= 255);
  }
  const ipv6 = trimmed.startsWith("[")
    ? /^\[[0-9a-f:]+\](?::\d{1,5})?$/i.test(trimmed)
    : /^[0-9a-f:]+$/i.test(trimmed) && (trimmed.match(/:/g)?.length || 0) >= 2;
  return ipv6;
}

function topKeys<T extends { key: string; value: number }>(items: T[], limit: number): Set<string> {
  return new Set([...items].sort((left, right) => right.value - left.value).slice(0, limit).map(item => item.key));
}

function missingLabel(value: string | undefined, placeholders: string[]): boolean {
  const normalized = (value || "").trim().toLowerCase();
  return normalized === "" || placeholders.includes(normalized);
}

export function buildTrafficSankey(
  input: TrafficFlowInput[] = [],
  requestedMetric: TrafficMetric = "bytes",
  scope: TrafficScope = "all",
): TrafficSankey {
  const scoped = scope === "ai" ? input.filter(flow => flow.traffic_class === "ai") : input;
  const bytes = scoped.reduce((sum, flow) => sum + Math.max(0, flow.bytes || 0), 0);
  const sessions = scoped.reduce((sum, flow) => sum + Math.max(0, flow.sessions || 0), 0);
  const metric: TrafficMetric = requestedMetric === "bytes" && bytes === 0 && sessions > 0 ? "sessions" : requestedMetric;
  const weighted = scoped.map(flow => ({ ...flow, weight: weightOf(flow, metric) })).filter(flow => flow.weight > 0);
  const total = weighted.reduce((sum, flow) => sum + flow.weight, 0);
  const gaps: TrafficAttributionGap = { total: 0, app: 0, route: 0, target: 0 };
  const flows = weighted.filter(flow => {
    const app = missingLabel(flow.app_key, ["unknown"]) ||
      missingLabel(flow.app, ["unknown", "未知应用", "来源待识别"]);
    const route = missingLabel(flow.route, ["unknown"]);
    const target = isUnknownTrafficTarget(flow.target_key) ||
      isUnknownTrafficTarget(flow.target);
    if (!app && !route && !target) return true;
    gaps.total += flow.weight;
    if (app) gaps.app += flow.weight;
    if (route) gaps.route += flow.weight;
    if (target) gaps.target += flow.weight;
    return false;
  });
  const chartedTotal = flows.reduce((sum, flow) => sum + flow.weight, 0);
  if (!total) {
    return { nodes: [], edges: [], journeys: [], total: 0, chartedTotal: 0, gaps, metric, scope };
  }

  const appTotals = new Map<string, { label: string; detail?: string; kind?: string; value: number }>();
  const routeTotals = new Map<string, { label: string; detail?: string; kind?: string; value: number }>();
  const targetTotals = new Map<string, { label: string; detail?: string; kind?: string; value: number }>();
  for (const flow of flows) {
    const target = normalizeTrafficTarget(flow.target);
    const effectiveKind = isIPAddressTarget(target) ? "ip" : flow.kind;
    addWeight(appTotals, flow.app_key || flow.app, flow.weight, flow.app || "未知应用");
    addWeight(routeTotals, flow.route || "direct", flow.weight, sessionRouteLabel(flow.route));
    addWeight(targetTotals, `${target || flow.target_key}\u0000${effectiveKind}`, flow.weight, target || "未知目标", undefined, effectiveKind);
  }
  const topApps = topKeys([...appTotals].map(([key, item]) => ({ key, value: item.value })), 7);
  const allRoutes = [...routeTotals].map(([key, item]) => ({ key, value: item.value }));
  const topRoutes = topKeys(allRoutes, 7);
  const rankedTargets = [...targetTotals]
    .map(([key, item]) => ({ key, value: item.value, kind: item.kind }))
    .sort((left, right) => right.value - left.value);
  const topTargets = new Set(rankedTargets.slice(0, 12).map(item => item.key));
  // Keep direct-IP connections visible outside a long site tail, without
  // allowing an ephemeral-IP burst to grow the diagram without bound.
  for (const item of rankedTargets.filter(item => item.kind === "ip" && !topTargets.has(item.key)).slice(0, 4)) {
    topTargets.add(item.key);
  }

  const apps = new Map<string, { label: string; detail?: string; kind?: string; value: number }>();
  const routes = new Map<string, { label: string; detail?: string; kind?: string; value: number }>();
  const targets = new Map<string, { label: string; detail?: string; kind?: string; value: number }>();
  const edgeWeights = new Map<string, { app: string; route: string; target: string; routeCode: string; value: number }>();
  for (const flow of flows) {
    const target = normalizeTrafficTarget(flow.target);
    const effectiveKind = isIPAddressTarget(target) ? "ip" : flow.kind;
    const appKey = flow.app_key || flow.app;
    const appBucket = topApps.has(appKey) ? appKey : "__other_apps__";
    const appLabel = topApps.has(appKey) ? appTotals.get(appKey)!.label : "其他应用";

    const routeKey = flow.route || "direct";
    const routeBucket = topRoutes.has(routeKey) ? routeKey : "__other_routes__";
    const routeLabel = topRoutes.has(routeKey) ? sessionRouteLabel(routeKey) : "其他路由";

    const targetKey = `${target || flow.target_key}\u0000${effectiveKind}`;
    const targetBucket = topTargets.has(targetKey) ? targetKey : `__other_targets__:${effectiveKind || "other"}`;
    const targetLabel = topTargets.has(targetKey)
      ? targetTotals.get(targetKey)!.label
      : `其他${trafficKindLabels[effectiveKind] || trafficKindLabels.other}`;

    addWeight(apps, appBucket, flow.weight, appLabel);
    addWeight(routes, routeBucket, flow.weight, routeLabel);
    addWeight(targets, targetBucket, flow.weight, targetLabel, trafficKindLabels[effectiveKind] || trafficKindLabels.other, effectiveKind);
    const edgeKey = `${appBucket}\u0000${routeBucket}\u0000${targetBucket}`;
    const current = edgeWeights.get(edgeKey);
    if (current) current.value += flow.weight;
    else edgeWeights.set(edgeKey, { app: appBucket, route: routeBucket, target: targetBucket, routeCode: routeKey, value: flow.weight });
  }

  const routeOrder = new Map(["local_ai_gateway", "local_ai_fallback", "local_history", "gateway", "fallback", "learned_direct", "local_direct", "direct", "certificate_bypass", "blocked", "__other_routes__"].map((key, index) => [key, index]));
  const kindOrder = new Map(["agent", "mcp", "rag", "model", "ai_service", "ip", "site", "unknown", "other"].map((key, index) => [key, index]));
  const nodes: SankeyNode[] = [
    ...[...apps].sort(([, left], [, right]) => right.value - left.value).map(([key, item]) => ({
      id: `app:${key}`, key, label: item.label, detail: "本地应用", column: "app" as const, value: item.value,
    })),
    ...[...routes].sort(([leftKey, left], [rightKey, right]) =>
      (routeOrder.get(leftKey) ?? 99) - (routeOrder.get(rightKey) ?? 99) || right.value - left.value).map(([key, item]) => ({
      id: `route:${key}`, key, label: item.label, detail: "流量路由", column: "route" as const, value: item.value,
    })),
    ...[...targets].sort(([, left], [, right]) =>
      (kindOrder.get(left.kind || "other") ?? 99) - (kindOrder.get(right.kind || "other") ?? 99) || right.value - left.value).map(([key, item]) => ({
      id: `target:${key}`, key, label: item.label, detail: item.detail || "目标", kind: item.kind, column: "target" as const, value: item.value,
    })),
  ];
  const edges: SankeyEdge[] = [];
  const journeys: SankeyJourney[] = [];
  const appRoute = new Map<string, { app: string; route: string; routeCode: string; value: number }>();
  const routeTarget = new Map<string, { route: string; target: string; routeCode: string; value: number }>();
  for (const edge of edgeWeights.values()) {
    const firstKey = `${edge.app}\u0000${edge.route}`;
    const first = appRoute.get(firstKey);
    if (first) first.value += edge.value;
    else appRoute.set(firstKey, { app: edge.app, route: edge.route, routeCode: edge.routeCode, value: edge.value });
    const secondKey = `${edge.route}\u0000${edge.target}`;
    const second = routeTarget.get(secondKey);
    if (second) second.value += edge.value;
    else routeTarget.set(secondKey, { route: edge.route, target: edge.target, routeCode: edge.routeCode, value: edge.value });
  }
  for (const edge of appRoute.values()) {
    const routeCode = edge.route.startsWith("__") ? "other" : edge.routeCode;
    edges.push({
      id: `edge:app:${edge.app}:route:${edge.route}`,
      source: `app:${edge.app}`, target: `route:${edge.route}`,
      fromColumn: "app", value: edge.value, route: routeCode,
    });
  }
  for (const edge of routeTarget.values()) {
    const routeCode = edge.route.startsWith("__") ? "other" : edge.routeCode;
    edges.push({
      id: `edge:route:${edge.route}:target:${edge.target}`,
      source: `route:${edge.route}`, target: `target:${edge.target}`,
      fromColumn: "route", value: edge.value, route: routeCode,
    });
  }
  for (const edge of edgeWeights.values()) {
    journeys.push({
      app: `app:${edge.app}`,
      route: `route:${edge.route}`,
      target: `target:${edge.target}`,
      value: edge.value,
    });
  }
  return { nodes, edges, journeys, total, chartedTotal, gaps, metric, scope };
}
