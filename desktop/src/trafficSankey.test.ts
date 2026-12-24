import { describe, expect, it } from "vitest";
import { buildTrafficSankey, isIPAddressTarget } from "./trafficSankey";
import type { TrafficFlowInput } from "./trafficSankey";

const flows: TrafficFlowInput[] = [
  { app: "Codex", app_key: "codex", route: "local_ai_gateway", target: "api.deepseek.com", target_key: "api.deepseek.com", kind: "model", traffic_class: "ai", sessions: 2, active_sessions: 1, bytes: 500 },
  { app: "Cursor", app_key: "cursor", route: "local_ai_gateway", target: "mcp.local", target_key: "mcp.local", kind: "mcp", traffic_class: "ai", sessions: 1, active_sessions: 0, bytes: 200 },
  { app: "Claude", app_key: "claude", route: "local_ai_gateway", target: "rag.local", target_key: "rag.local", kind: "rag", traffic_class: "ai", sessions: 1, active_sessions: 0, bytes: 150 },
  { app: "Chrome", app_key: "chrome", route: "local_direct", target: "www.apple.com", target_key: "www.apple.com", kind: "site", traffic_class: "non_ai", sessions: 3, active_sessions: 0, bytes: 150 },
];

describe("traffic Sankey model", () => {
  it("keeps every byte and session through all three columns", () => {
    const chart = buildTrafficSankey(flows, "bytes");
    expect(chart.total).toBe(1000);
    for (const column of ["app", "route", "target"] as const) {
      expect(chart.nodes.filter(node => node.column === column).reduce((sum, node) => sum + node.value, 0)).toBe(1000);
    }
    expect(chart.edges.filter(edge => edge.fromColumn === "app").reduce((sum, edge) => sum + edge.value, 0)).toBe(1000);
    expect(chart.edges.filter(edge => edge.fromColumn === "route").reduce((sum, edge) => sum + edge.value, 0)).toBe(1000);
    expect(chart.nodes.filter(node => node.column === "target").map(node => node.kind)).toEqual(
      expect.arrayContaining(["model", "mcp", "rag", "site"]),
    );
  });

  it("switches weighting to session counts", () => {
    const chart = buildTrafficSankey(flows, "sessions");
    expect(chart.metric).toBe("sessions");
    expect(chart.total).toBe(7);
    expect(chart.nodes.find(node => node.column === "app" && node.label === "Chrome")?.value).toBe(3);
  });

  it("defaults the UI scope to AI and preserves full journeys for highlighting", () => {
    const chart = buildTrafficSankey(flows, "sessions", "ai");
    expect(chart.scope).toBe("ai");
    expect(chart.total).toBe(4);
    expect(chart.nodes.some(node => node.label === "Chrome")).toBe(false);
    expect(chart.journeys).toContainEqual(expect.objectContaining({
      app: "app:codex", route: "route:local_ai_gateway", target: "target:api.deepseek.com\u0000model", value: 2,
    }));
  });

  it("keeps direct IP targets visible outside the long-tail grouping", () => {
    const withSites: TrafficFlowInput[] = [
      ...Array.from({ length: 15 }, (_, index) => ({
        app: `App ${index}`, app_key: `app-${index}`, route: "local_direct",
        target: `site-${index}.example`, target_key: `site-${index}.example`,
        kind: "site", traffic_class: "non_ai", sessions: 10, active_sessions: 0, bytes: 100_000,
      })),
      {
        app: "企业微信", app_key: "wework", route: "local_direct",
        target: "203.0.113.39:993", target_key: "203.0.113.39:993",
        kind: "site", traffic_class: "non_ai", sessions: 1, active_sessions: 1, bytes: 128,
      },
    ];
    const chart = buildTrafficSankey(withSites, "bytes", "all");
    expect(isIPAddressTarget("203.0.113.39:993")).toBe(true);
    expect(isIPAddressTarget("site-1.example")).toBe(false);
    expect(chart.nodes).toContainEqual(expect.objectContaining({
      column: "target", label: "203.0.113.39:993", kind: "ip",
    }));
    expect(chart.nodes.some(node => node.label === "其他站点")).toBe(true);
  });
});
