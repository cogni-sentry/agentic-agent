import { describe, expect, it } from "vitest";
import { buildTrafficSankey, type TrafficFlowInput } from "./trafficSankey";
import {
  layoutTrafficSankey,
  TRAFFIC_SANKEY_MIN_HEIGHT,
  TRAFFIC_SANKEY_MIN_NODE_HEIGHT,
} from "./trafficSankeyLayout";

describe("traffic Sankey layout", () => {
  it("expands the viewport so minimum-height long-tail nodes are never clipped", () => {
    const flows: TrafficFlowInput[] = [
      {
        app: "Codex",
        app_key: "codex",
        route: "local_ai_fallback",
        target: "api.deepseek.com",
        target_key: "api.deepseek.com",
        kind: "model",
        traffic_class: "ai",
        sessions: 1,
        active_sessions: 0,
        bytes: 100_000,
      },
      ...Array.from({ length: 13 }, (_, index) => ({
        app: "Codex",
        app_key: "codex",
        route: "local_ai_fallback",
        target: `tiny-${index}.example`,
        target_key: `tiny-${index}.example`,
        kind: "site",
        traffic_class: "ai" as const,
        sessions: 1,
        active_sessions: 0,
        bytes: 1,
      })),
    ];
    const model = buildTrafficSankey(flows, "bytes", "ai");
    const layout = layoutTrafficSankey(model);
    const maxNodes = Math.max(
      1,
      ...(["app", "route", "target"] as const).map(column => (
        model.nodes.filter(node => node.column === column).length
      )),
    );
    const countBasedHeight = Math.max(
      TRAFFIC_SANKEY_MIN_HEIGHT,
      maxNodes * 36 + 76,
    );

    expect(layout.height).toBeGreaterThan(countBasedHeight);
    for (const node of layout.nodes.values()) {
      expect(node.height).toBeGreaterThanOrEqual(TRAFFIC_SANKEY_MIN_NODE_HEIGHT);
      expect(node.y).toBeGreaterThanOrEqual(0);
      expect(node.y + node.height).toBeLessThanOrEqual(layout.height);
    }
  });

  it("never allocates more incoming or outgoing flow than a node can contain", () => {
    const routes = [
      "local_ai_gateway", "local_ai_fallback", "gateway",
      "fallback", "learned_direct",
    ];
    const model = buildTrafficSankey([
      {
        app: "Codex", app_key: "codex", route: routes[0],
        target: "large.example", target_key: "large.example",
        kind: "site", traffic_class: "ai", sessions: 1, active_sessions: 0,
        bytes: 1_000_000_000,
      },
      ...routes.map((route, index) => ({
        app: "Codex", app_key: "codex", route,
        target: `tiny-${index}.example`, target_key: `tiny-${index}.example`,
        kind: "site" as const, traffic_class: "ai" as const,
        sessions: 1, active_sessions: 0, bytes: 1,
      })),
    ], "bytes", "ai");
    const layout = layoutTrafficSankey(model);
    for (const node of layout.nodes.values()) {
      const incoming = layout.edges
        .filter(item => item.edge.target === node.node.id)
        .reduce((sum, item) => sum + item.width, 0);
      const outgoing = layout.edges
        .filter(item => item.edge.source === node.node.id)
        .reduce((sum, item) => sum + item.width, 0);
      expect(incoming).toBeLessThanOrEqual(node.height + 0.001);
      expect(outgoing).toBeLessThanOrEqual(node.height + 0.001);
    }
  });
});
