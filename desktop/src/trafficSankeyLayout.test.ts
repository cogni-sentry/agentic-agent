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
});
