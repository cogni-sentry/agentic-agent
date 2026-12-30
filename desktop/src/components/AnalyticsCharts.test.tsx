import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import {
  ResourceGaugeStrip,
  ResourceTrendChart,
  TrafficTrendChart,
  resourceAxisMaximum,
} from "./AnalyticsCharts";

describe("terminal analytics charts", () => {
  it("shows budget overruns instead of clamping them to 100%", () => {
    const gauge = renderToStaticMarkup(
      <ResourceGaugeStrip values={[
        { label: "CPU", value: 378, display: "0.757 核", detail: "产品预算 0.2 核", tone: "cpu" },
      ]} />,
    );
    expect(gauge).toContain("378%");
    expect(gauge).toContain("产品预算 0.2 核");
    expect(gauge).toContain("over-budget");
  });

  it("expands the resource axis and breaks sparse history across missing buckets", () => {
    const points = [
      {
        start: "2026-12-30T00:00:00Z", cpu_percent: 75.65, memory_bytes: 100,
        memory_total_bytes: 1024, disk_used_bytes: 200, disk_total_bytes: 1024,
        disk_percent: 20,
      },
      {
        start: "2026-12-30T03:00:00Z", cpu_percent: 10, memory_bytes: 120,
        memory_total_bytes: 1024, disk_used_bytes: 220, disk_total_bytes: 1024,
        disk_percent: 21,
      },
    ];
    expect(resourceAxisMaximum(points)).toBe(400);
    const chart = renderToStaticMarkup(<ResourceTrendChart values={points} />);
    expect(chart).toContain("纵轴上限 400%");
    expect(chart).toContain("100% 产品预算");
    expect((chart.match(/resource-line series-cpu/g) || []).length).toBe(1);
    expect(chart).toMatch(/<path d="M [^"]+ M [^"]+" class="resource-line series-cpu"/);
  });

  it("uses an empty state for an all-zero hourly series and keeps session terminology", () => {
    const chart = renderToStaticMarkup(<TrafficTrendChart
      aiOnly
      values={[{
        start: "2026-12-30T00:00:00Z", ai: 0, non_ai: 0,
        bytes: 0, ai_bytes: 0,
      }]}
    />);
    expect(chart).toContain("等待首批会话汇总");
    expect(chart).toContain("AI 网络会话");
    expect(chart).not.toContain("AI 模型请求");
  });
});
