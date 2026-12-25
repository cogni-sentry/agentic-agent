import { describe, expect, it } from "vitest";
import { assetCorrelation } from "./assetCorrelation";
import type { Asset } from "./types";

function asset(details: Record<string, string>): Asset {
  return { details } as Asset;
}

describe("asset deployment correlation", () => {
  it("presents mirrored MCP deployments across clients", () => {
    const result = assetCorrelation(asset({
      asset_lineage_id: "mcp_server:f86449ada5e36700",
      asset_lineage_kind: "mcp_server",
      deployment_state: "mirrored",
      deployment_clients: "Claude Code, Cursor, Claude Code",
      deployment_count: "2",
      variant_count: "1",
    }));
    expect(result).toMatchObject({
      state: "mirrored",
      label: "一致副本",
      tone: "good",
      kindLabel: "MCP Server",
      clients: ["Claude Code", "Cursor"],
      deploymentCount: 2,
      variantCount: 1,
    });
  });

  it("marks differing copies as variants and safely falls back on missing counts", () => {
    expect(assetCorrelation(asset({
      asset_lineage_id: "skill:1234",
      asset_lineage_kind: "skill",
      deployment_state: "variants",
      deployment_clients: "Codex, Qwen Code",
      deployment_count: "invalid",
      variant_count: "-2",
    }))).toMatchObject({
      state: "variants",
      label: "存在变体",
      tone: "warn",
      deploymentCount: 2,
      variantCount: 1,
    });
  });

  it("omits the section for older inventories without correlation fields", () => {
    expect(assetCorrelation(asset({ transport: "stdio" }))).toBeUndefined();
  });
});
