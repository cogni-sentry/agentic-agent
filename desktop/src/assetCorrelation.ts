import type { Asset } from "./types";

export type AssetCorrelationView = {
  state: "single" | "mirrored" | "variants";
  label: string;
  tone: "good" | "info" | "warn";
  kind: string;
  kindLabel: string;
  clients: string[];
  deploymentCount: number;
  variantCount: number;
  lineageId: string;
};

function countValue(value: string | undefined, fallback: number): number {
  const parsed = Number.parseInt((value || "").trim(), 10);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : fallback;
}

export function assetCorrelation(asset: Asset): AssetCorrelationView | undefined {
  const details = asset.details || {};
  const rawState = (details.deployment_state || "").trim().toLowerCase();
  if (!rawState && !details.asset_lineage_id && !details.deployment_clients) return undefined;
  const state = rawState === "mirrored" || rawState === "variants" ? rawState : "single";
  const clients = Array.from(new Set(
    (details.deployment_clients || "")
      .split(",")
      .map(client => client.trim())
      .filter(Boolean),
  ));
  const kind = (details.asset_lineage_kind || "").trim();
  const kindLabel = kind === "mcp_server"
    ? "MCP Server"
    : kind === "skill"
      ? "Skill"
      : kind.startsWith("artifact:")
        ? "可编程资产"
        : kind || "AI 资产";
  return {
    state,
    label: state === "mirrored" ? "一致副本" : state === "variants" ? "存在变体" : "单点部署",
    tone: state === "variants" ? "warn" : state === "mirrored" ? "good" : "info",
    kind,
    kindLabel,
    clients,
    deploymentCount: countValue(details.deployment_count, Math.max(clients.length, 1)),
    variantCount: countValue(details.variant_count, 1),
    lineageId: (details.asset_lineage_id || "").trim(),
  };
}
