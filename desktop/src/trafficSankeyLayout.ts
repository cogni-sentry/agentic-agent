import type { SankeyEdge, SankeyNode, TrafficSankey } from "./trafficSankey";

export const TRAFFIC_SANKEY_WIDTH = 1180;
export const TRAFFIC_SANKEY_MIN_HEIGHT = 430;
export const TRAFFIC_SANKEY_MIN_NODE_HEIGHT = 3;

const TOP = 46;
const BOTTOM = 18;
const GAP = 12;
const columns: Record<SankeyNode["column"], { x: number; width: number }> = {
  app: { x: 176, width: 14 },
  route: { x: 512, width: 16 },
  target: { x: 914, width: 18 },
};

export type LaidOutSankeyNode = {
  node: SankeyNode;
  x: number;
  y: number;
  width: number;
  height: number;
};

export type LaidOutSankeyEdge = {
  edge: SankeyEdge;
  d: string;
  width: number;
};

export type TrafficSankeyLayout = {
  width: number;
  height: number;
  nodes: Map<string, LaidOutSankeyNode>;
  edges: LaidOutSankeyEdge[];
};

/**
 * Computes a viewport large enough for the rendered nodes, not just their
 * proportional weights. Small nodes use a minimum interactive height; that
 * floor can make a skewed column taller than the raw weight allocation, so
 * the viewport must expand with the actual laid-out height.
 */
export function layoutTrafficSankey(model: TrafficSankey): TrafficSankeyLayout {
  if (!model.chartedTotal) {
    return {
      width: TRAFFIC_SANKEY_WIDTH,
      height: 360,
      nodes: new Map(),
      edges: [],
    };
  }
  const columnNodes = (["app", "route", "target"] as const).map(column => ({
    column,
    nodes: model.nodes.filter(node => node.column === column),
  }));
  const maxNodes = Math.max(1, ...columnNodes.map(column => column.nodes.length));
  const baseHeight = Math.max(
    TRAFFIC_SANKEY_MIN_HEIGHT,
    maxNodes * 36 + TOP + BOTTOM + 12,
  );
  const scale = (
    baseHeight - TOP - BOTTOM - GAP * Math.max(0, maxNodes - 1)
  ) / model.chartedTotal;
  const edgeWidth = (value: number) => Math.max(1, value * scale);
  const incomingWidth = new Map<string, number>();
  const outgoingWidth = new Map<string, number>();
  for (const edge of model.edges) {
    const width = edgeWidth(edge.value);
    outgoingWidth.set(edge.source, (outgoingWidth.get(edge.source) || 0) + width);
    incomingWidth.set(edge.target, (incomingWidth.get(edge.target) || 0) + width);
  }
  const nodeHeight = (node: SankeyNode) => Math.max(
    TRAFFIC_SANKEY_MIN_NODE_HEIGHT,
    node.value * scale,
    incomingWidth.get(node.id) || 0,
    outgoingWidth.get(node.id) || 0,
  );
  const laidOutHeight = (nodes: SankeyNode[]) => (
    nodes.reduce((sum, node) => sum + nodeHeight(node), 0) +
    GAP * Math.max(0, nodes.length - 1) +
    TOP + BOTTOM
  );
  const height = Math.ceil(Math.max(
    baseHeight,
    ...columnNodes.map(column => laidOutHeight(column.nodes)),
  ));
  const laidOut = new Map<string, LaidOutSankeyNode>();
  for (const { column, nodes } of columnNodes) {
    const totalHeight = nodes.reduce((sum, node) => (
      sum + nodeHeight(node)
    ), 0) + GAP * Math.max(0, nodes.length - 1);
    let y = TOP + Math.max(0, (height - TOP - BOTTOM - totalHeight) / 2);
    for (const node of nodes) {
      const height = nodeHeight(node);
      laidOut.set(node.id, {
        node,
        x: columns[column].x,
        y,
        width: columns[column].width,
        height,
      });
      y += height + GAP;
    }
  }
  const sourceCursor = new Map<string, number>();
  const targetCursor = new Map<string, number>();
  const nodeY = (id: string) => laidOut.get(id)?.y || TOP;
  const prepared: LaidOutSankeyEdge[] = [];
  for (const column of ["app", "route"] as const) {
    const x1 = columns[column].x + columns[column].width;
    const x2 = column === "app" ? columns.route.x : columns.target.x;
    const edges = model.edges
      .filter(edge => edge.fromColumn === column)
      .sort((left, right) => (
        nodeY(left.target) - nodeY(right.target) ||
        nodeY(left.source) - nodeY(right.source)
      ));
    for (const edge of edges) {
      const width = edgeWidth(edge.value);
      const sourceY = sourceCursor.get(edge.source) ?? nodeY(edge.source);
      const targetY = targetCursor.get(edge.target) ?? nodeY(edge.target);
      sourceCursor.set(edge.source, sourceY + width);
      targetCursor.set(edge.target, targetY + width);
      const middle = (x1 + x2) / 2;
      prepared.push({
        edge,
        width,
        d: `M ${x1} ${sourceY + width / 2} C ${middle} ${sourceY + width / 2}, ${middle} ${targetY + width / 2}, ${x2} ${targetY + width / 2}`,
      });
    }
  }
  return {
    width: TRAFFIC_SANKEY_WIDTH,
    height,
    nodes: laidOut,
    edges: prepared,
  };
}
