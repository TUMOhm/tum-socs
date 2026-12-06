// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import type { AttackGraphData, AttackGraphEdge, AttackGraphNode } from '../../types/siem';

export type GraphLayoutMode = 'killchain' | 'radial';

export interface Point {
  x: number;
  y: number;
}

export interface GraphLayout {
  positions: Map<string, Point>;
  width: number;
  height: number;
}

/** Kill-chain columns, left to right; any other node type goes in a last column. */
export const COLUMN_ORDER = ['AttackerIp', 'MitreTechnique', 'TargetAsset', 'Application'] as const;

/** Vertical distance between nodes in a column: a node (34 px) plus its two label lines fit inside it. */
export const ROW_GAP = 64;
/** Horizontal distance between columns: wider than a truncated label (22 characters). */
export const COLUMN_GAP = 240;
/** Arc length between neighbours in the radial layout, also wider than a label. */
export const RADIAL_SPACING = 150;
export const PADDING = 70;

export const RISK_ORDER: Record<string, number> = { Low: 0, Medium: 1, High: 2, Critical: 3 };

export const columnOf = (type: string): number => {
  const index = (COLUMN_ORDER as readonly string[]).indexOf(type);
  return index >= 0 ? index : COLUMN_ORDER.length;
};

const byRiskThenLabel = (a: AttackGraphNode, b: AttackGraphNode) =>
  b.value - a.value || a.label.localeCompare(b.label);

/**
 * Positions every node so that none overlaps another: the canvas grows with the graph instead of squeezing it into
 * a fixed circle. Kill chain: one column per node type, highest risk first, columns centred vertically. Radial: a
 * circle whose radius grows with the node count so neighbours stay RADIAL_SPACING apart.
 */
export function layoutGraph(nodes: AttackGraphNode[], mode: GraphLayoutMode): GraphLayout {
  const positions = new Map<string, Point>();
  if (nodes.length === 0) {
    return { positions, width: 2 * PADDING, height: 2 * PADDING };
  }

  if (mode === 'radial') {
    const sorted = [...nodes].sort((a, b) => columnOf(a.type) - columnOf(b.type) || byRiskThenLabel(a, b));
    const radius = Math.max(160, (sorted.length * RADIAL_SPACING) / (2 * Math.PI));
    const centre = radius + PADDING;
    sorted.forEach((node, i) => {
      const angle = (i / sorted.length) * 2 * Math.PI - Math.PI / 2;
      positions.set(node.id, { x: centre + radius * Math.cos(angle), y: centre + radius * Math.sin(angle) });
    });
    return { positions, width: 2 * centre, height: 2 * centre };
  }

  const columns = new Map<number, AttackGraphNode[]>();
  for (const node of nodes) {
    const column = columnOf(node.type);
    columns.set(column, [...(columns.get(column) ?? []), node]);
  }

  const used = [...columns.keys()].sort((a, b) => a - b);
  const tallest = Math.max(...used.map((c) => columns.get(c)!.length));
  used.forEach((column, x) => {
    const members = columns.get(column)!.sort(byRiskThenLabel);
    const offset = ((tallest - members.length) * ROW_GAP) / 2;
    members.forEach((node, y) => {
      positions.set(node.id, { x: PADDING + x * COLUMN_GAP, y: PADDING + offset + y * ROW_GAP });
    });
  });

  return {
    positions,
    width: 2 * PADDING + (used.length - 1) * COLUMN_GAP,
    height: 2 * PADDING + (tallest - 1) * ROW_GAP,
  };
}

export interface GraphFilter {
  hiddenTypes: ReadonlySet<string>;
  minRisk: string;
  search: string;
}

/** Keeps the nodes that pass the filter and the edges whose two ends are both kept. */
export function filterGraph(data: AttackGraphData, filter: GraphFilter): AttackGraphData {
  const min = RISK_ORDER[filter.minRisk] ?? 0;
  const term = filter.search.trim().toLowerCase();
  const nodes = data.nodes.filter(
    (n) =>
      !filter.hiddenTypes.has(n.type) &&
      (RISK_ORDER[n.riskLevel] ?? 0) >= min &&
      (term === '' || n.label.toLowerCase().includes(term) || n.id.toLowerCase().includes(term))
  );
  const kept = new Set(nodes.map((n) => n.id));
  return { nodes, edges: data.edges.filter((e) => kept.has(e.source) && kept.has(e.target)) };
}

/** The node itself and every node one edge away. */
export function neighbourhood(id: string, edges: AttackGraphEdge[]): Set<string> {
  const near = new Set([id]);
  for (const e of edges) {
    if (e.source === id) near.add(e.target);
    if (e.target === id) near.add(e.source);
  }
  return near;
}

export const MAX_OVERVIEW_EDGES = 60;

/** Combines parallel edges with identical (source, target, relation) and caps overview clutter when unfocused. */
export function selectDisplayEdges(
  edges: AttackGraphEdge[],
  focusId: string | null,
  maxOverviewEdges: number = MAX_OVERVIEW_EDGES
): { edges: AttackGraphEdge[]; totalAggregated: number; isCapped: boolean } {
  const grouped = new Map<string, AttackGraphEdge>();
  for (const edge of edges) {
    const key = `${edge.source}\0${edge.target}\0${edge.relation}`;
    const existing = grouped.get(key);
    if (!existing) {
      grouped.set(key, { ...edge });
    } else {
      const mergedSeverity =
        (RISK_ORDER[edge.severity] ?? 0) > (RISK_ORDER[existing.severity] ?? 0)
          ? edge.severity
          : existing.severity;
      grouped.set(key, { ...existing, count: existing.count + edge.count, severity: mergedSeverity });
    }
  }

  const aggregated = [...grouped.values()].sort(
    (a, b) => (RISK_ORDER[b.severity] ?? 0) - (RISK_ORDER[a.severity] ?? 0) || b.count - a.count
  );

  if (focusId) {
    const focused = aggregated.filter((e) => e.source === focusId || e.target === focusId);
    return { edges: focused, totalAggregated: aggregated.length, isCapped: false };
  }

  if (aggregated.length <= maxOverviewEdges) {
    return { edges: aggregated, totalAggregated: aggregated.length, isCapped: false };
  }

  return {
    edges: aggregated.slice(0, maxOverviewEdges),
    totalAggregated: aggregated.length,
    isCapped: true,
  };
}

/** Truncates node labels to 16 Unicode code points without splitting surrogate pairs. */
export function shortLabel(label: string): string {
  const chars = Array.from(label);
  return chars.length > 16 ? chars.slice(0, 15).join('') + '…' : label;
}

/** Clears selectedId when filtering hides the selected node from the visible graph. */
export function resolveEffectiveSelectedId(
  selectedId: string | null,
  shownNodes: readonly Pick<AttackGraphNode, 'id'>[],
): string | null {
  return selectedId && shownNodes.some((n) => n.id === selectedId) ? selectedId : null;
}

/** Formats edge count summary as `X/Y edges` or `X/Y edges (Z raw)` when parallel edges were merged. */
export function formatGraphEdgeCounts(
  displayedCount: number,
  totalAggregated: number,
  rawCount: number,
): string {
  return `${displayedCount}/${totalAggregated} edges${rawCount !== totalAggregated ? ` (${rawCount} raw)` : ''}`;
}
