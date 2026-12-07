// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

// Run with: npm run test:unit (node --test, TypeScript types stripped).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import type { AttackGraphNode } from '../../types/siem';
import { COLUMN_GAP, RADIAL_SPACING, ROW_GAP, filterGraph, layoutGraph, neighbourhood } from './attackGraphLayout.ts';

const types = ['AttackerIp', 'MitreTechnique', 'TargetAsset', 'Application'];
const risks = ['Low', 'Medium', 'High', 'Critical'];

/** The QA case: 28 nodes, 55 edges. */
const nodes: AttackGraphNode[] = Array.from({ length: 28 }, (_, i) => ({
  id: `n${i}`,
  label: `node-${i}-with-a-rather-long-label`,
  type: types[i % 4],
  riskLevel: risks[i % 4],
  value: (i * 7) % 100,
}));
const edges = Array.from({ length: 55 }, (_, i) => ({
  source: `n${i % 28}`,
  target: `n${(i * 3 + 1) % 28}`,
  relation: i % 2 ? 'Attacks' : 'Leverages',
  severity: risks[i % 4],
  count: 1,
}));

const minDistance = (points: { x: number; y: number }[]) => {
  let min = Infinity;
  for (let i = 0; i < points.length; i++)
    for (let j = i + 1; j < points.length; j++)
      min = Math.min(min, Math.hypot(points[i].x - points[j].x, points[i].y - points[j].y));
  return min;
};

test('kill chain: every node placed, columns by type, no two nodes closer than a row', () => {
  const layout = layoutGraph(nodes, 'killchain');
  assert.equal(layout.positions.size, 28);
  assert.ok(minDistance([...layout.positions.values()]) >= ROW_GAP);

  const xOf = (type: string) => new Set(nodes.filter((n) => n.type === type).map((n) => layout.positions.get(n.id)!.x));
  types.forEach((t, i) => assert.deepEqual([...xOf(t)], [70 + i * COLUMN_GAP]));   // attacker -> technique -> target -> app

  for (const p of layout.positions.values()) {
    assert.ok(p.x > 0 && p.x < layout.width && p.y > 0 && p.y < layout.height);   // the canvas fits the graph
  }
});

test('radial: the circle grows so neighbours stay apart', () => {
  const layout = layoutGraph(nodes, 'radial');
  assert.ok(minDistance([...layout.positions.values()]) >= RADIAL_SPACING * 0.95);   // chord vs arc
});

test('filters keep only edges between kept nodes', () => {
  const filtered = filterGraph({ nodes, edges }, { hiddenTypes: new Set(['Application']), minRisk: 'High', search: '' });
  assert.ok(filtered.nodes.every((n) => n.type !== 'Application' && (n.riskLevel === 'High' || n.riskLevel === 'Critical')));
  const kept = new Set(filtered.nodes.map((n) => n.id));
  assert.ok(filtered.edges.every((e) => kept.has(e.source) && kept.has(e.target)));

  assert.deepEqual(filterGraph({ nodes, edges }, { hiddenTypes: new Set(), minRisk: 'Low', search: 'NODE-27-' }).nodes.map((n) => n.id), ['n27']);
});

test('neighbourhood is the node and its direct links', () => {
  assert.deepEqual([...neighbourhood('a', [{ source: 'a', target: 'b', relation: '', severity: '', count: 1 }, { source: 'c', target: 'a', relation: '', severity: '', count: 1 }, { source: 'c', target: 'd', relation: '', severity: '', count: 1 }])].sort(), ['a', 'b', 'c']);
});

test('an empty graph lays out without error', () => {
  assert.equal(layoutGraph([], 'killchain').positions.size, 0);
});
