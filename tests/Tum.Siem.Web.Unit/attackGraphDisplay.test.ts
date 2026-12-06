// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { selectDisplayEdges } from '../../Tum.Siem.Web/src/components/dashboard/attackGraphLayout.ts';
import type { AttackGraphEdge } from '../../Tum.Siem.Web/src/types/siem.ts';

describe('selectDisplayEdges', () => {
  it('merges parallel edges and caps overview clutter while showing all edges when focused', () => {
    const edges: AttackGraphEdge[] = [
      { source: 'a', target: 'b', relation: 'SQLi', severity: 'High', count: 2 },
      { source: 'a', target: 'b', relation: 'SQLi', severity: 'Critical', count: 3 },
      { source: 'a', target: 'c', relation: 'Probe', severity: 'Low', count: 1 },
      { source: 'd', target: 'e', relation: 'Scan', severity: 'Medium', count: 1 },
    ];

    const overview = selectDisplayEdges(edges, null, 2);
    assert.equal(overview.totalAggregated, 3);
    assert.equal(overview.isCapped, true);
    assert.equal(overview.edges.length, 2);
    assert.equal(overview.edges[0].count, 5);
    assert.equal(overview.edges[0].severity, 'Critical');

    const focused = selectDisplayEdges(edges, 'a', 2);
    assert.equal(focused.isCapped, false);
    assert.equal(focused.edges.length, 2);
  });
});
