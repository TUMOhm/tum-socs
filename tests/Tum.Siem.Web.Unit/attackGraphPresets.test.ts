// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import type { PersonalViewPreset } from '../../Tum.Siem.Web/src/api/telemetryApi.ts';
import {
  filterAttackGraphPresets,
  presetToAttackGraphState,
  stateToSavePresetRequest,
  type AttackGraphViewState,
} from '../../Tum.Siem.Web/src/components/dashboard/attackGraphPresets.ts';

describe('attackGraphPresets', () => {
  test('filterAttackGraphPresets keeps only attack-graph presets', () => {
    const all: PersonalViewPreset[] = [
      {
        presetId: 'preset-1',
        name: 'Explorer Errors',
        viewType: 'explorer',
        query: 'severity:High',
        timeRange: '24h',
        columns: ['timestamp'],
        graphMode: 'kill-chain',
        updatedAtUtc: '2026-12-08T00:00:00Z',
      },
      {
        presetId: 'preset-2',
        name: 'Critical Kill Chain',
        viewType: 'attack-graph',
        query: '10.0.0.5',
        timeRange: 'High',
        columns: ['hide:Application'],
        graphMode: 'kill-chain',
        updatedAtUtc: '2026-12-08T00:00:00Z',
      },
    ];

    const filtered = filterAttackGraphPresets(all);
    assert.equal(filtered.length, 1);
    assert.equal(filtered[0].presetId, 'preset-2');
  });

  test('round-trips killchain, radial, and threat-map states to preset and back', () => {
    const cases: Array<{ state: AttackGraphViewState; expectedGraphMode: string }> = [
      {
        state: {
          mode: 'killchain',
          showThreatMap: false,
          hiddenTypes: new Set(['Application', 'TargetAsset']),
          minRisk: 'High',
          search: 'T1059',
        },
        expectedGraphMode: 'kill-chain',
      },
      {
        state: {
          mode: 'radial',
          showThreatMap: false,
          hiddenTypes: new Set(),
          minRisk: 'Critical',
          search: '',
        },
        expectedGraphMode: 'radial',
      },
      {
        state: {
          mode: 'killchain',
          showThreatMap: true,
          hiddenTypes: new Set(['MitreTechnique']),
          minRisk: 'Medium',
          search: '192.168.1.10',
        },
        expectedGraphMode: 'threat-map',
      },
    ];

    for (const { state, expectedGraphMode } of cases) {
      const req = stateToSavePresetRequest('  My View  ', state);
      assert.equal(req.name, 'My View');
      assert.equal(req.viewType, 'attack-graph');
      assert.equal(req.graphMode, expectedGraphMode);

      const saved: PersonalViewPreset = {
        presetId: 'preset-abc',
        name: req.name,
        viewType: req.viewType,
        query: req.query,
        timeRange: req.timeRange,
        columns: req.columns,
        graphMode: req.graphMode,
        updatedAtUtc: '2026-12-08T00:00:00Z',
      };

      const restored = presetToAttackGraphState(saved);
      assert.equal(restored.mode, state.mode);
      assert.equal(restored.showThreatMap, state.showThreatMap);
      assert.equal(restored.minRisk, state.minRisk);
      assert.equal(restored.search, state.search);
      assert.deepEqual([...restored.hiddenTypes].sort(), [...state.hiddenTypes].sort());
    }
  });

  test('presetToAttackGraphState falls back safely on wildcard query, unknown timeRange, and non-hide columns', () => {
    const restored = presetToAttackGraphState({
      presetId: 'preset-legacy',
      name: 'Legacy',
      viewType: 'attack-graph',
      query: '*',
      timeRange: '24h',
      columns: ['timestamp', 'hide:Application'],
      graphMode: 'unknown-mode',
      updatedAtUtc: '2026-12-08T00:00:00Z',
    });

    assert.equal(restored.mode, 'killchain');
    assert.equal(restored.showThreatMap, false);
    assert.equal(restored.minRisk, 'Low');
    assert.equal(restored.search, '');
    assert.deepEqual([...restored.hiddenTypes], ['Application']);
  });
});
