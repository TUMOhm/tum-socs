// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import type { PersonalViewPreset } from '../../api/telemetryApi';
import { RISK_ORDER, type GraphLayoutMode } from './attackGraphLayout.ts';

export interface AttackGraphViewState {
  mode: GraphLayoutMode;
  showThreatMap: boolean;
  hiddenTypes: Set<string>;
  minRisk: string;
  search: string;
}

const HIDDEN_TYPE_PREFIX = 'hide:';

export function filterAttackGraphPresets(presets: PersonalViewPreset[]): PersonalViewPreset[] {
  return presets.filter((p) => p.viewType === 'attack-graph');
}

/**
 * Maps AttackGraphView state onto the shared PersonalViewPreset schema:
 * - `graphMode` stores 'kill-chain' | 'radial' | 'threat-map'
 * - `query` stores the node search filter (or '*' when empty)
 * - `timeRange` stores `minRisk` ('Low' | 'Medium' | 'High' | 'Critical') because AttackGraph has no time range picker
 * - `columns` stores hidden node types as `'hide:<nodeType>'` entries
 */
export function stateToSavePresetRequest(
  name: string,
  state: AttackGraphViewState,
  presetId?: string,
): {
  presetId?: string;
  name: string;
  viewType: 'attack-graph';
  query: string;
  timeRange: string;
  columns: string[];
  graphMode: 'kill-chain' | 'radial' | 'threat-map';
} {
  const graphMode = state.showThreatMap
    ? 'threat-map'
    : state.mode === 'radial'
      ? 'radial'
      : 'kill-chain';

  return {
    ...(presetId ? { presetId } : {}),
    name: name.trim(),
    viewType: 'attack-graph',
    query: state.search.trim() || '*',
    timeRange: state.minRisk in RISK_ORDER ? state.minRisk : 'Low',
    columns: [...state.hiddenTypes]
      .map((t) => t.trim())
      .filter((t) => t.length > 0 && t.length <= 35)
      .sort((a, b) => a.localeCompare(b))
      .slice(0, 16)
      .map((t) => `${HIDDEN_TYPE_PREFIX}${t}`),
    graphMode,
  };
}

export function presetToAttackGraphState(preset: PersonalViewPreset): AttackGraphViewState {
  const rawMode = (preset.graphMode || '').toLowerCase();
  const showThreatMap = rawMode === 'threat-map';
  const mode: GraphLayoutMode = rawMode === 'radial' ? 'radial' : 'killchain';
  const minRisk = preset.timeRange && preset.timeRange in RISK_ORDER ? preset.timeRange : 'Low';
  const search = !preset.query || preset.query === '*' ? '' : preset.query;
  const hiddenTypes = new Set(
    (preset.columns ?? [])
      .filter((c) => typeof c === 'string' && c.startsWith(HIDDEN_TYPE_PREFIX))
      .map((c) => c.slice(HIDDEN_TYPE_PREFIX.length).trim())
      .filter(Boolean),
  );

  return {
    mode,
    showThreatMap,
    hiddenTypes,
    minRisk,
    search,
  };
}
