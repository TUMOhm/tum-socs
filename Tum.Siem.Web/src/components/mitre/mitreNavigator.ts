// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import type { MitreMatrixResponse } from '../../api/waveBApi';

/** Covered by at least one rule but no live hit in the window. */
export const COVERED_COLOR = '#8ec843';

/**
 * The matrix as a MITRE ATT&CK Navigator layer (format 4.5): one entry per technique and tactic, score = live hits
 * (red gradient), covered-without-hits techniques green, and the mapped rules in the comment and metadata.
 */
export function toNavigatorLayer(matrix: MitreMatrixResponse, generatedAt: Date = new Date()) {
  const cells = matrix.tactics.flatMap((t) => t.techniques.map((c) => ({ tacticKey: t.tacticKey, cell: c })));
  const maxHits = Math.max(1, ...cells.map(({ cell }) => cell.alertHitCount));
  const window = matrix.windowHours ? `last ${matrix.windowHours} h` : 'all scanned events';

  return {
    name: 'TUM-OpenSIEM detection coverage',
    versions: { attack: '20', navigator: '5.1.0', layer: '4.5' },
    domain: 'enterprise-attack',
    description: `${matrix.totalRulesMapped} mapped Sigma rules, ${matrix.distinctTechniquesCovered} techniques; scores are live hits (${window}). Generated ${generatedAt.toISOString()}.`,
    sorting: 3,
    hideDisabled: false,
    techniques: cells.map(({ tacticKey, cell }) => ({
      techniqueID: cell.techniqueId,
      tactic: tacticKey.replaceAll('_', '-'),
      score: cell.alertHitCount,
      ...(cell.alertHitCount === 0 ? { color: COVERED_COLOR } : {}),
      comment: `${cell.techniqueName}: ${cell.ruleCount} rule(s), ${cell.enabledRuleCount} enabled, ${cell.alertHitCount} hit(s)`,
      enabled: true,
      metadata: cell.rules.map((r) => ({ name: r.enabled ? 'rule' : 'rule (disabled)', value: `${r.title} [${r.ruleId}]` })),
      showSubtechniques: cell.techniqueId.includes('.'),
    })),
    gradient: { colors: ['#ffe0dc', '#e05246'], minValue: 0, maxValue: maxHits },
    legendItems: [
      { label: 'Covered, no hits', color: COVERED_COLOR },
      { label: 'Live hits', color: '#e05246' },
    ],
    showTacticRowBackground: false,
    selectTechniquesAcrossTactics: true,
    selectSubtechniquesWithParent: false,
  };
}
