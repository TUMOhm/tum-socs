// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  aliasRowsToMap,
  applyEnginePreset,
  classifyRuleTraceOutcome,
  createEngineDraftFromConfig,
  flattenConditionTree,
  formatLogSourceTags,
  mergeAliasSuggestion,
  parseProductList,
  resolveEnginePreset,
  summarizeBucketStats,
  updateAdvancedEngineDraft,
} from '../../Tum.Siem.Web/src/components/rules/sigmaEngineState.ts';

const draft = createEngineDraftFromConfig({
  mode: 'Hybrid',
  forceAuditLinear: false,
  hybridLinearThreshold: 32,
  globalBucketWarningThreshold: 25,
  logsourceAliases: { k8s: 'kubernetes' },
  globalBucketProducts: [],
} as never);

test('each preset resolves to itself and keeps the alias map', () => {
  for (const id of ['balanced', 'accuracy', 'throughput'] as const) {
    const next = applyEnginePreset(draft, id);
    assert.equal(resolveEnginePreset(next), id);
    assert.deepEqual(next.logsourceAliases, { k8s: 'kubernetes' });
  }
});

test('editing an advanced setting switches the preset to custom until a preset is chosen again', () => {
  const edited = updateAdvancedEngineDraft(draft, { logsourceAliases: {} });
  assert.equal(resolveEnginePreset(edited), 'custom');
  assert.equal(resolveEnginePreset(applyEnginePreset(edited, 'balanced')), 'balanced');
});

test('non-default thresholds are custom, and forced audit linear is the accuracy preset', () => {
  assert.equal(resolveEnginePreset({ ...draft, hybridLinearThreshold: 33 }), 'custom');
  assert.equal(resolveEnginePreset({ ...draft, globalBucketWarningThreshold: 24 }), 'custom');
  assert.equal(resolveEnginePreset({ ...draft, forceAuditLinear: true }), 'accuracy');
});

test('alias rows and product lists drop blanks; suggestions merge lowercase', () => {
  assert.deepEqual(aliasRowsToMap([{ from: ' K8S ', to: 'Kubernetes' }, { from: 'x', to: ' ' }]), { k8s: 'kubernetes' });
  assert.deepEqual(parseProductList(' a, b\n\n,c '), ['a', 'b', 'c']);
  assert.deepEqual(mergeAliasSuggestion({ a: 'b' }, { from: 'KUBE', to: 'Kubernetes' }), { a: 'b', kube: 'kubernetes' });
  assert.equal(formatLogSourceTags({ product: 'linux', category: null }), 'product=linux');
  assert.equal(formatLogSourceTags({}), '—');
});

test('bucket summary sorts by count and warns at the threshold', () => {
  const stats = {
    totalRules: 4,
    enabledRules: 3,
    globalBucketCount: 2,
    globalBucketWarningThreshold: 2,
    globalBucketWarning: false,
    productBuckets: { linux: 1 },
    serviceBuckets: { sshd: 2 },
    categoryBuckets: {},
  };
  const summary = summarizeBucketStats(stats);
  assert.equal(summary.isWarning, true);
  assert.equal(summary.globalBucketSharePercent, 50);
  assert.deepEqual(summary.topBuckets[0], { label: 'service:sshd', count: 2 });
  assert.equal(summarizeBucketStats({ ...stats, globalBucketWarningThreshold: 3 }).isWarning, false);
});

test('rule trace outcomes and the condition tree render in order', () => {
  const outcome = (patch: object) =>
    classifyRuleTraceOutcome({
      matched: false,
      stage2Matched: true,
      enabled: true,
      skippedReason: null,
      bitmask: { passed: true },
      ...patch,
    } as never);
  assert.equal(outcome({ matched: true }), 'matched');
  assert.equal(outcome({ stage2Matched: false, skippedReason: 'logsource_mismatch' }), 'logsource_miss');
  assert.equal(outcome({ stage2Matched: false, skippedReason: 'correlation_rule' }), 'correlation');
  assert.equal(outcome({ skippedReason: 'rule_disabled' }), 'disabled');
  assert.equal(outcome({ skippedReason: 'missing_required_fields' }), 'missing_fields');
  assert.equal(outcome({}), 'condition_false');

  const leaf = { nodeType: 'selector', label: 'selection', matched: true, shortCircuited: false, decided: true, children: [] };
  const rows = flattenConditionTree({ ...leaf, nodeType: 'and', children: [leaf] });
  assert.deepEqual(
    rows.map((r) => [r.nodeType, r.depth]),
    [['and', 0], ['selector', 1]]
  );
  assert.deepEqual(flattenConditionTree(null), []);
});
