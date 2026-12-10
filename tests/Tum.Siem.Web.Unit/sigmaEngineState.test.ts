// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  aliasRowsToMap,
  applyAliasSuggestion,
  applyEnginePreset,
  classifyRuleTraceOutcome,
  createEngineDraftFromConfig,
  duplicateAliasKeys,
  flattenConditionTree,
  formatLogSourceTags,
  loadRecentExplainEvents,
  mergeAliasSuggestion,
  parseProductList,
  resolveEnginePreset,
  resolvePlatformFixCapability,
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

test('alias rows that normalize to the same key are reported as duplicates', () => {
  const rows = [
    { from: 'K8S', to: 'kubernetes' },
    { from: ' k8s ', to: 'openshift' },
    { from: 'kube', to: 'kubernetes' },
    { from: '', to: 'x' },
  ];
  assert.deepEqual(duplicateAliasKeys(rows), ['k8s']);
  assert.deepEqual(duplicateAliasKeys(rows.slice(1)), []);
  assert.deepEqual(duplicateAliasKeys([]), []);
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

test('recent events for Explain come from the ledger window, not the timestamp-sorted query API', async () => {
  const calls: number[] = [];
  const events = await loadRecentExplainEvents({
    getLiveEvents: async (limit: number) => {
      calls.push(limit);
      return [{ logId: 'a' }] as never;
    },
  });
  assert.deepEqual(calls, [50]);
  assert.deepEqual(events, [{ logId: 'a' }]);
});

test('a saved alias fix is reported even when the trace refresh fails', async () => {
  const saved: Record<string, string>[] = [];
  const outcome = await applyAliasSuggestion(
    {
      getConfig: async () => ({ logsourceAliases: { a: 'b' } }) as never,
      updateConfig: async (p: { logsourceAliases?: Record<string, string> }) => {
        saved.push(p.logsourceAliases ?? {});
        return {} as never;
      },
    },
    { from: 'Win', to: 'windows' },
    async () => {
      throw new Error('No recent stored event found');
    }
  );
  assert.deepEqual(saved, [{ a: 'b', win: 'windows' }]);
  assert.equal(outcome.refreshError, 'No recent stored event found');

  const ok = await applyAliasSuggestion(
    { getConfig: async () => ({ logsourceAliases: {} }) as never, updateConfig: async () => ({}) as never },
    { from: 'x', to: 'y' },
    async () => {}
  );
  assert.equal(ok.refreshError, null);

  await assert.rejects(
    applyAliasSuggestion(
      {
        getConfig: async () => ({ logsourceAliases: {} }) as never,
        updateConfig: async () => {
          throw new Error('forbidden');
        },
      },
      { from: 'x', to: 'y' },
      async () => {}
    ),
    /forbidden/
  );
});

test('alias fixes are offered only when the server grants platform engine configuration', async () => {
  let probes = 0;
  const probe = (result: 'ok' | 'denied') => async () => {
    probes += 1;
    if (result === 'denied') throw Object.assign(new Error('Platform Administrator Required'), { status: 403 });
    return {} as never;
  };
  assert.equal(await resolvePlatformFixCapability(true, probe('ok')), true);
  assert.equal(await resolvePlatformFixCapability(true, probe('denied')), false);
  assert.equal(probes, 2);
  assert.equal(await resolvePlatformFixCapability(false, probe('ok')), false);
  assert.equal(probes, 2);
});
