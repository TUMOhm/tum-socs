// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  aliasRowsToMap,
  applyAliasSuggestion,
  applyEnginePreset,
  classifyRuleTraceOutcome,
  countNewlyRoutedRules,
  DEFAULT_HYBRID_LINEAR_THRESHOLD,
  ENGINE_PRESETS,
  createEngineDraftFromConfig,
  duplicateAliasKeys,
  flattenConditionTree,
  formatLogSourceTags,
  loadRecentExplainEvents,
  parseProductList,
  resolveEnginePreset,
  resolvePlatformFixCapability,
  shouldShowLogsourceHealthBanner,
  summarizeBucketStats,
  updateAdvancedEngineDraft,
} from '../../Tum.Siem.Web/src/components/rules/sigmaEngineState.ts';

const draft = createEngineDraftFromConfig({
  mode: 'Hybrid',
  forceAuditLinear: false,
  hybridLinearThreshold: 100,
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
  assert.equal(resolveEnginePreset({ ...draft, hybridLinearThreshold: 101 }), 'custom');
  assert.equal(resolveEnginePreset({ ...draft, globalBucketWarningThreshold: 24 }), 'custom');
  assert.equal(resolveEnginePreset({ ...draft, forceAuditLinear: true }), 'accuracy');
});

test('alias rows and product lists drop blanks; suggestions merge lowercase', () => {
  assert.deepEqual(aliasRowsToMap([{ from: ' K8S ', to: 'Kubernetes' }, { from: 'x', to: ' ' }]), { k8s: 'kubernetes' });
  assert.deepEqual(parseProductList(' a, b\n\n,c '), ['a', 'b', 'c']);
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
  const saved: unknown[] = [];
  const outcome = await applyAliasSuggestion(
    {
      updateConfig: async (p) => {
        saved.push(p);
        return {} as never;
      },
    },
    { from: ' Win ', to: 'Windows' },
    async () => {
      throw new Error('No recent stored event found');
    }
  );
  // Only the new alias is sent: the server adds it to the map it holds, so another administrator's
  // alias saved in the meantime is never overwritten by a stale copy.
  assert.deepEqual(saved, [{ addAlias: { from: 'win', to: 'windows' } }]);
  assert.equal(outcome.refreshError, 'No recent stored event found');

  const ok = await applyAliasSuggestion(
    { updateConfig: async () => ({}) as never },
    { from: 'x', to: 'y' },
    async () => {}
  );
  assert.equal(ok.refreshError, null);

  await assert.rejects(
    applyAliasSuggestion(
      {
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

// ---- guided setup: defaults, preset transitions, banner visibility, impact ----

test('the balanced preset threshold equals the server default', () => {
  const source = readFileSync(
    new URL('../../Tum.Log/Core/Models/Sigma/SigmaEngineOptions.cs', import.meta.url),
    'utf8'
  );
  const match = /DefaultHybridLinearThreshold\s*=\s*(\d+);/.exec(source);
  assert.ok(match, 'server default not found');
  assert.equal(DEFAULT_HYBRID_LINEAR_THRESHOLD, Number(match[1]));
  assert.equal(DEFAULT_HYBRID_LINEAR_THRESHOLD, 100);
  for (const preset of ENGINE_PRESETS) assert.equal(preset.hybridLinearThreshold, 100);
});

test('a preset is highlighted only when every value it defines matches', () => {
  const live = (patch: object) => ({ ...draft, ...patch });
  assert.equal(resolveEnginePreset(live({})), 'balanced');
  assert.equal(resolveEnginePreset(live({ mode: 'Indexed' })), 'throughput');
  assert.equal(resolveEnginePreset(live({ mode: 'ForceAuditLinear', forceAuditLinear: true })), 'accuracy');
  // Plain Linear is not one of the three cards, so it must not light one up.
  assert.equal(resolveEnginePreset(live({ mode: 'Linear' })), 'custom');
  // Any value that differs from the card, even only the threshold, is custom.
  for (const mode of ['Hybrid', 'Indexed', 'ForceAuditLinear'] as const) {
    assert.equal(resolveEnginePreset(live({ mode, forceAuditLinear: mode === 'ForceAuditLinear', hybridLinearThreshold: 99 })), 'custom');
    assert.equal(resolveEnginePreset(live({ mode, forceAuditLinear: mode === 'ForceAuditLinear', hybridLinearThreshold: 101 })), 'custom');
    assert.equal(resolveEnginePreset(live({ mode, forceAuditLinear: mode === 'ForceAuditLinear', globalBucketWarningThreshold: 26 })), 'custom');
  }
});

test('every advanced edit switches any preset to custom, and choosing a preset leaves custom', () => {
  for (const id of ['balanced', 'accuracy', 'throughput'] as const) {
    const base = applyEnginePreset(draft, id);
    assert.equal(resolveEnginePreset(base), id);
    for (const patch of [
      { hybridLinearThreshold: base.hybridLinearThreshold },
      { globalBucketWarningThreshold: base.globalBucketWarningThreshold },
      { logsourceAliases: { ...base.logsourceAliases } },
      { globalBucketProducts: [...base.globalBucketProducts] },
    ]) {
      // Even an edit that leaves the values unchanged counts as an advanced edit.
      const edited = updateAdvancedEngineDraft(base, patch);
      assert.equal(resolveEnginePreset(edited), 'custom');
      assert.equal(edited.advancedEdited, true);
      for (const next of ['balanced', 'accuracy', 'throughput'] as const) {
        const reselected = applyEnginePreset(edited, next);
        assert.equal(resolveEnginePreset(reselected), next);
        assert.equal(reselected.advancedEdited, false);
      }
    }
  }
});

test('a draft built from the live config never highlights a preset when its values differ', () => {
  const fromConfig = (patch: object) =>
    createEngineDraftFromConfig({
      mode: 'Hybrid',
      forceAuditLinear: false,
      hybridLinearThreshold: 100,
      globalBucketWarningThreshold: 25,
      logsourceAliases: {},
      globalBucketProducts: [],
      ...patch,
    } as never);
  assert.equal(resolveEnginePreset(fromConfig({})), 'balanced');
  assert.equal(resolveEnginePreset(fromConfig({ hybridLinearThreshold: 32 })), 'custom');
  assert.equal(resolveEnginePreset(fromConfig({ mode: 'Indexed', hybridLinearThreshold: 0 })), 'custom');
});

test('the health banner shows for unmapped values or quarantined rules, and only then', () => {
  const health = (unmappedValues: number, quarantined: number) =>
    ({
      unmapped: { totalValues: unmappedValues, totalRules: unmappedValues, truncated: false, maxItems: 50, items: [], suggestions: [] },
      quarantinedRuleCount: quarantined,
      hasIssues: unmappedValues + quarantined > 0,
    }) as never;
  assert.equal(shouldShowLogsourceHealthBanner(null), false);
  assert.equal(shouldShowLogsourceHealthBanner(undefined), false);
  assert.equal(shouldShowLogsourceHealthBanner(health(0, 0)), false);
  assert.equal(shouldShowLogsourceHealthBanner(health(1, 0)), true);
  assert.equal(shouldShowLogsourceHealthBanner(health(0, 1)), true);
  assert.equal(shouldShowLogsourceHealthBanner(health(3, 2)), true);
  // A payload without the nested counts (older server) hides the banner instead of throwing.
  assert.equal(shouldShowLogsourceHealthBanner({} as never), false);
});

test('suggestion impact is the growth of the target bucket in the dry run, never negative', () => {
  const stats = (productBuckets: Record<string, number>) =>
    ({ productBuckets, serviceBuckets: { sshd: 2 }, categoryBuckets: {} }) as never;
  const preview = { before: stats({ kubernetes: 1, k8s: 2 }), after: stats({ kubernetes: 3 }) };
  assert.equal(countNewlyRoutedRules(preview, { dimension: 'product', to: 'kubernetes' }), 2);
  assert.equal(countNewlyRoutedRules(preview, { dimension: 'product', to: 'windows' }), 0);
  assert.equal(countNewlyRoutedRules(preview, { dimension: 'service', to: 'sshd' }), 0);
  assert.equal(countNewlyRoutedRules({ before: stats({ a: 5 }), after: stats({ a: 2 }) }, { dimension: 'product', to: 'a' }), 0);
  assert.equal(countNewlyRoutedRules(preview, { dimension: 'tag' as never, to: 'x' }), 0);
});
