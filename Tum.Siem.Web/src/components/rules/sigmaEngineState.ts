// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import type { TumLogEntry } from '../../types/siem';
import type {
  SigmaAliasSuggestion,
  SigmaBucketStats,
  SigmaConditionNodeTrace,
  SigmaEngineConfig,
  SigmaEvaluationModeName,
  SigmaLogSourceTags,
  SigmaRuleEvaluationTrace,
  UpdateSigmaEngineConfigPayload,
} from '../../api/sigmaEngineApi';

export type EnginePresetId = 'balanced' | 'accuracy' | 'throughput' | 'custom';

export const DEFAULT_HYBRID_LINEAR_THRESHOLD = 32;
export const DEFAULT_GLOBAL_BUCKET_WARNING_THRESHOLD = 25;

export interface EnginePresetDefinition {
  id: Exclude<EnginePresetId, 'custom'>;
  mode: SigmaEvaluationModeName;
  forceAuditLinear: boolean;
  hybridLinearThreshold: number;
}

export const ENGINE_PRESETS: readonly EnginePresetDefinition[] = [
  {
    id: 'balanced',
    mode: 'Hybrid',
    forceAuditLinear: false,
    hybridLinearThreshold: DEFAULT_HYBRID_LINEAR_THRESHOLD,
  },
  {
    id: 'accuracy',
    mode: 'ForceAuditLinear',
    forceAuditLinear: true,
    hybridLinearThreshold: DEFAULT_HYBRID_LINEAR_THRESHOLD,
  },
  {
    id: 'throughput',
    mode: 'Indexed',
    forceAuditLinear: false,
    hybridLinearThreshold: DEFAULT_HYBRID_LINEAR_THRESHOLD,
  },
] as const;

export interface EngineConfigDraft {
  mode: SigmaEvaluationModeName;
  forceAuditLinear: boolean;
  hybridLinearThreshold: number;
  globalBucketWarningThreshold: number;
  logsourceAliases: Record<string, string>;
  globalBucketProducts: string[];
  advancedEdited: boolean;
}

export function createEngineDraftFromConfig(config: SigmaEngineConfig): EngineConfigDraft {
  return {
    mode: config.mode,
    forceAuditLinear: config.forceAuditLinear,
    hybridLinearThreshold: config.hybridLinearThreshold,
    globalBucketWarningThreshold: config.globalBucketWarningThreshold,
    logsourceAliases: { ...config.logsourceAliases },
    globalBucketProducts: [...config.globalBucketProducts],
    advancedEdited: false,
  };
}

/**
 * Resolves the active preset card from draft/live settings.
 * Editing any advanced parameter (thresholds, alias map, global products) switches the preset to 'custom'.
 */
export function resolveEnginePreset(draft: Pick<
  EngineConfigDraft,
  'mode' | 'forceAuditLinear' | 'hybridLinearThreshold' | 'globalBucketWarningThreshold' | 'advancedEdited'
>): EnginePresetId {
  if (draft.advancedEdited) {
    return 'custom';
  }
  if (
    draft.hybridLinearThreshold !== DEFAULT_HYBRID_LINEAR_THRESHOLD ||
    draft.globalBucketWarningThreshold !== DEFAULT_GLOBAL_BUCKET_WARNING_THRESHOLD
  ) {
    return 'custom';
  }
  if (draft.forceAuditLinear || draft.mode === 'ForceAuditLinear' || draft.mode === 'Linear') {
    return 'accuracy';
  }
  if (draft.mode === 'Indexed') {
    return 'throughput';
  }
  if (draft.mode === 'Hybrid') {
    return 'balanced';
  }
  return 'custom';
}

/**
 * Applies one of the three guided presets to the draft while preserving configured aliases and global products.
 */
export function applyEnginePreset(
  draft: EngineConfigDraft,
  presetId: Exclude<EnginePresetId, 'custom'>
): EngineConfigDraft {
  const preset = ENGINE_PRESETS.find((p) => p.id === presetId);
  if (!preset) {
    return draft;
  }

  return {
    ...draft,
    mode: preset.mode,
    forceAuditLinear: preset.forceAuditLinear,
    hybridLinearThreshold: preset.hybridLinearThreshold,
    globalBucketWarningThreshold: DEFAULT_GLOBAL_BUCKET_WARNING_THRESHOLD,
    advancedEdited: false,
  };
}

/**
 * Applies an edit made inside the Advanced panel, switching the active preset indicator to 'custom'.
 */
export function updateAdvancedEngineDraft(
  draft: EngineConfigDraft,
  patch: Partial<
    Pick<
      EngineConfigDraft,
      'hybridLinearThreshold' | 'globalBucketWarningThreshold' | 'logsourceAliases' | 'globalBucketProducts'
    >
  >
): EngineConfigDraft {
  return {
    ...draft,
    ...patch,
    advancedEdited: true,
  };
}

export interface BucketDistributionItem {
  label: string;
  count: number;
}

export interface BucketHealthSummary {
  totalRules: number;
  enabledRules: number;
  globalBucketCount: number;
  globalBucketSharePercent: number;
  warningThreshold: number;
  isWarning: boolean;
  topBuckets: BucketDistributionItem[];
}

export function summarizeBucketStats(stats: SigmaBucketStats, maxBuckets = 8): BucketHealthSummary {
  const items: BucketDistributionItem[] = [];
  for (const [key, count] of Object.entries(stats.productBuckets ?? {})) {
    items.push({ label: `product:${key}`, count });
  }
  for (const [key, count] of Object.entries(stats.serviceBuckets ?? {})) {
    items.push({ label: `service:${key}`, count });
  }
  for (const [key, count] of Object.entries(stats.categoryBuckets ?? {})) {
    items.push({ label: `category:${key}`, count });
  }

  items.sort((a, b) => (b.count !== a.count ? b.count - a.count : a.label.localeCompare(b.label)));

  const share =
    stats.totalRules > 0 ? Math.round((stats.globalBucketCount / stats.totalRules) * 100) : 0;

  return {
    totalRules: stats.totalRules,
    enabledRules: stats.enabledRules,
    globalBucketCount: stats.globalBucketCount,
    globalBucketSharePercent: share,
    warningThreshold: stats.globalBucketWarningThreshold,
    isWarning: stats.globalBucketWarning || stats.globalBucketCount >= stats.globalBucketWarningThreshold,
    topBuckets: items.slice(0, Math.max(1, maxBuckets)),
  };
}

export type RuleTraceOutcome =
  | 'matched'
  | 'logsource_miss'
  | 'missing_fields'
  | 'disabled'
  | 'correlation'
  | 'condition_false';

export function classifyRuleTraceOutcome(trace: SigmaRuleEvaluationTrace): RuleTraceOutcome {
  if (trace.matched) return 'matched';
  if (trace.skippedReason === 'logsource_mismatch' || !trace.stage2Matched) {
    if (trace.skippedReason === 'correlation_rule') return 'correlation';
    return 'logsource_miss';
  }
  if (trace.skippedReason === 'rule_disabled' || !trace.enabled) return 'disabled';
  if (trace.skippedReason === 'missing_required_fields' || !trace.bitmask.passed) {
    return 'missing_fields';
  }
  return 'condition_false';
}

export interface FlattenedConditionNode {
  depth: number;
  nodeType: string;
  label: string;
  selectorName?: string | null;
  matched: boolean;
  shortCircuited: boolean;
  decided: boolean;
}

export function flattenConditionTree(
  root: SigmaConditionNodeTrace | null | undefined
): FlattenedConditionNode[] {
  if (!root) return [];
  const rows: FlattenedConditionNode[] = [];

  const visit = (node: SigmaConditionNodeTrace, depth: number) => {
    rows.push({
      depth,
      nodeType: node.nodeType,
      label: node.label,
      selectorName: node.selectorName,
      matched: node.matched,
      shortCircuited: node.shortCircuited,
      decided: node.decided,
    });
    for (const child of node.children ?? []) {
      visit(child, depth + 1);
    }
  };

  visit(root, 0);
  return rows;
}

export function formatAliasArrow(from: string, to: string): string {
  return `${from} → ${to}`;
}

export function mergeAliasSuggestion(
  currentAliases: Record<string, string>,
  suggestion: Pick<SigmaAliasSuggestion, 'from' | 'to'>
): Record<string, string> {
  return {
    ...currentAliases,
    [suggestion.from.trim().toLowerCase()]: suggestion.to.trim().toLowerCase(),
  };
}

/** Builds the alias map from editor rows; rows with a blank side are still being typed and are skipped. */
export function aliasRowsToMap(rows: readonly { from: string; to: string }[]): Record<string, string> {
  return Object.fromEntries(
    rows.map((r) => [r.from.trim().toLowerCase(), r.to.trim().toLowerCase()]).filter(([from, to]) => from && to)
  );
}

/** Explain looks stored events up in the newest ledger entries, so the picker reads the same window. */
export const RECENT_EXPLAIN_EVENT_LIMIT = 50;

export function loadRecentExplainEvents(api: {
  getLiveEvents: (limit: number) => Promise<TumLogEntry[]>;
}): Promise<TumLogEntry[]> {
  return api.getLiveEvents(RECENT_EXPLAIN_EVENT_LIMIT);
}

/**
 * Merges the suggestion into the latest alias map and saves it. A failed trace refresh afterwards is
 * returned instead of thrown, because the alias is already persisted and active.
 */
export async function applyAliasSuggestion(
  api: {
    getConfig: () => Promise<Pick<SigmaEngineConfig, 'logsourceAliases'>>;
    updateConfig: (payload: UpdateSigmaEngineConfigPayload) => Promise<unknown>;
  },
  suggestion: Pick<SigmaAliasSuggestion, 'from' | 'to'>,
  refresh: () => Promise<void>
): Promise<{ refreshError: string | null }> {
  // The PUT replaces the whole alias map, so merge into the latest one.
  const config = await api.getConfig();
  await api.updateConfig({ logsourceAliases: mergeAliasSuggestion(config.logsourceAliases, suggestion) });
  try {
    await refresh();
    return { refreshError: null };
  } catch (err) {
    return { refreshError: err instanceof Error ? err.message : String(err) };
  }
}

/**
 * Engine configuration is platform-only on the server, which a role check cannot see; the config read
 * answers 403 for other tenants. Any failure hides the fix (fail closed); the server enforces it again.
 */
export async function resolvePlatformFixCapability(
  roleAllows: boolean,
  probe: () => Promise<unknown>
): Promise<boolean> {
  if (!roleAllows) return false;
  try {
    await probe();
    return true;
  } catch {
    return false;
  }
}

/** Normalized alias keys that appear in more than one complete editor row; aliasRowsToMap would silently keep only the last. */
export function duplicateAliasKeys(rows: readonly { from: string; to: string }[]): string[] {
  const seen = new Set<string>();
  const duplicates = new Set<string>();
  for (const r of rows) {
    const from = r.from.trim().toLowerCase();
    if (!from || !r.to.trim()) continue;
    if (seen.has(from)) duplicates.add(from);
    seen.add(from);
  }
  return [...duplicates];
}

export function parseProductList(text: string): string[] {
  return text
    .split(/[,\n]/)
    .map((p) => p.trim())
    .filter(Boolean);
}

export function formatLogSourceTags(tags: SigmaLogSourceTags): string {
  const parts = (['product', 'service', 'category'] as const).filter((k) => tags[k]).map((k) => `${k}=${tags[k]}`);
  return parts.join(' ') || '—';
}
