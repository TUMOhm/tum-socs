// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useCallback, useEffect, useState } from 'react';
import {
  PUBLIC_DOCS_BASE_URL,
  SIGMA_INTEGRATION_DOCS_URL,
  SIGMA_ROUTING_DOCS_URL,
  sigmaEngineApi,
  type SigmaEngineConfig,
  type SigmaEngineDryRunResponse,
  type UpdateSigmaEngineConfigPayload,
} from '../../api/sigmaEngineApi';
import { fmt, tr, type Language } from '../../i18n/translations';
import {
  ENGINE_PRESETS,
  aliasRowsToMap,
  applyEnginePreset,
  createEngineDraftFromConfig,
  duplicateAliasKeys,
  parseProductList,
  resolveEnginePreset,
  summarizeBucketStats,
  updateAdvancedEngineDraft,
  type EngineConfigDraft,
  type EnginePresetId,
} from '../rules/sigmaEngineState';

interface SigmaEnginePanelProps {
  lang: Language;
  canManage: boolean;
}

const inputClass =
  'w-full p-2 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)]';
const buttonClass =
  'px-3 py-1.5 rounded-[2px] border border-[var(--border-strong)] text-xs font-medium text-[var(--ink-primary)] cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed';

const PRESET_TEXT = {
  balanced: ['sigmaEnginePresetBalanced', 'sigmaEnginePresetBalancedDesc'],
  accuracy: ['sigmaEnginePresetAccuracy', 'sigmaEnginePresetAccuracyDesc'],
  throughput: ['sigmaEnginePresetThroughput', 'sigmaEnginePresetThroughputDesc'],
} as const;

const toRows = (aliases: Record<string, string>) => Object.entries(aliases).map(([from, to]) => ({ from, to }));

/** Guided Detection Engine settings: presets, bucket health, and the collapsed advanced editor. */
export const SigmaEnginePanel: React.FC<SigmaEnginePanelProps> = ({ lang, canManage }) => {
  const t = tr(lang);
  const [config, setConfig] = useState<SigmaEngineConfig | null>(null);
  const [draft, setDraft] = useState<EngineConfigDraft | null>(null);
  const [rows, setRows] = useState<{ from: string; to: string }[]>([]);
  const [products, setProducts] = useState('');
  const [preview, setPreview] = useState<SigmaEngineDryRunResponse | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const adopt = useCallback((next: SigmaEngineConfig) => {
    setConfig(next);
    setDraft(createEngineDraftFromConfig(next));
    setRows(toRows(next.logsourceAliases));
    setProducts(next.globalBucketProducts.join('\n'));
    setPreview(null);
  }, []);

  useEffect(() => {
    let cancelled = false;
    sigmaEngineApi
      .getConfig()
      .then((next) => {
        if (!cancelled) adopt(next);
      })
      .catch((err: unknown) => {
        if (!cancelled) setError(err instanceof Error ? err.message : String(err));
      });
    return () => {
      cancelled = true;
    };
  }, [adopt]);

  // Live impact preview of unsaved advanced edits (dry run, never persisted).
  const duplicateAliases = duplicateAliasKeys(rows);
  const aliasError = duplicateAliases.length > 0 ? fmt(t.sigmaEngineAliasDuplicate, { keys: duplicateAliases.join(', ') }) : null;

  useEffect(() => {
    if (!draft?.advancedEdited || aliasError) return;
    let cancelled = false;
    const timer = setTimeout(() => {
      sigmaEngineApi
        .dryRunConfig({
          hybridLinearThreshold: draft.hybridLinearThreshold,
          globalBucketWarningThreshold: draft.globalBucketWarningThreshold,
          logsourceAliases: draft.logsourceAliases,
          globalBucketProducts: draft.globalBucketProducts,
        })
        .then((next) => {
          if (cancelled) return;
          setPreview(next);
          setError(null);
        })
        .catch((err: unknown) => {
          if (cancelled) return;
          setPreview(null);
          setError(err instanceof Error ? err.message : String(err));
        });
    }, 500);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [draft, aliasError]);

  const run = async (action: () => Promise<SigmaEngineConfig>) => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      adopt(await action());
      setNotice(t.sigmaEngineSaved);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const save = (payload: UpdateSigmaEngineConfigPayload) => run(() => sigmaEngineApi.updateConfig(payload));

  const selectPreset = (id: Exclude<EnginePresetId, 'custom'>) => {
    if (!draft) return;
    const next = applyEnginePreset(draft, id);
    void save({
      mode: next.mode,
      forceAuditLinear: next.forceAuditLinear,
      hybridLinearThreshold: next.hybridLinearThreshold,
      globalBucketWarningThreshold: next.globalBucketWarningThreshold,
    });
  };

  const editRows = (next: { from: string; to: string }[]) => {
    setRows(next);
    setDraft((d) => d && updateAdvancedEngineDraft(d, { logsourceAliases: aliasRowsToMap(next) }));
  };

  const exportJson = async () => {
    setError(null);
    try {
      const data = await sigmaEngineApi.exportConfig();
      const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }));
      const a = document.createElement('a');
      a.href = url;
      a.download = 'sigma-engine-config.json';
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const importJson = async (file: File | undefined) => {
    if (!file) return;
    let parsed: Parameters<typeof sigmaEngineApi.importConfig>[0];
    try {
      parsed = JSON.parse(await file.text()) as Parameters<typeof sigmaEngineApi.importConfig>[0];
    } catch {
      setError(t.sigmaEngineImportInvalid);
      return;
    }
    await run(() => sigmaEngineApi.importConfig(parsed));
  };

  const activePreset = draft ? resolveEnginePreset(draft) : null;
  const health = config ? summarizeBucketStats(config.bucketStats) : null;
  const disabled = busy || !canManage;

  return (
    <section className="dispatch-surface p-4 sm:p-5 space-y-3" aria-label={t.sigmaEngineTitle}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-sm font-semibold text-[var(--ink-primary)]">{t.sigmaEngineTitle}</h3>
        <span className="flex gap-3 text-xs">
          <a className="underline" href={SIGMA_INTEGRATION_DOCS_URL} target="_blank" rel="noreferrer">
            {t.sigmaEngineDocs}
          </a>
          <a className="underline" href={`${PUBLIC_DOCS_BASE_URL}/FEATURES.md`} target="_blank" rel="noreferrer">
            FEATURES ↗
          </a>
        </span>
      </div>
      <p className="text-xs text-[var(--ink-muted)]">{t.sigmaEngineSubtitle}</p>

      {error && (
        <p role="alert" className="text-xs text-[var(--state-critical)] break-words">
          {error}
        </p>
      )}
      {notice && <p className="text-xs text-[var(--state-verified)]">{notice}</p>}
      {!config && !error && <p className="text-xs text-[var(--ink-muted)]">{t.sigmaEngineLoading}</p>}

      {draft && health && config && (
        <>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
            {ENGINE_PRESETS.map(({ id }) => (
              <button
                key={id}
                type="button"
                aria-pressed={activePreset === id}
                disabled={disabled}
                onClick={() => selectPreset(id)}
                className={`text-left p-3 rounded-[3px] border cursor-pointer disabled:cursor-not-allowed ${
                  activePreset === id
                    ? 'border-[var(--accent-dispatch)] bg-[var(--bg-elevated)]'
                    : 'border-[var(--border-hairline)]'
                }`}
              >
                <span className="block text-xs font-semibold text-[var(--ink-primary)]">
                  {t[PRESET_TEXT[id][0]]}
                  {id === 'balanced' && <span className="stamp ml-2">{t.sigmaEngineRecommended}</span>}
                  {activePreset === id && <span className="stamp stamp-verified ml-2">{t.sigmaEngineActive}</span>}
                </span>
                <span className="block text-xs text-[var(--ink-muted)] mt-1">{t[PRESET_TEXT[id][1]]}</span>
              </button>
            ))}
          </div>
          {activePreset === 'custom' && <span className="stamp">{t.sigmaEngineCustom}</span>}
          {!canManage && <p className="text-xs text-[var(--ink-muted)]">{t.sigmaEngineReadOnly}</p>}

          <div
            role="status"
            className={`px-3 py-2 rounded-[3px] border text-xs ${
              health.isWarning
                ? 'border-[var(--state-critical-border)] bg-[var(--state-critical-tint)] text-[var(--state-critical)]'
                : 'border-[var(--border-hairline)] text-[var(--ink-secondary)]'
            }`}
          >
            <p>
              {health.isWarning
                ? fmt(t.sigmaEngineHealthWarn, { global: health.globalBucketCount, threshold: health.warningThreshold })
                : fmt(t.sigmaEngineHealthOk, {
                    total: health.totalRules,
                    enabled: health.enabledRules,
                    global: health.globalBucketCount,
                    share: health.globalBucketSharePercent,
                  })}
            </p>
            <p className="font-tabular text-[var(--ink-muted)] break-words">
              {health.topBuckets.map((b) => `${b.label} (${b.count})`).join(' · ')}
            </p>
          </div>

          {preview && draft.advancedEdited && !aliasError && (
            <div className="px-3 py-2 rounded-[3px] border border-[var(--border-strong)] text-xs space-y-1">
              <p className="font-semibold">{t.sigmaEngineImpactTitle}</p>
              <p>
                {fmt(t.sigmaEngineImpactGlobal, {
                  before: preview.before.globalBucketCount,
                  after: preview.after.globalBucketCount,
                })}
              </p>
              {preview.bucketDeltas.length === 0 ? (
                <p>{t.sigmaEngineImpactNone}</p>
              ) : (
                <ul className="font-tabular">
                  {preview.bucketDeltas.map((d) => (
                    <li key={d.bucket}>
                      {d.bucket}: {d.beforeCount} → {d.afterCount}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}

          <details>
            <summary className="cursor-pointer text-xs font-semibold">{t.sigmaEngineAdvanced}</summary>
            <div className="mt-3 space-y-3 text-xs">
              <a className="underline" href={SIGMA_ROUTING_DOCS_URL} target="_blank" rel="noreferrer">
                {t.sigmaEngineDocs}
              </a>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                {(
                  [
                    ['hybridLinearThreshold', t.sigmaEngineHybridThreshold, 0, config.limits.maxHybridLinearThreshold],
                    ['globalBucketWarningThreshold', t.sigmaEngineWarningThreshold, 1, config.limits.maxGlobalBucketWarningThreshold],
                  ] as const
                ).map(([key, label, min, max]) => (
                  <label key={key} className="space-y-1">
                    <span>{label}</span>
                    <input
                      type="number"
                      min={min}
                      max={max}
                      disabled={disabled}
                      value={draft[key]}
                      onChange={(e) => setDraft(updateAdvancedEngineDraft(draft, { [key]: Number(e.target.value) }))}
                      className={inputClass}
                    />
                  </label>
                ))}
              </div>

              <fieldset className="space-y-2" disabled={disabled}>
                <legend className="font-semibold">{t.sigmaEngineAliases}</legend>
                {rows.map((row, i) => (
                  <div key={i} className="flex items-center gap-2">
                    {(['from', 'to'] as const).map((side) => (
                      <input
                        key={side}
                        aria-label={side === 'from' ? t.sigmaEngineAliasFrom : t.sigmaEngineAliasTo}
                        placeholder={side === 'from' ? t.sigmaEngineAliasFrom : t.sigmaEngineAliasTo}
                        maxLength={config.limits.maxLogsourceValueLength}
                        value={row[side]}
                        onChange={(e) => editRows(rows.map((r, j) => (j === i ? { ...r, [side]: e.target.value } : r)))}
                        className={inputClass}
                      />
                    ))}
                    <button
                      type="button"
                      className={buttonClass}
                      aria-label={t.sigmaEngineAliasRemove}
                      onClick={() => editRows(rows.filter((_, j) => j !== i))}
                    >
                      ×
                    </button>
                  </div>
                ))}
                <button
                  type="button"
                  className={buttonClass}
                  disabled={rows.length >= config.limits.maxLogsourceAliases}
                  onClick={() => editRows([...rows, { from: '', to: '' }])}
                >
                  {t.sigmaEngineAliasAdd}
                </button>
                {aliasError && (
                  <p role="alert" className="text-[var(--state-critical)] break-words">
                    {aliasError}
                  </p>
                )}
              </fieldset>

              <label className="block space-y-1">
                <span>{t.sigmaEngineGlobalProducts}</span>
                <textarea
                  rows={3}
                  disabled={disabled}
                  value={products}
                  onChange={(e) => {
                    setProducts(e.target.value);
                    setDraft(updateAdvancedEngineDraft(draft, { globalBucketProducts: parseProductList(e.target.value) }));
                  }}
                  className={inputClass}
                />
              </label>

              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  className={buttonClass}
                  disabled={disabled || !draft.advancedEdited || aliasError !== null}
                  onClick={() =>
                    void save({
                      hybridLinearThreshold: draft.hybridLinearThreshold,
                      globalBucketWarningThreshold: draft.globalBucketWarningThreshold,
                      logsourceAliases: draft.logsourceAliases,
                      globalBucketProducts: draft.globalBucketProducts,
                    })
                  }
                >
                  {t.sigmaEngineSave}
                </button>
                <button type="button" className={buttonClass} disabled={busy || !draft.advancedEdited} onClick={() => adopt(config)}>
                  {t.sigmaEngineReset}
                </button>
                <button type="button" className={buttonClass} disabled={busy} onClick={() => void exportJson()}>
                  {t.sigmaEngineExport}
                </button>
                <label className={`${buttonClass} ${disabled ? 'opacity-50 pointer-events-none' : ''}`}>
                  {t.sigmaEngineImport}
                  <input
                    type="file"
                    accept="application/json,.json"
                    className="sr-only"
                    disabled={disabled}
                    onChange={(e) => {
                      void importJson(e.target.files?.[0]);
                      e.target.value = '';
                    }}
                  />
                </label>
              </div>
            </div>
          </details>
        </>
      )}
    </section>
  );
};
