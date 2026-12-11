// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useEffect, useState } from 'react';
import { siemApi } from '../../api/siemApi';
import {
  SIGMA_EXPLAIN_DOCS_URL,
  sigmaEngineApi,
  type SigmaAliasSuggestion,
  type SigmaEngineDryRunResponse,
  type SigmaExplainRequest,
  type SigmaExplainResponse,
} from '../../api/sigmaEngineApi';
import type { TumLogEntry } from '../../types/siem';
import { fmt, tr, type Language, type TranslationKey } from '../../i18n/translations';
import {
  applyAliasSuggestion,
  classifyRuleTraceOutcome,
  flattenConditionTree,
  formatAliasArrow,
  formatLogSourceTags,
  loadRecentExplainEvents,
  resolvePlatformFixCapability,
  type RuleTraceOutcome,
} from './sigmaEngineState';
import { SIGMA_EXPLAIN_ANCHOR_ID } from './SigmaLogsourceHealthBanner';

interface SigmaExplainPanelProps {
  lang: Language;
  canReadLogs: boolean;
  /** Administrator with settings:manage; the panel also confirms platform scope with the server, which enforces it again. */
  canApplyFix: boolean;
}

const inputClass =
  'w-full p-2 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)]';
const buttonClass =
  'px-3 py-1.5 rounded-[2px] border border-[var(--border-strong)] text-xs font-medium text-[var(--ink-primary)] cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed';
const stageClass = 'border border-[var(--border-hairline)] rounded-[3px] p-3 space-y-1 min-w-0';

const OUTCOME_KEYS: Record<RuleTraceOutcome, TranslationKey> = {
  matched: 'sigmaExplainOutcomeMatched',
  logsource_miss: 'sigmaExplainOutcomeLogsource',
  missing_fields: 'sigmaExplainOutcomeFields',
  disabled: 'sigmaExplainOutcomeDisabled',
  correlation: 'sigmaExplainOutcomeCorrelation',
  condition_false: 'sigmaExplainOutcomeFalse',
};

/** Sandbox "Test & Explain": renders the four engine stages for one pasted log or recent event. */
export const SigmaExplainPanel: React.FC<SigmaExplainPanelProps> = ({ lang, canReadLogs, canApplyFix: roleAllowsFix }) => {
  const t = tr(lang);
  const [source, setSource] = useState<'paste' | 'recent'>('paste');
  const [rawLog, setRawLog] = useState('');
  const [events, setEvents] = useState<TumLogEntry[]>([]);
  const [eventId, setEventId] = useState('');
  const [ruleId, setRuleId] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [result, setResult] = useState<SigmaExplainResponse | null>(null);
  const [traced, setTraced] = useState<SigmaExplainRequest | null>(null);
  const [fix, setFix] = useState<{ suggestion: SigmaAliasSuggestion; preview: SigmaEngineDryRunResponse } | null>(null);
  const [canApplyFix, setCanApplyFix] = useState(false);

  // The engine config API is platform-only; tenant administrators get 403 there, so ask the server once.
  useEffect(() => {
    let cancelled = false;
    void resolvePlatformFixCapability(roleAllowsFix, () => sigmaEngineApi.getConfig()).then((allowed) => {
      if (!cancelled) setCanApplyFix(allowed);
    });
    return () => {
      cancelled = true;
    };
  }, [roleAllowsFix]);

  const guard = async (action: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await action();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const trace = async (request: SigmaExplainRequest) => {
    setResult(null);
    setFix(null);
    setResult(await sigmaEngineApi.explain(request));
    setTraced(request);
  };

  const reloadRecent = async () => setEvents(await loadRecentExplainEvents(siemApi));

  const pickRecent = () => {
    setSource('recent');
    void guard(reloadRecent);
  };

  const runTrace = (request: SigmaExplainRequest) =>
    guard(async () => {
      try {
        await trace(request);
      } catch (err) {
        // The selected event left the recent ledger window; refresh the picker so it is not offered again.
        if (request.eventId && (err as { status?: number }).status === 404) {
          setEventId('');
          await reloadRecent().catch(() => undefined);
        }
        throw err;
      }
    });

  const input: SigmaExplainRequest = source === 'paste' ? { rawLog } : { eventId };
  const ready = source === 'paste' ? rawLog.trim() !== '' : eventId !== '';

  const previewFix = (suggestion: SigmaAliasSuggestion) =>
    void guard(async () => {
      const preview = await sigmaEngineApi.dryRunConfig({
        addAlias: { from: suggestion.from, to: suggestion.to },
        rawLog: traced?.rawLog,
        eventId: traced?.eventId,
      });
      setFix({ suggestion, preview });
    });

  const applyFix = (suggestion: SigmaAliasSuggestion) =>
    void guard(async () => {
      const { refreshError } = await applyAliasSuggestion(sigmaEngineApi, suggestion, async () => {
        if (traced) await trace(traced);
      });
      setNotice(t.sigmaExplainFixApplied);
      if (refreshError) setError(fmt(t.sigmaExplainFixRefreshFailed, { error: refreshError }));
    });

  const decoder = result?.decoderStage;
  const routing = result?.logsourceStage;

  return (
    <section id={SIGMA_EXPLAIN_ANCHOR_ID} className="dispatch-surface p-4 sm:p-5 space-y-3" aria-label={t.sigmaExplainTitle}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-sm font-semibold text-[var(--ink-primary)]">{t.sigmaExplainTitle}</h3>
        <a className="underline text-xs" href={SIGMA_EXPLAIN_DOCS_URL} target="_blank" rel="noreferrer">
          {t.sigmaEngineDocs}
        </a>
      </div>
      <p className="text-xs text-[var(--ink-muted)]">{t.sigmaExplainSubtitle}</p>

      {canReadLogs && (
        <div className="flex gap-2">
          <button type="button" className={buttonClass} aria-pressed={source === 'paste'} onClick={() => setSource('paste')}>
            {t.sigmaExplainPaste}
          </button>
          <button type="button" className={buttonClass} aria-pressed={source === 'recent'} onClick={pickRecent}>
            {t.sigmaExplainRecent}
          </button>
        </div>
      )}
      {source === 'paste' ? (
        <textarea
          aria-label={t.sigmaExplainPaste}
          placeholder={t.sigmaExplainPaste}
          rows={3}
          maxLength={32768}
          spellCheck={false}
          value={rawLog}
          onChange={(e) => setRawLog(e.target.value)}
          className={inputClass}
        />
      ) : (
        <select aria-label={t.sigmaExplainRecent} value={eventId} onChange={(e) => setEventId(e.target.value)} className={inputClass}>
          <option value="">{t.sigmaExplainSelectEvent}</option>
          {events.map((ev) => (
            <option key={ev.logId} value={ev.logId}>
              {`${ev.timestampUtc} · ${ev.eventName} · ${ev.clientIp}`}
            </option>
          ))}
        </select>
      )}
      <div className="flex flex-wrap gap-2">
        <input
          aria-label={t.sigmaExplainRuleId}
          placeholder={t.sigmaExplainRuleId}
          maxLength={128}
          value={ruleId}
          onChange={(e) => setRuleId(e.target.value)}
          className={`${inputClass} md:w-80`}
        />
        <button
          type="button"
          className={buttonClass}
          disabled={busy || !ready}
          onClick={() => void runTrace({ ...input, ruleId: ruleId.trim() || undefined })}
        >
          {busy ? t.sigmaExplainRunning : t.sigmaExplainRun}
        </button>
      </div>

      {error && (
        <p role="alert" className="text-xs text-[var(--state-critical)] break-words">
          {error}
        </p>
      )}
      {notice && <p className="text-xs text-[var(--state-verified)]">{notice}</p>}

      {result && decoder && routing && (
        <div className="space-y-3 text-xs break-words">
          <p className="font-tabular">
            {fmt(t.sigmaExplainSummary, { matched: result.matchedRuleCount, evaluated: result.evaluatedRuleCount, ms: result.durationMs })}
          </p>
          {result.truncated && (
            <p className="text-[var(--state-critical)]">{fmt(t.sigmaExplainTruncated, { reason: result.truncatedReason })}</p>
          )}

          <div className={stageClass}>
            <h4 className="font-semibold">{t.sigmaExplainStage1}</h4>
            <p>
              {t.sigmaExplainDecoders}: {decoder.appliedDecoders.join(', ')} ({decoder.format})
            </p>
            {decoder.failureReason && <p className="text-[var(--state-critical)]">{decoder.failureReason}</p>}
            <p>
              {t.sigmaExplainTags}: {formatLogSourceTags(decoder.logSource)}
            </p>
            <details>
              <summary className="cursor-pointer">{t.sigmaExplainFields}</summary>
              <ul className="font-tabular">
                {Object.entries(decoder.extractedFields).map(([key, value]) => (
                  <li key={key}>
                    {key}: {value}
                  </li>
                ))}
              </ul>
            </details>
          </div>

          <div className={stageClass}>
            <h4 className="font-semibold">{t.sigmaExplainStage2}</h4>
            <p>
              {fmt(t.sigmaExplainRouting, {
                strategy: routing.routingStrategy,
                candidates: routing.candidateRuleCount,
                total: routing.totalRuleCount,
              })}
            </p>
            <p>
              {t.sigmaExplainBuckets}: {routing.matchedBuckets.join(', ') || '—'}
            </p>
            {routing.appliedAliases.map((a) => (
              <p key={`${a.dimension}:${a.from}`}>
                {t.sigmaExplainAliasApplied}: {a.dimension} {formatAliasArrow(a.from, a.to)}
              </p>
            ))}
            {routing.missedReasons.map((reason) => (
              <p key={reason} className="text-[var(--ink-muted)]">
                {reason}
              </p>
            ))}
            {routing.suggestedAliases.map((s) => (
              <div key={`${s.dimension}:${s.from}`} className="border border-[var(--accent-dispatch)] rounded-[3px] p-2 space-y-1">
                <p className="font-semibold">
                  {t.sigmaExplainSuggestion}: {s.dimension} {formatAliasArrow(s.from, s.to)}
                </p>
                <p>{s.reason}</p>
                {!canApplyFix && <p className="text-[var(--ink-muted)]">{t.sigmaExplainFixAdminOnly}</p>}
                {canApplyFix && fix?.suggestion !== s && (
                  <button type="button" className={buttonClass} disabled={busy} onClick={() => previewFix(s)}>
                    {t.sigmaExplainPreviewFix}
                  </button>
                )}
                {canApplyFix && fix?.suggestion === s && (
                  <>
                    <p>
                      {fix.preview.eventImpact
                        ? fmt(t.sigmaExplainFixImpact, { count: fix.preview.eventImpact.newlyMatchedRules.length })
                        : t.sigmaExplainFixImpactUnknown}
                    </p>
                    <ul className="font-tabular">
                      {fix.preview.eventImpact?.newlyMatchedRules.map((r) => (
                        <li key={r.ruleId}>{r.title}</li>
                      ))}
                      {fix.preview.bucketDeltas.map((d) => (
                        <li key={d.bucket}>
                          {d.bucket}: {d.beforeCount} → {d.afterCount}
                        </li>
                      ))}
                    </ul>
                    <button type="button" className={buttonClass} disabled={busy} onClick={() => applyFix(s)}>
                      {t.sigmaExplainApplyFix}
                    </button>
                  </>
                )}
              </div>
            ))}
          </div>

          <div className={stageClass}>
            <h4 className="font-semibold">{t.sigmaExplainStage3}</h4>
            <p>
              {t.sigmaExplainPresent}: {result.bitmaskStage.presentFields.join(', ') || '—'}
            </p>
            {result.ruleTraces
              .filter((r) => r.bitmask.requiredFields.length > 0)
              .map((r) => (
                <p key={r.ruleId}>
                  {r.ruleTitle}: {t.sigmaExplainPresent} {r.bitmask.presentRequiredFields.join(', ') || '—'} · {t.sigmaExplainMissing}{' '}
                  {r.bitmask.missingRequiredFields.join(', ') || '—'}
                </p>
              ))}
          </div>

          <div className={stageClass}>
            <h4 className="font-semibold">{t.sigmaExplainStage4}</h4>
            {result.ruleTraces.length === 0 && <p>{t.sigmaExplainNoRules}</p>}
            {result.ruleTraces.map((r) => (
              <details key={r.ruleId}>
                <summary className="cursor-pointer">
                  <span className={`stamp ${r.matched ? 'stamp-verified' : ''}`}>{t[OUTCOME_KEYS[classifyRuleTraceOutcome(r)]]}</span>{' '}
                  {r.ruleTitle} — {r.decidingNode}
                </summary>
                <ul className="font-tabular pl-3">
                  {flattenConditionTree(r.conditionTree).map((node, i) => (
                    <li key={i} style={{ paddingLeft: `${node.depth}rem` }} className={node.decided ? 'font-semibold' : 'text-[var(--ink-muted)]'}>
                      {node.nodeType} {node.label} {node.shortCircuited ? '—' : String(node.matched)}
                    </li>
                  ))}
                  {r.selectors.flatMap((sel) =>
                    sel.predicates.map((p) => (
                      <li key={`${sel.selectorName}:${p.field}`}>
                        {sel.selectorName}.{p.field} = {String(p.matched)}
                        {p.regexMatchValue ? ` (regex: ${p.regexMatchValue})` : ''}
                        {p.regexTimedOut ? ' (regex timeout)' : ''}
                      </li>
                    ))
                  )}
                </ul>
              </details>
            ))}
          </div>
        </div>
      )}
    </section>
  );
};
