// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  sigmaEngineApi,
  type SigmaEngineDryRunResponse,
  type SigmaLogsourceHealth,
  type SigmaUnmappedLogsourceSuggestion,
} from '../../api/sigmaEngineApi';
import { fmt, tr, type Language } from '../../i18n/translations';
import {
  applyAliasSuggestion,
  countNewlyRoutedRules,
  resolvePlatformFixCapability,
  shouldShowLogsourceHealthBanner,
  suggestionKey,
} from './sigmaEngineState';

/** DOM id of the Test & Explain panel the banner links to. */
export const SIGMA_EXPLAIN_ANCHOR_ID = 'sigma-explain';

interface SigmaLogsourceHealthBannerProps {
  lang: Language;
  /** Administrator with settings:manage; the server confirms platform scope and enforces RBAC again. */
  canApplyFix: boolean;
  /** Test & Explain needs rules:write; the link is hidden without it. */
  canOpenExplain: boolean;
  /** Changing this value reloads the health (for example after a rule reload or import). */
  refreshKey?: unknown;
}

const buttonClass =
  'px-3 py-1.5 rounded-[2px] border border-[var(--border-strong)] text-xs font-medium text-[var(--ink-primary)] cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed';

/** A preview is valid for one rule count; a reload that changes the count requests a fresh dry run. */
const previewKey = (s: SigmaUnmappedLogsourceSuggestion): string => `${suggestionKey(s)}#${s.ruleCount}`;

function openExplain(event: React.MouseEvent<HTMLAnchorElement>): void {
  event.preventDefault();
  if (window.location.pathname.replace(/\/+$/, '') !== '/rules') {
    window.history.pushState({ tab: 'rules' }, '', '/rules');
    window.dispatchEvent(new PopStateEvent('popstate'));
  }
  // The rules view renders asynchronously after the tab switch, so retry briefly until the panel exists.
  const scroll = (attempt: number) => {
    const el = document.getElementById(SIGMA_EXPLAIN_ANCHOR_ID);
    if (el) {
      el.scrollIntoView({ behavior: 'smooth', block: 'start' });
    } else if (attempt < 20) {
      setTimeout(() => scroll(attempt + 1), 100);
    }
  };
  scroll(0);
}

/**
 * Informational alert for unmapped logsource values and quarantined (incompatible) rules. Nothing here changes
 * routing on its own: an administrator applies an allowlisted alias explicitly, through the engine config API.
 */
export const SigmaLogsourceHealthBanner: React.FC<SigmaLogsourceHealthBannerProps> = ({
  lang,
  canApplyFix: roleAllowsFix,
  canOpenExplain,
  refreshKey,
}) => {
  const t = tr(lang);
  const [health, setHealth] = useState<SigmaLogsourceHealth | null>(null);
  const [open, setOpen] = useState(false);
  const [canApply, setCanApply] = useState(false);
  const [previews, setPreviews] = useState<Record<string, SigmaEngineDryRunResponse | 'error'>>({});
  const requested = useRef(new Set<string>());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setHealth(await sigmaEngineApi.getLogsourceHealth());
    } catch {
      // Informational only: without rules:read (or when the API is unreachable) the banner stays hidden.
      setHealth(null);
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    sigmaEngineApi
      .getLogsourceHealth()
      .then((next) => {
        if (!cancelled) setHealth(next);
      })
      .catch(() => {
        // Informational only: without rules:read (or when the API is unreachable) the banner stays hidden.
        if (!cancelled) setHealth(null);
      });
    return () => {
      cancelled = true;
    };
  }, [refreshKey]);

  useEffect(() => {
    let cancelled = false;
    void resolvePlatformFixCapability(roleAllowsFix, () => sigmaEngineApi.getConfig()).then((allowed) => {
      if (!cancelled) setCanApply(allowed);
    });
    return () => {
      cancelled = true;
    };
  }, [roleAllowsFix]);

  const suggestions = useMemo(() => health?.unmapped.suggestions ?? [], [health]);
  const visible = shouldShowLogsourceHealthBanner(health);

  // Live impact preview through the existing dry-run, only while the details are open and never persisted.
  useEffect(() => {
    if (!open || !canApply) return;
    for (const suggestion of suggestions) {
      const key = previewKey(suggestion);
      if (requested.current.has(key)) continue;
      requested.current.add(key);
      sigmaEngineApi
        .dryRunConfig({ addAlias: { from: suggestion.from, to: suggestion.to } })
        .then((preview) => setPreviews((p) => ({ ...p, [key]: preview })))
        .catch(() => setPreviews((p) => ({ ...p, [key]: 'error' })));
    }
  }, [open, canApply, suggestions]);

  const apply = async (suggestion: SigmaUnmappedLogsourceSuggestion) => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const { refreshError } = await applyAliasSuggestion(sigmaEngineApi, suggestion, load);
      requested.current.clear();
      setPreviews({});
      setNotice(t.sigmaHealthApplied);
      if (refreshError) setError(fmt(t.sigmaHealthRefreshFailed, { error: refreshError }));
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  if (!visible || !health) {
    return notice ? (
      <p role="status" className="text-xs text-[var(--state-verified)]">
        {notice}
      </p>
    ) : null;
  }

  const { unmapped } = health;
  const shown = unmapped.items.length;

  return (
    <section
      role="alert"
      aria-label={t.sigmaHealthTitle}
      className="px-4 py-3 rounded-[3px] border border-[var(--state-critical-border)] bg-[var(--state-critical-tint)] text-xs space-y-2"
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="space-y-1 min-w-0">
          <p className="font-semibold text-[var(--state-critical)]">{t.sigmaHealthTitle}</p>
          {unmapped.totalValues > 0 && (
            <p className="text-[var(--ink-primary)]">
              {fmt(t.sigmaHealthUnmapped, { values: unmapped.totalValues, rules: unmapped.totalRules })}
            </p>
          )}
          {health.quarantinedRuleCount > 0 && (
            <p className="text-[var(--ink-primary)]">{fmt(t.sigmaHealthQuarantined, { count: health.quarantinedRuleCount })}</p>
          )}
        </div>
        <div className="flex flex-wrap gap-2">
          {canOpenExplain && (
            <a className={`${buttonClass} no-underline`} href={`/rules#${SIGMA_EXPLAIN_ANCHOR_ID}`} onClick={openExplain}>
              {t.sigmaHealthOpenExplain}
            </a>
          )}
          {unmapped.totalValues > 0 && (
            <button type="button" className={buttonClass} aria-expanded={open} onClick={() => setOpen((v) => !v)}>
              {open ? t.sigmaHealthHideDetails : t.sigmaHealthShowDetails}
            </button>
          )}
        </div>
      </div>

      {open && unmapped.totalValues > 0 && (
        <div className="space-y-3">
          <div>
            <p className="font-semibold">{t.sigmaHealthValuesHeading}</p>
            <ul className="font-tabular break-words">
              {unmapped.items.map((i) => (
                <li key={`${i.dimension}:${i.value}`}>
                  {fmt(t.sigmaHealthValueRow, { label: `${i.dimension}:${i.value}`, count: i.ruleCount })}
                </li>
              ))}
            </ul>
            {unmapped.truncated && (
              <p className="text-[var(--ink-muted)]">{fmt(t.sigmaHealthTruncated, { shown, total: unmapped.totalValues })}</p>
            )}
          </div>

          <div className="space-y-2">
            <p className="font-semibold">{t.sigmaHealthSuggestionsHeading}</p>
            {suggestions.length === 0 && <p className="text-[var(--ink-muted)]">{t.sigmaHealthNoSuggestions}</p>}
            {suggestions.map((s) => {
              const key = previewKey(s);
              const preview = previews[key];
              return (
                <div key={key} className="border border-[var(--border-hairline)] rounded-[3px] p-2 space-y-1">
                  <p className="font-tabular break-words">
                    {s.dimension}: {s.from} → {s.to}
                  </p>
                  <p className="text-[var(--ink-muted)]">{fmt(t.sigmaHealthSuggestionUsedBy, { count: s.ruleCount })}</p>
                  {canApply && !preview && <p className="text-[var(--ink-muted)]">{t.sigmaHealthImpactLoading}</p>}
                  {canApply && preview && preview !== 'error' && (
                    <p>{fmt(t.sigmaHealthImpact, { count: countNewlyRoutedRules(preview, s), to: s.to })}</p>
                  )}
                  {(!canApply || preview === 'error') && (
                    <p className="text-[var(--ink-muted)]">
                      {canApply ? t.sigmaHealthImpactUnavailable : t.sigmaHealthAdminOnly}
                    </p>
                  )}
                  {canApply && (
                    <button type="button" className={buttonClass} disabled={busy} onClick={() => void apply(s)}>
                      {t.sigmaHealthApply}
                    </button>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}

      {error && <p className="text-[var(--state-critical)] break-words">{error}</p>}
      {notice && <p className="text-[var(--state-verified)]">{notice}</p>}
    </section>
  );
};
