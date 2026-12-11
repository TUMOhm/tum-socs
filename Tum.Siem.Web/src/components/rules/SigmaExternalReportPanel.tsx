// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useState, useEffect, useCallback, useRef } from 'react';
import { RefreshCw, Upload, AlertCircle, ChevronDown, ChevronRight } from 'lucide-react';
import { siemApi } from '../../api/siemApi';
import type { SigmaExternalLoadReport } from '../../types/siem';
import { fmt, tr, type Language } from '../../i18n/translations';
import { formatTimestamp } from '../../utils/dateFormat';

interface SigmaExternalReportPanelProps {
  lang: Language;
  onReloaded?: () => Promise<void> | void;
}

/**
 * Admin-only panel displaying the latest runtime external Sigma rule load / compatibility report
 * (counts, per-rule warnings/skip reasons, bucket routing) with folder reload and .yml/.zip import controls.
 */
export const SigmaExternalReportPanel: React.FC<SigmaExternalReportPanelProps> = ({ lang, onReloaded }) => {
  const [report, setReport] = useState<SigmaExternalLoadReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [reloading, setReloading] = useState(false);
  const [importing, setImporting] = useState(false);
  const [showDetails, setShowDetails] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const fetchReport = useCallback(async () => {
    try {
      const data = await siemApi.getSigmaExternalReport();
      setReport(data);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  useEffect(() => {
    let active = true;
    siemApi
      .getSigmaExternalReport()
      .then((data) => {
        if (!active) return;
        setReport(data);
        setError(null);
        if (data.loadedWithWarningsCount > 0 || data.skippedCount > 0) {
          setShowDetails(true);
        }
      })
      .catch((err) => {
        if (!active) return;
        setError(err instanceof Error ? err.message : String(err));
      });
    return () => {
      active = false;
    };
  }, []);

  const handleReload = async () => {
    setReloading(true);
    setError(null);
    try {
      const data = await siemApi.reloadSigmaExternalRules();
      setReport(data);
      if (data.rules.length > 0) setShowDetails(true);
      await onReloaded?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setReloading(false);
    }
  };

  const handleImportFiles = async (fileList: FileList | null) => {
    if (!fileList || fileList.length === 0) return;
    setImporting(true);
    setError(null);
    try {
      const data = await siemApi.importSigmaExternalRules(Array.from(fileList));
      setReport(data);
      setShowDetails(true);
      if (data.loadedCount > 0 || data.loadedWithWarningsCount > 0) {
        await onReloaded?.();
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setImporting(false);
    }
  };

  const dict = tr(lang);

  return (
    <section
      className="dispatch-surface p-4 sm:p-5 space-y-3"
      aria-label={dict.sigmaExternalPanelTitle}
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h3 className="text-sm font-semibold text-[var(--ink-primary)]">
            {dict.sigmaExternalPanelTitle}
          </h3>
          <p className="text-xs text-[var(--ink-muted)] mt-0.5">
            {dict.sigmaExternalPanelSubtitle}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <input
            ref={fileInputRef}
            type="file"
            multiple
            accept=".yml,.yaml,.zip"
            className="hidden"
            onChange={(e) => {
              void handleImportFiles(e.target.files);
              e.target.value = '';
            }}
          />
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            disabled={importing || reloading}
            className="px-3 py-1.5 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-[var(--ink-primary)] text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
          >
            <Upload className="w-3.5 h-3.5 text-[var(--accent-dispatch)]" />
            <span>{importing ? dict.sigmaExternalImporting : dict.sigmaExternalImport}</span>
          </button>
          <button
            type="button"
            onClick={() => void handleReload()}
            disabled={reloading || importing}
            className="px-3 py-1.5 rounded-[3px] bg-[var(--accent-dispatch)] text-[var(--accent-dispatch-ink)] text-xs font-semibold inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${reloading ? 'animate-spin' : ''}`} />
            <span>{reloading ? dict.sigmaExternalReloading : dict.sigmaExternalReload}</span>
          </button>
        </div>
      </div>

      {error && (
        <div className="px-3 py-2 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs font-tabular flex items-center gap-2">
          <AlertCircle className="w-4 h-4 shrink-0" />
          <span>{fmt(dict.sigmaExternalErrorUnavailable, { msg: error })}</span>
          <button
            type="button"
            onClick={() => void fetchReport()}
            className="ml-auto underline cursor-pointer"
          >
            {dict.sigmaExternalReload}
          </button>
        </div>
      )}

      {report && (
        <div className="space-y-3">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 font-tabular text-xs">
            <div className="px-3 py-2 rounded-[3px] bg-[var(--bg-well)] border border-[var(--border-hairline)] flex items-center justify-between">
              <span className="text-[var(--ink-secondary)]">{dict.sigmaExternalLoaded}</span>
              <span className="font-semibold text-[var(--state-verified)]">{report.loadedCount}</span>
            </div>
            <div className="px-3 py-2 rounded-[3px] bg-[var(--bg-well)] border border-[var(--border-hairline)] flex items-center justify-between">
              <span className="text-[var(--ink-secondary)]">{dict.sigmaExternalLoadedWithWarnings}</span>
              <span className="font-semibold text-[var(--state-warning)]">{report.loadedWithWarningsCount}</span>
            </div>
            <div className="px-3 py-2 rounded-[3px] bg-[var(--bg-well)] border border-[var(--border-hairline)] flex items-center justify-between">
              <span className="text-[var(--ink-secondary)]">{dict.sigmaExternalSkipped}</span>
              <span className="font-semibold text-[var(--state-critical)]">{report.skippedCount}</span>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-tabular text-[var(--ink-muted)]">
            <div className="flex flex-wrap items-center gap-2">
              {report.hasRun ? (
                <>
                  <span>{fmt(dict.sigmaExternalTriggerLabel, { trigger: report.trigger })}</span>
                  {report.loadedAtUtc && (
                    <span>· {formatTimestamp(report.loadedAtUtc, { includeTimeZoneName: true })}</span>
                  )}
                </>
              ) : (
                <span>{dict.sigmaExternalNoReportYet}</span>
              )}
            </div>

            {report.rules.length > 0 && (
              <button
                type="button"
                onClick={() => setShowDetails((prev) => !prev)}
                className="inline-flex items-center gap-1 text-[var(--accent-dispatch)] hover:underline cursor-pointer"
              >
                {showDetails ? (
                  <ChevronDown className="w-3.5 h-3.5" />
                ) : (
                  <ChevronRight className="w-3.5 h-3.5" />
                )}
                <span>
                  {fmt(showDetails ? dict.sigmaExternalHideDetails : dict.sigmaExternalShowDetails, {
                    count: report.rules.length,
                  })}
                </span>
              </button>
            )}
          </div>

          {report.hasRun && report.rules.length === 0 && (
            <p className="text-xs text-[var(--ink-muted)]">{dict.sigmaExternalNoRuleEntries}</p>
          )}

          {showDetails && report.rules.length > 0 && (
            <div className="border border-[var(--border-hairline)] rounded-[3px] bg-[var(--bg-well)] divide-y divide-[var(--border-hairline)] max-h-[260px] overflow-y-auto">
              {report.rules.map((item, idx) => {
                const statusBadgeClass =
                  item.status === 'loaded'
                    ? 'stamp-verified'
                    : item.status === 'loaded-with-warnings'
                    ? 'stamp-warning'
                    : 'stamp-critical';
                const statusLabel =
                  item.status === 'loaded'
                    ? dict.sigmaExternalStatusLoaded
                    : item.status === 'loaded-with-warnings'
                    ? dict.sigmaExternalStatusWarnings
                    : dict.sigmaExternalStatusSkipped;

                return (
                  <div key={`${item.sourceFile}-${item.ruleId}-${idx}`} className="px-3 py-2 text-xs space-y-1">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="min-w-0 font-tabular">
                        <span className="font-medium text-[var(--ink-primary)] break-words">
                          {item.title || item.sourceFile}
                        </span>
                        {item.ruleId && (
                          <span className="text-[11px] text-[var(--ink-muted)] ml-2">{item.ruleId}</span>
                        )}
                      </div>
                      <div className="flex items-center gap-1.5 shrink-0">
                        <span className="text-[11px] font-tabular text-[var(--ink-muted)]">
                          {fmt(dict.sigmaExternalBucketLabel, { bucket: item.bucket })}
                        </span>
                        <span className={`stamp uppercase ${statusBadgeClass}`}>{statusLabel}</span>
                      </div>
                    </div>

                    <div className="text-[11px] font-tabular text-[var(--ink-muted)] break-all">
                      {item.sourceFile}
                    </div>

                    {item.skipReason && (
                      <div className="text-[11px] font-tabular text-[var(--state-critical)] break-words">
                        {item.skipCode ? `[${item.skipCode}] ` : ''}
                        {item.skipReason}
                      </div>
                    )}

                    {item.warnings.length > 0 && (
                      <ul className="space-y-0.5 pl-3 list-disc text-[11px] font-tabular text-[var(--state-warning)]">
                        {item.warnings.map((w, wIdx) => (
                          <li key={`${w.code}-${wIdx}`} className="break-words">
                            [{w.code}] {w.message}
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}
    </section>
  );
};
