// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React from 'react';
import { X } from 'lucide-react';
import { tr, type Language } from '../../i18n/translations';
import type { ScanResultData } from '../../App';

interface ScanResultModalProps {
  isOpen: boolean;
  onClose: () => void;
  scanResult: ScanResultData | null;
  lang: Language;
}

export const ScanResultModal: React.FC<ScanResultModalProps> = ({
  isOpen,
  onClose,
  scanResult,
  lang,
}) => {
  if (!isOpen) return null;

  const status = scanResult?.status ?? null;
  const summary = scanResult?.summary ?? null;
  const compliance = scanResult?.compliance ?? null;
  const errors = scanResult?.errors ?? [];
  const hasErrors = errors.length > 0;
  const allUnavailable = !status && !summary && !compliance;

  const chainVerified =
    status?.chainIntact ??
    compliance?.chainIntegrityCryptographicallyVerified ??
    summary?.chainIntegrityVerified;
  const activeRules = status?.activeSigmaRules ?? summary?.activeSigmaRulesCount;

  const rows = [
    {
      label: 'Ingestion Telemetry',
      detail: summary
        ? `${summary.totalEventsIngested.toLocaleString()} events, ${summary.currentEventsPerSecond.toFixed(1)} EPS`
        : 'Unavailable (/api/dashboard/summary)',
      stamp: summary ? 'OBSERVED' : 'UNAVAILABLE',
      cls: summary ? 'stamp-verified' : '',
    },
    {
      label: 'WORM SHA-256 Ledger',
      detail: compliance
        ? `CCA Sec. 26: ${compliance.computerCrimeActSec26Compliant ? 'Compliant' : 'Non-Compliant'}, Retention ${compliance.wormRetentionDaysEnforced}d`
        : status
        ? `Retention ${status.wormRetentionDays}d`
        : 'Unavailable',
      stamp: chainVerified === true ? 'INTACT' : chainVerified === false ? 'UNVERIFIED' : 'UNAVAILABLE',
      cls: chainVerified === true ? 'stamp-verified' : chainVerified === false ? 'stamp-critical' : '',
    },
    {
      label: 'Detection Rules Engine',
      detail: activeRules != null ? `${activeRules} active rules compiled` : 'Unavailable',
      stamp: activeRules != null ? 'REPORTED' : 'UNAVAILABLE',
      cls: activeRules != null ? 'stamp-info' : '',
    },
    {
      label: 'Time & Regulatory Checks',
      detail: compliance
        ? `NTP: ${compliance.ntpStratum1Synchronized ? 'Synced' : 'Unsynced'}, PDPA: ${compliance.thaiPdpaCompliant ? 'Active' : 'Inactive'}, ISO 27001: ${compliance.iso27001Compliant ? 'Certified' : 'Uncertified'}`
        : 'Unavailable (/api/dashboard/compliance)',
      stamp: compliance ? 'REPORTED' : 'UNAVAILABLE',
      cls: compliance ? 'stamp-warning' : '',
    },
  ];

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-3 sm:p-4 bg-black/75">
      <div className="w-full max-w-xl max-h-[90vh] flex flex-col bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px] overflow-hidden">
        <div className="px-4 sm:px-5 py-4 border-b border-[var(--border-hairline)] bg-[var(--bg-rail)] flex items-start sm:items-center justify-between gap-3 shrink-0">
          <div className="min-w-0">
            <h3 className="text-sm font-semibold text-[var(--ink-primary)]">
              {tr(lang).scanResultModalLiveSystemVerification}
            </h3>
            <span className="text-xs font-tabular text-[var(--ink-muted)] block mt-0.5 truncate">
              {scanResult?.scannedAtUtc ?? ''}
            </span>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <span
              className={`stamp ${
                allUnavailable ? 'stamp-critical' : hasErrors ? 'stamp-warning' : 'stamp-verified'
              }`}
            >
              {allUnavailable ? 'UNAVAILABLE' : hasErrors ? 'PARTIAL' : status?.status.toUpperCase() ?? 'OK'}
            </span>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close scan results"
              className="p-1 text-[var(--ink-secondary)] hover:text-[var(--ink-primary)] cursor-pointer"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        <div className="overflow-y-auto flex-1">
          {hasErrors && (
            <div className="mx-4 sm:mx-5 mt-4 p-3 rounded-[2px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs font-tabular break-words">
              {errors.join(' | ')}
            </div>
          )}

          <div className="divide-y divide-[var(--border-hairline)] px-4 sm:px-5 py-2">
            {rows.map((row) => (
              <div key={row.label} className="py-3 flex flex-col sm:flex-row sm:items-start justify-between gap-2 sm:gap-4">
                <div className="min-w-0">
                  <div className="text-xs font-semibold text-[var(--ink-primary)]">{row.label}</div>
                  <div className="text-xs font-tabular text-[var(--ink-secondary)] mt-0.5 break-words">
                    {row.detail}
                  </div>
                </div>
                <span className={`stamp shrink-0 self-start ${row.cls}`}>{row.stamp}</span>
              </div>
            ))}
          </div>
        </div>

        <div className="px-4 sm:px-5 py-3 border-t border-[var(--border-hairline)] bg-[var(--bg-rail)] flex justify-end shrink-0">
          <button
            type="button"
            onClick={onClose}
            className="px-4 py-1.5 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] text-[var(--ink-primary)] border border-[var(--border-strong)] text-xs font-medium cursor-pointer"
          >
            {tr(lang).scanResultModalClose}
          </button>
        </div>
      </div>
    </div>
  );
};
