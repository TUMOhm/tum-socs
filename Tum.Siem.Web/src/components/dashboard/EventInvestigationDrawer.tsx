// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useEffect, useRef } from 'react';
import { Briefcase, Cpu, Lock, ShieldAlert, X } from 'lucide-react';
import type { TumLogEntry } from '../../types/siem';
import type { Language } from '../../i18n/translations';

interface EventInvestigationDrawerProps {
  event: TumLogEntry | null;
  lang: Language;
  onClose: () => void;
  onAnalyzeEvent?: (event: TumLogEntry) => void;
  onCreateIncident?: (event: TumLogEntry) => void;
}

export const EventInvestigationDrawer: React.FC<EventInvestigationDrawerProps> = ({
  event,
  lang,
  onClose,
  onAnalyzeEvent,
  onCreateIncident,
}) => {
  const isTh = lang === 'th';
  const closeButtonRef = useRef<HTMLButtonElement | null>(null);

  useEffect(() => {
    if (!event) return;
    const previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const focusTimer = setTimeout(() => closeButtonRef.current?.focus(), 10);
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    document.addEventListener('keydown', onKey);
    return () => {
      clearTimeout(focusTimer);
      document.removeEventListener('keydown', onKey);
      previousFocus?.focus?.();
    };
  }, [event, onClose]);

  if (!event) return null;

  const isCritical =
    event.severity === 'Critical' || (event.securityThreats && event.securityThreats.length > 0);
  const isWarning = event.severity === 'Warning';

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={isTh ? 'รายละเอียดเหตุการณ์และการคัดกรอง' : 'Event Investigation'}
      className="fixed inset-0 z-50 flex justify-end bg-[var(--overlay-scrim)]"
      onClick={onClose}
    >
      <aside
        className="w-full max-w-lg h-full bg-[var(--bg-surface)] border-l border-[var(--border-strong)] flex flex-col shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="px-5 py-4 border-b border-[var(--border-hairline)] flex items-center justify-between gap-3 bg-[var(--bg-rail)]">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <span
                className={`stamp ${
                  isCritical ? 'stamp-critical' : isWarning ? 'stamp-warning' : 'stamp-verified'
                }`}
              >
                {isCritical ? 'CRITICAL' : isWarning ? 'WARNING' : 'WORM'}
              </span>
              <span className="text-xs font-mono text-[var(--ink-muted)] truncate">
                {event.logId}
              </span>
            </div>
            <h2 className="text-sm font-semibold text-[var(--ink-primary)] truncate mt-1">
              {event.eventName}
            </h2>
          </div>
          <button
            ref={closeButtonRef}
            type="button"
            onClick={onClose}
            aria-label="Close drawer"
            className="p-1.5 text-[var(--ink-secondary)] hover:text-[var(--ink-primary)] cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-5 space-y-4 text-xs">
          <dl className="grid grid-cols-2 gap-3 p-3.5 bg-[var(--bg-well)] border border-[var(--border-hairline)] rounded-[3px]">
            <div>
              <dt className="text-[11px] text-[var(--ink-muted)]">{isTh ? 'เวลา (UTC)' : 'Timestamp (UTC)'}</dt>
              <dd className="font-tabular text-[var(--ink-primary)] mt-0.5">
                {new Date(event.timestampUtc).toISOString().replace('T', ' ').slice(0, 19)}
              </dd>
            </div>
            <div>
              <dt className="text-[11px] text-[var(--ink-muted)]">{isTh ? 'ต้นทาง (IP)' : 'Source IP'}</dt>
              <dd className="font-tabular text-[var(--ink-primary)] mt-0.5">{event.clientIp || '—'}</dd>
            </div>
            <div className="col-span-2">
              <dt className="text-[11px] text-[var(--ink-muted)]">{isTh ? 'คำขอ / พาธ' : 'Method / Path'}</dt>
              <dd className="font-tabular text-[var(--ink-primary)] mt-0.5 break-all">
                {event.httpMethod ? `${event.httpMethod} ` : ''}
                {event.requestPath || '—'}
              </dd>
            </div>
            <div>
              <dt className="text-[11px] text-[var(--ink-muted)]">{isTh ? 'การปกปิดข้อมูล (PDPA)' : 'PII Redacted'}</dt>
              <dd className="font-tabular text-[var(--ink-primary)] mt-0.5 inline-flex items-center gap-1">
                <Lock className="w-3 h-3 text-[var(--state-verified)]" />
                {event.piiRedactedCount}
              </dd>
            </div>
            <div>
              <dt className="text-[11px] text-[var(--ink-muted)]">WORM Hash</dt>
              <dd className="font-mono text-[11px] text-[var(--accent-dispatch)] mt-0.5 truncate" title={event.tamperProofHash}>
                {event.tamperProofHash ? `${event.tamperProofHash.slice(0, 18)}…` : '—'}
              </dd>
            </div>
          </dl>

          {event.securityThreats && event.securityThreats.length > 0 && (
            <div className="p-3.5 bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] rounded-[3px] space-y-1.5">
              <div className="flex items-center gap-1.5 font-semibold text-[var(--state-critical)]">
                <ShieldAlert className="w-3.5 h-3.5" />
                <span>{isTh ? 'ภัยคุกคามที่ตรวจพบ' : 'Detected Threats'}</span>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {event.securityThreats.map((threat, idx) => (
                  <span key={idx} className="stamp stamp-critical" title={threat.description}>
                    {threat.threatType} · {Math.round(threat.confidenceScore * 100)}%
                  </span>
                ))}
              </div>
            </div>
          )}

          <div>
            <div className="text-[11px] font-medium text-[var(--ink-secondary)] mb-1.5">
              {isTh ? 'ข้อมูลเหตุการณ์ที่ผ่านการกรอง (Sanitized Payload)' : 'Sanitized Payload'}
            </div>
            <pre className="p-3 bg-[var(--bg-well)] border border-[var(--border-hairline)] rounded-[3px] font-mono text-[11px] text-[var(--ink-primary)] whitespace-pre-wrap break-all max-h-64 overflow-y-auto">
              {event.payloadSanitized || JSON.stringify(event, null, 2)}
            </pre>
          </div>
        </div>

        {(onAnalyzeEvent || onCreateIncident) && (
          <div className="px-5 py-3.5 border-t border-[var(--border-hairline)] bg-[var(--bg-rail)] flex flex-wrap items-center justify-end gap-2">
            {onAnalyzeEvent && (
              <button
                type="button"
                onClick={() => {
                  onClose();
                  onAnalyzeEvent(event);
                }}
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-[3px] bg-[var(--bg-surface)] hover:bg-[var(--bg-elevated)] border border-[var(--border-strong)] text-xs font-medium text-[var(--ink-primary)] cursor-pointer"
              >
                <Cpu className="w-3.5 h-3.5 text-[var(--accent-dispatch)]" />
                <span>{isTh ? 'วิเคราะห์ด้วย AI' : 'Analyze with AI'}</span>
              </button>
            )}
            {onCreateIncident && (
              <button
                type="button"
                onClick={() => {
                  onClose();
                  onCreateIncident(event);
                }}
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] text-xs font-semibold cursor-pointer"
              >
                <Briefcase className="w-3.5 h-3.5" />
                <span>{isTh ? 'เปิดเคสเหตุการณ์' : 'Create Incident'}</span>
              </button>
            )}
          </div>
        )}
      </aside>
    </div>
  );
};
