// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useMemo, useState } from 'react';
import { ChevronDown, ChevronRight, Cpu, Layers, Lock, Briefcase, PanelRightOpen } from 'lucide-react';
import type { TumLogEntry } from '../../types/siem';
import { translations, type Language } from '../../i18n/translations';

interface LiveAttackFeedProps {
  events: TumLogEntry[];
  lang?: Language;
  onAnalyzeEvent?: (event: TumLogEntry) => void;
  onCreateIncident?: (event: TumLogEntry) => void;
  onInspectEvent?: (event: TumLogEntry) => void;
}

interface EventCluster {
  event: TumLogEntry;
  count: number;
  piiTotal: number;
}

export const LiveAttackFeed: React.FC<LiveAttackFeedProps> = ({
  events,
  lang = 'th',
  onAnalyzeEvent,
  onCreateIncident,
  onInspectEvent,
}) => {
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [filter, setFilter] = useState<'all' | 'threats' | 'pii'>('all');
  const [clusterEnabled, setClusterEnabled] = useState<boolean>(true);
  const t = translations[lang];

  const filteredEvents = events.filter((ev) => {
    if (filter === 'threats') {
      return ev.severity === 'Critical' || (ev.securityThreats && ev.securityThreats.length > 0);
    }
    if (filter === 'pii') {
      return ev.piiRedactedCount > 0;
    }
    return true;
  });

  const clusters = useMemo<EventCluster[]>(() => {
    if (!clusterEnabled) {
      return filteredEvents.map((event) => ({ event, count: 1, piiTotal: event.piiRedactedCount || 0 }));
    }
    const grouped: EventCluster[] = [];
    for (const ev of filteredEvents) {
      const prev = grouped[grouped.length - 1];
      if (
        prev &&
        prev.event.eventName === ev.eventName &&
        prev.event.clientIp === ev.clientIp &&
        prev.event.severity === ev.severity &&
        prev.event.httpMethod === ev.httpMethod &&
        prev.event.requestPath === ev.requestPath
      ) {
        prev.count += 1;
        prev.piiTotal += ev.piiRedactedCount || 0;
      } else {
        grouped.push({ event: ev, count: 1, piiTotal: ev.piiRedactedCount || 0 });
      }
    }
    return grouped;
  }, [clusterEnabled, filteredEvents]);

  return (
    <section data-tour="live-feed" className="dispatch-surface flex flex-col min-h-[300px] xl:min-h-[540px] overflow-hidden">
      {/* Header & Filter Bar */}
      <div className="px-4 py-3 border-b border-[var(--border-hairline)] flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
          {t.liveFeedTitle}
        </h2>

        <div className="flex flex-wrap items-center gap-1.5 max-w-full">
          <button
            type="button"
            onClick={() => setClusterEnabled((v) => !v)}
            title={lang === 'th' ? 'รวมเหตุการณ์ซ้ำติดต่อกัน' : 'Cluster consecutive identical events'}
            className={`px-2 py-1 rounded-[3px] border text-[11px] font-medium inline-flex items-center gap-1 transition-colors cursor-pointer ${
              clusterEnabled
                ? 'border-[var(--accent-dispatch)] bg-[var(--accent-dispatch-tint)] text-[var(--ink-primary)]'
                : 'border-[var(--border-hairline)] bg-[var(--bg-well)] text-[var(--ink-muted)] hover:text-[var(--ink-primary)]'
            }`}
          >
            <Layers className="w-3 h-3" />
            <span>{lang === 'th' ? 'จัดกลุ่มซ้ำ' : 'Cluster'}</span>
          </button>

          <div className="flex flex-wrap items-center gap-1 bg-[var(--bg-well)] p-0.5 rounded-[3px] border border-[var(--border-hairline)]">
          <button
            type="button"
            onClick={() => setFilter('all')}
            className={`px-2.5 py-1 rounded-[2px] text-xs font-medium transition-colors cursor-pointer ${
              filter === 'all'
                ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)]'
                : 'text-[var(--ink-secondary)] hover:text-[var(--ink-primary)]'
            }`}
          >
            {lang === 'th' ? 'ทั้งหมด' : 'All'} ({events.length})
          </button>
          <button
            type="button"
            onClick={() => setFilter('threats')}
            className={`px-2.5 py-1 rounded-[2px] text-xs font-medium transition-colors cursor-pointer ${
              filter === 'threats'
                ? 'bg-[var(--state-critical-tint)] text-[var(--state-critical)]'
                : 'text-[var(--ink-secondary)] hover:text-[var(--ink-primary)]'
            }`}
          >
            {lang === 'th' ? 'ภัยคุกคาม' : 'Threats'}
          </button>
          <button
            type="button"
            onClick={() => setFilter('pii')}
            className={`px-2.5 py-1 rounded-[2px] text-xs font-medium transition-colors cursor-pointer ${
              filter === 'pii'
                ? 'bg-[var(--state-verified-tint)] text-[var(--state-verified)]'
                : 'text-[var(--ink-secondary)] hover:text-[var(--ink-primary)]'
            }`}
          >
            PDPA
          </button>
          </div>
        </div>
      </div>

      {/* Column Headers */}
      <div className="hidden sm:grid grid-cols-12 gap-2 px-4 py-2 border-b border-[var(--border-hairline)] bg-[var(--bg-rail)] text-[11px] font-medium text-[var(--ink-muted)]">
        <div className="col-span-2">{lang === 'th' ? 'เวลา' : 'Time'}</div>
        <div className="col-span-2">{lang === 'th' ? 'สถานะ' : 'State'}</div>
        <div className="col-span-3">{lang === 'th' ? 'ต้นทาง' : 'Source IP'}</div>
        <div className="col-span-5">{lang === 'th' ? 'เหตุการณ์ / พาธ' : 'Event / Path'}</div>
      </div>

      {/* Dispatch Rows with Inline Forensic Drawer */}
      <div className="flex-1 overflow-y-auto divide-y divide-[var(--border-hairline)]">
        {clusters.length === 0 ? (
          <div className="h-80 flex flex-col items-center justify-center px-6 text-center">
            <p className="text-sm font-medium text-[var(--ink-secondary)]">{t.waitingTelemetry}</p>
            <p className="text-xs text-[var(--ink-muted)] mt-1 max-w-md">{t.simHint}</p>
          </div>
        ) : (
          clusters.map(({ event: ev, count, piiTotal }) => {
            const isCritical =
              ev.severity === 'Critical' || (ev.securityThreats && ev.securityThreats.length > 0);
            const isWarning = ev.severity === 'Warning';
            const isExpanded = expandedId === ev.logId;
            const timeStr = new Date(ev.timestampUtc).toISOString().substring(11, 19);

            return (
              <div key={ev.logId} className="bg-transparent">
                <button
                  type="button"
                  onClick={() => setExpandedId(isExpanded ? null : ev.logId)}
                  aria-expanded={isExpanded}
                  className={`w-full text-left px-3.5 sm:px-4 py-2.5 flex flex-col sm:grid sm:grid-cols-12 gap-1.5 sm:gap-2 sm:items-center transition-colors duration-150 cursor-pointer ${
                    isExpanded
                      ? 'bg-[var(--bg-elevated)]'
                      : 'hover:bg-[var(--bg-elevated)]/60'
                  }`}
                >
                  {/* Mobile compact metadata row */}
                  <div className="flex sm:hidden items-center justify-between gap-2 w-full">
                    <div className="flex items-center gap-1.5 font-tabular text-xs text-[var(--ink-secondary)] min-w-0">
                      {isExpanded ? (
                        <ChevronDown className="w-3.5 h-3.5 text-[var(--accent-dispatch)] shrink-0" />
                      ) : (
                        <ChevronRight className="w-3.5 h-3.5 text-[var(--ink-muted)] shrink-0" />
                      )}
                      <span>{timeStr}</span>
                      <span className="text-[var(--ink-muted)]">·</span>
                      <span className="text-[var(--ink-primary)] truncate">{ev.clientIp || '—'}</span>
                    </div>
                    <div className="flex items-center gap-1 shrink-0">
                      <span
                        className={`stamp ${
                          isCritical
                            ? 'stamp-critical'
                            : isWarning
                            ? 'stamp-warning'
                            : 'stamp-verified'
                        }`}
                      >
                        {isCritical ? 'CRITICAL' : isWarning ? 'WARNING' : 'WORM'}
                      </span>
                      {piiTotal > 0 && (
                        <span className="stamp stamp-verified" title="PII Redacted">
                          <Lock className="w-2.5 h-2.5" />
                          {piiTotal}
                        </span>
                      )}
                    </div>
                  </div>

                  {/* Desktop/Tablet columns */}
                  <div className="hidden sm:flex sm:col-span-2 items-center gap-1.5 font-tabular text-xs text-[var(--ink-secondary)]">
                    {isExpanded ? (
                      <ChevronDown className="w-3.5 h-3.5 text-[var(--accent-dispatch)] shrink-0" />
                    ) : (
                      <ChevronRight className="w-3.5 h-3.5 text-[var(--ink-muted)] shrink-0" />
                    )}
                    <span>{timeStr}</span>
                  </div>

                  <div className="hidden sm:flex sm:col-span-2 items-center gap-1.5 flex-wrap">
                    <span
                      className={`stamp ${
                        isCritical
                          ? 'stamp-critical'
                          : isWarning
                          ? 'stamp-warning'
                          : 'stamp-verified'
                      }`}
                    >
                      {isCritical ? 'CRITICAL' : isWarning ? 'WARNING' : 'WORM'}
                    </span>
                    {ev.piiRedactedCount > 0 && (
                      <span className="stamp stamp-verified" title="PII Redacted">
                        <Lock className="w-2.5 h-2.5" />
                        {ev.piiRedactedCount}
                      </span>
                    )}
                  </div>

                  <div className="hidden sm:block sm:col-span-3 font-tabular text-xs text-[var(--ink-primary)] truncate">
                    {ev.clientIp || '—'}
                  </div>

                  <div className="sm:col-span-5 min-w-0 pl-5 sm:pl-0">
                    <div className="font-tabular text-xs text-[var(--ink-primary)] truncate flex items-center gap-1.5">
                      <span className="truncate">
                        {ev.httpMethod ? `${ev.httpMethod} ` : ''}
                        {ev.requestPath || ev.eventName}
                      </span>
                      {count > 1 && (
                        <span className="px-1.5 py-0.2 rounded-[2px] bg-[var(--accent-dispatch-tint)] border border-[var(--accent-dispatch-border)] text-[10px] font-semibold text-[var(--accent-dispatch)] shrink-0">
                          ×{count}
                        </span>
                      )}
                    </div>
                    <div className="text-xs text-[var(--ink-muted)] truncate mt-0.5">
                      {ev.payloadSanitized || ev.eventName}
                    </div>
                  </div>
                </button>

                {isExpanded && (
                  <div className="px-4 py-3 bg-[var(--bg-well)] border-t border-[var(--border-hairline)] space-y-2.5 text-xs">
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 font-tabular">
                      <div>
                        <span className="text-[var(--ink-muted)] block text-[11px]">Log ID</span>
                        <span className="text-[var(--ink-primary)] break-all">{ev.logId}</span>
                      </div>
                      <div>
                        <span className="text-[var(--ink-muted)] block text-[11px]">Timestamp (UTC)</span>
                        <span className="text-[var(--ink-primary)]">{ev.timestampUtc}</span>
                      </div>
                      <div>
                        <span className="text-[var(--ink-muted)] block text-[11px]">Category</span>
                        <span className="text-[var(--ink-primary)]">{ev.category}</span>
                      </div>
                    </div>

                    <div>
                      <span className="text-[var(--ink-muted)] block text-[11px] mb-1">
                        {lang === 'th' ? 'เนื้อหาเหตุการณ์หลังปิดบัง PII' : 'Sanitized Payload'}
                      </span>
                      <pre className="p-2.5 rounded-[2px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] font-tabular text-xs text-[var(--ink-primary)] whitespace-pre-wrap break-all">
                        {ev.payloadSanitized || ev.eventName}
                      </pre>
                    </div>

                    <div>
                      <span className="text-[var(--ink-muted)] block text-[11px] mb-1">
                        SHA-256 Chain Hash
                      </span>
                      <code className="block font-tabular text-[11px] text-[var(--state-verified)] break-all">
                        {ev.tamperProofHash || 'PENDING'}
                      </code>
                    </div>

                    {(onInspectEvent || onAnalyzeEvent || onCreateIncident) && (
                      <div className="pt-2 border-t border-[var(--border-hairline)] flex flex-wrap justify-end gap-2">
                        {onInspectEvent && (
                          <button
                            type="button"
                            onClick={() => onInspectEvent(ev)}
                            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[3px] text-xs font-medium bg-[var(--bg-surface)] hover:bg-[var(--bg-elevated)] border border-[var(--border-strong)] hover:border-[var(--accent-dispatch)] text-[var(--ink-primary)] transition-colors cursor-pointer"
                          >
                            <PanelRightOpen className="w-3.5 h-3.5 text-[var(--state-info)] shrink-0" />
                            <span>{lang === 'th' ? 'เปิดลิ้นชักตรวจสอบ' : 'Inspect Drawer'}</span>
                          </button>
                        )}
                        {onCreateIncident && (
                          <button
                            type="button"
                            onClick={() => onCreateIncident(ev)}
                            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[3px] text-xs font-medium bg-[var(--bg-surface)] hover:bg-[var(--bg-elevated)] border border-[var(--border-strong)] hover:border-[var(--accent-dispatch)] text-[var(--ink-primary)] transition-colors cursor-pointer"
                          >
                            <Briefcase className="w-3.5 h-3.5 text-[var(--state-warning)] shrink-0" />
                            <span>{lang === 'th' ? 'เปิดเคส (Incident)' : 'Open Incident'}</span>
                          </button>
                        )}
                        {onAnalyzeEvent && (
                          <button
                            type="button"
                            onClick={() => onAnalyzeEvent(ev)}
                            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[3px] text-xs font-medium bg-[var(--bg-surface)] hover:bg-[var(--bg-elevated)] border border-[var(--border-strong)] hover:border-[var(--accent-dispatch)] text-[var(--ink-primary)] transition-colors cursor-pointer"
                          >
                            <Cpu className="w-3.5 h-3.5 text-[var(--accent-dispatch)] shrink-0" />
                            <span>{lang === 'th' ? 'วิเคราะห์ด้วย AI' : 'Analyze with AI'}</span>
                          </button>
                        )}
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>
    </section>
  );
};
