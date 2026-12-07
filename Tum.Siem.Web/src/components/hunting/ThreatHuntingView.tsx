// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useState, useEffect, useCallback } from 'react';
import {
  Crosshair,
  RefreshCw,
  Search,
  AlertCircle,
  Biohazard,
  Activity,
} from 'lucide-react';
import {
  waveBApi,
  type ThreatHuntingSummaryResponse,
  type MalwareDetectionSummaryResponse,
} from '../../api/waveBApi';
import type { Language } from '../../i18n/translations';
import type { UserProfile } from '../../types/auth';
import { hasPermission, PERMISSIONS } from '../../utils/permissions';
import { AutonomousHuntPanel } from './AutonomousHuntPanel';

interface ThreatHuntingViewProps {
  lang: Language;
  user: UserProfile | null;
}

function getSeverityStamp(sev: string): string {
  const s = sev.toLowerCase();
  if (s === 'critical') return 'stamp-critical';
  if (s === 'high') return 'stamp-warning';
  if (s === 'medium' || s === 'warning') return 'stamp-info';
  return 'stamp-verified';
}

export const ThreatHuntingView: React.FC<ThreatHuntingViewProps> = ({ lang, user }) => {
  const isTh = lang === 'th';
  const canReadMalware = hasPermission(user, PERMISSIONS.AGENTS_READ);
  const canRunHunts = hasPermission(user, PERMISSIONS.HUNTING_RUN);

  const [subTab, setSubTab] = useState<'hunting' | 'malware' | 'autonomous'>('hunting');
  const [huntRefreshKey, setHuntRefreshKey] = useState<number>(0);
  const [hunting, setHunting] = useState<ThreatHuntingSummaryResponse | null>(null);
  const [malware, setMalware] = useState<MalwareDetectionSummaryResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const [queryText, setQueryText] = useState<string>('');
  const [severityFilter, setSeverityFilter] = useState<string>('');
  const [techFilter, setTechFilter] = useState<string>('');

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [hData, mData] = await Promise.all([
        waveBApi.getThreatHuntingSummary({
          q: queryText,
          severity: severityFilter,
          technique: techFilter,
          limit: 120,
        }),
        canReadMalware ? waveBApi.getMalwareSummary(100) : Promise.resolve(null),
      ]);
      setHunting(hData);
      if (mData) setMalware(mData);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load Threat Hunting telemetry');
    } finally {
      setLoading(false);
    }
  }, [queryText, severityFilter, techFilter, canReadMalware]);

  useEffect(() => {
    const timer = setTimeout(() => {
      void loadData();
    }, 0);
    return () => clearTimeout(timer);
  }, [loadData]);

  const maxBucket = Math.max(
    1,
    ...(hunting?.timeline ?? []).map((b) => b.totalCount)
  );

  return (
    <div className="space-y-5">
      {/* KPI Strip */}
      <section className="dispatch-surface overflow-hidden grid grid-cols-2 lg:grid-cols-5 gap-px bg-[var(--border-hairline)]">
        <div className="bg-[var(--bg-surface)] px-4 py-3.5">
          <span className="text-[11px] uppercase tracking-wider text-[var(--ink-muted)] font-semibold">
            {isTh ? 'Log พยานหลักฐานที่สแกน' : 'WORM Events Scanned'}
          </span>
          <div className="text-2xl font-semibold font-tabular text-[var(--ink-primary)] mt-1">
            {hunting ? hunting.totalEventsAnalyzed : '—'}
          </div>
          <span className="text-[11px] font-tabular text-[var(--ink-muted)]">
            {hunting ? `${hunting.totalMatchedAlerts} matched alerts` : '—'}
          </span>
        </div>

        <div className="bg-[var(--bg-surface)] px-4 py-3.5">
          <span className="text-[11px] uppercase tracking-wider text-[var(--ink-muted)] font-semibold">
            Critical Alerts
          </span>
          <div className="text-2xl font-semibold font-tabular text-[var(--state-critical)] mt-1">
            {hunting ? hunting.criticalCount : '—'}
          </div>
          <span className="text-[11px] font-tabular text-[var(--ink-muted)]">Severity: Critical</span>
        </div>

        <div className="bg-[var(--bg-surface)] px-4 py-3.5">
          <span className="text-[11px] uppercase tracking-wider text-[var(--ink-muted)] font-semibold">
            High Alerts
          </span>
          <div className="text-2xl font-semibold font-tabular text-[var(--state-warning)] mt-1">
            {hunting ? hunting.highCount : '—'}
          </div>
          <span className="text-[11px] font-tabular text-[var(--ink-muted)]">Severity: High</span>
        </div>

        <div className="bg-[var(--bg-surface)] px-4 py-3.5">
          <span className="text-[11px] uppercase tracking-wider text-[var(--ink-muted)] font-semibold">
            Medium / Low
          </span>
          <div className="text-2xl font-semibold font-tabular text-[var(--ink-primary)] mt-1">
            {hunting ? `${hunting.mediumCount} / ${hunting.lowCount}` : '—'}
          </div>
          <span className="text-[11px] font-tabular text-[var(--ink-muted)]">Correlated alerts</span>
        </div>

        <div className="bg-[var(--bg-surface)] px-4 py-3.5">
          <span className="text-[11px] uppercase tracking-wider text-[var(--ink-muted)] font-semibold">
            {isTh ? 'ตรวจพบมัลแวร์ / Rootcheck' : 'Malware & Process Hits'}
          </span>
          <div className="text-2xl font-semibold font-tabular text-[var(--accent-dispatch)] mt-1">
            {malware ? malware.totalDetections : canReadMalware ? '—' : 'N/A'}
          </div>
          <span className="text-[11px] font-tabular text-[var(--ink-muted)]">
            {malware ? `${malware.evaluatedProcessCount} OS processes inspected` : 'Sigma + Agent telemetry'}
          </span>
        </div>
      </section>

      {error && (
        <div className="px-4 py-3 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs font-tabular flex items-center gap-2">
          <AlertCircle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Sub-navigation */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-hairline)] pb-3">
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => setSubTab('hunting')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[3px] text-xs font-medium cursor-pointer border ${
              subTab === 'hunting'
                ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)] border-[var(--border-strong)]'
                : 'bg-[var(--bg-surface)] text-[var(--ink-secondary)] border-[var(--border-hairline)]'
            }`}
          >
            <Crosshair className="w-3.5 h-3.5" />
            <span>{isTh ? 'Threat Hunting Timeline & Alerts' : 'Threat Hunting & Alert Evolution'}</span>
          </button>

          <button
            type="button"
            onClick={() => setSubTab('malware')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[3px] text-xs font-medium cursor-pointer border ${
              subTab === 'malware'
                ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)] border-[var(--border-strong)]'
                : 'bg-[var(--bg-surface)] text-[var(--ink-secondary)] border-[var(--border-hairline)]'
            }`}
          >
            <Biohazard className="w-3.5 h-3.5" />
            <span>
              {isTh
                ? `ตรวจจับมัลแวร์ & โปรเซสต้องสงสัย (${malware?.totalDetections ?? 0})`
                : `Malware & Process Anomaly (${malware?.totalDetections ?? 0})`}
            </span>
          </button>

          {canRunHunts && (
            <button
              type="button"
              onClick={() => setSubTab('autonomous')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[3px] text-xs font-medium cursor-pointer border ${
                subTab === 'autonomous'
                  ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)] border-[var(--border-strong)]'
                  : 'bg-[var(--bg-surface)] text-[var(--ink-secondary)] border-[var(--border-hairline)]'
              }`}
            >
              <Search className="w-3.5 h-3.5" />
              <span>{isTh ? 'ล่าภัยคุกคามอัตโนมัติ (H1/H2)' : 'Autonomous Hunts (H1/H2)'}</span>
            </button>
          )}
        </div>

        <button
          type="button"
          onClick={() => (subTab === 'autonomous' ? setHuntRefreshKey((k) => k + 1) : void loadData())}
          disabled={loading}
          className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-xs text-[var(--ink-primary)] inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>{isTh ? 'รีเฟรช' : 'Refresh'}</span>
        </button>
      </div>

      {subTab === 'hunting' && (
        <div className="space-y-4">
          {/* 12-Hour Alert Evolution Histogram + Top Breakdown */}
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
            <section className="xl:col-span-7 dispatch-surface p-4 space-y-3">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <Activity className="w-4 h-4 text-[var(--accent-dispatch)]" />
                  <h2 className="text-xs font-semibold uppercase tracking-wider text-[var(--ink-primary)]">
                    {isTh ? 'กราฟแท่งวิวัฒนาการการแจ้งเตือน (12 ชั่วโมงล่าสุด UTC)' : 'Alert Level Evolution (Last 12h UTC)'}
                  </h2>
                </div>
                <span className="font-tabular text-[11px] text-[var(--ink-muted)]">
                  Critical · High · Medium/Low
                </span>
              </div>

              <div className="grid grid-cols-12 gap-1.5 items-end h-36 pt-2 px-1 bg-[var(--bg-well)] border border-[var(--border-hairline)] rounded-[3px]">
                {(hunting?.timeline ?? []).map((b) => {
                  const pct = b.totalCount > 0 ? Math.max(8, Math.round((b.totalCount / maxBucket) * 100)) : 3;
                  const barColor =
                    b.criticalCount > 0
                      ? 'bg-[var(--state-critical)]'
                      : b.highCount > 0
                      ? 'bg-[var(--state-warning)]'
                      : b.totalCount > 0
                      ? 'bg-[var(--accent-dispatch)]'
                      : 'bg-[var(--border-hairline)]';
                  return (
                    <div key={b.bucketLabel} className="flex flex-col items-center justify-end h-full pb-1.5 gap-1">
                      <span className="text-[9px] font-tabular text-[var(--ink-muted)]">
                        {b.totalCount > 0 ? b.totalCount : ''}
                      </span>
                      <div
                        className={`w-full max-w-[18px] rounded-t-[2px] transition-all ${barColor}`}
                        style={{ height: `${pct}%` }}
                        title={`${b.bucketLabel}: ${b.totalCount} alerts (C:${b.criticalCount}, H:${b.highCount})`}
                      />
                      <span className="text-[9px] font-tabular text-[var(--ink-muted)]">{b.bucketLabel.slice(0, 2)}</span>
                    </div>
                  );
                })}
              </div>
            </section>

            <section className="xl:col-span-5 dispatch-surface p-4 grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
              <div>
                <h3 className="text-[11px] font-semibold uppercase tracking-wider text-[var(--ink-muted)] mb-2">
                  Top Matched Rules / Events
                </h3>
                <div className="space-y-1.5">
                  {(hunting?.topRules ?? []).length === 0 ? (
                    <div className="text-[var(--ink-muted)] text-[11px]">No rule matches recorded yet.</div>
                  ) : (
                    hunting!.topRules.slice(0, 5).map((r) => (
                      <div key={r.key} className="flex items-center justify-between gap-2 font-tabular">
                        <span className="truncate text-[var(--ink-primary)]" title={r.key}>{r.key}</span>
                        <span className="stamp stamp-info shrink-0">{r.count}</span>
                      </div>
                    ))
                  )}
                </div>
              </div>

              <div>
                <h3 className="text-[11px] font-semibold uppercase tracking-wider text-[var(--ink-muted)] mb-2">
                  Top MITRE Techniques
                </h3>
                <div className="space-y-1.5">
                  {(hunting?.topMitreTechniques ?? []).length === 0 ? (
                    <div className="text-[var(--ink-muted)] text-[11px]">No MITRE tags matched yet.</div>
                  ) : (
                    hunting!.topMitreTechniques.slice(0, 5).map((m) => (
                      <button
                        key={m.key}
                        type="button"
                        onClick={() => setTechFilter((prev) => (prev === m.key ? '' : m.key))}
                        className="w-full flex items-center justify-between gap-2 font-tabular text-left hover:bg-[var(--bg-elevated)] px-1.5 py-0.5 rounded-[2px] cursor-pointer"
                      >
                        <span className="text-[var(--accent-dispatch)] font-semibold">{m.key}</span>
                        <span className="stamp stamp-warning">{m.count}</span>
                      </button>
                    ))
                  )}
                </div>
              </div>
            </section>
          </div>

          {/* Search & Alert Stream */}
          <section className="dispatch-surface overflow-hidden">
            <div className="px-4 py-2.5 bg-[var(--bg-rail)] border-b border-[var(--border-hairline)] grid grid-cols-1 md:grid-cols-3 gap-2 text-xs">
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-[var(--ink-muted)] absolute left-2.5 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={queryText}
                  onChange={(e) => setQueryText(e.target.value)}
                  placeholder={isTh ? 'ค้นหา IP, Rule, Event, Payload...' : 'Search IP, Rule, Event, Payload...'}
                  className="w-full pl-8 pr-3 py-1.5 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] text-xs text-[var(--ink-primary)] focus:outline-none focus:border-[var(--accent-dispatch)]"
                />
              </div>

              <select
                aria-label={isTh ? 'กรองตามความรุนแรง' : 'Filter by severity'}
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value)}
                className="w-full px-3 py-1.5 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] text-xs text-[var(--ink-primary)]"
              >
                <option value="">All Severities</option>
                <option value="Critical">Critical</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
              </select>

              <input
                type="text"
                value={techFilter}
                onChange={(e) => setTechFilter(e.target.value)}
                placeholder="Filter MITRE Technique (e.g. T1059)..."
                className="w-full px-3 py-1.5 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)]"
              />
            </div>

            <div
              role="region"
              aria-label="Hunting alerts table"
              tabIndex={0}
              className="overflow-x-auto"
            >
              <table className="w-full text-left border-collapse text-xs">
                <thead className="bg-[var(--bg-rail)] border-b border-[var(--border-hairline)] text-[11px] text-[var(--ink-muted)]">
                  <tr>
                    <th className="py-2.5 px-3.5">Timestamp (UTC)</th>
                    <th className="py-2.5 px-3.5">Severity</th>
                    <th className="py-2.5 px-3.5">Agent / Source IP</th>
                    <th className="py-2.5 px-3.5">Rule / Event &amp; MITRE</th>
                    <th className="py-2.5 px-3.5">Payload</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-hairline)]">
                  {(hunting?.alerts ?? []).length === 0 ? (
                    <tr>
                      <td colSpan={5} className="py-10 text-center text-[var(--ink-muted)]">
                        {loading
                          ? 'Correlating WORM ledger events...'
                          : isTh
                          ? 'ไม่พบเหตุการณ์ภัยคุกคามที่ตรงกับเงื่อนไขการค้นหา'
                          : 'No correlated threat alerts matched current filters.'}
                      </td>
                    </tr>
                  ) : (
                    hunting!.alerts.map((a) => (
                      <tr key={a.logId} className="hover:bg-[var(--bg-elevated)]/40">
                        <td className="py-2.5 px-3.5 font-tabular whitespace-nowrap text-[var(--ink-secondary)]">
                          {new Date(a.timestampUtc).toISOString().replace('T', ' ').slice(0, 19)}
                        </td>
                        <td className="py-2.5 px-3.5 whitespace-nowrap">
                          <span className={`stamp ${getSeverityStamp(a.severity)}`}>{a.severity.toUpperCase()}</span>
                        </td>
                        <td className="py-2.5 px-3.5 font-tabular whitespace-nowrap">
                          <div className="font-semibold text-[var(--ink-primary)]">{a.applicationName}</div>
                          <div className="text-[11px] text-[var(--ink-muted)]">{a.clientIp}</div>
                        </td>
                        <td className="py-2.5 px-3.5 font-tabular max-w-[260px]">
                          <div className="font-semibold text-[var(--ink-primary)]">
                            {a.matchedRuleTitles[0] ?? a.eventName}
                          </div>
                          {a.mitreTechniques.length > 0 && (
                            <div className="flex flex-wrap gap-1 mt-1">
                              {a.mitreTechniques.map((t) => (
                                <span key={t} className="stamp stamp-warning text-[10px]">{t}</span>
                              ))}
                            </div>
                          )}
                        </td>
                        <td className="py-2.5 px-3.5 font-tabular text-[11px] text-[var(--ink-secondary)] break-all max-w-[360px]">
                          {a.payloadSanitized}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      )}

      {subTab === 'autonomous' && canRunHunts && <AutonomousHuntPanel lang={lang} refreshKey={huntRefreshKey} />}

      {subTab === 'malware' && (
        <section className="dispatch-surface overflow-hidden">
          {!canReadMalware ? (
            <div className="p-8 text-center text-xs text-[var(--ink-muted)]">
              {isTh
                ? 'ต้องมีสิทธิ์ agents:read เพื่อดูผลวิเคราะห์โปรเซสและมัลแวร์ระดับเครื่องปลายทาง'
                : 'Permission agents:read is required to inspect endpoint process & malware findings.'}
            </div>
          ) : (
            <div
              role="region"
              aria-label="Endpoint malware findings table"
              tabIndex={0}
              className="overflow-x-auto"
            >
              <table className="w-full text-left border-collapse text-xs">
                <thead className="bg-[var(--bg-rail)] border-b border-[var(--border-hairline)] text-[11px] text-[var(--ink-muted)]">
                  <tr>
                    <th className="py-2.5 px-3.5">Timestamp (UTC)</th>
                    <th className="py-2.5 px-3.5">Host</th>
                    <th className="py-2.5 px-3.5">Detector</th>
                    <th className="py-2.5 px-3.5">Severity / Indicator</th>
                    <th className="py-2.5 px-3.5">Description</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-hairline)]">
                  {(malware?.findings ?? []).length === 0 ? (
                    <tr>
                      <td colSpan={5} className="py-10 text-center text-[var(--ink-muted)]">
                        {isTh
                          ? `ตรวจโปรเซสจริง ${malware?.evaluatedProcessCount ?? 0} รายการจาก ${malware?.agentsEvaluated ?? 0} โฮสต์แล้ว — ยังไม่พบสัญญาณมัลแวร์หรือพอร์ตต้องสงสัย`
                          : `Inspected ${malware?.evaluatedProcessCount ?? 0} authentic OS processes across ${malware?.agentsEvaluated ?? 0} agent(s) — zero malware or suspicious backdoor indicators found.`}
                      </td>
                    </tr>
                  ) : (
                    malware!.findings.map((f) => (
                      <tr key={f.findingId} className="hover:bg-[var(--bg-elevated)]/40">
                        <td className="py-2.5 px-3.5 font-tabular whitespace-nowrap text-[var(--ink-secondary)]">
                          {new Date(f.timestampUtc).toISOString().replace('T', ' ').slice(0, 19)}
                        </td>
                        <td className="py-2.5 px-3.5 font-tabular font-semibold text-[var(--ink-primary)] whitespace-nowrap">
                          {f.hostname}
                        </td>
                        <td className="py-2.5 px-3.5 whitespace-nowrap">
                          <span className="stamp stamp-info">{f.source}</span>
                        </td>
                        <td className="py-2.5 px-3.5 font-tabular">
                          <span className={`stamp ${getSeverityStamp(f.severity)} mr-1.5`}>{f.severity.toUpperCase()}</span>
                          <span className="font-semibold text-[var(--ink-primary)]">{f.indicator}</span>
                        </td>
                        <td className="py-2.5 px-3.5 font-tabular text-[11px] text-[var(--ink-secondary)] break-all max-w-[360px]">
                          {f.description}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}
    </div>
  );
};
