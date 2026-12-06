// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useState, useEffect, useCallback, useRef } from 'react';
import {
  FileCheck2,
  RefreshCw,
  Search,
  AlertCircle,
  ShieldAlert,
  FolderTree,
  Server,
} from 'lucide-react';
import {
  endpointDepthApi,
  type FimModuleSummaryResponse,
} from '../../api/endpointDepthApi';
import type { Language } from '../../i18n/translations';
import type { UserProfile } from '../../types/auth';

interface FimViewProps {
  lang: Language;
  user: UserProfile | null;
  onOpenAgents?: () => void;
}

type FimSubTab = 'events' | 'inventory' | 'paths';

function getChangeStamp(changeType: string): string {
  const t = changeType.toLowerCase();
  if (t.includes('delet') || t.includes('tamper')) return 'stamp-critical';
  if (t.includes('modif') || t.includes('renam')) return 'stamp-warning';
  return 'stamp-verified';
}

export const FimView: React.FC<FimViewProps> = ({ lang, onOpenAgents }) => {
  const isTh = lang === 'th';
  const [summary, setSummary] = useState<FimModuleSummaryResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [subTab, setSubTab] = useState<FimSubTab>('events');
  const [searchTerm, setSearchTerm] = useState<string>('');
  const [changeFilter, setChangeFilter] = useState<string>('ALL');
  const fimTabRefs = useRef<Partial<Record<FimSubTab, HTMLButtonElement | null>>>({});
  const fimTabs: readonly FimSubTab[] = ['events', 'inventory', 'paths'];

  const handleFimTabKeyDown = (e: React.KeyboardEvent<HTMLButtonElement>, current: FimSubTab) => {
    const idx = fimTabs.indexOf(current);
    if (idx < 0) return;
    let nextIdx: number | null = null;
    if (e.key === 'ArrowRight') nextIdx = (idx + 1) % fimTabs.length;
    else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + fimTabs.length) % fimTabs.length;
    else if (e.key === 'Home') nextIdx = 0;
    else if (e.key === 'End') nextIdx = fimTabs.length - 1;
    if (nextIdx === null) return;
    e.preventDefault();
    const nextTab = fimTabs[nextIdx];
    setSubTab(nextTab);
    fimTabRefs.current[nextTab]?.focus();
  };

  const loadFim = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await endpointDepthApi.getFimSummary(150, 300);
      setSummary(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to fetch FIM module telemetry');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const timer = setTimeout(() => {
      void loadFim();
    }, 0);
    return () => clearTimeout(timer);
  }, [loadFim]);

  const events = (summary?.recentEvents ?? []).filter((ev) => {
    if (changeFilter !== 'ALL' && !ev.changeType.toUpperCase().includes(changeFilter)) {
      return false;
    }
    if (!searchTerm.trim()) return true;
    const q = searchTerm.toLowerCase();
    return (
      ev.filePath.toLowerCase().includes(q) ||
      ev.agentName.toLowerCase().includes(q) ||
      ev.eventName.toLowerCase().includes(q) ||
      ev.summary.toLowerCase().includes(q)
    );
  });

  const files = (summary?.agentFiles ?? []).filter((f) => {
    if (!searchTerm.trim()) return true;
    const q = searchTerm.toLowerCase();
    return (
      f.filePath.toLowerCase().includes(q) ||
      f.hostname.toLowerCase().includes(q) ||
      f.sha256Hex.toLowerCase().includes(q)
    );
  });

  return (
    <div className="space-y-5">
      {/* KPI Summary Strip */}
      <section aria-label={isTh ? 'สรุปสถานะ FIM' : 'FIM summary metrics'} className="dispatch-surface overflow-hidden grid grid-cols-2 lg:grid-cols-5 gap-px bg-[var(--border-hairline)]">
        <div className="bg-[var(--bg-surface)] px-4 py-3.5">
          <span className="text-[11px] uppercase tracking-wider text-[var(--ink-muted)] font-semibold">
            {isTh ? 'โฮสต์ที่ส่ง Baseline' : 'Reporting Agents'}
          </span>
          <div className="text-2xl font-semibold font-tabular text-[var(--ink-primary)] mt-1">
            {summary ? summary.totalAgentsReporting : '—'}
          </div>
          <span className="text-[11px] font-tabular text-[var(--ink-muted)]">
            {summary ? `${summary.monitoredPaths.length} watch roots` : '—'}
          </span>
        </div>

        <div className="bg-[var(--bg-surface)] px-4 py-3.5">
          <span className="text-[11px] uppercase tracking-wider text-[var(--ink-muted)] font-semibold">
            {isTh ? 'ไฟล์ใน SHA-256 Baseline' : 'Indexed Files (SHA-256)'}
          </span>
          <div className="text-2xl font-semibold font-tabular text-[var(--accent-dispatch)] mt-1">
            {summary ? summary.totalMonitoredFiles : '—'}
          </div>
          <span className="text-[11px] font-tabular text-[var(--ink-muted)]">
            {isTh ? 'ตรวจสอบความสมบูรณ์ต่อเนื่อง' : 'Real streaming SHA-256'}
          </span>
        </div>

        <div className="bg-[var(--bg-surface)] px-4 py-3.5">
          <span className="text-[11px] uppercase tracking-wider text-[var(--ink-muted)] font-semibold">
            {isTh ? 'แก้ไขไฟล์ (Modified)' : 'Modified Alerts'}
          </span>
          <div className="text-2xl font-semibold font-tabular text-[var(--state-warning)] mt-1">
            {summary ? summary.modifiedEventsCount : '—'}
          </div>
          <span className="text-[11px] font-tabular text-[var(--ink-muted)]">
            {summary ? `${summary.renamedEventsCount} renamed` : '—'}
          </span>
        </div>

        <div className="bg-[var(--bg-surface)] px-4 py-3.5">
          <span className="text-[11px] uppercase tracking-wider text-[var(--ink-muted)] font-semibold">
            {isTh ? 'สร้าง / ลบไฟล์' : 'Created / Deleted'}
          </span>
          <div className="text-2xl font-semibold font-tabular text-[var(--ink-primary)] mt-1">
            {summary ? `${summary.createdEventsCount} / ${summary.deletedEventsCount}` : '—'}
          </div>
          <span className="text-[11px] font-tabular text-[var(--ink-muted)]">
            {isTh ? 'เหตุการณ์จาก WORM Ledger' : 'WORM chained events'}
          </span>
        </div>

        <div className="bg-[var(--bg-surface)] px-4 py-3.5">
          <span className="text-[11px] uppercase tracking-wider text-[var(--ink-muted)] font-semibold">
            {isTh ? 'แจ้งเตือน eBPF/Sensor' : 'Kernel / Sensor Tamper'}
          </span>
          <div className="text-2xl font-semibold font-tabular text-[var(--state-critical)] mt-1">
            {summary ? summary.passiveEbpfAlertsCount : '—'}
          </div>
          <span className="text-[11px] font-tabular text-[var(--ink-muted)]">
            {isTh ? 'ตรวจจับการแก้ไขอัตโนมัติ' : 'Passive hash mismatches'}
          </span>
        </div>
      </section>

      {error && (
        <div role="alert" className="px-4 py-3 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs font-tabular flex items-center gap-2">
          <AlertCircle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Sub-navigation & Filter Controls */}
      <section aria-label={isTh ? 'ตัวควบคุมและตาราง FIM' : 'FIM telemetry and controls'} className="dispatch-surface overflow-hidden">
        <div className="px-4 py-3 border-b border-[var(--border-hairline)] flex flex-wrap items-center justify-between gap-2">
          <div role="tablist" aria-label={isTh ? 'มุมมอง FIM' : 'FIM views'} className="flex flex-wrap items-center gap-1.5">
            <button
              ref={(el) => { fimTabRefs.current.events = el; }}
              id="fim-tab-events"
              type="button"
              role="tab"
              aria-selected={subTab === 'events'}
              aria-controls="fim-panel-events"
              tabIndex={subTab === 'events' ? 0 : -1}
              onClick={() => setSubTab('events')}
              onKeyDown={(e) => handleFimTabKeyDown(e, 'events')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[3px] text-xs font-medium cursor-pointer border ${
                subTab === 'events'
                  ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)] border-[var(--border-strong)]'
                  : 'bg-[var(--bg-well)] text-[var(--ink-secondary)] border-[var(--border-hairline)]'
              }`}
            >
              <ShieldAlert className="w-3.5 h-3.5" />
              <span>{isTh ? `เหตุการณ์ FIM (${events.length})` : `FIM Alert Events (${events.length})`}</span>
            </button>
            <button
              ref={(el) => { fimTabRefs.current.inventory = el; }}
              id="fim-tab-inventory"
              type="button"
              role="tab"
              aria-selected={subTab === 'inventory'}
              aria-controls="fim-panel-inventory"
              tabIndex={subTab === 'inventory' ? 0 : -1}
              onClick={() => setSubTab('inventory')}
              onKeyDown={(e) => handleFimTabKeyDown(e, 'inventory')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[3px] text-xs font-medium cursor-pointer border ${
                subTab === 'inventory'
                  ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)] border-[var(--border-strong)]'
                  : 'bg-[var(--bg-well)] text-[var(--ink-secondary)] border-[var(--border-hairline)]'
              }`}
            >
              <FileCheck2 className="w-3.5 h-3.5" />
              <span>{isTh ? `คลังไฟล์ Baseline (${files.length})` : `Baselined File Inventory (${files.length})`}</span>
            </button>
            <button
              ref={(el) => { fimTabRefs.current.paths = el; }}
              id="fim-tab-paths"
              type="button"
              role="tab"
              aria-selected={subTab === 'paths'}
              aria-controls="fim-panel-paths"
              tabIndex={subTab === 'paths' ? 0 : -1}
              onClick={() => setSubTab('paths')}
              onKeyDown={(e) => handleFimTabKeyDown(e, 'paths')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[3px] text-xs font-medium cursor-pointer border ${
                subTab === 'paths'
                  ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)] border-[var(--border-strong)]'
                  : 'bg-[var(--bg-well)] text-[var(--ink-secondary)] border-[var(--border-hairline)]'
              }`}
            >
              <FolderTree className="w-3.5 h-3.5" />
              <span>{isTh ? 'พาธที่เฝ้าระวัง' : 'Monitored Paths'}</span>
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {onOpenAgents && (
              <button
                type="button"
                onClick={onOpenAgents}
                className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-well)] hover:bg-[var(--bg-elevated)] border border-[var(--border-hairline)] text-xs text-[var(--ink-secondary)] inline-flex items-center gap-1.5 cursor-pointer"
              >
                <Server className="w-3.5 h-3.5" />
                <span>{isTh ? 'จัดการ Agent' : 'Manage Agents'}</span>
              </button>
            )}
            <button
              type="button"
              onClick={() => void loadFim()}
              disabled={loading}
              className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-xs text-[var(--ink-primary)] inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              <span>{isTh ? 'รีเฟรช' : 'Refresh'}</span>
            </button>
          </div>
        </div>

        {/* Search + Change Filter */}
        <div className="px-4 py-2.5 bg-[var(--bg-rail)] border-b border-[var(--border-hairline)] flex flex-wrap items-center gap-2">
          <div className="relative flex-1 min-w-[220px]">
            <Search className="w-3.5 h-3.5 text-[var(--ink-muted)] absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              aria-label={isTh ? 'ค้นหาพาธไฟล์ SHA-256 แฮช หรือโฮสต์เนม' : 'Filter by file path, SHA-256 hash, or agent hostname'}
              placeholder={
                isTh
                  ? 'ค้นหาพาธไฟล์ SHA-256 แฮช หรือโฮสต์เนม...'
                  : 'Filter by file path, SHA-256 hash, or agent hostname...'
              }
              className="w-full pl-8 pr-3 py-1.5 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] text-xs text-[var(--ink-primary)] focus:outline-none focus:border-[var(--accent-dispatch)]"
            />
          </div>

          {subTab === 'events' && (
            <div role="group" aria-label={isTh ? 'ตัวกรองประเภทการเปลี่ยนแปลง' : 'Change type filter'} className="flex items-center gap-1 bg-[var(--bg-well)] p-0.5 rounded-[3px] border border-[var(--border-hairline)]">
              {(['ALL', 'CREATED', 'MODIFIED', 'DELETED', 'RENAMED'] as const).map((f) => (
                <button
                  key={f}
                  type="button"
                  aria-pressed={changeFilter === f}
                  onClick={() => setChangeFilter(f)}
                  className={`px-2 py-0.5 rounded-[2px] text-[11px] font-tabular cursor-pointer ${
                    changeFilter === f
                      ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)] font-semibold'
                      : 'text-[var(--ink-muted)] hover:text-[var(--ink-primary)]'
                  }`}
                >
                  {f}
                </button>
              ))}
            </div>
          )}
        </div>

        {/* Tab 1: FIM Events */}
        {subTab === 'events' && (
          <div id="fim-panel-events" role="tabpanel" aria-labelledby="fim-tab-events" className="overflow-x-auto">
            <table aria-label={isTh ? 'ตารางเหตุการณ์ FIM' : 'FIM alert events table'} className="w-full text-left border-collapse text-xs">
              <thead className="bg-[var(--bg-rail)] border-b border-[var(--border-hairline)] text-[11px] text-[var(--ink-muted)]">
                <tr>
                  <th className="py-2.5 px-3.5">Timestamp (UTC)</th>
                  <th className="py-2.5 px-3.5">{isTh ? 'โฮสต์' : 'Agent'}</th>
                  <th className="py-2.5 px-3.5">{isTh ? 'การเปลี่ยนแปลง' : 'Change'}</th>
                  <th className="py-2.5 px-3.5">{isTh ? 'พาธไฟล์' : 'File Path'}</th>
                  <th className="py-2.5 px-3.5">SHA-256 Diff</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-hairline)]">
                {events.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="py-10 text-center text-[var(--ink-muted)]">
                      {loading
                        ? isTh ? 'กำลังโหลดข้อมูล FIM...' : 'Loading FIM telemetry...'
                        : isTh
                        ? 'ยังไม่มีเหตุการณ์ FIM — เชื่อมต่อ Tum.Siem.Agent เพื่อติดตามการเปลี่ยนแปลงไฟล์แบบเรียลไทม์'
                        : 'No FIM events recorded yet. Connect Tum.Siem.Agent to stream real-time SHA-256 file integrity changes.'}
                    </td>
                  </tr>
                ) : (
                  events.map((ev) => (
                    <tr key={ev.eventId} className="hover:bg-[var(--bg-elevated)]/50">
                      <td className="py-2.5 px-3.5 font-tabular whitespace-nowrap text-[var(--ink-secondary)]">
                        {new Date(ev.timestampUtc).toISOString().replace('T', ' ').slice(0, 19)}
                      </td>
                      <td className="py-2.5 px-3.5 font-tabular">
                        <div className="font-semibold text-[var(--ink-primary)]">{ev.agentName}</div>
                        <div className="text-[10px] text-[var(--ink-muted)]">{ev.source}</div>
                      </td>
                      <td className="py-2.5 px-3.5 whitespace-nowrap">
                        <span className={`stamp ${getChangeStamp(ev.changeType)}`}>
                          {ev.changeType.toUpperCase()}
                        </span>
                      </td>
                      <td className="py-2.5 px-3.5 font-tabular text-[var(--ink-primary)] break-all max-w-[340px]">
                        <div>{ev.filePath || '—'}</div>
                        <div className="text-[11px] text-[var(--ink-muted)] mt-0.5 line-clamp-2">{ev.summary}</div>
                      </td>
                      <td className="py-2.5 px-3.5 font-tabular text-[11px] text-[var(--ink-secondary)]">
                        {ev.oldHash && <div>Before: {ev.oldHash.slice(0, 16)}…</div>}
                        {ev.newHash && <div className="text-[var(--accent-dispatch)]">After: {ev.newHash.slice(0, 16)}…</div>}
                        {!ev.oldHash && !ev.newHash && '—'}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        )}

        {/* Tab 2: Baselined Inventory */}
        {subTab === 'inventory' && (
          <div id="fim-panel-inventory" role="tabpanel" aria-labelledby="fim-tab-inventory" className="overflow-x-auto">
            <table aria-label={isTh ? 'ตารางคลังไฟล์ Baseline' : 'Baselined file inventory table'} className="w-full text-left border-collapse text-xs">
              <thead className="bg-[var(--bg-rail)] border-b border-[var(--border-hairline)] text-[11px] text-[var(--ink-muted)]">
                <tr>
                  <th className="py-2.5 px-3.5">{isTh ? 'โฮสต์' : 'Agent Hostname'}</th>
                  <th className="py-2.5 px-3.5">{isTh ? 'พาธไฟล์' : 'File Path'}</th>
                  <th className="py-2.5 px-3.5">SHA-256</th>
                  <th className="py-2.5 px-3.5">{isTh ? 'ขนาด' : 'Size'}</th>
                  <th className="py-2.5 px-3.5">{isTh ? 'แก้ไขล่าสุด (UTC)' : 'Modified (UTC)'}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-hairline)]">
                {files.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="py-10 text-center text-[var(--ink-muted)]">
                      {isTh
                        ? 'ยังไม่มี Endpoint Agent อัปโหลดไฟล์ Baseline มายังเซิร์ฟเวอร์'
                        : 'No FIM baseline snapshots uploaded by any endpoint agent yet.'}
                    </td>
                  </tr>
                ) : (
                  files.map((row) => (
                    <tr key={`${row.agentId}:${row.filePath}`} className="hover:bg-[var(--bg-elevated)]/50">
                      <td className="py-2.5 px-3.5 font-tabular font-semibold text-[var(--ink-primary)] whitespace-nowrap">
                        {row.hostname}
                      </td>
                      <td className="py-2.5 px-3.5 font-tabular text-[var(--ink-primary)] break-all">
                        {row.filePath}
                      </td>
                      <td className="py-2.5 px-3.5 font-tabular text-[11px] text-[var(--accent-dispatch)] break-all">
                        {row.sha256Hex}
                      </td>
                      <td className="py-2.5 px-3.5 font-tabular whitespace-nowrap text-[var(--ink-secondary)]">
                        {row.sizeBytes.toLocaleString()} B
                      </td>
                      <td className="py-2.5 px-3.5 font-tabular whitespace-nowrap text-[var(--ink-muted)]">
                        {new Date(row.lastWriteTimeUtc).toISOString().replace('T', ' ').slice(0, 19)}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        )}

        {/* Tab 3: Watch Roots */}
        {subTab === 'paths' && (
          <div id="fim-panel-paths" role="tabpanel" aria-labelledby="fim-tab-paths" className="p-4 space-y-2">
            {(summary?.monitoredPaths ?? []).length === 0 ? (
              <div className="py-8 text-center text-xs text-[var(--ink-muted)]">
                {isTh ? 'ยังไม่มีพาธที่ได้รับรายงานจาก Agent' : 'No active FIM watch paths reported yet.'}
              </div>
            ) : (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                {summary?.monitoredPaths.map((p) => (
                  <div
                    key={p}
                    className="px-3 py-2 rounded-[3px] bg-[var(--bg-well)] border border-[var(--border-hairline)] font-tabular text-xs text-[var(--ink-primary)] flex items-center gap-2"
                  >
                    <FolderTree className="w-3.5 h-3.5 text-[var(--accent-dispatch)] shrink-0" />
                    <span className="break-all">{p}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </section>
    </div>
  );
};
