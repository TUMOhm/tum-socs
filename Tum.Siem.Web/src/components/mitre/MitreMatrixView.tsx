// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useState, useEffect, useCallback } from 'react';
import { ShieldAlert, RefreshCw, AlertCircle, Download, Plus, X } from 'lucide-react';
import {
  waveBApi,
  type MitreMatrixResponse,
  type MitreTechniqueCell,
  type MitreTechniqueHit,
} from '../../api/waveBApi';
import { operationsApi } from '../../api/operationsApi';
import type { Language } from '../../i18n/translations';
import type { UserProfile } from '../../types/auth';
import { hasPermission, PERMISSIONS } from '../../utils/permissions';
import { toNavigatorLayer } from './mitreNavigator';

interface MitreMatrixViewProps {
  lang: Language;
  user: UserProfile | null;
  /** Opens the Sigma rules view, to add a rule for an uncovered tactic. */
  onOpenRules?: () => void;
}

/** Hit windows; undefined = every scanned entry. */
const WINDOWS: { hours: number | undefined; th: string; en: string }[] = [
  { hours: undefined, th: 'ทั้งหมด', en: 'All' },
  { hours: 24, th: '24 ชม.', en: '24h' },
  { hours: 168, th: '7 วัน', en: '7d' },
  { hours: 720, th: '30 วัน', en: '30d' },
];

const errorText = (err: unknown, fallback: string) => (err instanceof Error ? err.message : fallback);

export const MitreMatrixView: React.FC<MitreMatrixViewProps> = ({ lang, user, onOpenRules }) => {
  const isTh = lang === 'th';
  const canWriteRules = hasPermission(user, PERMISSIONS.RULES_WRITE);
  const [matrix, setMatrix] = useState<MitreMatrixResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [selectedCell, setSelectedCell] = useState<MitreTechniqueCell | null>(null);
  const [onlyCoveredTactics, setOnlyCoveredTactics] = useState<boolean>(false);
  const [hours, setHours] = useState<number | undefined>(undefined);
  const [hits, setHits] = useState<MitreTechniqueHit[] | null>(null);
  const [hitsError, setHitsError] = useState<string | null>(null);
  const [toggling, setToggling] = useState<string | null>(null);
  const [toggleError, setToggleError] = useState<string | null>(null);

  const loadMatrix = useCallback(async (windowHours: number | undefined) => {
    setLoading(true);
    setError(null);
    try {
      setMatrix(await waveBApi.getMitreMatrix(windowHours));
    } catch (err) {
      setError(errorText(err, 'Unable to load MITRE ATT&CK matrix'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const timer = setTimeout(() => {
      void loadMatrix(hours);
    }, 0);
    return () => clearTimeout(timer);
  }, [loadMatrix, hours]);

  /** Opens the inspector and, for a technique with live hits, loads the events behind them. */
  const inspect = (cell: MitreTechniqueCell) => {
    setSelectedCell(cell);
    setHits(null);
    setHitsError(null);
    setToggleError(null);
    if (cell.alertHitCount > 0) {
      waveBApi
        .getMitreTechniqueHits(cell.techniqueId, hours)
        .then(setHits)
        .catch((err: unknown) => setHitsError(errorText(err, 'Unable to load hits')));
    }
  };

  const toggleRule = async (ruleId: string, enabled: boolean) => {
    setToggling(ruleId);
    setToggleError(null);
    try {
      await operationsApi.toggleSigmaRule(ruleId, enabled);
      const update = (c: MitreTechniqueCell): MitreTechniqueCell => {
        const rules = c.rules.map((r) => (r.ruleId === ruleId ? { ...r, enabled } : r));
        return { ...c, rules, enabledRuleCount: rules.filter((r) => r.enabled).length };
      };
      setSelectedCell((c) => (c ? update(c) : c));
      setMatrix((m) => (m ? { ...m, tactics: m.tactics.map((t) => ({ ...t, techniques: t.techniques.map(update) })) } : m));
    } catch (err) {
      setToggleError(errorText(err, 'Unable to change the rule'));
    } finally {
      setToggling(null);
    }
  };

  const exportNavigator = () => {
    if (!matrix) return;
    const blob = new Blob([JSON.stringify(toNavigatorLayer(matrix), null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `tum-attack-coverage-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const displayedTactics = (matrix?.tactics ?? []).filter((t) => (onlyCoveredTactics ? t.techniques.length > 0 : true));
  const windowLabel = WINDOWS.find((w) => w.hours === hours)?.[isTh ? 'th' : 'en'];

  return (
    <div className="space-y-5">
      {/* KPI Strip */}
      <section className="dispatch-surface overflow-hidden grid grid-cols-2 lg:grid-cols-4 gap-px bg-[var(--border-hairline)]">
        <div className="bg-[var(--bg-surface)] px-4 py-3.5">
          <span className="text-[11px] uppercase tracking-wider text-[var(--ink-muted)] font-semibold">
            {isTh ? 'Tactics ที่ตรวจจับครอบคลุม' : 'Enterprise Tactics Covered'}
          </span>
          <div className="text-2xl font-semibold font-tabular text-[var(--ink-primary)] mt-1">
            {matrix ? `${matrix.tacticsCovered} / ${matrix.tactics.length}` : '—'}
          </div>
          <span className="text-[11px] font-tabular text-[var(--ink-muted)]">MITRE ATT&amp;CK Enterprise</span>
        </div>

        <div className="bg-[var(--bg-surface)] px-4 py-3.5">
          <span className="text-[11px] uppercase tracking-wider text-[var(--ink-muted)] font-semibold">
            {isTh ? 'Techniques ที่รองรับ' : 'Distinct Techniques'}
          </span>
          <div className="text-2xl font-semibold font-tabular text-[var(--accent-dispatch)] mt-1">
            {matrix ? matrix.distinctTechniquesCovered : '—'}
          </div>
          <span className="text-[11px] font-tabular text-[var(--ink-muted)]">From active &amp; catalog Sigma rules</span>
        </div>

        <div className="bg-[var(--bg-surface)] px-4 py-3.5">
          <span className="text-[11px] uppercase tracking-wider text-[var(--ink-muted)] font-semibold">
            {isTh ? 'กฎ Sigma ที่ติด Tag MITRE' : 'Mapped Sigma Rules'}
          </span>
          <div className="text-2xl font-semibold font-tabular text-[var(--state-verified)] mt-1">
            {matrix ? matrix.totalRulesMapped : '—'}
          </div>
          <span className="text-[11px] font-tabular text-[var(--ink-muted)]">attack.tXXXX tags compiled</span>
        </div>

        <div className="bg-[var(--bg-surface)] px-4 py-3.5">
          <span className="text-[11px] uppercase tracking-wider text-[var(--ink-muted)] font-semibold">
            {isTh ? 'จำนวนเหตุการณ์ที่พบจริง' : 'Observed Live Hits'}
          </span>
          <div className="text-2xl font-semibold font-tabular text-[var(--state-critical)] mt-1">
            {matrix ? matrix.totalObservedHits : '—'}
          </div>
          <span className="text-[11px] font-tabular text-[var(--ink-muted)]">
            {windowLabel} · {matrix?.entriesScanned ?? '—'} {isTh ? 'เหตุการณ์ล่าสุดที่ตรวจ' : 'newest events scanned'}
          </span>
        </div>
      </section>

      {error && (
        <div className="px-4 py-3 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs font-tabular flex items-center gap-2">
          <AlertCircle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Selected Technique Inspector */}
      {selectedCell && (
        <section className="dispatch-surface p-4 space-y-3 border-[var(--accent-dispatch-border)]">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="stamp stamp-warning">{selectedCell.techniqueId}</span>
              {selectedCell.techniqueName !== selectedCell.techniqueId && (
                <h3 className="text-sm font-semibold text-[var(--ink-primary)]">{selectedCell.techniqueName}</h3>
              )}
              <span className="text-xs font-tabular text-[var(--ink-muted)]">
                ({selectedCell.tacticId} · {selectedCell.tacticName})
              </span>
            </div>
            <button
              type="button"
              onClick={() => setSelectedCell(null)}
              aria-label="Close MITRE detail"
              className="p-1 text-[var(--ink-muted)] hover:text-[var(--ink-primary)] cursor-pointer"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          {toggleError && <div className="text-xs text-[var(--state-critical)] font-tabular">{toggleError}</div>}

          <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-xs">
            {selectedCell.rules.map((r) => (
              <div key={r.ruleId} className="dispatch-well p-2.5 flex items-center justify-between gap-2 font-tabular">
                <div className="min-w-0">
                  <div className="font-semibold text-[var(--ink-primary)] truncate">{r.title}</div>
                  <div className="text-[10px] text-[var(--ink-muted)]">{r.ruleId}</div>
                </div>
                <div className="flex items-center gap-1.5 shrink-0">
                  <span className={`stamp ${r.level === 'critical' ? 'stamp-critical' : r.level === 'high' ? 'stamp-warning' : 'stamp-info'}`}>
                    {r.level.toUpperCase()}
                  </span>
                  {canWriteRules ? (
                    <button
                      type="button"
                      role="switch"
                      aria-checked={r.enabled}
                      aria-label={`${r.enabled ? (isTh ? 'ปิด' : 'Disable') : isTh ? 'เปิด' : 'Enable'} ${r.title}`}
                      disabled={toggling === r.ruleId}
                      onClick={() => void toggleRule(r.ruleId, !r.enabled)}
                      className={`px-2 py-0.5 rounded-[3px] border text-[10px] cursor-pointer disabled:opacity-50 ${
                        r.enabled
                          ? 'bg-[var(--state-verified)] text-[var(--bg-surface)] border-transparent'
                          : 'bg-[var(--bg-well)] text-[var(--ink-muted)] border-[var(--border-hairline)]'
                      }`}
                    >
                      {r.enabled ? 'ON' : 'OFF'}
                    </button>
                  ) : (
                    <span className="text-[10px] text-[var(--ink-muted)]">{r.enabled ? 'ON' : 'OFF'}</span>
                  )}
                </div>
              </div>
            ))}
          </div>

          {selectedCell.alertHitCount > 0 && (
            <div className="space-y-1.5">
              <div className="text-[11px] uppercase tracking-wider text-[var(--ink-muted)] font-semibold">
                {isTh ? 'เหตุการณ์ที่ตรงกฎ' : 'Matching events'} ({windowLabel})
              </div>
              {hitsError && <div className="text-xs text-[var(--state-critical)] font-tabular">{hitsError}</div>}
              {!hits && !hitsError && <div className="text-xs text-[var(--ink-muted)]">{isTh ? 'กำลังโหลด…' : 'Loading…'}</div>}
              {hits && hits.length === 0 && (
                <div className="text-xs text-[var(--ink-muted)]">{isTh ? 'ไม่พบในช่วงเวลานี้' : 'None in this window'}</div>
              )}
              {hits && hits.length > 0 && (
                <div className="overflow-x-auto">
                  <table className="w-full text-[11px] font-tabular">
                    <thead className="text-[var(--ink-muted)] text-left">
                      <tr>
                        <th className="py-1 pr-3 font-normal">{isTh ? 'เวลา (UTC)' : 'Time (UTC)'}</th>
                        <th className="py-1 pr-3 font-normal">{isTh ? 'เหตุการณ์' : 'Event'}</th>
                        <th className="py-1 pr-3 font-normal">IP</th>
                        <th className="py-1 pr-3 font-normal">{isTh ? 'กฎ' : 'Rule'}</th>
                        <th className="py-1 font-normal">Log ID</th>
                      </tr>
                    </thead>
                    <tbody>
                      {hits.map((h) => (
                        <tr key={h.logId} className="border-t border-[var(--border-hairline)] text-[var(--ink-secondary)]">
                          <td className="py-1 pr-3 whitespace-nowrap">{h.timestampUtc.replace('T', ' ').slice(0, 19)}</td>
                          <td className="py-1 pr-3">{h.eventName}</td>
                          <td className="py-1 pr-3">{h.clientIp}</td>
                          <td className="py-1 pr-3 truncate max-w-[220px]" title={h.ruleTitle}>{h.ruleTitle}</td>
                          <td className="py-1 text-[var(--ink-muted)] truncate max-w-[160px]" title={h.logId}>{h.logId}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}
        </section>
      )}

      {/* Matrix Board */}
      <section className="dispatch-surface overflow-hidden">
        <div className="px-4 py-3 border-b border-[var(--border-hairline)] flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-[var(--accent-dispatch)] shrink-0" />
            <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
              {isTh
                ? `ตารางครอบคลุม MITRE ATT&CK Enterprise Matrix (${matrix?.tactics.length ?? 15} Tactics)`
                : `MITRE ATT&CK Enterprise Framework Coverage (${matrix?.tactics.length ?? 15} Tactics)`}
            </h2>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="flex rounded-[3px] border border-[var(--border-hairline)] overflow-hidden" role="group" aria-label={isTh ? 'ช่วงเวลาของ hits' : 'Hit window'}>
              {WINDOWS.map((w) => (
                <button
                  key={w.en}
                  type="button"
                  aria-pressed={hours === w.hours}
                  onClick={() => {
                    setHours(w.hours);
                    setSelectedCell(null);
                  }}
                  className={`px-2 py-1 text-xs font-tabular cursor-pointer ${
                    hours === w.hours ? 'bg-[var(--accent-dispatch)] text-[var(--accent-dispatch-ink)] font-semibold' : 'bg-[var(--bg-well)] text-[var(--ink-secondary)]'
                  }`}
                >
                  {isTh ? w.th : w.en}
                </button>
              ))}
            </div>
            <button
              type="button"
              onClick={() => setOnlyCoveredTactics((v) => !v)}
              className={`px-2.5 py-1 rounded-[3px] text-xs font-tabular border cursor-pointer ${
                onlyCoveredTactics
                  ? 'bg-[var(--accent-dispatch)] text-[var(--accent-dispatch-ink)] border-transparent font-semibold'
                  : 'bg-[var(--bg-well)] text-[var(--ink-secondary)] border-[var(--border-hairline)]'
              }`}
            >
              {onlyCoveredTactics ? 'Showing Covered Only' : `Show All ${matrix?.tactics.length ?? 15} Tactics`}
            </button>
            <button
              type="button"
              onClick={exportNavigator}
              disabled={!matrix}
              title={isTh ? 'ส่งออกเป็น layer สำหรับ MITRE ATT&CK Navigator' : 'Export a MITRE ATT&CK Navigator layer'}
              className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-xs text-[var(--ink-primary)] inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Navigator JSON</span>
            </button>
            <button
              type="button"
              onClick={() => void loadMatrix(hours)}
              disabled={loading}
              className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-xs text-[var(--ink-primary)] inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              <span>{isTh ? 'รีเฟรช' : 'Refresh'}</span>
            </button>
          </div>
        </div>

        <div className="p-4 overflow-x-auto">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 xl:grid-cols-7 gap-3 min-w-[780px]">
            {displayedTactics.map((tactic) => (
              <div key={tactic.tacticId} className="dispatch-well p-2.5 flex flex-col gap-2 min-h-[160px]">
                <div className="border-b border-[var(--border-hairline)] pb-1.5">
                  <div className="flex items-center justify-between gap-1 text-[10px] font-tabular text-[var(--ink-muted)]">
                    <span>{tactic.tacticId}</span>
                    {tactic.totalAlertHits > 0 && <span className="stamp stamp-critical">{tactic.totalAlertHits} HITS</span>}
                  </div>
                  <div className="text-xs font-semibold text-[var(--ink-primary)] mt-0.5 leading-tight">{tactic.tacticName}</div>
                  <div className="text-[10px] font-tabular text-[var(--ink-muted)] mt-0.5">
                    {tactic.techniques.length} tech · {tactic.totalRules} rules
                  </div>
                </div>

                {tactic.techniques.length === 0 ? (
                  <div className="text-[11px] font-tabular text-[var(--ink-muted)] py-3 text-center flex flex-col items-center gap-2">
                    <span>— No mapped rules —</span>
                    {canWriteRules && onOpenRules && (
                      <button
                        type="button"
                        onClick={onOpenRules}
                        title={isTh ? `เพิ่มกฎสำหรับ ${tactic.tacticName}` : `Add a rule for ${tactic.tacticName}`}
                        className="px-2 py-0.5 rounded-[3px] border border-[var(--border-strong)] text-[var(--ink-secondary)] hover:text-[var(--ink-primary)] inline-flex items-center gap-1 cursor-pointer"
                      >
                        <Plus className="w-3 h-3" />
                        {isTh ? 'เพิ่มกฎ' : 'Add rule'}
                      </button>
                    )}
                  </div>
                ) : (
                  <div className="space-y-1.5">
                    {tactic.techniques.map((cell) => {
                      const hasHits = cell.alertHitCount > 0;
                      const isSel = selectedCell?.techniqueId === cell.techniqueId && selectedCell?.tacticId === cell.tacticId;
                      return (
                        <button
                          key={`${tactic.tacticId}-${cell.techniqueId}`}
                          type="button"
                          onClick={() => inspect(cell)}
                          className={`w-full text-left p-2 rounded-[2px] border transition-colors cursor-pointer ${
                            isSel
                              ? 'bg-[var(--accent-dispatch-tint)] border-[var(--accent-dispatch)]'
                              : hasHits
                              ? 'bg-[var(--state-critical-tint)] border-[var(--state-critical-border)]'
                              : 'bg-[var(--bg-surface)] hover:bg-[var(--bg-elevated)] border-[var(--border-hairline)]'
                          }`}
                        >
                          <div className="flex items-center justify-between gap-1 font-tabular text-[11px]">
                            <span className="font-semibold text-[var(--accent-dispatch)]">{cell.techniqueId}</span>
                            <span className="text-[10px] text-[var(--ink-muted)]">
                              {cell.enabledRuleCount}/{cell.ruleCount}R
                            </span>
                          </div>
                          {cell.techniqueName !== cell.techniqueId && (
                            <div className="text-[11px] text-[var(--ink-primary)] truncate mt-0.5" title={cell.techniqueName}>
                              {cell.techniqueName}
                            </div>
                          )}
                          {hasHits && (
                            <div className="text-[10px] font-tabular text-[var(--state-critical)] mt-0.5 underline decoration-dotted">
                              {cell.alertHitCount} alert hit(s) →
                            </div>
                          )}
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      </section>
    </div>
  );
};
