// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useEffect, useRef, useState } from 'react';
import { complianceApi, type PersonaReport } from '../../api/complianceApi';
import { formatTimestamp } from '../../utils/dateFormat';

type Persona = 'executive' | 'itops' | 'technical';

const LIGHT: Record<string, string> = {
  green: 'var(--state-verified)',
  amber: 'var(--state-warning)',
  red: 'var(--state-critical)',
};

/** One telemetry set, three audiences: a 1-page board brief, an IT impact checklist, and the SOC/auditor appendix. */
export const PersonaReportPanel: React.FC<{ isTh: boolean }> = ({ isTh }) => {
  const [persona, setPersona] = useState<Persona>('executive');
  const [days, setDays] = useState(30);
  const [report, setReport] = useState<PersonaReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const tabRefs = useRef<Record<Persona, HTMLButtonElement | null>>({ executive: null, itops: null, technical: null });

  useEffect(() => {
    let live = true;
    complianceApi
      .getPersonaReport(days)
      .then((r) => {
        if (!live) return;
        setReport(r);
        setError(null);
      })
      .catch((err) => live && setError(err instanceof Error ? err.message : 'Unable to build the report'))
      .finally(() => live && setLoading(false));
    return () => {
      live = false;
    };
  }, [days]);

  const changeDays = (next: number) => {
    // A new period: the previous report must not stay on screen (or printable) as if it were this one.
    setDays(next);
    setLoading(true);
    setError(null);
  };

  /** Only a report built for the selected period is shown and printable. */
  const current = report && report.windowDays === days && !loading ? report : null;

  const tabs: { key: Persona; label: string }[] = [
    { key: 'executive', label: isTh ? '\u0E1C\u0E39\u0E49\u0E1A\u0E23\u0E34\u0E2B\u0E32\u0E23 / \u0E1A\u0E2D\u0E23\u0E4C\u0E14' : 'Board / Executive' },
    { key: 'itops', label: isTh ? '\u0E17\u0E35\u0E21\u0E44\u0E2D\u0E17\u0E35' : 'IT / Infra Ops' },
    { key: 'technical', label: isTh ? 'SOC / \u0E1C\u0E39\u0E49\u0E15\u0E23\u0E27\u0E08\u0E2A\u0E2D\u0E1A' : 'SOC / Auditor appendix' },
  ];

  return (
    <section className="dispatch-surface p-4 sm:p-5 space-y-4 print:shadow-none">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-sm font-semibold text-[var(--ink-primary)]">{isTh ? '\u0E23\u0E32\u0E22\u0E07\u0E32\u0E19\u0E15\u0E32\u0E21\u0E01\u0E25\u0E38\u0E48\u0E21\u0E1C\u0E39\u0E49\u0E2D\u0E48\u0E32\u0E19' : 'Persona reports'}</h3>
        <div className="flex flex-wrap items-center gap-2 print:hidden">
          <div role="tablist" aria-label={isTh ? 'กลุ่มผู้อ่านรายงาน' : 'Report audience'} className="flex flex-wrap gap-2">
            {tabs.map((t, i) => (
              <button
                key={t.key}
                ref={(el) => {
                  tabRefs.current[t.key] = el;
                }}
                id={`persona-tab-${t.key}`}
                type="button"
                role="tab"
                aria-selected={persona === t.key}
                aria-controls={`persona-panel-${t.key}`}
                tabIndex={persona === t.key ? 0 : -1}
                onClick={() => setPersona(t.key)}
                onKeyDown={(e) => {
                  const delta = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0;
                  const target = e.key === 'Home' ? 0 : e.key === 'End' ? tabs.length - 1 : delta !== 0 ? (i + delta + tabs.length) % tabs.length : -1;
                  if (target >= 0) {
                    e.preventDefault();
                    setPersona(tabs[target].key);
                    tabRefs.current[tabs[target].key]?.focus();
                  }
                }}
                className={`px-2.5 py-1 text-xs rounded-[3px] border ${persona === t.key ? 'border-[var(--accent-dispatch)] text-[var(--accent-dispatch)]' : 'border-[var(--border-strong)] text-[var(--ink-secondary)]'}`}
              >
                {t.label}
              </button>
            ))}
          </div>
          <select
            aria-label={isTh ? '\u0E0A\u0E48\u0E27\u0E07\u0E40\u0E27\u0E25\u0E32' : 'Period'}
            value={days}
            onChange={(e) => changeDays(Number(e.target.value))}
            className="px-2 py-1 text-xs bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px]"
          >
            {[7, 30, 90].map((d) => (
              <option key={d} value={d}>
                {isTh ? `${d} \u0E27\u0E31\u0E19` : `${d} days`}
              </option>
            ))}
          </select>
          <button
            type="button"
            disabled={!current}
            onClick={() => window.print()}
            className="px-2.5 py-1 text-xs rounded-[3px] border border-[var(--border-strong)] disabled:opacity-40"
          >
            {isTh ? '\u0E1E\u0E34\u0E21\u0E1E\u0E4C / PDF' : 'Print / PDF'}
          </button>
        </div>
      </div>

      {error && <p className="text-xs text-[var(--state-critical)]">{error}</p>}
      {loading && (
        <p role="status" className="text-xs text-[var(--ink-muted)]">
          {isTh ? `กำลังสร้างรายงาน ${days} วัน...` : `Building the ${days}-day report...`}
        </p>
      )}
      {current && persona === 'executive' && (
        <div role="tabpanel" id="persona-panel-executive" aria-labelledby="persona-tab-executive" className="space-y-3">
          <p className="text-sm font-semibold">{current.executive.headline}</p>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
            {current.executive.kpis.map((k) => (
              <div key={k.key} className="dispatch-well p-3 space-y-1">
                <div className="flex items-center gap-2 text-xs text-[var(--ink-secondary)]">
                  <span role="img" aria-label={k.status} className="inline-block w-2.5 h-2.5 rounded-full" style={{ background: LIGHT[k.status] }} />
                  {k.label}
                </div>
                <div className="text-lg font-semibold font-tabular">
                  {k.display}
                  {typeof k.trendPercent === 'number' && (
                    <span className="ml-2 text-xs text-[var(--ink-muted)]">
                      {k.trendPercent > 0 ? '\u25B2' : k.trendPercent < 0 ? '\u25BC' : '='} {Math.abs(k.trendPercent)}%
                    </span>
                  )}
                </div>
                <p className="text-xs text-[var(--ink-muted)]">{k.meaning}</p>
              </div>
            ))}
          </div>
          <ul className="list-disc pl-5 text-sm space-y-1">
            {current.executive.brief.map((b) => (
              <li key={b}>{b}</li>
            ))}
          </ul>
          <div>
            <h4 className="text-xs font-semibold text-[var(--ink-secondary)]">{isTh ? '\u0E2A\u0E34\u0E48\u0E07\u0E17\u0E35\u0E48\u0E15\u0E49\u0E2D\u0E07\u0E15\u0E31\u0E14\u0E2A\u0E34\u0E19\u0E43\u0E08' : 'Decision / Ask'}</h4>
            <ul className="list-decimal pl-5 text-sm space-y-1">
              {current.executive.decisionsRequired.map((d) => (
                <li key={d}>{d}</li>
              ))}
            </ul>
          </div>
        </div>
      )}

      {current && persona === 'itops' && (
        <ul role="tabpanel" id="persona-panel-itops" aria-labelledby="persona-tab-itops" className="dispatch-well divide-y divide-[var(--border-hairline)]">
          {current.itOps.assets.length === 0 && <li className="px-3 py-2 text-xs text-[var(--ink-muted)]">{isTh ? '\u0E44\u0E21\u0E48\u0E21\u0E35\u0E07\u0E32\u0E19\u0E41\u0E01\u0E49\u0E44\u0E02\u0E40\u0E23\u0E48\u0E07\u0E14\u0E48\u0E27\u0E19' : 'No urgent fixes.'}</li>}
          {current.itOps.assets.map((a) => (
            <li key={a.hostname} className="px-3 py-2.5 text-xs space-y-1">
              <div className="flex flex-wrap gap-2 items-center">
                <span className="font-semibold text-[var(--ink-primary)]">{a.hostname}</span>
                <span className="stamp">{a.businessArea}</span>
                {a.overdue && <span className="stamp stamp-critical">{isTh ? '\u0E40\u0E25\u0E22\u0E01\u0E33\u0E2B\u0E19\u0E14' : 'OVERDUE'}</span>}
                <span className="text-[var(--ink-muted)]">{a.businessImpact}</span>
              </div>
              <ul className="list-disc pl-5 font-tabular">
                {a.checklist.map((c) => (
                  <li key={c}>{c}</li>
                ))}
              </ul>
            </li>
          ))}
        </ul>
      )}

      {current && persona === 'technical' && (
        <div role="tabpanel" id="persona-panel-technical" aria-labelledby="persona-tab-technical" className="space-y-2 text-xs">
          <p>
            {isTh ? '\u0E2A\u0E32\u0E22\u0E42\u0E0B\u0E48 WORM: ' : 'WORM chain: '}
            {current.technical.ledgerChainIntact ? 'INTACT' : 'FAILED'}{' \u00B7 '}{current.technical.eventsInWindow} {isTh ? '\u0E40\u0E2B\u0E15\u0E38\u0E01\u0E32\u0E23\u0E13\u0E4C\u0E43\u0E19\u0E0A\u0E48\u0E27\u0E07' : 'events in window'}
          </p>
          <div className="overflow-x-auto">
            <table className="w-full font-tabular">
              <thead className="text-[var(--ink-muted)] text-left">
                <tr>
                  <th className="pr-3">Time</th>
                  <th className="pr-3">EventId</th>
                  <th className="pr-3">Event</th>
                  <th className="pr-3">Sigma</th>
                  <th className="pr-3">MITRE</th>
                  <th>WORM hash</th>
                </tr>
              </thead>
              <tbody>
                {current.technical.findings.map((f) => (
                  <tr key={f.logId} className="border-t border-[var(--border-hairline)]">
                    <td className="pr-3">{formatTimestamp(f.timestampUtc)}</td>
                    <td className="pr-3">{f.logId.slice(0, 12)}</td>
                    <td className="pr-3">{f.eventName}</td>
                    <td className="pr-3">{f.sigmaRuleIds.join(', ')}</td>
                    <td className="pr-3">{f.mitreTechniques.join(', ')}</td>
                    <td className="break-all">{f.tamperProofHash.slice(0, 16)}{'\u2026'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </section>
  );
};
