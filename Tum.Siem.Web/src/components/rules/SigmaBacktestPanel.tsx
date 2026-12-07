// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useState } from 'react';
import { formatTimestamp } from '../../utils/dateFormat';
import { TOKEN_STORAGE_KEY } from '../../api/oidcApi';

interface SigmaBacktestResult {
  rulesCompiled: number;
  eventsScanned: number;
  truncated: boolean;
  matchCount: number;
  matchesByRule: Record<string, number>;
  benignCorpusSize: number;
  benignMatches: number;
  falsePositiveRate?: number | null;
  samples: { logId: string; timestampUtc: string; eventName: string; clientIp: string; ruleId: string }[];
  durationMs: number;
}

interface SigmaBacktestPanelProps {
  isTh: boolean;
}

/** Backtest / dry-run: replay a candidate rule against sealed history and the benign corpus before enabling it. */
export const SigmaBacktestPanel: React.FC<SigmaBacktestPanelProps> = ({ isTh }) => {
  const [yaml, setYaml] = useState('');
  const [days, setDays] = useState(7);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<SigmaBacktestResult | null>(null);

  const run = async () => {
    setRunning(true);
    setError(null);
    setResult(null);
    try {
      const token = localStorage.getItem(TOKEN_STORAGE_KEY);
      const res = await fetch('/api/sigma/backtest', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
        body: JSON.stringify({ yaml, fromUtc: new Date(Date.now() - days * 86_400_000).toISOString() }),
      });
      if (!res.ok) {
        const problem = (await res.json().catch(() => null)) as { detail?: string; title?: string } | null;
        throw new Error(problem?.detail ?? problem?.title ?? `HTTP ${res.status}`);
      }
      setResult((await res.json()) as SigmaBacktestResult);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Backtest failed');
    } finally {
      setRunning(false);
    }
  };

  return (
    <section className="dispatch-surface p-4 sm:p-5 space-y-3" aria-label="Sigma backtest">
      <h3 className="text-sm font-semibold text-[var(--ink-primary)]">{isTh ? 'ทดสอบย้อนหลัง / Dry-run' : 'Backtest / Dry-Run'}</h3>
      <p className="text-xs text-[var(--ink-muted)]">
        {isTh
          ? 'รันกฎตัวเลือกกับข้อมูลที่ปิดผนึกแล้วและชุดเหตุการณ์ปกติ โดยไม่เปิดใช้งานจริงและไม่สร้างการแจ้งเตือน'
          : 'Runs a candidate rule against sealed history and the benign corpus. Nothing is enabled or alerted.'}
      </p>
      <textarea
        aria-label="Candidate Sigma YAML"
        value={yaml}
        onChange={(e) => setYaml(e.target.value)}
        rows={8}
        spellCheck={false}
        placeholder="title: ...&#10;detection:&#10;  selection:&#10;    PayloadSanitized|contains: ['...']&#10;  condition: selection"
        className="w-full p-2 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)]"
      />
      <div className="flex items-center gap-2 text-xs">
        <label className="text-[var(--ink-secondary)]" htmlFor="backtest-days">
          {isTh ? 'ย้อนหลัง (วัน)' : 'Look back (days)'}
        </label>
        <input
          id="backtest-days"
          type="number"
          min={1}
          max={90}
          value={days}
          onChange={(e) => setDays(Math.max(1, Math.min(90, Number(e.target.value) || 1)))}
          className="w-16 px-2 py-1 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] font-tabular"
        />
        <button
          type="button"
          onClick={() => void run()}
          disabled={running || yaml.trim() === ''}
          className="px-3 py-1.5 rounded-[3px] bg-[var(--accent-dispatch)] text-[var(--accent-dispatch-ink)] font-semibold disabled:opacity-50 cursor-pointer"
        >
          {running ? (isTh ? 'กำลังรัน...' : 'Running...') : isTh ? 'รันทดสอบ' : 'Run backtest'}
        </button>
      </div>
      {error && <p className="text-xs text-[var(--state-critical)]">{error}</p>}
      {result && (
        <div className="text-xs space-y-2">
          <p className="font-tabular text-[var(--ink-primary)]">
            {result.matchCount} {isTh ? 'รายการตรงจาก' : 'matches in'} {result.eventsScanned} {isTh ? 'เหตุการณ์' : 'events'}
            {result.truncated ? (isTh ? ' (ถูกจำกัด)' : ' (truncated)') : ''} · {result.durationMs} ms
          </p>
          <p className={result.benignMatches > 0 ? 'text-[var(--state-critical)]' : 'text-[var(--ink-secondary)]'}>
            {isTh ? 'ตรงกับเหตุการณ์ปกติ: ' : 'Benign corpus matches: '}
            {result.benignMatches}/{result.benignCorpusSize}
            {typeof result.falsePositiveRate === 'number' && ` (${(result.falsePositiveRate * 100).toFixed(1)}%)`}
          </p>
          {result.samples.length > 0 && (
            <ul className="dispatch-well divide-y divide-[var(--border-hairline)]">
              {result.samples.map((s, i) => (
                <li key={`${s.logId}-${i}`} className="px-3 py-1.5 font-tabular flex flex-wrap gap-2">
                  <span className="text-[var(--ink-muted)]">{formatTimestamp(s.timestampUtc, { includeTimeZoneName: true })}</span>
                  <span>{s.eventName}</span>
                  <span className="text-[var(--ink-secondary)]">{s.clientIp}</span>
                  <a href={`/explorer?${new URLSearchParams({ q: s.clientIp ? `event:${s.eventName} AND ip:${s.clientIp}` : `event:${s.eventName}`, at: s.timestampUtc, logid: s.logId })}`} className="text-[var(--accent-dispatch)]">
                    {s.logId}
                  </a>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </section>
  );
};
