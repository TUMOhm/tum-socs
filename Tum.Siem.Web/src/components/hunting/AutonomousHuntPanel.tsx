// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useCallback, useEffect, useRef, useState } from 'react';
import { AlertCircle, Play, RefreshCw } from 'lucide-react';
import { waveBApi, type HuntRunRecord } from '../../api/waveBApi';
import type { Language } from '../../i18n/translations';

interface AutonomousHuntPanelProps {
  lang: Language;
  /** Bumped by the parent's Refresh button to reload the run trail (never starts a hunt). */
  refreshKey?: number;
}

const TEMPLATE_LABELS: Record<string, { en: string; th: string }> = {
  'h1-web-upload-rare-egress': {
    en: 'H1 · Oversized upload, then egress to a rare destination',
    th: 'H1 · อัปโหลดขนาดใหญ่ แล้วเชื่อมต่อออกไปยังปลายทางที่พบน้อย',
  },
  'h2-outage-auth-burst': {
    en: 'H2 · Cloud outage with an authentication-failure burst',
    th: 'H2 · บริการคลาวด์ขัดข้องพร้อมการล็อกอินล้มเหลวพุ่งสูง',
  },
};

/** Built-in hunt hypotheses: run one now, and review the audited run trail with its findings. */
export const AutonomousHuntPanel: React.FC<AutonomousHuntPanelProps> = ({ lang, refreshKey = 0 }) => {
  const isTh = lang === 'th';
  const [templates, setTemplates] = useState<string[]>([]);
  const [runs, setRuns] = useState<HuntRunRecord[]>([]);
  const [hours, setHours] = useState<number>(24);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Only the newest load may update the view: an older response arriving late must not hide a newer run.
  const latestLoad = useRef(0);
  const load = useCallback(async () => {
    const requestId = ++latestLoad.current;
    try {
      const [t, r] = await Promise.all([waveBApi.getHuntTemplates(), waveBApi.getHuntRuns(50)]);
      if (requestId !== latestLoad.current) return;
      setTemplates(t);
      setRuns(r);
      setError(null);
    } catch (e) {
      if (requestId !== latestLoad.current) return;
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  useEffect(() => {
    const timer = setTimeout(() => {
      void load();
    }, 0);
    return () => clearTimeout(timer);
  }, [load, refreshKey]);

  const run = async (template: string) => {
    setBusy(template);
    setError(null);
    try {
      const to = new Date();
      const from = new Date(to.getTime() - hours * 3_600_000);
      await waveBApi.runHunt(template, from.toISOString(), to.toISOString());
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  };

  const label = (template: string) => (TEMPLATE_LABELS[template] ? (isTh ? TEMPLATE_LABELS[template].th : TEMPLATE_LABELS[template].en) : template);

  return (
    <div className="space-y-4">
      {error && (
        <div role="alert" className="px-4 py-3 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs font-tabular flex items-center gap-2">
          <AlertCircle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      <section aria-label={isTh ? 'สมมติฐานการล่า' : 'Hunt hypotheses'} className="dispatch-surface p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-[var(--ink-primary)]">
            {isTh ? 'สมมติฐานการล่า (การรันตามกำหนดเวลาจะแสดงในบันทึกด้านล่าง)' : 'Hunt hypotheses (scheduled runs, when enabled, appear in the trail below)'}
          </h2>
          <label className="text-xs text-[var(--ink-secondary)] inline-flex items-center gap-2">
            {isTh ? 'ช่วงเวลาย้อนหลัง (ชั่วโมง)' : 'Look back (hours)'}
            <input
              type="number"
              min={1}
              max={168}
              value={hours}
              aria-label={isTh ? 'ช่วงเวลาย้อนหลัง (ชั่วโมง)' : 'Look back (hours)'}
              onChange={(e) => setHours(Math.min(168, Math.max(1, Number(e.target.value) || 1)))}
              className="w-20 px-2 py-1 rounded-[3px] bg-[var(--bg-well)] border border-[var(--border-hairline)] text-[var(--ink-primary)] font-tabular"
            />
          </label>
        </div>
        <ul className="space-y-2">
          {templates.map((t) => (
            <li key={t} className="flex flex-wrap items-center justify-between gap-2 border border-[var(--border-hairline)] rounded-[3px] px-3 py-2">
              <span className="text-xs text-[var(--ink-primary)]">{label(t)}</span>
              <button
                type="button"
                onClick={() => void run(t)}
                disabled={busy !== null}
                aria-label={isTh ? `รันตอนนี้: ${label(t)}` : `Run now: ${label(t)}`}
                className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-xs text-[var(--ink-primary)] inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
              >
                {busy === t ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Play className="w-3.5 h-3.5" />}
                <span>{isTh ? 'รันตอนนี้' : 'Run now'}</span>
              </button>
            </li>
          ))}
        </ul>
        <p className="text-[11px] text-[var(--ink-muted)]">
          {isTh
            ? 'การล่าไม่สั่งกักกันเอง: H1 สร้างข้อเสนอบล็อกที่รออนุมัติโดยนักวิเคราะห์เท่านั้น'
            : 'Hunts never contain anything themselves: H1 only files a block proposal that waits for analyst approval.'}
        </p>
      </section>

      <section aria-label={isTh ? 'บันทึกการรันการล่า' : 'Hunt run audit trail'} className="dispatch-surface p-4 space-y-3">
        <h2 className="text-xs font-semibold uppercase tracking-wider text-[var(--ink-primary)]">
          {isTh ? 'บันทึกการรันการล่า' : 'Hunt run audit trail'}
        </h2>
        {runs.length === 0 ? (
          <p className="text-xs text-[var(--ink-muted)]">{isTh ? 'ยังไม่มีการรัน' : 'No runs yet.'}</p>
        ) : (
          <div className="overflow-x-auto">
            <table aria-label={isTh ? 'ตารางบันทึกการรันการล่า' : 'Hunt run audit trail table'} className="w-full text-xs font-tabular">
              <thead>
                <tr className="text-left text-[var(--ink-muted)]">
                  <th className="py-1 pr-3">{isTh ? 'เวลา (UTC)' : 'Started (UTC)'}</th>
                  <th className="py-1 pr-3">{isTh ? 'สมมติฐาน' : 'Template'}</th>
                  <th className="py-1 pr-3">{isTh ? 'ผู้สั่ง' : 'Trigger'}</th>
                  <th className="py-1 pr-3">{isTh ? 'สถานะ' : 'Status'}</th>
                  <th className="py-1 pr-3">{isTh ? 'เหตุการณ์ที่ตรวจ' : 'Events scanned'}</th>
                  <th className="py-1">{isTh ? 'สิ่งที่พบ' : 'Findings'}</th>
                </tr>
              </thead>
              <tbody>
                {runs.map((r) => (
                  <tr key={r.id} className="border-t border-[var(--border-hairline)] align-top">
                    <td className="py-1.5 pr-3 whitespace-nowrap">{r.startedAtUtc.replace('T', ' ').slice(0, 19)}</td>
                    <td className="py-1.5 pr-3">{label(r.template)}</td>
                    <td className="py-1.5 pr-3">{r.trigger}{r.requestedBy ? ` · ${r.requestedBy}` : ''}</td>
                    <td className="py-1.5 pr-3">
                      <span className={`stamp ${r.status === 'completed' ? 'stamp-verified' : 'stamp-critical'}`}>{r.status}</span>
                      {r.error && <div className="text-[var(--state-critical)] mt-1">{r.error}</div>}
                      {r.auditPersisted === false && (
                        <div className="text-[var(--state-warning)] mt-1">{isTh ? 'ไม่ได้บันทึกลงไฟล์ตรวจสอบ' : 'not saved to the audit file'}</div>
                      )}
                    </td>
                    <td className="py-1.5 pr-3">
                      {r.eventsScanned.toLocaleString()} · {r.backend}
                      {r.truncated && <span className="ml-1 text-[var(--state-warning)]">{isTh ? '(ถูกตัด)' : '(truncated)'}</span>}
                    </td>
                    <td className="py-1.5">
                      {r.findings.length === 0 ? (
                        <span className="text-[var(--ink-muted)]">—</span>
                      ) : (
                        <ul className="space-y-1">
                          {r.findings.map((f, i) => (
                            <li key={`${r.id}-${i}`}>
                              <span className="text-[var(--ink-primary)]">{f.summary}</span>
                              {f.proposedContainmentId && (
                                <span className="ml-1 stamp stamp-warning">{isTh ? 'รออนุมัติการบล็อก' : 'block awaiting approval'}</span>
                              )}
                            </li>
                          ))}
                        </ul>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
};
