// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useCallback, useEffect, useState } from 'react';
import { AlertCircle, RefreshCw, RotateCcw } from 'lucide-react';
import { TOKEN_STORAGE_KEY } from '../../api/oidcApi';
import type { Language } from '../../i18n/translations';
import type { UserProfile } from '../../types/auth';
import { hasPermission, PERMISSIONS } from '../../utils/permissions';

interface OtDriftAlert {
  kind: string;
  severity: string;
  deviceId: string;
  metricName?: string | null;
  summary: string;
  atUtc: string;
  logId: string;
}

interface OtBaseline {
  deviceId: string;
  metricName: string;
  shift: string;
  mean: number;
  variance: number;
  samples: number;
  state: string;
}

const KIND_LABELS: Record<string, { en: string; th: string }> = {
  'unauthorized-write': { en: 'Unauthorized write', th: 'สั่งเขียนจากเครื่องที่ไม่ได้รับอนุญาต' },
  'off-shift-setpoint': { en: 'Off-shift setpoint change', th: 'เปลี่ยนค่าตั้งนอกเวลากะ' },
  drift: { en: 'Drift from baseline', th: 'ค่าเบี่ยงเบนจากค่าฐาน' },
  'door-then-drift': { en: 'Door opened, then drift', th: 'เปิดประตูแล้วค่าเบี่ยงเบน' },
};

async function call<T>(url: string, method = 'GET'): Promise<T> {
  const token = localStorage.getItem(TOKEN_STORAGE_KEY);
  const res = await fetch(url, { method, headers: token ? { Authorization: `Bearer ${token}` } : {} });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status}: ${res.statusText}`);
  }
  return (await res.json()) as T;
}

/** OT hygiene and drift: deterministic statistical baselines (not machine learning) and the alerts they raised. */
export const OtDriftView: React.FC<{ lang: Language; user: UserProfile | null }> = ({ lang, user }) => {
  const isTh = lang === 'th';
  const canManage = hasPermission(user, PERMISSIONS.OT_MANAGE);
  const [alerts, setAlerts] = useState<OtDriftAlert[]>([]);
  const [baselines, setBaselines] = useState<OtBaseline[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [a, b] = await Promise.all([call<OtDriftAlert[]>('/api/ot/drift/alerts?limit=200'), call<OtBaseline[]>('/api/ot/drift/baselines')]);
      setAlerts(a);
      setBaselines(b);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const timer = setTimeout(() => {
      void load();
    }, 0);
    return () => clearTimeout(timer);
  }, [load]);

  const reset = async (deviceId: string) => {
    try {
      await call(`/api/ot/drift/baselines/${encodeURIComponent(deviceId)}/reset`, 'POST');
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  const kind = (k: string) => (KIND_LABELS[k] ? (isTh ? KIND_LABELS[k].th : KIND_LABELS[k].en) : k);
  const devices = Array.from(new Set(baselines.map((b) => b.deviceId)));

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-xs text-[var(--ink-secondary)]">
          {isTh
            ? 'ค่าฐานเชิงสถิติแบบกำหนดแน่นอน (EWMA และ z-score ต่ออุปกรณ์ ค่าวัด และกะ) ไม่ใช่การเรียนรู้ของเครื่อง: เตือนเมื่อ |z| > 3.5 ติดกัน 3 ครั้งขณะประตูปิด หลังเรียนรู้ครบ 30 ตัวอย่าง'
            : 'Deterministic statistical baseline (EWMA and z-score per device, metric and shift), not machine learning: alerts when |z| > 3.5 on 3 consecutive samples with the door closed, after 30 learning samples.'}
        </p>
        <button
          type="button"
          onClick={() => void load()}
          disabled={loading}
          aria-label={isTh ? 'รีเฟรชข้อมูล OT' : 'Refresh OT telemetry'}
          className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-xs text-[var(--ink-primary)] inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>{isTh ? 'รีเฟรช' : 'Refresh'}</span>
        </button>
      </div>

      {error && (
        <div role="alert" className="px-4 py-3 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs font-tabular flex items-center gap-2">
          <AlertCircle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      <section aria-label={isTh ? 'การแจ้งเตือน OT ล่าสุด' : 'Recent OT alerts'} className="dispatch-surface p-4 space-y-3">
        <h2 className="text-xs font-semibold uppercase tracking-wider text-[var(--ink-primary)]">{isTh ? 'การแจ้งเตือน OT ล่าสุด' : 'Recent OT alerts'}</h2>
        {alerts.length === 0 ? (
          <p className="text-xs text-[var(--ink-muted)]">{isTh ? 'ยังไม่มีการแจ้งเตือน' : 'No alerts.'}</p>
        ) : (
          <ul className="space-y-2">
            {alerts.map((a) => (
              <li key={`${a.logId}-${a.kind}`} className="border border-[var(--border-hairline)] rounded-[3px] px-3 py-2 text-xs">
                <div className="flex flex-wrap items-center gap-2">
                  <span className={`stamp ${a.severity === 'Critical' ? 'stamp-critical' : 'stamp-warning'}`}>{a.severity}</span>
                  <span className="font-semibold text-[var(--ink-primary)]">{kind(a.kind)}</span>
                  <span className="font-tabular text-[var(--ink-muted)]">{a.deviceId} · {a.atUtc.replace('T', ' ').slice(0, 19)} UTC</span>
                </div>
                <div className="mt-1 text-[var(--ink-secondary)]">{a.summary}</div>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section aria-label={isTh ? 'ค่าฐานต่ออุปกรณ์' : 'Baselines per device'} className="dispatch-surface p-4 space-y-3">
        <h2 className="text-xs font-semibold uppercase tracking-wider text-[var(--ink-primary)]">{isTh ? 'ค่าฐานต่ออุปกรณ์' : 'Baselines per device'}</h2>
        {devices.length === 0 ? (
          <p className="text-xs text-[var(--ink-muted)]">{isTh ? 'ยังไม่มีข้อมูล OT' : 'No OT telemetry yet.'}</p>
        ) : (
          <div className="overflow-x-auto">
            <table aria-label={isTh ? 'ตารางค่าฐานต่ออุปกรณ์' : 'Baselines per device table'} className="w-full text-xs font-tabular">
              <thead>
                <tr className="text-left text-[var(--ink-muted)]">
                  <th className="py-1 pr-3">{isTh ? 'อุปกรณ์' : 'Device'}</th>
                  <th className="py-1 pr-3">{isTh ? 'ค่าวัด' : 'Metric'}</th>
                  <th className="py-1 pr-3">{isTh ? 'กะ' : 'Shift'}</th>
                  <th className="py-1 pr-3">{isTh ? 'ค่าเฉลี่ย ± SD' : 'Mean ± SD'}</th>
                  <th className="py-1 pr-3">{isTh ? 'ตัวอย่าง' : 'Samples'}</th>
                  <th className="py-1 pr-3">{isTh ? 'สถานะ' : 'State'}</th>
                  {canManage && <th className="py-1" aria-label={isTh ? 'การดำเนินการ' : 'Actions'} />}
                </tr>
              </thead>
              <tbody>
                {baselines.map((b, i) => (
                  <tr key={`${b.deviceId}-${b.metricName}-${b.shift}`} className="border-t border-[var(--border-hairline)]">
                    <td className="py-1.5 pr-3">{b.deviceId}</td>
                    <td className="py-1.5 pr-3">{b.metricName}</td>
                    <td className="py-1.5 pr-3">{b.shift === 'on-shift' ? (isTh ? 'ในกะ' : 'on shift') : isTh ? 'นอกกะ' : 'off shift'}</td>
                    <td className="py-1.5 pr-3">{b.mean.toFixed(2)} ± {Math.sqrt(b.variance).toFixed(2)}</td>
                    <td className="py-1.5 pr-3">{b.samples.toLocaleString()}</td>
                    <td className="py-1.5 pr-3">
                      <span className={`stamp ${b.state === 'active' ? 'stamp-verified' : 'stamp-info'}`}>{b.state === 'active' ? (isTh ? 'ใช้งาน' : 'active') : isTh ? 'กำลังเรียนรู้' : 'learning'}</span>
                    </td>
                    {canManage && (
                      <td className="py-1.5">
                        {(i === 0 || baselines[i - 1].deviceId !== b.deviceId) && (
                          <button
                            type="button"
                            onClick={() => void reset(b.deviceId)}
                            aria-label={isTh ? `เรียนรู้ใหม่สำหรับ ${b.deviceId}` : `Relearn baseline for ${b.deviceId}`}
                            className="px-2 py-0.5 rounded-[3px] border border-[var(--border-strong)] text-[11px] inline-flex items-center gap-1 cursor-pointer"
                          >
                            <RotateCcw className="w-3 h-3" />
                            {isTh ? 'เรียนรู้ใหม่' : 'Relearn'}
                          </button>
                        )}
                      </td>
                    )}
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
