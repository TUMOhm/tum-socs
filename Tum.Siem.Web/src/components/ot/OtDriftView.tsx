// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useCallback, useEffect, useState } from 'react';
import { AlertCircle, Check, Copy, Factory, RefreshCw, RotateCcw } from 'lucide-react';
import { TOKEN_STORAGE_KEY } from '../../api/oidcApi';
import { fmt, tr, type Language } from '../../i18n/translations';
import type { UserProfile } from '../../types/auth';
import { shouldShowOtOnboarding } from '../../utils/otVisibility';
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

interface OtDriftViewProps {
  lang: Language;
  user: UserProfile | null;
  showOtSidebar?: boolean;
  onShowOtSidebarChange?: (show: boolean) => void;
}

/** OT hygiene and drift: deterministic statistical baselines (not machine learning) and the alerts they raised. */
export const OtDriftView: React.FC<OtDriftViewProps> = ({
  lang,
  user,
  showOtSidebar = false,
  onShowOtSidebarChange,
}) => {
  const isTh = lang === 'th';
  const canManage = hasPermission(user, PERMISSIONS.OT_MANAGE);
  const [alerts, setAlerts] = useState<OtDriftAlert[]>([]);
  const [baselines, setBaselines] = useState<OtBaseline[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [hasLoaded, setHasLoaded] = useState(false);
  const [copied, setCopied] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [a, b] = await Promise.all([call<OtDriftAlert[]>('/api/ot/drift/alerts?limit=200'), call<OtBaseline[]>('/api/ot/drift/baselines')]);
      setAlerts(a);
      setBaselines(b);
      setError(null);
      setHasLoaded(true);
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
  const showOnboarding = shouldShowOtOnboarding({
    hasLoaded,
    loading,
    error,
    alertCount: alerts.length,
    deviceCount: devices.length,
  });
  const origin = typeof window !== 'undefined' && window.location?.origin ? window.location.origin : 'http://localhost:5080';
  const sampleCurl = `curl -X POST ${origin}/api/logs/ingest \\
  -H "Authorization: Bearer <TOKEN>" \\
  -H "Content-Type: application/json" \\
  -d '{
    "eventName": "OT.TELEMETRY.SAMPLE",
    "clientIp": "10.20.0.5",
    "attributes": {
      "device_id": "plc-07",
      "metric_name": "temp_c",
      "metric_value": "4.2",
      "facility_zone": "cold-room-a"
    }
  }'`;

  const copySnippet = async () => {
    if (typeof navigator === 'undefined' || !navigator.clipboard?.writeText) return;
    try {
      await navigator.clipboard.writeText(sampleCurl);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // Clipboard write may be blocked by browser permissions.
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-xs text-[var(--ink-secondary)]">
          {tr(lang).otDriftDeterministicStatisticalBaselineEWMAAndZ}
        </p>
        <div className="flex flex-wrap items-center gap-2">
          {onShowOtSidebarChange && (
            <label className="inline-flex items-center gap-2 px-2.5 py-1 rounded-[3px] bg-[var(--bg-elevated)] border border-[var(--border-hairline)] text-xs text-[var(--ink-secondary)] cursor-pointer select-none">
              <span>{tr(lang).settingsShowOtSidebar}</span>
              <button
                type="button"
                role="switch"
                aria-checked={showOtSidebar}
                aria-label={tr(lang).settingsShowOtSidebar}
                onClick={() => onShowOtSidebarChange(!showOtSidebar)}
                className={`relative inline-flex h-4 w-7 shrink-0 cursor-pointer items-center rounded-full border transition-colors ${
                  showOtSidebar
                    ? 'bg-[var(--accent-dispatch)] border-[var(--accent-dispatch)]'
                    : 'bg-[var(--bg-well)] border-[var(--border-strong)]'
                }`}
              >
                <span
                  className={`inline-block h-2.5 w-2.5 transform rounded-full bg-[var(--bg-ground)] transition-transform ${
                    showOtSidebar ? 'translate-x-3.5' : 'translate-x-0.5'
                  }`}
                />
              </button>
            </label>
          )}
          <button
            type="button"
            onClick={() => void load()}
            disabled={loading}
            aria-label={tr(lang).otDriftRefreshOTTelemetry}
            className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-xs text-[var(--ink-primary)] inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>{tr(lang).otDriftRefresh}</span>
          </button>
        </div>
      </div>

      {error && (
        <div role="alert" className="px-4 py-3 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs font-tabular flex items-center gap-2">
          <AlertCircle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {showOnboarding && (
        <section aria-label={tr(lang).otDriftOnboardingTitle} className="dispatch-surface p-4 space-y-3">
          <div className="flex items-start gap-2.5">
            <Factory className="w-4 h-4 text-[var(--accent-dispatch)] mt-0.5 shrink-0" />
            <div className="space-y-1.5 min-w-0">
              <h2 className="text-xs font-semibold uppercase tracking-wider text-[var(--ink-primary)]">
                {tr(lang).otDriftOnboardingTitle}
              </h2>
              <p className="text-xs text-[var(--ink-secondary)] leading-relaxed">
                {tr(lang).otDriftOnboardingSummary}
              </p>
              <p className="text-xs text-[var(--ink-muted)] leading-relaxed">
                {tr(lang).otDriftOnboardingNoAgentNote}
              </p>
              <p className="text-[11px] font-medium text-[var(--ink-secondary)]">
                {tr(lang).otDriftOnboardingGateways}
              </p>
            </div>
          </div>

          <div className="dispatch-well p-3 space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-[11px] font-semibold uppercase tracking-wider text-[var(--ink-secondary)]">
                {tr(lang).otDriftOnboardingPayloadTitle}
              </span>
              <button
                type="button"
                onClick={() => void copySnippet()}
                className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-[11px] text-[var(--ink-primary)] inline-flex items-center gap-1.5 cursor-pointer"
              >
                {copied ? <Check className="w-3 h-3 text-[var(--state-verified)]" /> : <Copy className="w-3 h-3" />}
                <span>{copied ? tr(lang).otDriftCopied : tr(lang).otDriftCopySnippet}</span>
              </button>
            </div>
            <pre className="overflow-x-auto text-[11px] leading-relaxed font-mono text-[var(--ink-primary)] bg-[var(--bg-ground)] border border-[var(--border-hairline)] rounded-[3px] p-3">
              <code>{sampleCurl}</code>
            </pre>
            <div className="space-y-0.5 text-[11px] text-[var(--ink-muted)]">
              <p>{tr(lang).otDriftOnboardingEventsNote}</p>
              <p>{tr(lang).otDriftOnboardingApiNote}</p>
            </div>
          </div>
        </section>
      )}

      <section aria-label={tr(lang).otDriftRecentOTAlerts} className="dispatch-surface p-4 space-y-3">
        <h2 className="text-xs font-semibold uppercase tracking-wider text-[var(--ink-primary)]">{tr(lang).otDriftRecentOTAlerts}</h2>
        {alerts.length === 0 ? (
          <p className="text-xs text-[var(--ink-muted)]">{tr(lang).otDriftNoAlerts}</p>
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

      <section aria-label={tr(lang).otDriftBaselinesPerDevice} className="dispatch-surface p-4 space-y-3">
        <h2 className="text-xs font-semibold uppercase tracking-wider text-[var(--ink-primary)]">{tr(lang).otDriftBaselinesPerDevice}</h2>
        {devices.length === 0 ? (
          <p className="text-xs text-[var(--ink-muted)]">{tr(lang).otDriftNoOTTelemetryYet}</p>
        ) : (
          <div className="overflow-x-auto">
            <table aria-label={tr(lang).otDriftBaselinesPerDeviceTable} className="w-full text-xs font-tabular">
              <thead>
                <tr className="text-left text-[var(--ink-muted)]">
                  <th className="py-1 pr-3">{tr(lang).otDriftDevice}</th>
                  <th className="py-1 pr-3">{tr(lang).otDriftMetric}</th>
                  <th className="py-1 pr-3">{tr(lang).otDriftShift}</th>
                  <th className="py-1 pr-3">{tr(lang).otDriftMeanSD}</th>
                  <th className="py-1 pr-3">{tr(lang).otDriftSamples}</th>
                  <th className="py-1 pr-3">{tr(lang).otDriftState}</th>
                  {canManage && <th className="py-1" aria-label={tr(lang).otDriftActions} />}
                </tr>
              </thead>
              <tbody>
                {baselines.map((b, i) => (
                  <tr key={`${b.deviceId}-${b.metricName}-${b.shift}`} className="border-t border-[var(--border-hairline)]">
                    <td className="py-1.5 pr-3">{b.deviceId}</td>
                    <td className="py-1.5 pr-3">{b.metricName}</td>
                    <td className="py-1.5 pr-3">{b.shift === 'on-shift' ? (tr(lang).otDriftOnShift) : tr(lang).otDriftOffShift}</td>
                    <td className="py-1.5 pr-3">{b.mean.toFixed(2)} ± {Math.sqrt(b.variance).toFixed(2)}</td>
                    <td className="py-1.5 pr-3">{b.samples.toLocaleString()}</td>
                    <td className="py-1.5 pr-3">
                      <span className={`stamp ${b.state === 'active' ? 'stamp-verified' : 'stamp-info'}`}>{b.state === 'active' ? (tr(lang).otDriftActive) : tr(lang).otDriftLearning}</span>
                    </td>
                    {canManage && (
                      <td className="py-1.5">
                        {(i === 0 || baselines[i - 1].deviceId !== b.deviceId) && (
                          <button
                            type="button"
                            onClick={() => void reset(b.deviceId)}
                            aria-label={fmt(tr(lang).otDriftRelearnBaselineFor, { deviceId: b.deviceId })}
                            className="px-2 py-0.5 rounded-[3px] border border-[var(--border-strong)] text-[11px] inline-flex items-center gap-1 cursor-pointer"
                          >
                            <RotateCcw className="w-3 h-3" />
                            {tr(lang).otDriftRelearn}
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
