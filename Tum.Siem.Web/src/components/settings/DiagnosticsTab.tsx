// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useState, useEffect, useCallback, useMemo } from 'react';
import {
  Activity,
  CheckCircle,
  AlertTriangle,
  XCircle,
  MinusCircle,
  RefreshCw,
  Terminal,
  Copy,
  Check,
  ShieldAlert,
  Circle,
  Wrench,
} from 'lucide-react';
import {
  operationsApi,
  ApiError,
  type DiagnosticsReport,
  type DiagnosticCheckStatus,
  type AgentsFleetSummary,
} from '../../api/operationsApi';
import { siemApi } from '../../api/siemApi';
import type { SystemStatus, ThreatDashboardSummary } from '../../types/siem';
import { fmt, tr, type Language } from '../../i18n/translations';
import { formatTimestamp } from '../../utils/dateFormat';
import { deriveDay0Checklist, type Day0StepId } from './diagnosticsChecklist';

interface DiagnosticsTabProps {
  lang: Language;
}

const CLI_COMMAND = 'dotnet Tum.Siem.Server.dll --diagnose';

function getStatusBadgeClass(status: DiagnosticCheckStatus): string {
  switch (status.toLowerCase()) {
    case 'pass':
      return 'stamp stamp-verified';
    case 'warn':
      return 'stamp stamp-warning';
    case 'fail':
      return 'stamp stamp-critical';
    default:
      return 'stamp stamp-info';
  }
}

function getStatusIcon(status: DiagnosticCheckStatus): React.ReactNode {
  switch (status.toLowerCase()) {
    case 'pass':
      return <CheckCircle className="w-4 h-4 text-[var(--state-verified)] shrink-0" />;
    case 'warn':
      return <AlertTriangle className="w-4 h-4 text-[var(--state-warning)] shrink-0" />;
    case 'fail':
      return <XCircle className="w-4 h-4 text-[var(--state-critical)] shrink-0" />;
    default:
      return <MinusCircle className="w-4 h-4 text-[var(--ink-muted)] shrink-0" />;
  }
}

export const DiagnosticsTab: React.FC<DiagnosticsTabProps> = ({ lang }) => {
  const t = tr(lang);

  const [report, setReport] = useState<DiagnosticsReport | null>(null);
  const [statusData, setStatusData] = useState<SystemStatus | null>(null);
  const [liveEventsCount, setLiveEventsCount] = useState<number | null>(null);
  const [agentsSummary, setAgentsSummary] = useState<AgentsFleetSummary | null>(null);
  const [dashboardSummary, setDashboardSummary] = useState<ThreatDashboardSummary | null>(null);

  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [forbidden, setForbidden] = useState<boolean>(false);
  const [copiedCli, setCopiedCli] = useState<boolean>(false);

  const runDiagnostics = useCallback(async () => {
    setLoading(true);
    setError(null);
    setForbidden(false);

    try {
      const [diagRes, statusRes, liveRes, agentsRes, summaryRes] = await Promise.allSettled([
        operationsApi.getDiagnostics(),
        siemApi.getStatus(),
        siemApi.getLiveEvents(1),
        operationsApi.getAgents(),
        siemApi.getDashboardSummary(),
      ]);

      if (diagRes.status === 'fulfilled') {
        setReport(diagRes.value);
      } else {
        setReport(null);
        const err = diagRes.reason;
        if (err instanceof ApiError && err.status === 403) {
          setForbidden(true);
        } else {
          setError(err instanceof Error ? err.message : t.diagnosticsLoadError);
        }
      }

      setStatusData(statusRes.status === 'fulfilled' ? statusRes.value : null);
      setLiveEventsCount(liveRes.status === 'fulfilled' ? liveRes.value.length : null);
      setAgentsSummary(agentsRes.status === 'fulfilled' ? agentsRes.value : null);
      setDashboardSummary(summaryRes.status === 'fulfilled' ? summaryRes.value : null);
    } finally {
      setLoading(false);
    }
  }, [t.diagnosticsLoadError]);

  useEffect(() => {
    const timer = setTimeout(() => {
      void runDiagnostics();
    }, 0);
    return () => clearTimeout(timer);
  }, [runDiagnostics]);

  const checklist = useMemo(
    () =>
      deriveDay0Checklist({
        diagnostics: report,
        status: statusData,
        liveEventsCount,
        agentsSummary,
        dashboardSummary,
      }),
    [report, statusData, liveEventsCount, agentsSummary, dashboardSummary]
  );

  const completedSteps = checklist.filter((s) => s.state === 'done').length;

  const statusLabel = (status: DiagnosticCheckStatus): string => {
    switch (status.toLowerCase()) {
      case 'pass':
        return t.diagnosticsStatusPass;
      case 'warn':
        return t.diagnosticsStatusWarn;
      case 'fail':
        return t.diagnosticsStatusFail;
      case 'skipped':
        return t.diagnosticsStatusSkipped;
      default:
        return status;
    }
  };

  const stepMeta = (id: Day0StepId): { title: string; hint: string } => {
    switch (id) {
      case 'stack_healthy':
        return { title: t.diagnosticsStepStackHealthy, hint: t.diagnosticsStepStackHealthyHint };
      case 'first_log_received':
        return { title: t.diagnosticsStepFirstLog, hint: t.diagnosticsStepFirstLogHint };
      case 'agent_enrolled':
        return { title: t.diagnosticsStepAgentEnrolled, hint: t.diagnosticsStepAgentEnrolledHint };
      case 'sigma_detection_fired':
        return { title: t.diagnosticsStepSigmaFired, hint: t.diagnosticsStepSigmaFiredHint };
      case 'dashboard_shows_data':
        return { title: t.diagnosticsStepDashboardData, hint: t.diagnosticsStepDashboardDataHint };
    }
  };

  const handleCopyCli = async () => {
    try {
      await navigator.clipboard.writeText(CLI_COMMAND);
      setCopiedCli(true);
      setTimeout(() => setCopiedCli(false), 2000);
    } catch {
      // Clipboard unavailable in restricted contexts.
    }
  };

  if (forbidden) {
    return (
      <section className="dispatch-surface p-6 text-center space-y-2">
        <ShieldAlert className="w-8 h-8 mx-auto text-[var(--state-critical)]" />
        <h3 className="text-sm font-semibold text-[var(--ink-primary)]">{t.diagnosticsForbiddenTitle}</h3>
        <p className="text-xs text-[var(--ink-secondary)]">{t.diagnosticsForbiddenDetail}</p>
      </section>
    );
  }

  return (
    <div className="space-y-5">
      {/* Header & Summary Strip */}
      <section className="dispatch-surface p-4 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <Activity className="w-4 h-4 text-[var(--accent-dispatch)] shrink-0" />
              <h2 className="text-sm font-semibold text-[var(--ink-primary)]">{t.diagnosticsTitle}</h2>
              {report && (
                <span className={getStatusBadgeClass(report.overallStatus)}>
                  {statusLabel(report.overallStatus)}
                </span>
              )}
            </div>
            <p className="text-xs text-[var(--ink-secondary)]">{t.diagnosticsSubtitle}</p>
            {report && (
              <p className="text-[11px] font-tabular text-[var(--ink-muted)]">
                {fmt(t.diagnosticsGeneratedMeta, {
                  timestamp: formatTimestamp(report.generatedAtUtc),
                  durationMs: report.totalDurationMs.toFixed(1),
                })}
              </p>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-[3px] bg-[var(--bg-well)] border border-[var(--border-hairline)] text-[11px] font-mono text-[var(--ink-secondary)]">
              <Terminal className="w-3.5 h-3.5 text-[var(--accent-dispatch)] shrink-0" />
              <span>{CLI_COMMAND}</span>
              <button
                type="button"
                onClick={() => void handleCopyCli()}
                aria-label={t.diagnosticsCopyCli}
                className="ml-1 text-[var(--ink-muted)] hover:text-[var(--ink-primary)] cursor-pointer"
              >
                {copiedCli ? <Check className="w-3.5 h-3.5 text-[var(--state-verified)]" /> : <Copy className="w-3.5 h-3.5" />}
              </button>
            </div>

            <button
              type="button"
              onClick={() => void runDiagnostics()}
              disabled={loading}
              className="px-3 py-1.5 rounded-[3px] text-xs font-medium inline-flex items-center gap-1.5 bg-[var(--accent-dispatch)] text-[var(--accent-dispatch-ink)] hover:opacity-90 disabled:opacity-50 cursor-pointer"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              <span>{loading ? t.diagnosticsRunning : t.diagnosticsRunButton}</span>
            </button>
          </div>
        </div>

        {error && (
          <div className="p-3 rounded-[3px] border border-[var(--state-critical-border)] bg-[var(--state-critical-tint)] text-xs text-[var(--state-critical)] flex items-center gap-2">
            <XCircle className="w-4 h-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        {report && (
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-px bg-[var(--border-hairline)] border border-[var(--border-hairline)] rounded-[3px] overflow-hidden">
            <div className="bg-[var(--bg-surface)] p-3">
              <div className="text-[11px] text-[var(--ink-muted)] uppercase tracking-wider">{t.diagnosticsStatusPass}</div>
              <div className="text-lg font-semibold font-tabular text-[var(--state-verified)]">
                {report.summary.passedCount}
              </div>
            </div>
            <div className="bg-[var(--bg-surface)] p-3">
              <div className="text-[11px] text-[var(--ink-muted)] uppercase tracking-wider">{t.diagnosticsStatusWarn}</div>
              <div className="text-lg font-semibold font-tabular text-[var(--state-warning)]">
                {report.summary.warnCount}
              </div>
            </div>
            <div className="bg-[var(--bg-surface)] p-3">
              <div className="text-[11px] text-[var(--ink-muted)] uppercase tracking-wider">{t.diagnosticsStatusFail}</div>
              <div className="text-lg font-semibold font-tabular text-[var(--state-critical)]">
                {report.summary.failCount}
              </div>
            </div>
            <div className="bg-[var(--bg-surface)] p-3">
              <div className="text-[11px] text-[var(--ink-muted)] uppercase tracking-wider">{t.diagnosticsStatusSkipped}</div>
              <div className="text-lg font-semibold font-tabular text-[var(--ink-secondary)]">
                {report.summary.skippedCount}
              </div>
            </div>
          </div>
        )}
      </section>

      {/* Day-0 Quick-Start Checklist */}
      <section className="dispatch-surface p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-xs font-semibold uppercase tracking-wider text-[var(--ink-primary)]">
              {t.diagnosticsDay0Title}
            </h3>
            <p className="text-xs text-[var(--ink-secondary)]">{t.diagnosticsDay0Subtitle}</p>
          </div>
          <span className={`stamp font-tabular ${completedSteps === checklist.length ? 'stamp-verified' : 'stamp-info'}`}>
            {fmt(t.diagnosticsDay0Progress, { done: completedSteps, total: checklist.length })}
          </span>
        </div>

        <div className="w-full h-1.5 rounded-full bg-[var(--bg-well)] overflow-hidden">
          <div
            className="h-full bg-[var(--state-verified)] transition-all duration-300"
            style={{ width: `${(completedSteps / checklist.length) * 100}%` }}
          />
        </div>

        <ol className="grid grid-cols-1 md:grid-cols-5 gap-2">
          {checklist.map((step, index) => {
            const meta = stepMeta(step.id);
            const isDone = step.state === 'done';
            return (
              <li
                key={step.id}
                className={`p-3 rounded-[3px] border space-y-1.5 ${
                  isDone
                    ? 'border-[var(--state-verified-border)] bg-[var(--state-verified-tint)]'
                    : 'border-[var(--border-hairline)] bg-[var(--bg-well)]/50'
                }`}
              >
                <div className="flex items-center justify-between gap-1.5">
                  <span className="text-[11px] font-tabular text-[var(--ink-muted)]">#{index + 1}</span>
                  <span className={`stamp text-[10px] ${isDone ? 'stamp-verified' : 'stamp-info'}`}>
                    {isDone ? t.diagnosticsChecklistDone : t.diagnosticsChecklistNotYet}
                  </span>
                </div>
                <div className="flex items-start gap-1.5">
                  {isDone ? (
                    <CheckCircle className="w-3.5 h-3.5 text-[var(--state-verified)] shrink-0 mt-0.5" />
                  ) : (
                    <Circle className="w-3.5 h-3.5 text-[var(--ink-muted)] shrink-0 mt-0.5" />
                  )}
                  <div className="min-w-0">
                    <div className="text-xs font-medium text-[var(--ink-primary)] leading-snug">{meta.title}</div>
                    <p className="text-[11px] text-[var(--ink-secondary)] mt-0.5 leading-snug">{meta.hint}</p>
                  </div>
                </div>
              </li>
            );
          })}
        </ol>
      </section>

      {/* Diagnostic Checks List */}
      <section className="dispatch-surface overflow-hidden">
        <div className="px-4 py-3 border-b border-[var(--border-hairline)] flex items-center justify-between">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-[var(--ink-primary)]">
            {t.diagnosticsChecksHeading}
          </h3>
          {report && (
            <span className="text-[11px] font-tabular text-[var(--ink-muted)]">
              {fmt(t.diagnosticsChecksCount, { count: report.summary.totalChecks })}
            </span>
          )}
        </div>

        {loading && !report ? (
          <div className="p-6 text-center text-xs text-[var(--ink-secondary)]">{t.diagnosticsRunning}</div>
        ) : !report || report.checks.length === 0 ? (
          <div className="p-6 text-center text-xs text-[var(--ink-muted)]">{t.diagnosticsEmpty}</div>
        ) : (
          <div className="divide-y divide-[var(--border-hairline)]">
            {report.checks.map((check) => (
              <div key={check.id} className="p-4 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    {getStatusIcon(check.status)}
                    <span className="text-xs font-semibold text-[var(--ink-primary)]">{check.name}</span>
                    <span className="text-[11px] font-mono text-[var(--ink-muted)]">({check.id})</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="text-[11px] font-tabular text-[var(--ink-muted)]">
                      {check.durationMs.toFixed(0)} ms
                    </span>
                    <span className={getStatusBadgeClass(check.status)}>{statusLabel(check.status)}</span>
                  </div>
                </div>

                <p className="text-xs text-[var(--ink-secondary)] pl-6">{check.message}</p>

                {check.remediation && check.status !== 'pass' && (
                  <div className="ml-6 p-2.5 rounded-[3px] bg-[var(--bg-well)] border border-[var(--border-hairline)] flex items-start gap-2 text-xs text-[var(--ink-primary)]">
                    <Wrench className="w-3.5 h-3.5 text-[var(--state-warning)] shrink-0 mt-0.5" />
                    <div>
                      <span className="font-semibold">{t.diagnosticsRemediationLabel}: </span>
                      <span className="text-[var(--ink-secondary)]">{check.remediation}</span>
                    </div>
                  </div>
                )}

                {check.details && Object.keys(check.details).length > 0 && (
                  <div className="pl-6 flex flex-wrap gap-1.5">
                    {Object.entries(check.details).map(([k, v]) => (
                      <span
                        key={k}
                        className="px-2 py-0.5 rounded-[2px] bg-[var(--bg-well)] border border-[var(--border-hairline)] text-[11px] font-mono text-[var(--ink-secondary)]"
                      >
                        {k}={v}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
};
