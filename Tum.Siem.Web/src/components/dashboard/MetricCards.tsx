// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React from 'react';
import type { ThreatDashboardSummary, SystemStatus } from '../../types/siem';
import { tr, translations, type Language } from '../../i18n/translations';

interface MetricCardsProps {
  summary: ThreatDashboardSummary | null;
  status: SystemStatus | null;
  lang?: Language;
}

export const MetricCards: React.FC<MetricCardsProps> = ({ summary, status, lang = 'th' }) => {
  const t = translations[lang];

  const totalEvents = summary ? summary.totalEventsIngested : null;
  const blockedThreats = summary ? summary.criticalAlertsCount + summary.highAlertsCount : null;
  const activeRules = status?.activeSigmaRules ?? summary?.activeSigmaRulesCount ?? null;
  const piiRedacted = summary ? summary.totalPiiRedacted : null;
  const eps = summary ? summary.currentEventsPerSecond : null;

  return (
    <section
      data-tour="metric-strip"
      aria-label={tr(lang).metricCardsSystemTelemetryStrip}
      className="dispatch-surface overflow-hidden grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-px bg-[var(--border-hairline)]"
    >
      {/* 1. Ingestion Traffic */}
      <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-4 flex flex-col justify-between gap-2 min-w-0">
        <span className="text-xs text-[var(--ink-secondary)] font-medium">
          {t.metricTotalLogs}
        </span>
        <div className="flex items-baseline gap-2 flex-wrap">
          <span className="text-2xl font-semibold text-[var(--ink-primary)] font-tabular tracking-tight">
            {totalEvents !== null ? totalEvents.toLocaleString() : 'N/A'}
          </span>
          {totalEvents !== null && (
            <span className="text-xs text-[var(--ink-muted)]">
              {tr(lang).metricCardsEvents}
            </span>
          )}
        </div>
        <div className="text-xs font-tabular text-[var(--ink-secondary)]">
          {eps !== null ? `${eps.toFixed(1)} EPS` : 'EPS unavailable'}
        </div>
      </div>

      {/* 2. Critical & High Alerts */}
      <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-4 flex flex-col justify-between gap-2 min-w-0">
        <span className="text-xs text-[var(--ink-secondary)] font-medium">
          {t.metricBlockedThreats}
        </span>
        <div className="flex items-baseline gap-2 flex-wrap">
          <span
            className={`text-2xl font-semibold font-tabular tracking-tight ${
              blockedThreats !== null && blockedThreats > 0
                ? 'text-[var(--state-critical)]'
                : 'text-[var(--ink-primary)]'
            }`}
          >
            {blockedThreats !== null ? blockedThreats.toLocaleString() : 'N/A'}
          </span>
          {blockedThreats !== null && (
            <span className="text-xs text-[var(--ink-muted)]">
              {tr(lang).metricCardsAlerts}
            </span>
          )}
        </div>
        <div className="text-xs font-tabular text-[var(--ink-secondary)]">
          {summary
            ? `${summary.criticalAlertsCount} critical, ${summary.highAlertsCount} high`
            : 'Breakdown unavailable'}
        </div>
      </div>

      {/* 3. Active Sigma Rules */}
      <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-4 flex flex-col justify-between gap-2 min-w-0">
        <span className="text-xs text-[var(--ink-secondary)] font-medium">
          {t.metricActiveRules}
        </span>
        <div className="flex items-baseline gap-2 flex-wrap">
          <span className="text-2xl font-semibold text-[var(--ink-primary)] font-tabular tracking-tight">
            {activeRules !== null ? activeRules : 'N/A'}
          </span>
          {activeRules !== null && (
            <span className="text-xs text-[var(--ink-muted)]">
              {tr(lang).metricCardsActive}
            </span>
          )}
        </div>
        <div className="text-xs font-tabular text-[var(--ink-secondary)]">
          {status ? `Engine ${status.status}` : 'Engine unavailable'}
        </div>
      </div>

      {/* 4. Masked PII (PDPA) */}
      <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-4 flex flex-col justify-between gap-2 min-w-0">
        <span className="text-xs text-[var(--ink-secondary)] font-medium">
          {t.metricPiiRedacted}
        </span>
        <div className="flex items-baseline gap-2 flex-wrap">
          <span
            className={`text-2xl font-semibold font-tabular tracking-tight ${
              piiRedacted !== null && piiRedacted > 0
                ? 'text-[var(--state-verified)]'
                : 'text-[var(--ink-primary)]'
            }`}
          >
            {piiRedacted !== null ? piiRedacted.toLocaleString() : 'N/A'}
          </span>
          {piiRedacted !== null && (
            <span className="text-xs text-[var(--ink-muted)]">
              {tr(lang).metricCardsRedacted}
            </span>
          )}
        </div>
        <div className="text-xs font-tabular text-[var(--ink-secondary)]">
          {status?.chainIntact
            ? 'WORM chain verified'
            : status
            ? 'WORM chain unverified'
            : 'Custody unavailable'}
        </div>
      </div>
    </section>
  );
};
