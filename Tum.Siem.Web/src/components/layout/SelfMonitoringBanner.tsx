// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useState } from 'react';
import { AlertTriangle, ChevronDown, ChevronRight, Server, Briefcase } from 'lucide-react';
import type { SelfMonitoringSnapshot } from '../../types/siem';
import type { UserProfile } from '../../types/auth';
import { fmt, tr, type Language } from '../../i18n/translations';
import { hasPermission, PERMISSIONS } from '../../utils/permissions';
import type { ActiveTab } from './Sidebar';
import { isSelfMonitoringStale } from '../../utils/selfMonitoringFreshness';

interface SelfMonitoringBannerProps {
  snapshot: SelfMonitoringSnapshot | null;
  user: UserProfile | null;
  lang: Language;
  onNavigateTab: (tab: ActiveTab) => void;
  /** When the snapshot was last polled (ms since epoch); a snapshot older than its check interval allows is stale. */
  checkedAtMs: number;
}

export const SelfMonitoringBanner: React.FC<SelfMonitoringBannerProps> = ({
  snapshot,
  user,
  lang,
  onNavigateTab,
  checkedAtMs,
}) => {
  const [expanded, setExpanded] = useState(false);

  if (!snapshot) {
    return null;
  }

  const errorConditions = snapshot.conditions.filter((c) => c.status === 'error');
  const hasIssues =
    snapshot.activeConditionCount > 0 ||
    snapshot.silentAssets.length > 0 ||
    errorConditions.length > 0;

  // A snapshot the service stopped refreshing must not read as "all clear".
  const isStale = isSelfMonitoringStale(snapshot, checkedAtMs);
  if (!hasIssues && !isStale) {
    return null;
  }

  const t = tr(lang);
  const isCritical = snapshot.overallStatus === 'Critical';
  const staleNotice = snapshot.lastEvaluatedAtUtc
    ? fmt(t.selfMonitoringStaleNotice, { lastEvaluated: snapshot.lastEvaluatedAtUtc })
    : t.selfMonitoringStaleNever;
  const canReadAgents = hasPermission(user, PERMISSIONS.AGENTS_READ);
  const canReadIncidents = hasPermission(user, PERMISSIONS.INCIDENTS_READ);

  const statusLabel = (status: string): string => {
    switch (status.toLowerCase()) {
      case 'firing':
        return t.selfMonitoringStatusFiring;
      case 'healthy':
        return t.selfMonitoringStatusHealthy;
      case 'unsupported':
        return t.selfMonitoringStatusUnsupported;
      case 'error':
        return t.selfMonitoringStatusError;
      default:
        return status;
    }
  };

  const statusStampClass = (status: string): string => {
    switch (status.toLowerCase()) {
      case 'firing':
        return 'stamp-critical';
      case 'error':
        return 'stamp-warning';
      case 'healthy':
        return 'stamp-verified';
      default:
        return 'stamp-info';
    }
  };

  const containerStyle = isCritical
    ? 'bg-[var(--state-critical-tint)] border-[var(--state-critical-border)] text-[var(--state-critical)]'
    : 'bg-[var(--state-warning-tint)] border-[var(--state-warning-border)] text-[var(--state-warning)]';

  return (
    <section
      role="status"
      aria-live="polite"
      className={`mb-5 rounded-[3px] border ${containerStyle}`}
    >
      <div className="px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex flex-wrap items-center gap-2 min-w-0">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span className={`stamp ${isCritical ? 'stamp-critical' : 'stamp-warning'}`}>
            {isCritical ? t.selfMonitoringOverallCritical : t.selfMonitoringOverallWarning}
          </span>
          {isStale && <span className="stamp stamp-warning">{t.selfMonitoringStaleStamp}</span>}
          {isStale && <span className="font-semibold text-[var(--ink-primary)]">{staleNotice}</span>}
          {hasIssues && (
            <span className="font-semibold text-[var(--ink-primary)]">
              {fmt(t.selfMonitoringBannerSummary, {
                activeCount: snapshot.activeConditionCount,
                silentAgents: snapshot.silentAgentCount,
                silentSources: snapshot.silentLogSourceCount,
              })}
            </span>
          )}
        </div>

        <div className="flex items-center gap-1.5 shrink-0">
          {snapshot.silentAgentCount > 0 && canReadAgents && (
            <button
              type="button"
              onClick={() => onNavigateTab('agents')}
              className="inline-flex items-center gap-1 px-2 py-1 rounded-[3px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] text-[var(--ink-primary)] hover:bg-[var(--bg-elevated)] cursor-pointer"
            >
              <Server className="w-3 h-3" />
              <span>{t.selfMonitoringViewAgents}</span>
            </button>
          )}
          {canReadIncidents && (
            <button
              type="button"
              onClick={() => onNavigateTab('incidents')}
              className="inline-flex items-center gap-1 px-2 py-1 rounded-[3px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] text-[var(--ink-primary)] hover:bg-[var(--bg-elevated)] cursor-pointer"
            >
              <Briefcase className="w-3 h-3" />
              <span>{t.selfMonitoringViewIncidents}</span>
            </button>
          )}
          <button
            type="button"
            onClick={() => setExpanded((prev) => !prev)}
            aria-expanded={expanded}
            className="inline-flex items-center gap-1 px-2 py-1 rounded-[3px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] text-[var(--ink-primary)] hover:bg-[var(--bg-elevated)] cursor-pointer"
          >
            {expanded ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
            <span>{expanded ? t.selfMonitoringHideDetails : t.selfMonitoringShowDetails}</span>
          </button>
        </div>
      </div>

      {expanded && (
        <div className="px-3.5 pb-3 pt-2 border-t border-[var(--border-hairline)] bg-[var(--bg-surface)] text-[var(--ink-primary)] space-y-3 text-xs">
          {snapshot.conditions.length > 0 && (
            <div>
              <h3 className="text-[11px] font-semibold uppercase tracking-wide text-[var(--ink-muted)] mb-1.5">
                {t.selfMonitoringConditionsHeading}
              </h3>
              <ul className="space-y-1.5">
                {snapshot.conditions.map((cond) => (
                  <li
                    key={cond.conditionKey}
                    className="flex flex-wrap items-start justify-between gap-2 px-2.5 py-1.5 rounded-[2px] bg-[var(--bg-well)] border border-[var(--border-hairline)]"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className={`stamp ${statusStampClass(cond.status)}`}>
                          {statusLabel(cond.status)}
                        </span>
                        <span className="font-medium text-[var(--ink-primary)]">{cond.title}</span>
                        {cond.incidentId && (
                          <span className="font-mono text-[11px] text-[var(--ink-muted)]">
                            {cond.incidentId}
                          </span>
                        )}
                      </div>
                      <p className="text-[11px] text-[var(--ink-secondary)] mt-0.5 break-words">
                        {cond.detail}
                      </p>
                    </div>
                    {cond.observedValue != null && (
                      <span className="font-tabular text-[11px] text-[var(--ink-muted)] shrink-0">
                        {cond.observedValue}
                        {cond.unit ? ` ${cond.unit}` : ''}
                      </span>
                    )}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {snapshot.silentAssets.length > 0 && (
            <div>
              <h3 className="text-[11px] font-semibold uppercase tracking-wide text-[var(--ink-muted)] mb-1.5">
                {t.selfMonitoringSilentAssetsHeading}
              </h3>
              <ul className="space-y-1.5">
                {snapshot.silentAssets.map((asset) => (
                  <li
                    key={`${asset.assetType}:${asset.tenantId}:${asset.assetId}`}
                    className="flex flex-wrap items-center justify-between gap-2 px-2.5 py-1.5 rounded-[2px] bg-[var(--bg-well)] border border-[var(--border-hairline)]"
                  >
                    <div className="flex flex-wrap items-center gap-2 min-w-0">
                      <span className="stamp stamp-warning">
                        {asset.assetType === 'agent'
                          ? t.selfMonitoringAssetAgent
                          : t.selfMonitoringAssetLogSource}
                      </span>
                      <span className="font-medium text-[var(--ink-primary)] truncate">
                        {asset.displayName}
                      </span>
                      {asset.ipAddress && (
                        <span className="font-mono text-[11px] text-[var(--ink-muted)]">
                          {asset.ipAddress}
                        </span>
                      )}
                    </div>
                    <span className="font-tabular text-[11px] text-[var(--ink-secondary)] shrink-0">
                      {fmt(t.selfMonitoringSilentDuration, {
                        minutes: asset.silentMinutes != null ? Math.round(asset.silentMinutes) : 0,
                        threshold: asset.thresholdMinutes,
                      })}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
    </section>
  );
};
