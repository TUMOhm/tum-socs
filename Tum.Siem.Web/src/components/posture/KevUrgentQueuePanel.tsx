// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useEffect, useState } from 'react';
import { endpointDepthApi, type KevUrgentQueue } from '../../api/endpointDepthApi';

import { type Language, fmt, tr } from '../../i18n/translations';
interface KevUrgentQueuePanelProps {
  lang: Language;
  /** Changes whenever fleet findings are reloaded (e.g. after an agent scan), so the queue reloads with them. */
  refreshKey?: number;
}

/** CISA KEV urgent queue: actively exploited findings on fleet hosts, overdue first, with the remediation countdown. */
export const KevUrgentQueuePanel: React.FC<KevUrgentQueuePanelProps> = ({ lang, refreshKey = 0 }) => {
  const [queue, setQueue] = useState<KevUrgentQueue | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    endpointDepthApi
      .getKevUrgentQueue()
      .then((q) => {
        if (!cancelled) {
          setQueue(q);
          setError(null);
        }
      })
      .catch((err: unknown) => {
        if (!cancelled) setError(err instanceof Error ? err.message : 'Unable to load the KEV queue');
      });
    return () => {
      cancelled = true;
    };
  }, [refreshKey]);

  const countdown = (days: number) =>
    days < 0
      ? fmt(tr(lang).kevUrgentQueuePanelDaysOverdue, { days: -days })
      : fmt(tr(lang).kevUrgentQueuePanelDaysLeft, { days });

  return (
    <section className="dispatch-surface p-4 sm:p-5 space-y-3" aria-label="KEV Urgent Queue">
      <h3 className="text-sm font-semibold text-[var(--ink-primary)]">
        {tr(lang).kevUrgentQueuePanelCISAKEVUrgentQueue}
        {queue && (
          <span className="ml-2 text-xs font-normal text-[var(--ink-muted)]">
            {tr(lang).kevUrgentQueuePanelCatalog} {queue.catalogVersion} ({queue.catalogEntryCount})
          </span>
        )}
      </h3>
      {error && <p className="text-xs text-[var(--state-critical)]">{error}</p>}
      {queue && (queue.rescanRecommendedHosts?.length ?? 0) > 0 && (
        <p className="text-xs text-[var(--state-warning)]">
          {fmt(tr(lang).kevUrgentQueuePanelRescanForCompleteKEVMatchingStored, { hosts: queue.rescanRecommendedHosts!.join(', ') })}
        </p>
      )}
      {queue && queue.catalogEntryCount === 0 && (
        <p className="text-xs text-[var(--ink-muted)]">
          {tr(lang).kevUrgentQueuePanelNoKEVCatalogYetSyncOr}
        </p>
      )}
      {queue && queue.catalogEntryCount > 0 && queue.items.length === 0 && (
        <p className="text-xs text-[var(--ink-muted)]">
          {tr(lang).kevUrgentQueuePanelNoActivelyExploitedVulnerabilityFoundOn}
        </p>
      )}
      {queue && queue.items.length > 0 && (
        <ul className="dispatch-well divide-y divide-[var(--border-hairline)]">
          {queue.items.map((item) => (
            <li key={`${item.agentId}-${item.cveId}-${item.packageName}`} className="px-3 py-2 text-xs flex flex-wrap items-center gap-2">
              <span className={item.overdue ? 'stamp stamp-critical' : 'stamp stamp-warning'}>{countdown(item.daysRemaining)}</span>
              <span className="font-tabular font-semibold text-[var(--ink-primary)]">{item.cveId}</span>
              <span className="text-[var(--ink-secondary)]">{item.hostname}</span>
              <span className="font-tabular text-[var(--ink-muted)]">
                {item.packageName} {item.installedVersion}
              </span>
              {item.knownRansomwareUse && <span className="stamp stamp-critical">{tr(lang).kevUrgentQueuePanelRansomware}</span>}
              <span className="w-full text-[var(--ink-muted)]">
                {tr(lang).kevUrgentQueuePanelDue}
                {item.dueDate}: {item.requiredAction}
              </span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
};
