// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useEffect, useState } from 'react';
import { endpointDepthApi, type KevUrgentQueue } from '../../api/endpointDepthApi';

interface KevUrgentQueuePanelProps {
  isTh: boolean;
  /** Changes whenever fleet findings are reloaded (e.g. after an agent scan), so the queue reloads with them. */
  refreshKey?: number;
}

/** CISA KEV urgent queue: actively exploited findings on fleet hosts, overdue first, with the remediation countdown. */
export const KevUrgentQueuePanel: React.FC<KevUrgentQueuePanelProps> = ({ isTh, refreshKey = 0 }) => {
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
      ? isTh
        ? `เกินกำหนด ${-days} วัน`
        : `${-days} days overdue`
      : isTh
        ? `เหลือ ${days} วัน`
        : `${days} days left`;

  return (
    <section className="dispatch-surface p-4 sm:p-5 space-y-3" aria-label="KEV Urgent Queue">
      <h3 className="text-sm font-semibold text-[var(--ink-primary)]">
        {isTh ? 'คิวเร่งด่วน CISA KEV' : 'CISA KEV Urgent Queue'}
        {queue && (
          <span className="ml-2 text-xs font-normal text-[var(--ink-muted)]">
            {isTh ? 'แคตตาล็อก' : 'catalog'} {queue.catalogVersion} ({queue.catalogEntryCount})
          </span>
        )}
      </h3>
      {error && <p className="text-xs text-[var(--state-critical)]">{error}</p>}
      {queue && (queue.rescanRecommendedHosts?.length ?? 0) > 0 && (
        <p className="text-xs text-[var(--state-warning)]">
          {isTh
            ? `สแกนใหม่เพื่อจับคู่ KEV ให้ครบ (ผลสแกนเก่าไม่มี alias): ${queue.rescanRecommendedHosts!.join(', ')}`
            : `Rescan for complete KEV matching (stored scan predates aliases): ${queue.rescanRecommendedHosts!.join(', ')}`}
        </p>
      )}
      {queue && queue.catalogEntryCount === 0 && (
        <p className="text-xs text-[var(--ink-muted)]">
          {isTh ? 'ยังไม่มีแคตตาล็อก KEV: ซิงค์หรือนำเข้าก่อน' : 'No KEV catalog yet: sync or import it first.'}
        </p>
      )}
      {queue && queue.catalogEntryCount > 0 && queue.items.length === 0 && (
        <p className="text-xs text-[var(--ink-muted)]">
          {isTh ? 'ไม่พบช่องโหว่ที่ถูกใช้โจมตีจริงบนเครื่องในฟลีต' : 'No actively exploited vulnerability found on fleet hosts.'}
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
              {item.knownRansomwareUse && <span className="stamp stamp-critical">{isTh ? 'ใช้ในแรนซัมแวร์' : 'ransomware'}</span>}
              <span className="w-full text-[var(--ink-muted)]">
                {isTh ? 'ครบกำหนด ' : 'Due '}
                {item.dueDate}: {item.requiredAction}
              </span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
};
