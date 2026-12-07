// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useCallback, useEffect, useState } from 'react';
import { endpointDepthApi, type AiShadowItFinding } from '../../api/endpointDepthApi';

interface AiRuntimesPanelProps {
  isTh: boolean;
}

/** AI Shadow IT: local LLM daemons, agent builders and MCP servers found in fleet inventory, exposed ones first. */
export const AiRuntimesPanel: React.FC<AiRuntimesPanelProps> = ({ isTh }) => {
  const [findings, setFindings] = useState<AiShadowItFinding[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [reloadKey, setReloadKey] = useState(0);
  const reload = useCallback(() => {
    setError(null);
    setLoading(true);
    setReloadKey((k) => k + 1);
  }, []);

  useEffect(() => {
    let cancelled = false;
    endpointDepthApi
      .getAiRuntimeFindings()
      .then((list) => {
        if (!cancelled) setFindings(list);
      })
      .catch((err: unknown) => {
        if (!cancelled) setError(err instanceof Error ? err.message : 'Unable to load AI runtime findings');
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [reloadKey]);

  const stamp = (severity: string) =>
    severity === 'High' ? 'stamp stamp-critical' : severity === 'Medium' ? 'stamp stamp-warning' : 'stamp stamp-info';

  return (
    <section className="dispatch-surface p-4 sm:p-5 space-y-3" aria-label="AI Shadow IT">
      <div className="flex items-center justify-between gap-2">
        <h3 className="text-sm font-semibold text-[var(--ink-primary)]">
          {isTh ? 'AI Shadow IT / รันไทม์ AI ที่ค้นพบ' : 'AI Shadow IT / Discovered AI Runtimes'}
        </h3>
        <button
          type="button"
          onClick={reload}
          disabled={loading}
          className="text-xs px-2 py-1 rounded-[3px] border border-[var(--border-strong)] text-[var(--ink-secondary)] hover:text-[var(--accent-dispatch)] disabled:opacity-50 cursor-pointer"
        >
          {loading ? (isTh ? 'กำลังโหลด...' : 'Loading...') : isTh ? 'รีเฟรช' : 'Refresh'}
        </button>
      </div>
      {error && <p className="text-xs text-[var(--state-critical)]">{error}</p>}
      {findings && findings.length === 0 && (
        <p className="text-xs text-[var(--ink-muted)]">
          {isTh ? 'ไม่พบ LLM, AI agent หรือ MCP server บนเครื่องในฟลีต' : 'No local LLM, AI agent or MCP server found in fleet inventory.'}
        </p>
      )}
      {findings && findings.length > 0 && (
        <ul className="dispatch-well divide-y divide-[var(--border-hairline)]">
          {findings.map((f, idx) => (
            <li key={`${f.agentId}-${f.runtime}-${idx}`} className="px-3 py-2 text-xs flex flex-wrap items-center gap-2">
              <span className={stamp(f.severity)}>{f.severity}</span>
              <span className="font-semibold text-[var(--ink-primary)]">{f.runtime}</span>
              <span className="text-[var(--ink-secondary)]">{f.hostname}</span>
              {f.exposed && (
                <span className="font-tabular text-[var(--state-critical)]">
                  {isTh ? 'เปิดเผยที่ ' : 'exposed on '}
                  {f.listenAddress}
                </span>
              )}
              <span className="w-full text-[var(--ink-muted)] break-all">{f.evidence}</span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
};
