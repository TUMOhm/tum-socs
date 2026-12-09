// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useState } from 'react';
import { siemApi } from '../../api/siemApi';
import type { ContainmentProposal } from '../../types/siem';

import { type Language, tr } from '../../i18n/translations';
interface ContainmentProposalCardsProps {
  proposals: ContainmentProposal[];
  /** incidents:write: only then are Approve / Reject offered (the server enforces it too). */
  canDecide: boolean;
  lang: Language;
  onDecided: (updated: ContainmentProposal) => void;
}

const MIN_JUSTIFICATION = 10;

/** AI-recommended containment as approval cards: nothing runs until an analyst approves with a justification. */
export const ContainmentProposalCards: React.FC<ContainmentProposalCardsProps> = ({ proposals, canDecide, lang, onDecided }) => {
  const [justification, setJustification] = useState<Record<string, string>>({});
  // Every in-flight decision, so one request finishing never re-enables another proposal's buttons.
  const [busy, setBusy] = useState<ReadonlySet<string>>(new Set());
  const [error, setError] = useState<Record<string, string>>({});

  const decide = async (p: ContainmentProposal, decision: 'approve' | 'reject') => {
    setBusy((prev) => new Set(prev).add(p.id));
    setError((prev) => ({ ...prev, [p.id]: '' }));
    try {
      onDecided(await siemApi.decideContainmentProposal(p.id, decision, justification[p.id] ?? ''));
    } catch (err) {
      setError((prev) => ({ ...prev, [p.id]: err instanceof Error ? err.message : 'Decision failed' }));
    } finally {
      setBusy((prev) => {
        const next = new Set(prev);
        next.delete(p.id);
        return next;
      });
    }
  };

  return (
    <div className="space-y-2 pt-4 border-t border-[var(--border-hairline)]">
      <h4 className="text-xs font-semibold text-[var(--ink-secondary)]">
        {tr(lang).containmentProposalCardsAIContainmentProposalsAnalystApprovalRequired}
      </h4>
      <ul className="dispatch-well divide-y divide-[var(--border-hairline)]">
        {proposals.map((p) => {
          const text = justification[p.id] ?? '';
          const pending = p.status === 'pending';
          return (
            <li key={p.id} className="px-3 py-2.5 space-y-1.5 text-xs">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-semibold text-[var(--ink-primary)]">{p.action}</span>
                <span className="font-tabular text-[var(--ink-secondary)] break-all">{p.target}</span>
                <span className={`stamp ${pending ? 'stamp-warning' : p.status === 'rejected' ? '' : 'stamp-critical'}`}>{p.status}</span>
              </div>
              {p.reason && <p className="text-[var(--ink-secondary)]">{p.reason}</p>}
              <p className="text-[var(--ink-muted)]">
                {tr(lang).containmentProposalCardsBlastRadius}
                {p.blastRadius}
              </p>
              {!pending && (
                <p className="text-[var(--ink-muted)]">
                  {p.decidedBy} · {p.justification} · {p.outcome}
                </p>
              )}
              {pending && canDecide && (
                <div className="space-y-1.5">
                  <textarea
                    aria-label={tr(lang).containmentProposalCardsDecisionJustification}
                    value={text}
                    onChange={(e) => setJustification((prev) => ({ ...prev, [p.id]: e.target.value }))}
                    placeholder={tr(lang).containmentProposalCardsJustificationAtLeast10Characters}
                    rows={2}
                    className="w-full px-2 py-1.5 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] text-[var(--ink-primary)]"
                  />
                  <div className="flex gap-2">
                    <button
                      type="button"
                      disabled={busy.has(p.id) || text.trim().length < MIN_JUSTIFICATION}
                      onClick={() => void decide(p, 'approve')}
                      className="px-2.5 py-1 rounded-[3px] bg-[var(--state-critical)] text-white disabled:opacity-40"
                    >
                      {tr(lang).containmentProposalCardsApproveExecute}
                    </button>
                    <button
                      type="button"
                      disabled={busy.has(p.id) || text.trim().length < MIN_JUSTIFICATION}
                      onClick={() => void decide(p, 'reject')}
                      className="px-2.5 py-1 rounded-[3px] border border-[var(--border-strong)] text-[var(--ink-primary)] disabled:opacity-40"
                    >
                      {tr(lang).containmentProposalCardsReject}
                    </button>
                  </div>
                  {error[p.id] && <p className="text-[var(--state-critical)]">{error[p.id]}</p>}
                </div>
              )}
            </li>
          );
        })}
      </ul>
    </div>
  );
};
