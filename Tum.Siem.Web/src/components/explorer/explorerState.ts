// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import type { IncidentSeverity } from '../../api/operationsApi';
import type { AnalyzeAttackEventInput, AnalyzeAttackRequest, TumLogEntry } from '../../types/siem';

export const EXPLORER_STATE_STORAGE_KEY = 'tum_siem_explorer_state_v1';
export const MAX_AI_SELECTED_EVENTS = 50;

export interface ExplorerSessionSnapshot {
  query: string;
  timeRange: string;
  selectedIds: string[];
  scrollTop?: number;
}

export function toggleSelection(selectedIds: string[], logId: string): string[] {
  if (!logId) return selectedIds;
  return selectedIds.includes(logId)
    ? selectedIds.filter((id) => id !== logId)
    : [...selectedIds, logId];
}

export function areAllVisibleSelected(selectedIds: string[], visibleIds: string[]): boolean {
  if (visibleIds.length === 0) return false;
  const selectedSet = new Set(selectedIds);
  return visibleIds.every((id) => selectedSet.has(id));
}

export function toggleSelectAll(selectedIds: string[], visibleIds: string[]): string[] {
  if (visibleIds.length === 0) return selectedIds;
  if (areAllVisibleSelected(selectedIds, visibleIds)) {
    const visibleSet = new Set(visibleIds);
    return selectedIds.filter((id) => !visibleSet.has(id));
  }
  const merged = new Set(selectedIds);
  for (const id of visibleIds) {
    merged.add(id);
  }
  return Array.from(merged);
}

export function retainValidSelection(selectedIds: string[], visibleIds: string[]): string[] {
  if (selectedIds.length === 0) return [];
  const visibleSet = new Set(visibleIds);
  return selectedIds.filter((id) => visibleSet.has(id));
}

const SEVERITY_RANK: Record<string, number> = {
  critical: 4,
  error: 3,
  high: 3,
  warning: 2,
  medium: 2,
  information: 1,
  info: 1,
  debug: 1,
  trace: 1,
  low: 1,
};

export function deriveHighestSeverity(entries: TumLogEntry[]): IncidentSeverity {
  let maxRank = 0;
  for (const entry of entries) {
    const rank = SEVERITY_RANK[(entry.severity ?? '').toLowerCase()] ?? 1;
    if (rank > maxRank) maxRank = rank;
  }
  if (maxRank >= 4) return 'critical';
  if (maxRank === 3) return 'high';
  if (maxRank === 2) return 'medium';
  return 'low';
}

export interface IncidentDraftFromLogs {
  title: string;
  description: string;
  severity: IncidentSeverity;
  sourceIp?: string;
  relatedLogIds: string[];
}

export function buildIncidentDraftFromEntries(entries: TumLogEntry[]): IncidentDraftFromLogs {
  const primary = entries[0];
  if (!primary) {
    return {
      title: 'Security Incident',
      description: '',
      severity: 'medium',
      relatedLogIds: [],
    };
  }

  const uniqueIps = Array.from(new Set(entries.map((e) => e.clientIp).filter(Boolean)));
  const severity = deriveHighestSeverity(entries);
  const title =
    entries.length === 1
      ? `[${primary.severity}] ${primary.eventName || 'Security Event'}${primary.clientIp ? ` from ${primary.clientIp}` : ''}`
      : `[${severity.toUpperCase()}] Correlated ${entries.length} events: ${primary.eventName || 'Security Events'}`;

  const lines = entries.slice(0, 15).map(
    (e, idx) =>
      `${idx + 1}. [${e.timestampUtc}] (${e.severity}) ${e.eventName} | IP=${e.clientIp || '—'} | LogId=${e.logId}\n   ${e.payloadSanitized}`,
  );
  if (entries.length > 15) {
    lines.push(`... and ${entries.length - 15} more selected log(s).`);
  }

  return {
    title,
    description: lines.join('\n'),
    severity,
    sourceIp: uniqueIps.length === 1 ? uniqueIps[0] : uniqueIps[0] || undefined,
    relatedLogIds: entries.map((e) => e.logId),
  };
}

function toAnalyzeInlineEvent(entry: TumLogEntry): AnalyzeAttackEventInput {
  return {
    eventName: entry.eventName,
    severity: entry.severity,
    clientIp: entry.clientIp,
    httpMethod: entry.httpMethod,
    requestPath: entry.requestPath,
    payloadSanitized: entry.payloadSanitized,
    timestampUtc: entry.timestampUtc,
    category: entry.category != null ? String(entry.category) : undefined,
    tamperProofHash: entry.tamperProofHash,
  };
}

export function buildAnalyzeRequestFromEntries(
  entries: TumLogEntry[],
  language: 'th' | 'en',
  customQuestion?: string,
): AnalyzeAttackRequest {
  const primary = entries[0];
  const baseEvent = primary ? toAnalyzeInlineEvent(primary) : undefined;
  const trimmed = customQuestion?.trim();
  const boundedQuestion = trimmed
    ? trimmed.length > 500
      ? trimmed.slice(0, 500)
      : trimmed
    : undefined;

  if (entries.length <= 1) {
    return {
      mode: 'event',
      logId: primary?.logId,
      event: baseEvent,
      language,
      customQuestion: boundedQuestion,
    };
  }

  return {
    mode: 'batch',
    logId: primary?.logId,
    events: entries.slice(0, MAX_AI_SELECTED_EVENTS).map(toAnalyzeInlineEvent),
    language,
    customQuestion: boundedQuestion,
  };
}

export function clearExplorerSessionState(): void {
  try {
    if (typeof window === 'undefined' || !window.sessionStorage) return;
    window.sessionStorage.removeItem(EXPLORER_STATE_STORAGE_KEY);
  } catch {
    // Ignore storage errors
  }
}

export function saveExplorerSessionState(snapshot: ExplorerSessionSnapshot): void {
  try {
    if (typeof window === 'undefined' || !window.sessionStorage) return;
    if (
      window.localStorage &&
      !window.localStorage.getItem('tum_siem_token') &&
      !window.localStorage.getItem('tum_siem_user')
    ) {
      return;
    }
    window.sessionStorage.setItem(EXPLORER_STATE_STORAGE_KEY, JSON.stringify(snapshot));
  } catch {
    // Ignore storage quota or sandbox errors
  }
}

export function loadExplorerSessionState(): ExplorerSessionSnapshot | null {
  try {
    if (typeof window === 'undefined' || !window.sessionStorage) return null;
    const raw = window.sessionStorage.getItem(EXPLORER_STATE_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<ExplorerSessionSnapshot>;
    if (typeof parsed.query !== 'string' || typeof parsed.timeRange !== 'string') return null;
    return {
      query: parsed.query,
      timeRange: parsed.timeRange,
      selectedIds: Array.isArray(parsed.selectedIds)
        ? parsed.selectedIds.filter((x): x is string => typeof x === 'string')
        : [],
      scrollTop: typeof parsed.scrollTop === 'number' && Number.isFinite(parsed.scrollTop) && parsed.scrollTop >= 0
        ? parsed.scrollTop
        : undefined,
    };
  } catch {
    return null;
  }
}
