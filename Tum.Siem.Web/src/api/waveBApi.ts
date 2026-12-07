// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { TOKEN_STORAGE_KEY } from './oidcApi';

export interface ThreatTimelineBucket {
  bucketLabel: string;
  bucketStartUtc: string;
  totalCount: number;
  criticalCount: number;
  highCount: number;
  mediumLowCount: number;
}

export interface ThreatBucketStat {
  key: string;
  count: number;
  highestSeverity?: string | null;
}

export interface ThreatHuntingAlertItem {
  logId: string;
  timestampUtc: string;
  applicationName: string;
  clientIp: string;
  eventName: string;
  severity: string;
  category: string;
  requestPath: string;
  payloadSanitized: string;
  matchedRuleIds: string[];
  matchedRuleTitles: string[];
  mitreTechniques: string[];
  securityThreats: string[];
}

export interface ThreatHuntingSummaryResponse {
  totalEventsAnalyzed: number;
  totalMatchedAlerts: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  timeline: ThreatTimelineBucket[];
  topRules: ThreatBucketStat[];
  topAgents: ThreatBucketStat[];
  topMitreTechniques: ThreatBucketStat[];
  alerts: ThreatHuntingAlertItem[];
}

export interface MitreRuleMapping {
  ruleId: string;
  title: string;
  level: string;
  enabled: boolean;
}

export interface MitreTechniqueCell {
  techniqueId: string;
  techniqueName: string;
  tacticId: string;
  tacticName: string;
  ruleCount: number;
  enabledRuleCount: number;
  alertHitCount: number;
  rules: MitreRuleMapping[];
}

export interface MitreTacticColumn {
  tacticId: string;
  tacticKey: string;
  tacticName: string;
  totalRules: number;
  totalAlertHits: number;
  techniques: MitreTechniqueCell[];
}

export interface MitreMatrixResponse {
  /** The hit window asked for, or null for every scanned entry. */
  windowHours?: number | null;
  /** Newest ledger entries evaluated for hits. */
  entriesScanned?: number;
  totalRulesMapped: number;
  distinctTechniquesCovered: number;
  tacticsCovered: number;
  totalObservedHits: number;
  tactics: MitreTacticColumn[];
}

/** One recent event behind a technique's live hits (drill-down). */
export interface MitreTechniqueHit {
  logId: string;
  timestampUtc: string;
  eventName: string;
  clientIp: string;
  severity: string;
  ruleId: string;
  ruleTitle: string;
}

export interface MalwareDetectionFinding {
  findingId: string;
  timestampUtc: string;
  hostname: string;
  source: 'SigmaMalware' | 'ProcessAnomaly' | 'PassiveEbpfSensor' | string;
  indicator: string;
  severity: string;
  description: string;
  mitreTechniques: string[];
}

export interface MalwareDetectionSummaryResponse {
  totalDetections: number;
  sigmaMalwareHits: number;
  processAnomalyHits: number;
  ebpfTamperHits: number;
  agentsEvaluated: number;
  evaluatedProcessCount: number;
  topTriggeredIndicators: ThreatBucketStat[];
  findings: MalwareDetectionFinding[];
}

export interface HuntFinding {
  template: string;
  summary: string;
  entity: string;
  firstSeenUtc: string;
  lastSeenUtc: string;
  evidenceLogIds: string[];
  proposedContainmentId?: string | null;
}

export interface HuntRunRecord {
  id: string;
  tenantId?: string | null;
  template: string;
  trigger: string;
  requestedBy?: string | null;
  startedAtUtc: string;
  finishedAtUtc: string;
  windowFromUtc: string;
  windowToUtc: string;
  backend: string;
  eventsScanned: number;
  truncated: boolean;
  status: string;
  error?: string | null;
  findings: HuntFinding[];
  auditPersisted?: boolean;
}

function getAuthHeader(): Record<string, string> {
  const token = localStorage.getItem(TOKEN_STORAGE_KEY);
  return token ? { Authorization: `Bearer ${token}` } : {};
}

async function fetchJson<T>(url: string): Promise<T> {
  const res = await fetch(url, {
    headers: { ...getAuthHeader() },
  });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status}: ${res.statusText}`);
  }
  return (await res.json()) as T;
}

export const waveBApi = {
  getThreatHuntingSummary: (params: { q?: string; severity?: string; technique?: string; agent?: string; limit?: number } = {}) => {
    const sp = new URLSearchParams();
    if (params.q?.trim()) sp.set('q', params.q.trim());
    if (params.severity?.trim()) sp.set('severity', params.severity.trim());
    if (params.technique?.trim()) sp.set('technique', params.technique.trim());
    if (params.agent?.trim()) sp.set('agent', params.agent.trim());
    if (typeof params.limit === 'number') sp.set('limit', String(params.limit));
    const qs = sp.toString();
    return fetchJson<ThreatHuntingSummaryResponse>(`/api/threat-hunting/summary${qs ? `?${qs}` : ''}`);
  },

  getMitreMatrix: (hours?: number) =>
    fetchJson<MitreMatrixResponse>(`/api/mitre/matrix${hours ? `?hours=${hours}` : ''}`),

  getMitreTechniqueHits: (techniqueId: string, hours?: number, limit = 50) =>
    fetchJson<MitreTechniqueHit[]>(
      `/api/mitre/techniques/${encodeURIComponent(techniqueId)}/hits?limit=${limit}${hours ? `&hours=${hours}` : ''}`
    ),

  getMalwareSummary: (limit = 100) =>
    fetchJson<MalwareDetectionSummaryResponse>(`/api/malware/summary?limit=${limit}`),

  getHuntTemplates: () => fetchJson<string[]>('/api/hunting/autonomous/templates'),

  getHuntRuns: (limit = 50) => fetchJson<HuntRunRecord[]>(`/api/hunting/autonomous/runs?limit=${limit}`),

  runHunt: async (template: string, fromUtc: string, toUtc: string): Promise<HuntRunRecord> => {
    const sp = new URLSearchParams({ fromUtc, toUtc });
    const res = await fetch(`/api/hunting/autonomous/${encodeURIComponent(template)}/run?${sp.toString()}`, {
      method: 'POST',
      headers: { ...getAuthHeader() },
    });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}: ${res.statusText}`);
    }
    return (await res.json()) as HuntRunRecord;
  },
};
