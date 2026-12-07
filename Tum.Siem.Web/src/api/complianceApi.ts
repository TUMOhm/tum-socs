// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

export interface PdpaRulePolicy {
  key: string;
  nameTh: string;
  nameEn: string;
  algorithm: string;
  maskExample: string;
  enabled: boolean;
}

export interface CompliancePolicyState {
  enableAutoPiiMasking: boolean;
  enableMerkleChaining: boolean;
  wormRetentionDays: number;
  ntpServerHost: string;
  chainIntegrityVerified: boolean;
  storedEventsSampled: number;
  redactedEventsCount: number;
  redactedElementsTotal: number;
  diagnosticReason: string;
  pdpaRules: PdpaRulePolicy[];
}

export interface UpdateCompliancePolicyPayload {
  enableAutoPiiMasking: boolean;
  wormRetentionDays: number;
  ntpServerHost: string;
  maskThaiNationalId: boolean;
  maskCreditCard: boolean;
  maskPhoneNumber: boolean;
  maskEmailAddress: boolean;
  maskPassportNumber: boolean;
  maskBearerToken: boolean;
  maskSecretsAndPasswords: boolean;
}

export interface PdpaDetectionItem {
  type: string;
  maskedSnippet: string;
  confidenceScore: number;
  characterOffset: number;
}

export interface PdpaTestResult {
  autoPiiMaskingEnabled: boolean;
  sanitizedText: string;
  redactedCount: number;
  detections: PdpaDetectionItem[];
}

export interface WormVerifyResult {
  chainIntact: boolean;
  checkedEntries: number;
  headHash: string;
  merkleRoot: string;
  diagnosticMessage: string;
  verifiedAtUtc: string;
}

export interface RedactedEventSummary {
  logId: string;
  timestampUtc: string;
  clientIp: string;
  eventName: string;
  requestPath?: string | null;
  piiRedactedCount: number;
  detectedTypes: string[];
  payloadSanitized: string;
  tamperProofHash: string;
}

export interface PersonaReportKpi {
  key: string;
  label: string;
  value: number;
  display: string;
  status: 'green' | 'amber' | 'red';
  previousValue?: number | null;
  trendPercent?: number | null;
  meaning: string;
}

export interface PersonaReport {
  generatedAtUtc: string;
  windowDays: number;
  executive: { headline: string; kpis: PersonaReportKpi[]; brief: string[]; decisionsRequired: string[] };
  itOps: {
    assets: {
      hostname: string;
      businessArea: string;
      businessImpact: string;
      urgentFixes: number;
      overdue: boolean;
      earliestDeadline?: string | null;
      checklist: string[];
    }[];
  };
  technical: {
    ledgerChainIntact: boolean;
    eventsInWindow: number;
    findings: {
      logId: string;
      timestampUtc: string;
      eventName: string;
      severity: string;
      clientIp: string;
      sigmaRuleIds: string[];
      mitreTechniques: string[];
      tamperProofHash: string;
      previousEntryHash: string;
    }[];
  };
}

function getAuthHeader(): Record<string, string> {
  const token = localStorage.getItem('tum_siem_token');
  return token ? { Authorization: `Bearer ${token}` } : {};
}

async function handleJson<T>(res: Response): Promise<T> {
  if (!res.ok) {
    let detail = `HTTP ${res.status}: ${res.statusText}`;
    try {
      const data = await res.json();
      if (data.detail) detail = data.detail;
      else if (data.title) detail = data.title;
      else if (data.message) detail = data.message;
    } catch {
      // ignore parse fallback
    }
    throw new Error(detail);
  }
  return res.json() as Promise<T>;
}

export const complianceApi = {
  async getPersonaReport(days = 30): Promise<PersonaReport> {
    const res = await fetch(`/api/reports/persona?days=${days}`, { headers: { ...getAuthHeader() } });
    return handleJson<PersonaReport>(res);
  },

  async getPolicy(): Promise<CompliancePolicyState> {
    const res = await fetch('/api/compliance/policy', {
      headers: { ...getAuthHeader() },
    });
    return handleJson<CompliancePolicyState>(res);
  },

  async updatePolicy(payload: UpdateCompliancePolicyPayload): Promise<CompliancePolicyState> {
    const res = await fetch('/api/compliance/policy', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', ...getAuthHeader() },
      body: JSON.stringify(payload),
    });
    return handleJson<CompliancePolicyState>(res);
  },

  async testPdpa(text: string): Promise<PdpaTestResult> {
    const res = await fetch('/api/compliance/pdpa/test', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...getAuthHeader() },
      body: JSON.stringify({ text }),
    });
    return handleJson<PdpaTestResult>(res);
  },

  async verifyWorm(): Promise<WormVerifyResult> {
    const res = await fetch('/api/compliance/worm/verify', {
      method: 'POST',
      headers: { ...getAuthHeader() },
    });
    return handleJson<WormVerifyResult>(res);
  },

  async getRedactedEvents(limit = 25): Promise<RedactedEventSummary[]> {
    const res = await fetch(`/api/compliance/pdpa/events?limit=${limit}`, {
      headers: { ...getAuthHeader() },
    });
    return handleJson<RedactedEventSummary[]>(res);
  },
};
