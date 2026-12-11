// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { authorizedFetch } from './oidcApi';
import { ApiError } from './operationsApi';

const API_BASE = '/api';

export const PUBLIC_DOCS_BASE_URL = 'https://github.com/TUMOhm/tum-socs/blob/develop/docs';
export const SIGMA_INTEGRATION_DOCS_URL = `${PUBLIC_DOCS_BASE_URL}/features/SIGMA_INTEGRATION.md`;
export const SIGMA_ROUTING_DOCS_URL = `${SIGMA_INTEGRATION_DOCS_URL}#3-adaptive-logsource-alias-map--global-bucket-products-sigmaengineconfigcontroller`;
export const SIGMA_EXPLAIN_DOCS_URL = `${SIGMA_INTEGRATION_DOCS_URL}#4-sandbox-test--explain-trace--dry-run-impact-preview`;

function getAuthHeader(): Record<string, string> {
  const token = localStorage.getItem('tum_siem_token');
  return token ? { Authorization: `Bearer ${token}` } : {};
}

// Session expiry on 401 is handled by authorizedFetch, which only expires the session the request belonged to.
async function handleResponse<T>(res: Response): Promise<T> {
  if (!res.ok) {
    let errorDetail = `HTTP Error ${res.status}: ${res.statusText}`;
    try {
      const data = (await res.json()) as Record<string, unknown>;
      if (typeof data.detail === 'string' && data.detail) errorDetail = data.detail;
      else if (typeof data.title === 'string' && data.title) errorDetail = data.title;
      else if (typeof data.message === 'string' && data.message) errorDetail = data.message;
      else if (typeof data.error === 'string' && data.error) errorDetail = data.error;
    } catch {
      // fallback to status text
    }
    throw new ApiError(res.status, errorDetail);
  }

  if (res.status === 204) {
    return {} as T;
  }

  const text = await res.text();
  if (!text) {
    return {} as T;
  }
  return JSON.parse(text) as T;
}

export type SigmaEvaluationModeName = 'Hybrid' | 'Indexed' | 'Linear' | 'ForceAuditLinear';

export interface SigmaLogSourceTags {
  product?: string | null;
  service?: string | null;
  category?: string | null;
}

export interface SigmaBucketStats {
  totalRules: number;
  enabledRules: number;
  globalBucketCount: number;
  globalBucketWarningThreshold: number;
  globalBucketWarning: boolean;
  productBuckets: Record<string, number>;
  serviceBuckets: Record<string, number>;
  categoryBuckets: Record<string, number>;
}

export interface SigmaEngineConfigLimits {
  maxLogsourceAliases: number;
  maxGlobalBucketProducts: number;
  maxLogsourceValueLength: number;
  maxHybridLinearThreshold: number;
  maxGlobalBucketWarningThreshold: number;
}

export interface SigmaEngineConfig {
  mode: SigmaEvaluationModeName;
  forceAuditLinear: boolean;
  effectiveMode: SigmaEvaluationModeName;
  hybridLinearThreshold: number;
  globalBucketWarningThreshold: number;
  logsourceAliases: Record<string, string>;
  globalBucketProducts: string[];
  builtInGlobalBucketProducts: string[];
  limits: SigmaEngineConfigLimits;
  bucketStats: SigmaBucketStats;
  source: string;
  updatedAtUtc?: string | null;
  updatedBy?: string | null;
}

export interface UpdateSigmaEngineConfigPayload {
  mode?: string;
  forceAuditLinear?: boolean;
  hybridLinearThreshold?: number;
  globalBucketWarningThreshold?: number;
  logsourceAliases?: Record<string, string>;
  /** One alias merged by the server into the map it holds (or into logsourceAliases when both are sent). */
  addAlias?: { from: string; to: string };
  globalBucketProducts?: string[];
}

export interface SigmaEngineConfigExport {
  schemaVersion: number;
  exportedAtUtc: string;
  mode?: string;
  forceAuditLinear?: boolean;
  hybridLinearThreshold?: number;
  globalBucketWarningThreshold?: number;
  logsourceAliases: Record<string, string>;
  globalBucketProducts: string[];
}

export interface SigmaAppliedAlias {
  dimension: string;
  from: string;
  to: string;
}

export interface SigmaAliasSuggestion {
  dimension: string;
  from: string;
  to: string;
  confidence: string;
  reason: string;
}

export interface SigmaDecoderTraceStage {
  inputKind: 'raw_log' | 'stored_event' | string;
  eventId?: string | null;
  success: boolean;
  decoderName: string;
  format: string;
  appliedDecoders: string[];
  eventName: string;
  severity: string;
  applicationName?: string | null;
  clientIp?: string | null;
  requestPath?: string | null;
  httpMethod?: string | null;
  statusCode?: number | null;
  userId?: string | null;
  logSource: SigmaLogSourceTags;
  extractedFields: Record<string, string>;
  piiRedactedCount: number;
  sanitizedPayloadPreview: string;
  failureReason?: string | null;
}

export interface SigmaLogsourceTraceStage {
  effectiveMode: string;
  routingStrategy: string;
  totalRuleCount: number;
  hybridLinearThreshold: number;
  rawLogSource: SigmaLogSourceTags;
  resolvedLogSource: SigmaLogSourceTags;
  appliedAliases: SigmaAppliedAlias[];
  matchedBuckets: string[];
  globalBucketRuleCount: number;
  candidateRuleCount: number;
  skippedByLogsourceCount: number;
  missedReasons: string[];
  suggestedAliases: SigmaAliasSuggestion[];
}

export interface SigmaRuleBitmaskTrace {
  requiredFields: string[];
  presentRequiredFields: string[];
  missingRequiredFields: string[];
  passed: boolean;
}

export interface SigmaBitmaskTraceStage {
  presentFields: string[];
  candidateCount: number;
  passedCount: number;
  skippedCount: number;
}

export interface SigmaPredicateTrace {
  field: string;
  resolvedField: string;
  matchKind: string;
  modifiers: string[];
  fieldPresent: boolean;
  actualValuePreview?: string | null;
  matched: boolean;
  matchedPattern?: string | null;
  regexTimedOut: boolean;
  regexMatchValue?: string | null;
  matchedViaNormalized: boolean;
}

export interface SigmaSelectorTrace {
  selectorName: string;
  matched: boolean;
  predicates: SigmaPredicateTrace[];
}

export interface SigmaConditionNodeTrace {
  nodeType: string;
  label: string;
  selectorName?: string | null;
  matched: boolean;
  shortCircuited: boolean;
  decided: boolean;
  children: SigmaConditionNodeTrace[];
}

export interface SigmaRuleEvaluationTrace {
  ruleId: string;
  ruleTitle: string;
  level: string;
  enabled: boolean;
  logSource: SigmaLogSourceTags;
  inGlobalBucket: boolean;
  stage2Matched: boolean;
  stage2SkipReason?: string | null;
  bitmask: SigmaRuleBitmaskTrace;
  evaluated: boolean;
  matched: boolean;
  matchedViaNormalized: boolean;
  skippedReason?: string | null;
  decidingNode: string;
  selectors: SigmaSelectorTrace[];
  conditionTree?: SigmaConditionNodeTrace | null;
}

export interface SigmaExplainRequest {
  rawLog?: string;
  sourceHint?: string;
  eventId?: string;
  ruleId?: string;
  maxRules?: number;
  timeoutMs?: number;
}

export interface SigmaExplainResponse {
  decoderStage: SigmaDecoderTraceStage;
  logsourceStage: SigmaLogsourceTraceStage;
  bitmaskStage: SigmaBitmaskTraceStage;
  ruleTraces: SigmaRuleEvaluationTrace[];
  matchedRuleCount: number;
  evaluatedRuleCount: number;
  truncated: boolean;
  truncatedReason?: string | null;
  durationMs: number;
  persisted: boolean;
}

export interface SigmaDryRunBucketDelta {
  bucket: string;
  beforeCount: number;
  afterCount: number;
  delta: number;
}

export interface SigmaDryRunMatchedRuleSummary {
  ruleId: string;
  title: string;
  level: string;
}

export interface SigmaDryRunEventImpact {
  candidateCountBefore: number;
  candidateCountAfter: number;
  matchedCountBefore: number;
  matchedCountAfter: number;
  newlyMatchedRules: SigmaDryRunMatchedRuleSummary[];
  noLongerMatchedRules: SigmaDryRunMatchedRuleSummary[];
}

export interface SigmaEngineDryRunRequest {
  mode?: string;
  forceAuditLinear?: boolean;
  hybridLinearThreshold?: number;
  globalBucketWarningThreshold?: number;
  logsourceAliases?: Record<string, string>;
  globalBucketProducts?: string[];
  addAlias?: { from: string; to: string };
  rawLog?: string;
  sourceHint?: string;
  eventId?: string;
}

export interface SigmaEngineDryRunResponse {
  before: SigmaBucketStats;
  after: SigmaBucketStats;
  globalBucketDelta: number;
  bucketDeltas: SigmaDryRunBucketDelta[];
  eventImpact?: SigmaDryRunEventImpact | null;
  effectiveMode: string;
  effectiveHybridLinearThreshold: number;
  effectiveGlobalBucketWarningThreshold: number;
  effectiveLogsourceAliases: Record<string, string>;
  effectiveGlobalBucketProducts: string[];
  truncated: boolean;
  truncatedReason?: string | null;
  persisted: boolean;
}

export type SigmaLogsourceDimension = 'product' | 'service' | 'category';

export interface SigmaUnmappedLogsourceValue {
  dimension: SigmaLogsourceDimension;
  value: string;
  ruleCount: number;
}

export interface SigmaUnmappedLogsourceSuggestion {
  dimension: SigmaLogsourceDimension;
  from: string;
  to: string;
  ruleCount: number;
}

export interface SigmaLogsourceHealth {
  unmapped: {
    totalValues: number;
    totalRules: number;
    truncated: boolean;
    maxItems: number;
    items: SigmaUnmappedLogsourceValue[];
    suggestions: SigmaUnmappedLogsourceSuggestion[];
  };
  quarantinedRuleCount: number;
  hasIssues: boolean;
}

export const sigmaEngineApi = {
  async getLogsourceHealth(): Promise<SigmaLogsourceHealth> {
    const res = await authorizedFetch(`${API_BASE}/sigma/external/logsource-health`, {
      headers: getAuthHeader(),
    });
    return handleResponse<SigmaLogsourceHealth>(res);
  },

  async getConfig(): Promise<SigmaEngineConfig> {
    const res = await authorizedFetch(`${API_BASE}/sigma/engine/config`, {
      headers: getAuthHeader(),
    });
    return handleResponse<SigmaEngineConfig>(res);
  },

  async updateConfig(payload: UpdateSigmaEngineConfigPayload): Promise<SigmaEngineConfig> {
    const res = await authorizedFetch(`${API_BASE}/sigma/engine/config`, {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        ...getAuthHeader(),
      },
      body: JSON.stringify(payload),
    });
    return handleResponse<SigmaEngineConfig>(res);
  },

  async exportConfig(): Promise<SigmaEngineConfigExport> {
    const res = await authorizedFetch(`${API_BASE}/sigma/engine/config/export`, {
      headers: getAuthHeader(),
    });
    return handleResponse<SigmaEngineConfigExport>(res);
  },

  async importConfig(payload: SigmaEngineConfigExport): Promise<SigmaEngineConfig> {
    const res = await authorizedFetch(`${API_BASE}/sigma/engine/config/import`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...getAuthHeader(),
      },
      body: JSON.stringify(payload),
    });
    return handleResponse<SigmaEngineConfig>(res);
  },

  async dryRunConfig(payload: SigmaEngineDryRunRequest): Promise<SigmaEngineDryRunResponse> {
    const res = await authorizedFetch(`${API_BASE}/sigma/engine/config/dry-run`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...getAuthHeader(),
      },
      body: JSON.stringify(payload),
    });
    return handleResponse<SigmaEngineDryRunResponse>(res);
  },

  async explain(payload: SigmaExplainRequest): Promise<SigmaExplainResponse> {
    const res = await authorizedFetch(`${API_BASE}/sigma/explain`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...getAuthHeader(),
      },
      body: JSON.stringify(payload),
    });
    return handleResponse<SigmaExplainResponse>(res);
  },
};
