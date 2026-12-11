// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { authorizedFetch } from './oidcApi';
import { ApiError } from './operationsApi';

const API_BASE = '/api/decoders/studio';

function getAuthHeader(): Record<string, string> {
  const token = localStorage.getItem('tum_siem_token');
  return token ? { Authorization: `Bearer ${token}` } : {};
}

// Session expiry on 401 is handled by authorizedFetch, which only expires the session the request belonged to.
async function handleResponse<T>(res: Response): Promise<T> {
  if (!res.ok) {
    let detail = `HTTP Error ${res.status}: ${res.statusText}`;
    try {
      const data = (await res.json()) as Record<string, unknown>;
      const errors = Array.isArray(data.errors) ? (data.errors as Array<Record<string, unknown>>) : [];
      const firstError = errors.find((e) => typeof e.message === 'string');
      if (typeof data.detail === 'string' && data.detail) detail = data.detail;
      else if (firstError) detail = String(firstError.message);
      else if (typeof data.title === 'string' && data.title) detail = data.title;
    } catch {
      // keep the status text
    }
    throw new ApiError(res.status, detail);
  }

  const text = await res.text();
  return text ? (JSON.parse(text) as T) : ({} as T);
}

export interface DecoderStudioParseDraft {
  primitive: string;
  delimiter?: string | null;
  kvSeparator?: string | null;
  quote?: string | null;
  prefix?: string | null;
  headers: string[];
  trimFields?: boolean | null;
  minColumns?: number | null;
  strictColumns?: boolean | null;
  expectColumn?: string | null;
  expectValue?: string | null;
  variant?: string | null;
  pattern?: string | null;
  ignoreCase?: boolean | null;
  timeoutMs?: number | null;
}

export interface DecoderStudioDraft {
  id: string;
  version: string;
  vendor: string;
  name?: string | null;
  description?: string | null;
  priority?: number | null;
  format?: string | null;
  eventName?: string | null;
  category?: string | null;
  severity?: string | null;
  logSource: { product?: string | null; service?: string | null; category?: string | null };
  match: { literals: string[]; condition?: string | null; ignoreCase: boolean; excludeLiterals: string[] };
  parse: DecoderStudioParseDraft;
  mappings: {
    normalized: Record<string, string[]>;
    attributes: Record<string, string[]>;
    keepUnmapped: boolean;
  };
}

export interface DecoderStudioToken {
  key: string;
  value: string;
}

export interface DecoderStudioCandidate {
  primitive: string;
  label: string;
  detected: boolean;
  parse: DecoderStudioParseDraft;
  tokens: DecoderStudioToken[];
  note?: string | null;
}

export interface DecoderStudioAnalyzeResponse {
  recommendedPrimitive?: string | null;
  recommendedIndex: number;
  candidates: DecoderStudioCandidate[];
  maxSampleLength: number;
  persisted: boolean;
}

export interface DecoderPackValidationError {
  source: string;
  packId?: string | null;
  code: string;
  message: string;
}

export interface DecoderStudioLogSource {
  product: string;
  service: string;
  category?: string | null;
}

export interface DecoderStudioPreviewResult {
  valid: boolean;
  sampleTested: boolean;
  sampleMatched: boolean;
  sampleDecoded: boolean;
  eventName?: string | null;
  standardAction?: string | null;
  category?: string | null;
  severity?: string | null;
  timestampUtc?: string | null;
  hostname?: string | null;
  applicationName?: string | null;
  clientIp?: string | null;
  destinationIp?: string | null;
  sourcePort?: number | null;
  destinationPort?: number | null;
  protocol?: string | null;
  userId?: string | null;
  httpMethod?: string | null;
  requestPath?: string | null;
  statusCode?: number | null;
  action?: string | null;
  attributes: Record<string, string>;
  failureReason?: string | null;
  piiRedactedCount: number;
}

export interface DecoderStudioBucketSummary {
  hasLogsourceTags: boolean;
  product?: string | null;
  service?: string | null;
  category?: string | null;
  totalRuleCount: number;
  globalBucketRuleCount: number;
  candidateRuleCount: number;
  scopedCandidateRuleCount: number;
  enabledScopedRuleCount: number;
  blockedByMissingFieldsCount: number;
  matchedBuckets: string[];
}

export interface DecoderStudioFieldHint {
  field: string;
  requiredByRuleCount: number;
  missingForRuleCount: number;
  suggestedTarget?: string | null;
}

export interface DecoderStudioPreviewResponse {
  valid: boolean;
  errors: DecoderPackValidationError[];
  result?: DecoderStudioPreviewResult | null;
  logSource?: DecoderStudioLogSource | null;
  bucket?: DecoderStudioBucketSummary | null;
  missingFields: DecoderStudioFieldHint[];
  canonicalYaml?: string | null;
  persisted: boolean;
}

export type DecoderStudioOrigin = 'builtin' | 'user' | 'override';

export interface DecoderStudioPackEntry {
  id: string;
  version: string;
  vendor: string;
  name: string;
  primitive: string;
  priority: number;
  logSource?: DecoderStudioLogSource | null;
  origin: DecoderStudioOrigin;
  deletable: boolean;
}

export interface DecoderStudioInventory {
  enabled: boolean;
  maxUserPacks: number;
  userPackCount: number;
  packs: DecoderStudioPackEntry[];
  errors: DecoderPackValidationError[];
}

export interface DecoderStudioPackDetail {
  pack: DecoderStudioPackEntry;
  draft?: DecoderStudioDraft | null;
  yaml: string;
}

export interface DecoderStudioMutationResult {
  succeeded: boolean;
  action: string;
  packId?: string | null;
  auditEvent?: string | null;
  auditSummary: string;
  errors: DecoderPackValidationError[];
  pack?: DecoderStudioPackEntry | null;
}

export interface DecoderStudioSavePayload {
  packText?: string;
  draft?: DecoderStudioDraft;
  overrideBuiltIn?: boolean;
  replaceExisting?: boolean;
}

const jsonHeaders = (): Record<string, string> => ({ 'Content-Type': 'application/json', ...getAuthHeader() });

export const decoderStudioApi = {
  async analyze(sample: string, parse?: DecoderStudioParseDraft): Promise<DecoderStudioAnalyzeResponse> {
    const res = await authorizedFetch(`${API_BASE}/analyze`, {
      method: 'POST',
      headers: jsonHeaders(),
      body: JSON.stringify(parse ? { sample, parse } : { sample }),
    });
    return handleResponse<DecoderStudioAnalyzeResponse>(res);
  },

  async preview(draft: DecoderStudioDraft | undefined, packText: string | undefined, sample: string): Promise<DecoderStudioPreviewResponse> {
    const res = await authorizedFetch(`${API_BASE}/preview`, {
      method: 'POST',
      headers: jsonHeaders(),
      body: JSON.stringify({ draft, packText, sample }),
    });
    return handleResponse<DecoderStudioPreviewResponse>(res);
  },

  async list(): Promise<DecoderStudioInventory> {
    const res = await authorizedFetch(`${API_BASE}/packs`, { headers: getAuthHeader() });
    return handleResponse<DecoderStudioInventory>(res);
  },

  async get(id: string, builtInOriginal: boolean): Promise<DecoderStudioPackDetail> {
    const res = await authorizedFetch(
      `${API_BASE}/packs/${encodeURIComponent(id)}${builtInOriginal ? '?origin=builtin' : ''}`,
      { headers: getAuthHeader() },
    );
    return handleResponse<DecoderStudioPackDetail>(res);
  },

  async exportYaml(id: string, builtInOriginal: boolean): Promise<string> {
    const res = await authorizedFetch(
      `${API_BASE}/packs/${encodeURIComponent(id)}/export${builtInOriginal ? '?origin=builtin' : ''}`,
      { headers: getAuthHeader() },
    );
    if (!res.ok) {
      await handleResponse<unknown>(res);
    }
    return res.text();
  },

  async create(payload: DecoderStudioSavePayload): Promise<DecoderStudioMutationResult> {
    const res = await authorizedFetch(`${API_BASE}/packs`, {
      method: 'POST',
      headers: jsonHeaders(),
      body: JSON.stringify(payload),
    });
    return handleResponse<DecoderStudioMutationResult>(res);
  },

  async replace(id: string, payload: DecoderStudioSavePayload): Promise<DecoderStudioMutationResult> {
    const res = await authorizedFetch(`${API_BASE}/packs/${encodeURIComponent(id)}`, {
      method: 'PUT',
      headers: jsonHeaders(),
      body: JSON.stringify(payload),
    });
    return handleResponse<DecoderStudioMutationResult>(res);
  },

  async overrideBuiltIn(id: string): Promise<DecoderStudioMutationResult> {
    const res = await authorizedFetch(`${API_BASE}/packs/${encodeURIComponent(id)}/override`, {
      method: 'POST',
      headers: getAuthHeader(),
    });
    return handleResponse<DecoderStudioMutationResult>(res);
  },

  async importPack(payload: DecoderStudioSavePayload): Promise<DecoderStudioMutationResult> {
    const res = await authorizedFetch(`${API_BASE}/import`, {
      method: 'POST',
      headers: jsonHeaders(),
      body: JSON.stringify(payload),
    });
    return handleResponse<DecoderStudioMutationResult>(res);
  },

  async remove(id: string): Promise<DecoderStudioMutationResult> {
    const res = await authorizedFetch(`${API_BASE}/packs/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      headers: getAuthHeader(),
    });
    return handleResponse<DecoderStudioMutationResult>(res);
  },
};
