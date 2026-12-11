// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import type { IngestLogResponse } from '../types/siem';
import { authorizedFetch, notifySessionExpired } from './oidcApi';

const API_BASE = '/api';

export class Phase3ApiError extends Error {
  status: number;
  errorCode?: string;

  constructor(status: number, message: string, errorCode?: string) {
    super(message);
    this.name = 'Phase3ApiError';
    this.status = status;
    this.errorCode = errorCode;
  }
}

function getAuthHeader(): Record<string, string> {
  const token = localStorage.getItem('tum_siem_token');
  return token ? { Authorization: `Bearer ${token}` } : {};
}

async function handleResponse<T>(res: Response): Promise<T> {
  if (res.status === 401) {
    notifySessionExpired();
  }

  if (!res.ok) {
    let detail = `HTTP Error ${res.status}: ${res.statusText}`;
    let errorCode: string | undefined;
    try {
      const data = (await res.json()) as Record<string, unknown>;
      if (typeof data.detail === 'string' && data.detail) detail = data.detail;
      else if (typeof data.title === 'string' && data.title) detail = data.title;
      else if (typeof data.message === 'string' && data.message) detail = data.message;
      if (typeof data.errorCode === 'string') errorCode = data.errorCode;
    } catch {
      // keep default detail
    }
    throw new Phase3ApiError(res.status, detail, errorCode);
  }

  const text = await res.text();
  return text ? (JSON.parse(text) as T) : ({} as T);
}

// ============================================================================
// Raw Log Decoders & Normalization API
// ============================================================================

export interface DecoderDescriptor {
  name: string;
  priority: number;
  format: string;
  supportedFormats: string[];
  description: string;
}

export interface DecoderInventoryResponse {
  totalDecoders: number;
  maxRawLogLength: number;
  maxBatchSize: number;
  decoders: DecoderDescriptor[];
}

export interface DecoderPackLogSource {
  product: string;
  service: string;
  category?: string | null;
}

export interface DecoderPackSummary {
  id: string;
  version: string;
  vendor: string;
  name: string;
  description: string;
  priority: number;
  format: string;
  primitive: string;
  logSource: DecoderPackLogSource;
  literalsCount: number;
  source: string;
  status: string;
}

export interface DecoderPackValidationError {
  source: string;
  packId?: string | null;
  code: string;
  message: string;
}

export interface DecoderPackInventoryResponse {
  generation: number;
  loadedAtUtc: string;
  directoryStatus: string;
  totalLoaded: number;
  totalErrors: number;
  maxPackFileBytes: number;
  packs: DecoderPackSummary[];
  errors: DecoderPackValidationError[];
}

export interface ParseRawLogRequest {
  rawLog: string;
  sourceHint?: string;
}

export interface ParseRawLogResponse {
  success: boolean;
  decoderName: string;
  format: string;
  appliedDecoders: string[];
  eventName: string;
  standardAction: string;
  category: string;
  severity: string;
  timestampUtc: string;
  hostname?: string | null;
  applicationName: string;
  clientIp: string;
  destinationIp?: string | null;
  sourcePort?: number | null;
  destinationPort?: number | null;
  protocol?: string | null;
  userId?: string | null;
  httpMethod?: string | null;
  requestPath?: string | null;
  statusCode?: number | null;
  action?: string | null;
  sanitizedPayload: string;
  piiRedactedCount: number;
  redactedPiiTypes: string[];
  extractedFields: Record<string, string>;
  failureReason?: string | null;
}

export interface IngestRawLogsRequest {
  rawLog?: string;
  rawLogs?: string[];
  sourceHint?: string;
}

export interface IngestedRawLogItem {
  index: number;
  ingested: boolean;
  decoded: boolean;
  decoderName: string;
  format: string;
  appliedDecoders: string[];
  eventName: string;
  clientIp?: string | null;
  userId?: string | null;
  httpMethod?: string | null;
  requestPath?: string | null;
  statusCode?: number | null;
  ingestion?: IngestLogResponse | null;
  error?: string | null;
}

export interface IngestRawLogsResponse {
  totalReceived: number;
  ingestedCount: number;
  decodedCount: number;
  failedCount: number;
  totalSigmaMatches: number;
  totalPiiRedacted: number;
  results: IngestedRawLogItem[];
}

// ============================================================================
// SCA Posture & OSV.dev CVE Correlation API
// ============================================================================

export interface ScaControlResult {
  controlId: string;
  title: string;
  category: string;
  standardReference: string;
  status: 'Pass' | 'Warning' | 'Fail' | string;
  evidence: string;
  remediation: string;
}

export interface ScaBaselineReport {
  evaluatedAtUtc: string;
  hostname: string;
  osDescription: string;
  environment: string;
  totalControls: number;
  passedCount: number;
  warningCount: number;
  failedCount: number;
  complianceScorePercent: number;
  overallStatus: 'Pass' | 'Warning' | 'Fail' | string;
  controls: ScaControlResult[];
}

export interface PackageCoordinate {
  ecosystem: string;
  name: string;
  version: string;
}

export interface CveVulnerabilityMatch {
  id: string;
  aliases: string[];
  summary: string;
  severity: string;
  cvssScore?: string | null;
  publishedUtc?: string | null;
  modifiedUtc?: string | null;
  referenceUrl: string;
}

export interface PackageCveResult {
  ecosystem: string;
  name: string;
  version: string;
  vulnerabilityCount: number;
  vulnerabilities: CveVulnerabilityMatch[];
}

export interface CveScanResponse {
  scannedAtUtc: string;
  dataSource: string;
  totalPackagesScanned: number;
  vulnerablePackagesCount: number;
  totalVulnerabilitiesFound: number;
  results: PackageCveResult[];
}

export const phase3Api = {
  async getDecoders(): Promise<DecoderInventoryResponse> {
    const res = await authorizedFetch(`${API_BASE}/decoders`, { headers: getAuthHeader() });
    return handleResponse<DecoderInventoryResponse>(res);
  },

  async getDecoderPacks(): Promise<DecoderPackInventoryResponse> {
    const res = await authorizedFetch(`${API_BASE}/decoders/packs`, { headers: getAuthHeader() });
    return handleResponse<DecoderPackInventoryResponse>(res);
  },

  async parseRawLog(request: ParseRawLogRequest): Promise<ParseRawLogResponse> {
    const res = await authorizedFetch(`${API_BASE}/decoders/parse`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...getAuthHeader() },
      body: JSON.stringify(request),
    });
    return handleResponse<ParseRawLogResponse>(res);
  },

  async ingestRawLogs(request: IngestRawLogsRequest): Promise<IngestRawLogsResponse> {
    const res = await authorizedFetch(`${API_BASE}/decoders/ingest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...getAuthHeader() },
      body: JSON.stringify(request),
    });
    return handleResponse<IngestRawLogsResponse>(res);
  },

  async getScaBaseline(): Promise<ScaBaselineReport> {
    const res = await authorizedFetch(`${API_BASE}/posture/sca`, { headers: getAuthHeader() });
    return handleResponse<ScaBaselineReport>(res);
  },

  async scanCves(packages: PackageCoordinate[]): Promise<CveScanResponse> {
    const res = await authorizedFetch(`${API_BASE}/posture/cve/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...getAuthHeader() },
      body: JSON.stringify({ packages }),
    });
    return handleResponse<CveScanResponse>(res);
  },
};
