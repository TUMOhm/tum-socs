// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { authorizedFetch } from './oidcApi.ts';

export interface WebAuditEventItem {
  eventId: string;
  timestampUtc: string;
  eventType: string;
  username: string;
  userRole?: string | null;
  authScheme: string;
  httpMethod: string;
  requestPath: string;
  queryStringMasked?: string | null;
  controllerName?: string | null;
  actionName?: string | null;
  actionCategory: string;
  actionSummary: string;
  actionDescription?: string | null;
  targetResource?: string | null;
  eventSeverity?: string | null;
  sessionId?: string | null;
  isNoisePolling?: boolean;
  statusCode: number;
  durationMs: number;
  clientIp: string;
  userAgent?: string | null;
  traceId: string;
  outcome: 'Success' | 'Denied' | 'ClientError' | 'ServerError' | string;
  exceptionType?: string | null;
  wormMirrored: boolean;
  previousHashSha256: string;
  integrityHashSha256: string;
}

export interface WebAuditBucketCount {
  key: string;
  count: number;
}

export interface WebAuditSummaryStats {
  totalEvents: number;
  last24HoursCount: number;
  deniedCount: number;
  errorCount: number;
  uniqueUsersCount: number;
  uniqueIpsCount: number;
  wormMirroredCount: number;
  highSeverityCount?: number;
  pollingFilteredCount?: number;
  hashChainValid: boolean;
  topUsers: WebAuditBucketCount[];
  topCategories: WebAuditBucketCount[];
}

export interface WebAuditQueryResponse {
  totalMatched: number;
  limit: number;
  offset: number;
  summary: WebAuditSummaryStats;
  events: WebAuditEventItem[];
}

export interface WebAuditQueryParams {
  username?: string;
  method?: string;
  pathContains?: string;
  actionCategory?: string;
  outcome?: string;
  eventSeverity?: string;
  includePolling?: boolean;
  limit?: number;
  offset?: number;
}

function buildQueryString(params: WebAuditQueryParams): string {
  const sp = new URLSearchParams();
  if (params.username?.trim()) sp.set('username', params.username.trim());
  if (params.method?.trim()) sp.set('method', params.method.trim());
  if (params.pathContains?.trim()) sp.set('pathContains', params.pathContains.trim());
  if (params.actionCategory?.trim()) sp.set('actionCategory', params.actionCategory.trim());
  if (params.outcome?.trim()) sp.set('outcome', params.outcome.trim());
  if (params.eventSeverity?.trim()) sp.set('eventSeverity', params.eventSeverity.trim());
  if (typeof params.includePolling === 'boolean') sp.set('includePolling', String(params.includePolling));
  if (typeof params.limit === 'number') sp.set('limit', String(params.limit));
  if (typeof params.offset === 'number') sp.set('offset', String(params.offset));
  const s = sp.toString();
  return s ? `?${s}` : '';
}

export const auditApi = {
  async queryWebAudit(params: WebAuditQueryParams = {}): Promise<WebAuditQueryResponse> {
    const res = await authorizedFetch(`/api/audit/web${buildQueryString(params)}`);
    if (!res.ok) {
      throw new Error(`Failed loading web audit log (HTTP ${res.status})`);
    }
    return (await res.json()) as WebAuditQueryResponse;
  },

  async downloadWebAuditExport(format: 'csv' | 'json', params: WebAuditQueryParams = {}): Promise<void> {
    const sp = new URLSearchParams(buildQueryString(params).replace(/^\?/, ''));
    sp.set('format', format);
    const res = await authorizedFetch(`/api/audit/web/export?${sp.toString()}`);
    if (!res.ok) {
      throw new Error(`Failed exporting web audit log (HTTP ${res.status})`);
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `tum-web-audit-${new Date().toISOString().slice(0, 10)}.${format}`;
    a.click();
    URL.revokeObjectURL(url);
  },
};
