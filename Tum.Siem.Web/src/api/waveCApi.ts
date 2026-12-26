// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { authorizedFetch } from './oidcApi.ts';

export interface ComplianceControlCheck {
  controlId: string;
  requirement: string;
  title: string;
  status: 'Pass' | 'Warning' | 'Fail' | string;
  evidence: string;
}

export interface ComplianceFrameworkEvent {
  logId: string;
  timestampUtc: string;
  eventName: string;
  severity: string;
  clientIp: string;
  summary: string;
}

export interface ComplianceFrameworkReport {
  frameworkId: string;
  name: string;
  version: string;
  description: string;
  scorePercent: number;
  overallStatus: string;
  passedCount: number;
  warningCount: number;
  failedCount: number;
  evaluatedAtUtc: string;
  controls: ComplianceControlCheck[];
  recentEvents: ComplianceFrameworkEvent[];
}

export interface MultiFrameworkComplianceResponse {
  evaluatedAtUtc: string;
  averageScorePercent: number;
  frameworks: ComplianceFrameworkReport[];
}

export interface CloudConnectorItem {
  connectorId: string;
  displayName: string;
  category: string;
  description: string;
  enabled: boolean;
  endpointUrl: string;
  targetScope: string;
  hasAccessToken: boolean;
  accessTokenMasked?: string | null;
  status: string;
  lastStatusMessage?: string | null;
  lastSyncUtc?: string | null;
  lastSyncedEventsCount: number;
  updatedAtUtc?: string | null;
}

export interface UpdateCloudConnectorRequest {
  enabled: boolean;
  endpointUrl: string;
  targetScope?: string;
  accessToken?: string;
  clearAccessToken?: boolean;
}

export interface CloudConnectorSyncResult {
  success: boolean;
  connectorId: string;
  statusCode: number;
  eventsIngested: number;
  latencyMs: number;
  message: string;
  checkedAtUtc: string;
  sampleItems: string[];
}

async function parseErrorDetail(res: Response): Promise<string> {
  const body = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  return (
    (typeof body.detail === 'string' && body.detail) ||
    (typeof body.title === 'string' && body.title) ||
    (typeof body.message === 'string' && body.message) ||
    `HTTP ${res.status}: ${res.statusText}`
  );
}

export const waveCApi = {
  async getComplianceFrameworks(): Promise<MultiFrameworkComplianceResponse> {
    const res = await authorizedFetch('/api/compliance/frameworks');
    if (!res.ok) throw new Error(await parseErrorDetail(res));
    return (await res.json()) as MultiFrameworkComplianceResponse;
  },

  async getConnectors(): Promise<CloudConnectorItem[]> {
    const res = await authorizedFetch('/api/integrations/connectors');
    if (!res.ok) throw new Error(await parseErrorDetail(res));
    return (await res.json()) as CloudConnectorItem[];
  },

  async updateConnector(connectorId: string, payload: UpdateCloudConnectorRequest): Promise<CloudConnectorItem> {
    const res = await authorizedFetch(`/api/integrations/connectors/${encodeURIComponent(connectorId)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (!res.ok) {
      throw new Error(await parseErrorDetail(res));
    }
    return (await res.json()) as CloudConnectorItem;
  },

  async testConnector(connectorId: string): Promise<CloudConnectorSyncResult> {
    const res = await authorizedFetch(`/api/integrations/connectors/${encodeURIComponent(connectorId)}/test`, {
      method: 'POST',
    });
    if (!res.ok) {
      throw new Error(await parseErrorDetail(res));
    }
    return (await res.json()) as CloudConnectorSyncResult;
  },

  async syncConnector(connectorId: string): Promise<CloudConnectorSyncResult> {
    const res = await authorizedFetch(`/api/integrations/connectors/${encodeURIComponent(connectorId)}/sync`, {
      method: 'POST',
    });
    if (!res.ok) {
      throw new Error(await parseErrorDetail(res));
    }
    return (await res.json()) as CloudConnectorSyncResult;
  },
};
