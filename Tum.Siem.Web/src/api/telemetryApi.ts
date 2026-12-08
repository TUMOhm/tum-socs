// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { authorizedFetch, TOKEN_STORAGE_KEY, validateStorageToken } from './oidcApi';

const API_BASE = '/api';

function getAuthHeader(): Record<string, string> {
  const token = validateStorageToken(sessionStorage.getItem(TOKEN_STORAGE_KEY) || localStorage.getItem(TOKEN_STORAGE_KEY));
  return token ? { Authorization: `Bearer ${token}` } : {};
}

export interface ReadOnlyApiKeyItem {
  keyId: string;
  name: string;
  keyPrefix: string;
  scopes: string[];
  createdBy: string;
  tenantId: string;
  createdAtUtc: string;
  expiresAtUtc?: string | null;
  lastUsedAtUtc?: string | null;
  revoked: boolean;
}

export interface CreateReadOnlyApiKeyResponse {
  key: ReadOnlyApiKeyItem;
  plaintextKey: string;
}

export interface PersonalViewPreset {
  presetId: string;
  name: string;
  viewType: 'explorer' | 'attack-graph';
  query: string;
  timeRange: string;
  columns: string[];
  graphMode: string;
  updatedAtUtc: string;
}

async function handleJson<T>(res: Response): Promise<T> {
  if (!res.ok) {
    const text = await res.text().catch(() => '');
    throw new Error(text || `HTTP ${res.status}`);
  }
  return res.json() as Promise<T>;
}

export const telemetryApi = {
  async listKeys(): Promise<ReadOnlyApiKeyItem[]> {
    const res = await authorizedFetch(`${API_BASE}/telemetry/keys`, {
      headers: { ...getAuthHeader() },
    });
    return handleJson<ReadOnlyApiKeyItem[]>(res);
  },

  async createKey(name: string, scopes?: string[], expiresInDays?: number): Promise<CreateReadOnlyApiKeyResponse> {
    const res = await authorizedFetch(`${API_BASE}/telemetry/keys`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...getAuthHeader() },
      body: JSON.stringify({ name, scopes, expiresInDays }),
    });
    return handleJson<CreateReadOnlyApiKeyResponse>(res);
  },

  async revokeKey(keyId: string): Promise<void> {
    const res = await authorizedFetch(`${API_BASE}/telemetry/keys/${encodeURIComponent(keyId)}`, {
      method: 'DELETE',
      headers: { ...getAuthHeader() },
    });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }
  },

  async exportJson(query: string, fromUtc?: string, toUtc?: string, limit = 500): Promise<Blob> {
    const params = new URLSearchParams({ q: query || '*', limit: String(limit) });
    if (fromUtc) params.set('fromUtc', fromUtc);
    if (toUtc) params.set('toUtc', toUtc);
    const res = await authorizedFetch(`${API_BASE}/telemetry/export?${params.toString()}`, {
      headers: { ...getAuthHeader() },
    });
    if (!res.ok) {
      throw new Error(`Export failed (HTTP ${res.status})`);
    }
    return res.blob();
  },

  async listPresets(): Promise<PersonalViewPreset[]> {
    const res = await authorizedFetch(`${API_BASE}/dashboard/presets`, {
      headers: { ...getAuthHeader() },
    });
    return handleJson<PersonalViewPreset[]>(res);
  },

  async savePreset(req: {
    presetId?: string;
    name: string;
    viewType?: 'explorer' | 'attack-graph';
    query?: string;
    timeRange?: string;
    columns?: string[];
    graphMode?: string;
  }): Promise<PersonalViewPreset> {
    const res = await authorizedFetch(`${API_BASE}/dashboard/presets`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...getAuthHeader() },
      body: JSON.stringify(req),
    });
    return handleJson<PersonalViewPreset>(res);
  },

  async deletePreset(presetId: string): Promise<void> {
    const res = await authorizedFetch(`${API_BASE}/dashboard/presets/${encodeURIComponent(presetId)}`, {
      method: 'DELETE',
      headers: { ...getAuthHeader() },
    });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }
  },
};
