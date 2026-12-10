// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import type {
  AiConnectionTestResult,
  AiProviderConfig,
  AiThreatAnalysisResult,
  ContainmentProposal,
  AnalyzeAttackEventInput,
  AnalyzeAttackRequest,
  AttackGraphData,
  ComplianceAuditSummary,
  EventQueryResult,
  IngestLogResponse,
  RegisterSigmaRuleResult,
  SelfMonitoringSnapshot,
  SigmaRulesSummary,
  SystemStatus,
  ThreatDashboardSummary,
  TumLogEntry,
  UpdateAiProviderConfigRequest,
} from '../types/siem';
import type {
  DatasetCatalogResponse,
  DatasetOperationResult,
  LoginResponse,
  UserProfile,
} from '../types/auth';
import {
  authorizedFetch,
  clearAuthSessionStorage,
  loginWithOAuth2Pkce,
  notifySessionExpired,
  OidcApiError,
  persistSanitizedUserProfile,
  REFRESH_TOKEN_STORAGE_KEY,
  revokeOAuth2Token,
  TOKEN_STORAGE_KEY,
  validateStorageToken,
  WebCryptoUnavailableError,
} from './oidcApi.ts';

const API_BASE = '/api';

function getAuthHeader(): Record<string, string> {
  const token = localStorage.getItem(TOKEN_STORAGE_KEY);
  if (token) {
    return { Authorization: `Bearer ${token}` };
  }
  return {};
}

async function handleResponse<T>(res: Response): Promise<T> {
  if (res.status === 401) {
    notifySessionExpired();
  }

  if (!res.ok) {
    let errorDetail = `HTTP Error ${res.status}: ${res.statusText}`;
    try {
      const data = await res.json();
      if (data.detail) errorDetail = data.detail;
      else if (data.title) errorDetail = data.title;
      else if (data.message) errorDetail = data.message;
    } catch {
      // fallback
    }
    throw new Error(errorDetail);
  }
  return res.json() as Promise<T>;
}

export const siemApi = {
  // Authentication Endpoints (OAuth 2.0 Authorization Code + PKCE S256 with controlled fallback)
  async login(username: string, password: string): Promise<LoginResponse> {
    try {
      const tokenRes = await loginWithOAuth2Pkce(username, password);
      return {
        token: tokenRes.access_token,
        tokenType: tokenRes.token_type || 'Bearer',
        expiresInSeconds: tokenRes.expires_in,
        user: tokenRes.user,
        authFlow: 'oauth2_pkce',
      };
    } catch (err) {
      const canFallback =
        err instanceof WebCryptoUnavailableError ||
        (err instanceof OidcApiError &&
          (err.status === 404 || err.status === 405 || err.status === 501));

      if (!canFallback) {
        throw err;
      }

      const res = await fetch(`${API_BASE}/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password }),
      });
      const data = await handleResponse<LoginResponse>(res);
      const safeToken = validateStorageToken(data.token);
      if (!safeToken) {
        throw new Error('Invalid token in login response');
      }
      localStorage.setItem(TOKEN_STORAGE_KEY, safeToken);
      persistSanitizedUserProfile(data.user);
      return { ...data, authFlow: 'legacy_password' };
    }
  },

  async getCurrentUser(): Promise<UserProfile> {
    const res = await authorizedFetch(`${API_BASE}/auth/me`);
    const profile = await handleResponse<UserProfile>(res);
    persistSanitizedUserProfile(profile);
    return profile;
  },

  /**
   * Signs out locally at once, then revokes both tokens on the server. Resolves false if the server could not
   * confirm every revocation after its retries, so the caller can tell the user the session may still be valid there.
   */
  logout(): Promise<boolean> {
    const accessToken = localStorage.getItem(TOKEN_STORAGE_KEY);
    const refreshToken = localStorage.getItem(REFRESH_TOKEN_STORAGE_KEY);
    const authHeaders = getAuthHeader();

    const serverSide = fetch(`${API_BASE}/auth/logout`, {
      method: 'POST',
      headers: { ...authHeaders },
    })
      .catch(() => undefined)
      .then(async () => {
        const results = await Promise.all([
          accessToken ? revokeOAuth2Token(accessToken) : Promise.resolve(true),
          refreshToken ? revokeOAuth2Token(refreshToken) : Promise.resolve(true),
        ]);
        return results.every(Boolean);
      });

    clearAuthSessionStorage();
    return serverSide;
  },

  // Dataset catalog and loading (the WORM ledger has no reset)
  async getDatasetCatalog(): Promise<DatasetCatalogResponse> {
    const res = await authorizedFetch(`${API_BASE}/dataset/catalog`);
    return handleResponse<DatasetCatalogResponse>(res);
  },

  async loadDataset(datasetId = 'all', limit = 50): Promise<DatasetOperationResult> {
    const res = await authorizedFetch(`${API_BASE}/dataset/load`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ datasetId, limit }),
    });
    return handleResponse<DatasetOperationResult>(res);
  },

  // SIEM Core Endpoints
  async getStatus(signal?: AbortSignal): Promise<SystemStatus> {
    const res = await authorizedFetch(`${API_BASE}/status`, { signal });
    return handleResponse<SystemStatus>(res);
  },

  async getSelfMonitoring(signal?: AbortSignal): Promise<SelfMonitoringSnapshot> {
    const res = await authorizedFetch(`${API_BASE}/self-monitoring`, { signal });
    return handleResponse<SelfMonitoringSnapshot>(res);
  },

  async getDashboardSummary(signal?: AbortSignal): Promise<ThreatDashboardSummary> {
    const res = await authorizedFetch(`${API_BASE}/dashboard/summary`, { signal });
    return handleResponse<ThreatDashboardSummary>(res);
  },

  async getAttackGraph(limit = 50, signal?: AbortSignal): Promise<AttackGraphData> {
    const res = await authorizedFetch(`${API_BASE}/dashboard/attack-graph?limit=${limit}`, { signal });
    return handleResponse<AttackGraphData>(res);
  },

  async getComplianceReport(): Promise<ComplianceAuditSummary> {
    const res = await authorizedFetch(`${API_BASE}/dashboard/compliance`);
    return handleResponse<ComplianceAuditSummary>(res);
  },

  async getLiveEvents(limit = 30, signal?: AbortSignal): Promise<TumLogEntry[]> {
    const res = await authorizedFetch(`${API_BASE}/logs/live?limit=${limit}`, { signal });
    return handleResponse<TumLogEntry[]>(res);
  },

  async queryLogs(query = '*', limit = 100, offset = 0, fromUtc?: string, toUtc?: string): Promise<EventQueryResult> {
    const params = new URLSearchParams({
      query,
      limit: limit.toString(),
      offset: offset.toString(),
    });
    // Without fromUtc the server searches its default window (last 24h); queries are never unbounded.
    if (fromUtc) params.set('fromUtc', fromUtc);
    if (toUtc) params.set('toUtc', toUtc);
    const res = await authorizedFetch(`${API_BASE}/logs/query?${params.toString()}`);
    return handleResponse<EventQueryResult>(res);
  },

  async ingestLog(entry: Partial<TumLogEntry>): Promise<IngestLogResponse> {
    const res = await authorizedFetch(`${API_BASE}/logs/ingest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(entry),
    });
    return handleResponse<IngestLogResponse>(res);
  },

  async getSigmaRulesSummary(): Promise<SigmaRulesSummary> {
    const res = await authorizedFetch(`${API_BASE}/sigma/rules`);
    return handleResponse<SigmaRulesSummary>(res);
  },

  /** AI-suggested rules go through the server's AI gate with the events they must detect (positiveSamples). */
  async registerSigmaRule(
    yamlContent: string,
    origin?: 'ai-suggested',
    positiveSamples: AnalyzeAttackEventInput[] = [],
  ): Promise<RegisterSigmaRuleResult> {
    const query = origin ? `?origin=${encodeURIComponent(origin)}` : '';
    const res = await authorizedFetch(`${API_BASE}/sigma/rules${query}`, {
      method: 'POST',
      headers: { 'Content-Type': origin ? 'application/json' : 'text/plain' },
      body: origin ? JSON.stringify({ yaml: yamlContent, positiveSamples }) : yamlContent,
    });
    return handleResponse<RegisterSigmaRuleResult>(res);
  },

  async deleteSigmaRule(ruleId: string): Promise<import('../types/siem').DeleteSigmaRuleResult> {
    const res = await authorizedFetch(`${API_BASE}/sigma/rules/${encodeURIComponent(ruleId)}`, {
      method: 'DELETE',
    });
    return handleResponse<import('../types/siem').DeleteSigmaRuleResult>(res);
  },

  async uploadSigmaRuleFiles(files: File[]): Promise<import('../types/siem').UploadSigmaRulesResult> {
    const formData = new FormData();
    for (const file of files) {
      formData.append('files', file, file.name);
    }

    const res = await authorizedFetch(`${API_BASE}/sigma/rules/upload`, {
      method: 'POST',
      body: formData,
    });

    if (res.status === 400) {
      try {
        const structured = (await res.json()) as import('../types/siem').UploadSigmaRulesResult;
        if (structured && Array.isArray(structured.errors)) {
          return structured;
        }
      } catch {
        // fallback to standard error handling
      }
    }

    return handleResponse<import('../types/siem').UploadSigmaRulesResult>(res);
  },

  async getSigmaExternalReport(): Promise<import('../types/siem').SigmaExternalLoadReport> {
    const res = await authorizedFetch(`${API_BASE}/sigma/external/report`);
    return handleResponse<import('../types/siem').SigmaExternalLoadReport>(res);
  },

  async reloadSigmaExternalRules(): Promise<import('../types/siem').SigmaExternalLoadReport> {
    const res = await authorizedFetch(`${API_BASE}/sigma/external/reload`, {
      method: 'POST',
    });
    return handleResponse<import('../types/siem').SigmaExternalLoadReport>(res);
  },

  async importSigmaExternalRules(files: File[]): Promise<import('../types/siem').SigmaExternalLoadReport> {
    const formData = new FormData();
    for (const file of files) {
      formData.append('files', file, file.name);
    }

    const res = await authorizedFetch(`${API_BASE}/sigma/external/import`, {
      method: 'POST',
      body: formData,
    });

    if (res.status === 400) {
      try {
        const structured = (await res.json()) as import('../types/siem').SigmaExternalLoadReport;
        if (structured && Array.isArray(structured.rules)) {
          return structured;
        }
      } catch {
        // fallback to standard error handling
      }
    }

    return handleResponse<import('../types/siem').SigmaExternalLoadReport>(res);
  },

  // Deployment Generator Endpoints
  async generateDeployment(config: Partial<import('../types/siem').DeploymentConfig>): Promise<import('../types/siem').DeploymentBundle> {
    const res = await authorizedFetch(`${API_BASE}/deployment/generate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(config),
    });
    return handleResponse<import('../types/siem').DeploymentBundle>(res);
  },

  async downloadDeploymentZip(config: Partial<import('../types/siem').DeploymentConfig>): Promise<Blob> {
    const res = await authorizedFetch(`${API_BASE}/deployment/download`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(config),
    });
    if (!res.ok) {
      throw new Error(`Failed to download deployment package: ${res.statusText}`);
    }
    return res.blob();
  },

  // Smart Sampling & Flash Crowd Governor Endpoints
  async getGovernorStatus(): Promise<import('../types/siem').GovernorStats> {
    const res = await authorizedFetch(`${API_BASE}/governor/status`);
    return handleResponse<import('../types/siem').GovernorStats>(res);
  },

  async configureGovernor(config: { forceSurge?: boolean; surgeThresholdEps?: number; benignSampleRate?: number }): Promise<import('../types/siem').GovernorStats> {
    const res = await authorizedFetch(`${API_BASE}/governor/configure`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(config),
    });
    return handleResponse<import('../types/siem').GovernorStats>(res);
  },

  // Live Host Telemetry & Cloud Orchestration Endpoints
  async getInfraNodes(): Promise<import('../types/siem').HostNodeMetrics[]> {
    const res = await authorizedFetch(`${API_BASE}/infra/nodes`);
    return handleResponse<import('../types/siem').HostNodeMetrics[]>(res);
  },

  async scaleInfra(request: Partial<import('../types/siem').CloudScaleRequest>): Promise<import('../types/siem').CloudScaleResult> {
    const res = await authorizedFetch(`${API_BASE}/infra/orchestrate/scale`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(request),
    });
    return handleResponse<import('../types/siem').CloudScaleResult>(res);
  },

  async executeHostCommand(request: import('../types/siem').HostCommandRequest): Promise<import('../types/siem').HostCommandResult> {
    const res = await authorizedFetch(`${API_BASE}/infra/orchestrate/command`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(request),
    });
    return handleResponse<import('../types/siem').HostCommandResult>(res);
  },

  // Model-Agnostic BYOM AI Threat Analyzer Endpoints
  async getAiConfig(): Promise<AiProviderConfig> {
    const res = await authorizedFetch(`${API_BASE}/ai/config`);
    return handleResponse<AiProviderConfig>(res);
  },

  async updateAiConfig(request: UpdateAiProviderConfigRequest): Promise<AiProviderConfig> {
    const res = await authorizedFetch(`${API_BASE}/ai/config`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(request),
    });
    return handleResponse<AiProviderConfig>(res);
  },

  async testAiConnection(request?: UpdateAiProviderConfigRequest): Promise<AiConnectionTestResult> {
    const headers: Record<string, string> = {};
    let body: string | undefined;
    if (request) {
      headers['Content-Type'] = 'application/json';
      body = JSON.stringify(request);
    }
    const res = await authorizedFetch(`${API_BASE}/ai/test`, {
      method: 'POST',
      headers,
      body,
    });
    return handleResponse<AiConnectionTestResult>(res);
  },

  async analyzeThreatsWithAi(request: AnalyzeAttackRequest): Promise<AiThreatAnalysisResult> {
    const res = await authorizedFetch(`${API_BASE}/ai/analyze`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(request),
    });
    return handleResponse<AiThreatAnalysisResult>(res);
  },

  async decideContainmentProposal(id: string, decision: 'approve' | 'reject', justification: string): Promise<ContainmentProposal> {
    const res = await authorizedFetch(`${API_BASE}/containment/proposals/${encodeURIComponent(id)}/${decision}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ justification }),
    });
    return handleResponse<ContainmentProposal>(res);
  },
};
