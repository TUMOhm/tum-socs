// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { TOKEN_STORAGE_KEY } from './oidcApi.ts';
import type { AgentItem } from './operationsApi';

export interface KevUrgentItem {
  agentId: string;
  hostname: string;
  cveId: string;
  packageName: string;
  installedVersion: string;
  fixedVersion?: string | null;
  vulnerabilityName: string;
  dateAdded: string;
  dueDate: string;
  daysRemaining: number;
  overdue: boolean;
  knownRansomwareUse: boolean;
  requiredAction: string;
}

export interface KevUrgentQueue {
  catalogVersion: string;
  catalogEntryCount: number;
  catalogSyncedAtUtc?: string | null;
  affectedHostCount: number;
  overdueCount: number;
  items: KevUrgentItem[];
  /** Hosts whose stored scan predates alias capture: rescan them so GHSA/OSV findings can match KEV CVEs. */
  rescanRecommendedHosts?: string[];
}

export interface AiShadowItFinding {
  agentId: string;
  hostname: string;
  runtime: string;
  severity: 'High' | 'Medium' | 'Low' | string;
  exposed: boolean;
  listenAddress?: string | null;
  evidence: string;
}

export interface InventoryPackageItem {
  ecosystem: string;
  name: string;
  version: string;
  architecture?: string | null;
  description?: string | null;
}

export interface InventoryPortItem {
  protocol: string;
  localAddress: string;
  localPort: number;
  state: string;
}

export interface InventoryProcessItem {
  pid: number;
  name: string;
  workingSetMb: number;
}

export interface InventoryNetworkInterfaceItem {
  name: string;
  interfaceType: string;
  status: string;
  macAddress?: string | null;
  ipAddresses: string[];
}

export interface AgentInventorySnapshot {
  agentId: string;
  hostname: string;
  osDescription: string;
  architecture: string;
  collectedAtUtc: string;
  receivedAtUtc: string;
  packages: InventoryPackageItem[];
  listeningPorts: InventoryPortItem[];
  processes: InventoryProcessItem[];
  networkInterfaces: InventoryNetworkInterfaceItem[];
  collectionWarnings: string[];
}

export interface AgentFimBaselineFile {
  filePath: string;
  sha256Hex: string;
  sizeBytes: number;
  lastWriteTimeUtc: string;
}

export interface AgentFimSnapshot {
  agentId: string;
  capturedAtUtc: string;
  receivedAtUtc: string;
  monitoredPaths: string[];
  totalIndexedFiles: number;
  files: AgentFimBaselineFile[];
}

export interface FimAlertRecord {
  eventId: string;
  timestampUtc: string;
  agentName: string;
  eventName: string;
  changeType: string;
  severity: string;
  filePath: string;
  oldHash?: string | null;
  newHash?: string | null;
  summary: string;
  source: string;
}

export interface FimInventoryFileRow {
  agentId: string;
  hostname: string;
  filePath: string;
  sha256Hex: string;
  sizeBytes: number;
  lastWriteTimeUtc: string;
}

export interface FimModuleSummaryResponse {
  totalAgentsReporting: number;
  totalMonitoredFiles: number;
  totalFimEvents: number;
  createdEventsCount: number;
  modifiedEventsCount: number;
  deletedEventsCount: number;
  renamedEventsCount: number;
  passiveEbpfAlertsCount: number;
  monitoredPaths: string[];
  recentEvents: FimAlertRecord[];
  agentFiles: FimInventoryFileRow[];
}

export interface AgentGroupItem {
  groupId: string;
  name: string;
  description: string;
  fimMonitoredPaths: string[];
  collectInventory: boolean;
  heartbeatIntervalSeconds: number;
  isSystemDefault: boolean;
  assignedAgentCount: number;
  updatedAtUtc: string;
}

export interface UpsertAgentGroupRequest {
  name: string;
  description?: string;
  fimMonitoredPaths?: string[];
  collectInventory: boolean;
  heartbeatIntervalSeconds: number;
}

export interface AgentVulnerabilityFinding {
  agentId: string;
  hostname: string;
  vulnerabilityId: string;
  packageName: string;
  installedVersion: string;
  ecosystem: string;
  severity: string;
  fixedVersion?: string | null;
  summary: string;
  referenceUrl?: string | null;
}

export interface AgentVulnerabilityScanResult {
  agentId: string;
  hostname: string;
  scannedAtUtc: string;
  packagesEvaluated: number;
  findingsCount: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  skippedEcosystemWarnings: string[];
  findings: AgentVulnerabilityFinding[];
}

export interface FleetVulnerabilitySummaryResponse {
  totalAgentsScanned: number;
  totalPackagesEvaluated: number;
  vulnerableAgentsCount: number;
  totalFindings: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  agentSummaries: AgentVulnerabilityScanResult[];
  findings: AgentVulnerabilityFinding[];
}

export interface AgentRecentLogRow {
  logId: string;
  timestampUtc: string;
  eventName: string;
  severity: string;
  payloadSanitized: string;
}

export interface AgentExploreDetailResponse {
  agent: AgentItem;
  inventory?: AgentInventorySnapshot | null;
  fimSnapshot?: AgentFimSnapshot | null;
  latestVulnerabilityScan?: AgentVulnerabilityScanResult | null;
  recentFimEvents: FimAlertRecord[];
  recentLogs: AgentRecentLogRow[];
}

export interface DeployWizardStep {
  stepNumber: number;
  title: string;
  description: string;
  commandSnippet: string;
}

export interface DeployAgentWizardResponse {
  targetOs: string;
  serverUrl: string;
  agentGroup: string;
  agentBinaryName: string;
  steps: DeployWizardStep[];
}

function getAuthHeader(): Record<string, string> {
  const token = localStorage.getItem(TOKEN_STORAGE_KEY);
  return token ? { Authorization: `Bearer ${token}` } : {};
}

export async function fetchJson<T>(url: string, init?: RequestInit): Promise<T> {
  const origin =
    typeof window !== 'undefined' && typeof window.location?.origin === 'string' && window.location.origin
      ? window.location.origin
      : 'http://localhost';
  const parsed = new URL(url, origin);
  if (parsed.origin !== origin || !parsed.pathname.startsWith('/api/') || url.includes('\\')) {
    throw new Error('Blocked non-API request path');
  }
  const safeUrl = `${parsed.pathname}${parsed.search}`;
  const res = await fetch(safeUrl, {
    ...init,
    headers: {
      ...(init?.headers ?? {}),
      ...getAuthHeader(),
    },
  });
  if (!res.ok) {
    let detail = `HTTP ${res.status}: ${res.statusText}`;
    try {
      const data = (await res.json()) as Record<string, unknown>;
      if (typeof data.detail === 'string' && data.detail) detail = data.detail;
      else if (typeof data.title === 'string' && data.title) detail = data.title;
    } catch {
      // fallback
    }
    throw new Error(detail);
  }
  return (await res.json()) as T;
}

export const endpointDepthApi = {
  getFimSummary: (eventLimit = 100, fileLimit = 200) =>
    fetchJson<FimModuleSummaryResponse>(`/api/fim/summary?eventLimit=${eventLimit}&fileLimit=${fileLimit}`),

  getAgentDetail: (agentId: string) =>
    fetchJson<AgentExploreDetailResponse>(`/api/agents/${encodeURIComponent(agentId)}/detail`),

  scanAgentVulnerabilities: (agentId: string) =>
    fetchJson<AgentVulnerabilityScanResult>(`/api/agents/${encodeURIComponent(agentId)}/vulnerabilities/scan`, {
      method: 'POST',
    }),

  getKevUrgentQueue: () =>
    fetchJson<KevUrgentQueue>('/api/vulnerabilities/kev'),

  getAiRuntimeFindings: () =>
    fetchJson<AiShadowItFinding[]>('/api/agents/ai-runtimes'),

  getFleetVulnerabilities: () =>
    fetchJson<FleetVulnerabilitySummaryResponse>('/api/vulnerabilities/fleet'),

  getAgentGroups: () =>
    fetchJson<AgentGroupItem[]>('/api/agent-groups'),

  createAgentGroup: (payload: UpsertAgentGroupRequest) =>
    fetchJson<AgentGroupItem>('/api/agent-groups', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),

  updateAgentGroup: (groupId: string, payload: UpsertAgentGroupRequest) =>
    fetchJson<AgentGroupItem>(`/api/agent-groups/${encodeURIComponent(groupId)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),

  deleteAgentGroup: (groupId: string) =>
    fetchJson<{ deleted: boolean; groupId: string }>(`/api/agent-groups/${encodeURIComponent(groupId)}`, {
      method: 'DELETE',
    }),

  getDeployWizard: (os: string, group = 'default') =>
    fetchJson<DeployAgentWizardResponse>(
      `/api/agents/deploy-wizard?os=${encodeURIComponent(os)}&group=${encodeURIComponent(group)}`
    ),
};
