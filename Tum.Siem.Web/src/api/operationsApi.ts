// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { authorizedFetch, notifySessionExpired } from './oidcApi.ts';

const API_BASE = '/api';

export class ApiError extends Error {
  status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

function getAuthHeader(): Record<string, string> {
  const token = localStorage.getItem('tum_siem_token');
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

// ============================================================================
// FR-1: Users & RBAC
// ============================================================================

export type UserRole = 'Administrator' | 'SOCAnalyst' | 'ComplianceAuditor' | string;

export interface UserGroupRef {
  groupId: string;
  name: string;
}

export interface UserAccountItem {
  username: string;
  fullName: string;
  role: UserRole;
  department: string;
  isActive: boolean;
  permissions: string[];
  directPermissions?: string[];
  groups?: UserGroupRef[];
  createdAtUtc?: string | null;
  updatedAtUtc?: string | null;
}

export interface CreateUserRequest {
  username: string;
  fullName: string;
  role: UserRole;
  department: string;
  password: string;
  isActive?: boolean;
  permissions?: string[];
  groupIds?: string[];
}

export interface UpdateUserRequest {
  fullName?: string;
  role?: UserRole;
  department?: string;
  isActive?: boolean;
  password?: string;
  newPassword?: string;
  permissions?: string[];
  groupIds?: string[];
}

export interface PermissionGroupItem {
  groupId: string;
  name: string;
  description: string;
  permissions: string[];
  memberUsernames: string[];
  createdAtUtc?: string | null;
  updatedAtUtc?: string | null;
}

export interface UpsertPermissionGroupRequest {
  groupId?: string;
  name: string;
  description?: string;
  permissions: string[];
  memberUsernames?: string[];
}

// ============================================================================
// FR-1.4: Alert Channels
// ============================================================================

export type AlertChannelType = 'discord' | 'slack' | 'webhook' | string;

export interface AlertChannelItem {
  id: string;
  name: string;
  channelType: AlertChannelType;
  endpointUrlMasked: string;
  minRiskScore: number;
  minSeverity: string;
  enabled: boolean;
  createdAtUtc?: string | null;
  updatedAtUtc?: string | null;
  lastTestedAtUtc?: string | null;
  lastTestSucceeded?: boolean | null;
}

export interface CreateAlertChannelRequest {
  name: string;
  channelType: AlertChannelType;
  endpointUrl: string;
  minSeverity: string;
  minRiskScore?: number;
  enabled: boolean;
}

export interface UpdateAlertChannelRequest {
  name?: string;
  channelType?: AlertChannelType;
  endpointUrl?: string;
  minSeverity?: string;
  minRiskScore?: number;
  enabled?: boolean;
}

export interface TestAlertChannelResult {
  success: boolean;
  statusCode: number;
  latencyMs: number;
  message: string;
  testedAtUtc?: string | null;
}

export function severityToRiskScore(sev: string): number {
  switch (sev.trim().toLowerCase()) {
    case 'critical':
      return 85;
    case 'high':
      return 70;
    case 'medium':
      return 45;
    case 'low':
      return 20;
    default:
      return 70;
  }
}

export function riskScoreToSeverity(score: number): string {
  if (score >= 85) return 'Critical';
  if (score >= 70) return 'High';
  if (score >= 45) return 'Medium';
  return 'Low';
}

// ============================================================================
// FR-1.5: System Settings
// ============================================================================

export type DefenseMode = 'AuditOnly' | 'ActiveBlock' | 'Disabled' | string;

export interface SystemSettingsConfig {
  applicationName: string;
  environment: string;
  alertRiskThreshold: number;
  wormRetentionDays: number;
  retentionPolicyName?: string;
  advisoryMinRetentionDays?: number;
  maxWormRetentionDays?: number;
  enforcePolicyFloor?: boolean;
  confirmRetentionShortening?: boolean;
  confirmedFromRetentionDays?: number;
  confirmedToRetentionDays?: number;
  hotSearchRetentionDays?: number;
  otTelemetryRetentionDays?: number;
  retentionWarning?: string | null;
  diskUsagePercent?: number | null;
  diskWatermarkAlert?: string | null;
  estimatedDaysRemaining?: number | null;
  clockSkewWarning?: string | null;
  ledgerCalendarBasis?: string;
  ntpServerHost: string;
  defenseMode: DefenseMode;
  displayCalendar?: string;
  displayTimeZone?: string;
  enableAutoPiiMasking?: boolean;
  enableThreatDetection: boolean;
  enableMerkleChaining: boolean;
  corsOrigins?: string[];
  updatedAtUtc?: string | null;
}

// ============================================================================
// FR-2: Sigma Rule Lifecycle & Log Sandbox
// ============================================================================

export interface ToggleSigmaRuleResult {
  ruleId: string;
  enabled: boolean;
  activeRuleCount: number;
  totalRuleCount?: number;
  message?: string;
}

export interface SigmaRuleGroupSummary {
  group: string;
  totalRules: number;
  enabledRules: number;
}

export interface ToggleSigmaRuleGroupResult {
  group: string;
  enabled: boolean;
  updatedCount: number;
  activeRuleCount: number;
  totalRuleCount: number;
}

export interface SigmaRuleTestRequest {
  rawLog?: string;
  eventName?: string;
  clientIp?: string;
  httpMethod?: string;
  requestPath?: string;
  severity?: string;
}

export interface SigmaRuleTestMatch {
  ruleId: string;
  title: string;
  level: string;
  mitreTechniques: string[];
  condition?: string;
}

export interface SigmaRuleTestResult {
  matchedCount: number;
  matchedRules: SigmaRuleTestMatch[];
  mitreTechniques: string[];
  riskScore: number;
  severityBand: string;
  piiRedactedCount: number;
  payloadSanitized: string;
}

// ============================================================================
// FR-3: Endpoint Agent Fleet
// ============================================================================

export type AgentStatus = 'active' | 'disconnected' | 'pending' | string;

export interface AgentItem {
  agentId: string;
  hostname: string;
  agentGroup: string;
  osPlatform: string;
  osVersion?: string | null;
  ipAddress?: string | null;
  status: AgentStatus;
  cpuUsagePercent?: number | null;
  memoryUsagePercent?: number | null;
  diskUsagePercent?: number | null;
  installedPackagesCount?: number | null;
  enrolledAtUtc?: string | null;
  lastHeartbeatUtc?: string | null;
}

export interface AgentsFleetSummary {
  totalCount: number;
  activeCount: number;
  disconnectedCount: number;
  pendingCount: number;
  agents: AgentItem[];
}

export interface EnrollAgentRequest {
  hostname: string;
  agentGroup: string;
  osPlatform: string;
}

export interface EnrollAgentResult {
  agentId: string;
  hostname: string;
  agentGroup: string;
  osPlatform: string;
  enrollmentToken: string;
  heartbeatEndpoint?: string;
  curlCommand?: string;
  powerShellCommand?: string;
  linuxInstallCommand?: string;
  windowsInstallCommand?: string;
  bootstrapExpiresAtUtc?: string;
  enrolledAtUtc?: string;
}

// ============================================================================
// FR-4: Security Incident Triage
// ============================================================================

export type IncidentStatus =
  | 'open'
  | 'investigating'
  | 'contained'
  | 'resolved'
  | 'false_positive'
  | string;

export type IncidentSeverity = 'critical' | 'high' | 'medium' | 'low' | string;

export type IncidentTier = 'L1' | 'L2' | 'L3' | string;

export type IncidentSlaStatus = 'ok' | 'at_risk' | 'breached' | string;

export interface IncidentNoteEntry {
  noteId?: string;
  timestampUtc?: string;
  author?: string;
  content: string;
}

export interface IncidentAssignmentAuditEntry {
  auditId: string;
  actor: string;
  changedAtUtc: string;
  fromAssignee?: string | null;
  toAssignee?: string | null;
  fromTier?: string | null;
  toTier?: string | null;
  reason?: string | null;
}

export interface IncidentTransitionAuditEntry {
  transitionId: string;
  actor: string;
  changedAtUtc: string;
  fromStatus: string;
  toStatus: string;
  resolutionReasonCode?: string | null;
  note?: string | null;
}

export interface IncidentSlaInfo {
  status: IncidentSlaStatus;
  activePhase: 'response' | 'resolution' | 'completed' | string;
  responseTargetMinutes: number;
  resolutionTargetMinutes: number;
  atRiskThresholdPercent: number;
  responseDueUtc: string;
  resolutionDueUtc: string;
  responseMetAtUtc?: string | null;
  resolutionMetAtUtc?: string | null;
  responseStatus: string;
  resolutionStatus: string;
  remainingSeconds: number;
  responseBreached: boolean;
  resolutionBreached: boolean;
  breachEscalated: boolean;
  breachEscalatedAtUtc?: string | null;
}

export interface IncidentSlaTarget {
  responseMinutes: number;
  resolutionMinutes: number;
}

export interface IncidentSlaConfig {
  atRiskThresholdPercent: number;
  targets: Record<string, IncidentSlaTarget>;
  resolutionReasonCodes: string[];
  updatedBy?: string | null;
  updatedAtUtc?: string | null;
}

export interface UpdateIncidentSlaConfigRequest {
  atRiskThresholdPercent: number;
  targets: Record<string, IncidentSlaTarget>;
  resolutionReasonCodes?: string[];
}

export interface IncidentItem {
  incidentId: string;
  title: string;
  description: string;
  severity: IncidentSeverity;
  status: IncidentStatus;
  category?: string | null;
  assignee: string;
  assignedTier?: IncidentTier | null;
  sourceIp?: string | null;
  resolutionReasonCode?: string | null;
  acknowledgedAtUtc?: string | null;
  resolvedAtUtc?: string | null;
  resolvedBy?: string | null;
  allowedNextStatuses: IncidentStatus[];
  sla?: IncidentSlaInfo | null;
  mitreTechniques: string[];
  relatedLogIds: string[];
  notes: IncidentNoteEntry[];
  assignmentHistory: IncidentAssignmentAuditEntry[];
  transitionHistory: IncidentTransitionAuditEntry[];
  createdAtUtc: string;
  updatedAtUtc: string;
  createdBy?: string | null;
}

export interface IncidentsListResult {
  incidents: IncidentItem[];
  totalCount: number;
  openCount: number;
  investigatingCount: number;
  containedCount: number;
  resolvedCount: number;
  falsePositiveCount: number;
  slaOkCount: number;
  slaAtRiskCount: number;
  slaBreachedCount: number;
  resolutionReasonCodes: string[];
}

export interface IncidentListFilters {
  status?: string;
  assignee?: string;
  tier?: string;
  sla?: string;
}

export interface CreateIncidentRequest {
  title: string;
  description: string;
  severity: IncidentSeverity;
  status?: IncidentStatus;
  assignee?: string;
  assignedTier?: IncidentTier;
  sourceIp?: string;
  mitreTechniques?: string[];
  relatedLogIds?: string[];
}

export interface UpdateIncidentRequest {
  status?: IncidentStatus;
  assignee?: string;
  assignedTier?: IncidentTier;
  assignmentReason?: string;
  resolutionReasonCode?: string;
  severity?: IncidentSeverity;
  appendNote?: string;
}

export interface AssignIncidentRequest {
  assignedTo?: string;
  assignedTier?: string;
  clearAssignee?: boolean;
  clearTier?: boolean;
  reason?: string;
}

export interface TransitionIncidentRequest {
  targetStatus: IncidentStatus;
  resolutionReasonCode?: string;
  note?: string;
}

export interface AddIncidentNoteRequest {
  content: string;
}

/** Pre-filled Thai notification draft (GET /incidents/{id}/notification-draft). The SIEM never sends it. */
export type NotificationForm = 'pdpa' | 'csa';

export interface NotificationDraft {
  form: NotificationForm;
  authority: string;
  legalBasis: string;
  incidentId: string;
  title: string;
  severity: string;
  status: string;
  proposedCsaLevel: string;
  caseOpenedAtUtc: string;
  notifyByUtc?: string | null;
  deadline: string;
  sourceIp?: string | null;
  mitreTechniques: string[];
  relatedLogIds: string[];
  timeline: string[];
  fieldsToComplete: string[];
  disclaimer: string;
}

// ============================================================================
// Appliance Self-Diagnostics
// ============================================================================

export type DiagnosticCheckStatus = 'pass' | 'warn' | 'fail' | 'skipped' | string;

export interface DiagnosticCheckItem {
  id: string;
  name: string;
  category: string;
  status: DiagnosticCheckStatus;
  message: string;
  remediation?: string | null;
  durationMs: number;
  details?: Record<string, string> | null;
}

export interface DiagnosticsSummary {
  totalChecks: number;
  passedCount: number;
  warnCount: number;
  failCount: number;
  skippedCount: number;
}

export interface DiagnosticsReport {
  overallStatus: DiagnosticCheckStatus;
  generatedAtUtc: string;
  totalDurationMs: number;
  engine: string;
  version: string;
  summary: DiagnosticsSummary;
  checks: DiagnosticCheckItem[];
}

// ============================================================================
// Normalization Helpers (Aligned with Tum.Siem.Server.Models)
// ============================================================================

function normalizeUser(raw: Record<string, unknown>): UserAccountItem {
  const permissions = Array.isArray(raw.permissions)
    ? raw.permissions.map((p) => String(p)).filter(Boolean)
    : [];
  return {
    username: String(raw.username ?? ''),
    fullName: String(raw.fullName ?? raw.username ?? ''),
    role: String(raw.role ?? 'SOCAnalyst'),
    department: String(raw.department ?? ''),
    isActive: typeof raw.isActive === 'boolean' ? raw.isActive : true,
    permissions,
    createdAtUtc: typeof raw.createdAtUtc === 'string' ? raw.createdAtUtc : null,
    updatedAtUtc: typeof raw.updatedAtUtc === 'string' ? raw.updatedAtUtc : null,
  };
}

function normalizeChannel(raw: Record<string, unknown>): AlertChannelItem {
  const minRiskScore =
    typeof raw.minRiskScore === 'number' && Number.isFinite(raw.minRiskScore)
      ? raw.minRiskScore
      : 70;
  const minSeverity =
    typeof raw.minSeverity === 'string' && raw.minSeverity
      ? raw.minSeverity
      : riskScoreToSeverity(minRiskScore);

  return {
    id: String(raw.id ?? raw.channelId ?? ''),
    name: String(raw.name ?? ''),
    channelType: String(raw.type ?? raw.channelType ?? 'webhook').toLowerCase(),
    endpointUrlMasked: String(
      raw.endpointUrlMasked ?? raw.maskedEndpointUrl ?? raw.webhookUrlMasked ?? raw.endpointUrl ?? ''
    ),
    minRiskScore,
    minSeverity,
    enabled: typeof raw.enabled === 'boolean' ? raw.enabled : true,
    createdAtUtc: typeof raw.createdAtUtc === 'string' ? raw.createdAtUtc : null,
    updatedAtUtc: typeof raw.updatedAtUtc === 'string' ? raw.updatedAtUtc : null,
    lastTestedAtUtc: typeof raw.lastTestedAtUtc === 'string' ? raw.lastTestedAtUtc : null,
    lastTestSucceeded: typeof raw.lastTestSucceeded === 'boolean' ? raw.lastTestSucceeded : null,
  };
}

function normalizeAgent(raw: Record<string, unknown>): AgentItem {
  const numOrNull = (val: unknown): number | null =>
    typeof val === 'number' && Number.isFinite(val) ? val : null;
  return {
    agentId: String(raw.agentId ?? raw.id ?? ''),
    hostname: String(raw.hostname ?? ''),
    agentGroup: String(raw.agentGroup ?? raw.group ?? 'default'),
    osPlatform: String(raw.osPlatform ?? raw.os ?? 'Linux'),
    osVersion: typeof raw.osVersion === 'string' ? raw.osVersion : null,
    ipAddress: typeof raw.ipAddress === 'string' ? raw.ipAddress : null,
    status: String(raw.status ?? 'pending').toLowerCase(),
    cpuUsagePercent: numOrNull(raw.cpuUsagePercent),
    memoryUsagePercent: numOrNull(raw.memoryUsagePercent),
    diskUsagePercent: numOrNull(raw.diskUsagePercent),
    installedPackagesCount: numOrNull(raw.installedPackagesCount),
    enrolledAtUtc: typeof raw.enrolledAtUtc === 'string' ? raw.enrolledAtUtc : null,
    lastHeartbeatUtc: typeof raw.lastHeartbeatUtc === 'string' ? raw.lastHeartbeatUtc : null,
  };
}

function normalizeIncidentNotes(rawNotes: unknown): IncidentNoteEntry[] {
  if (!Array.isArray(rawNotes)) return [];
  return rawNotes.map((entry) => {
    if (typeof entry === 'string') {
      return { content: entry };
    }
    if (entry && typeof entry === 'object') {
      const obj = entry as Record<string, unknown>;
      return {
        noteId: typeof obj.noteId === 'string' ? obj.noteId : undefined,
        timestampUtc:
          typeof obj.createdAtUtc === 'string'
            ? obj.createdAtUtc
            : typeof obj.timestampUtc === 'string'
            ? obj.timestampUtc
            : undefined,
        author: typeof obj.author === 'string' ? obj.author : undefined,
        content: String(obj.content ?? obj.text ?? obj.note ?? obj.message ?? ''),
      };
    }
    return { content: String(entry) };
  });
}

function normalizeIncidentSla(raw: unknown): IncidentSlaInfo | null {
  if (!raw || typeof raw !== 'object') return null;
  const obj = raw as Record<string, unknown>;
  return {
    status: String(obj.status ?? 'ok').toLowerCase(),
    activePhase: String(obj.activePhase ?? 'response').toLowerCase(),
    responseTargetMinutes: typeof obj.responseTargetMinutes === 'number' ? obj.responseTargetMinutes : 60,
    resolutionTargetMinutes: typeof obj.resolutionTargetMinutes === 'number' ? obj.resolutionTargetMinutes : 480,
    atRiskThresholdPercent: typeof obj.atRiskThresholdPercent === 'number' ? obj.atRiskThresholdPercent : 80,
    responseDueUtc: String(obj.responseDueUtc ?? ''),
    resolutionDueUtc: String(obj.resolutionDueUtc ?? ''),
    responseMetAtUtc: typeof obj.responseMetAtUtc === 'string' ? obj.responseMetAtUtc : null,
    resolutionMetAtUtc: typeof obj.resolutionMetAtUtc === 'string' ? obj.resolutionMetAtUtc : null,
    responseStatus: String(obj.responseStatus ?? 'ok').toLowerCase(),
    resolutionStatus: String(obj.resolutionStatus ?? 'ok').toLowerCase(),
    remainingSeconds: typeof obj.remainingSeconds === 'number' ? obj.remainingSeconds : 0,
    responseBreached: Boolean(obj.responseBreached),
    resolutionBreached: Boolean(obj.resolutionBreached),
    breachEscalated: Boolean(obj.breachEscalated),
    breachEscalatedAtUtc: typeof obj.breachEscalatedAtUtc === 'string' ? obj.breachEscalatedAtUtc : null,
  };
}

function normalizeAssignmentHistory(raw: unknown): IncidentAssignmentAuditEntry[] {
  if (!Array.isArray(raw)) return [];
  return raw
    .filter((x): x is Record<string, unknown> => Boolean(x && typeof x === 'object'))
    .map((obj) => ({
      auditId: String(obj.auditId ?? ''),
      actor: String(obj.actor ?? 'system'),
      changedAtUtc: String(obj.changedAtUtc ?? ''),
      fromAssignee: typeof obj.fromAssignee === 'string' ? obj.fromAssignee : null,
      toAssignee: typeof obj.toAssignee === 'string' ? obj.toAssignee : null,
      fromTier: typeof obj.fromTier === 'string' ? obj.fromTier : null,
      toTier: typeof obj.toTier === 'string' ? obj.toTier : null,
      reason: typeof obj.reason === 'string' ? obj.reason : null,
    }));
}

function normalizeTransitionHistory(raw: unknown): IncidentTransitionAuditEntry[] {
  if (!Array.isArray(raw)) return [];
  return raw
    .filter((x): x is Record<string, unknown> => Boolean(x && typeof x === 'object'))
    .map((obj) => ({
      transitionId: String(obj.transitionId ?? ''),
      actor: String(obj.actor ?? 'system'),
      changedAtUtc: String(obj.changedAtUtc ?? ''),
      fromStatus: String(obj.fromStatus ?? ''),
      toStatus: String(obj.toStatus ?? ''),
      resolutionReasonCode: typeof obj.resolutionReasonCode === 'string' ? obj.resolutionReasonCode : null,
      note: typeof obj.note === 'string' ? obj.note : null,
    }));
}

function normalizeIncident(raw: Record<string, unknown>): IncidentItem {
  const toStringList = (val: unknown): string[] =>
    Array.isArray(val) ? val.map((x) => String(x)).filter(Boolean) : [];
  return {
    incidentId: String(raw.incidentId ?? raw.id ?? ''),
    title: String(raw.title ?? ''),
    description: String(raw.description ?? ''),
    severity: String(raw.severity ?? 'medium').toLowerCase(),
    status: String(raw.status ?? 'open').toLowerCase(),
    category: typeof raw.category === 'string' && raw.category.trim() ? raw.category.trim() : null,
    assignee: String(raw.assignedTo ?? raw.assignee ?? ''),
    assignedTier: typeof raw.assignedTier === 'string' && raw.assignedTier ? raw.assignedTier : null,
    sourceIp: typeof raw.sourceIp === 'string' ? raw.sourceIp : null,
    resolutionReasonCode: typeof raw.resolutionReasonCode === 'string' ? raw.resolutionReasonCode : null,
    acknowledgedAtUtc: typeof raw.acknowledgedAtUtc === 'string' ? raw.acknowledgedAtUtc : null,
    resolvedAtUtc: typeof raw.resolvedAtUtc === 'string' ? raw.resolvedAtUtc : null,
    resolvedBy: typeof raw.resolvedBy === 'string' ? raw.resolvedBy : null,
    allowedNextStatuses: toStringList(raw.allowedNextStatuses).map((s) => s.toLowerCase()),
    sla: normalizeIncidentSla(raw.sla),
    mitreTechniques: toStringList(raw.mitreTechniques),
    relatedLogIds: toStringList(raw.relatedLogIds),
    notes: normalizeIncidentNotes(raw.notes),
    assignmentHistory: normalizeAssignmentHistory(raw.assignmentHistory),
    transitionHistory: normalizeTransitionHistory(raw.transitionHistory),
    createdAtUtc: String(raw.createdAtUtc ?? new Date().toISOString()),
    updatedAtUtc: String(raw.updatedAtUtc ?? raw.createdAtUtc ?? new Date().toISOString()),
    createdBy: typeof raw.createdBy === 'string' ? raw.createdBy : null,
  };
}

function canonicalSeverity(sev: string): string {
  switch (sev.trim().toLowerCase()) {
    case 'critical':
      return 'Critical';
    case 'high':
      return 'High';
    case 'low':
      return 'Low';
    default:
      return 'Medium';
  }
}

// ============================================================================
// Operations API Client
// ============================================================================

export const operationsApi = {
  // --- Users & RBAC ---
  async getUsers(): Promise<UserAccountItem[]> {
    const res = await authorizedFetch(`${API_BASE}/users`, {
      headers: { ...getAuthHeader() },
    });
    const data = await handleResponse<unknown>(res);
    const list = Array.isArray(data)
      ? data
      : data && typeof data === 'object' && Array.isArray((data as Record<string, unknown>).users)
      ? ((data as Record<string, unknown>).users as unknown[])
      : [];
    return list.map((item) => normalizeUser((item ?? {}) as Record<string, unknown>));
  },

  async createUser(req: CreateUserRequest): Promise<UserAccountItem> {
    const res = await authorizedFetch(`${API_BASE}/users`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...getAuthHeader() },
      body: JSON.stringify(req),
    });
    const data = await handleResponse<Record<string, unknown>>(res);
    const inner = (data.user as Record<string, unknown> | undefined) ?? data;
    return normalizeUser(inner);
  },

  async updateUser(username: string, req: UpdateUserRequest): Promise<UserAccountItem> {
    const res = await authorizedFetch(`${API_BASE}/users/${encodeURIComponent(username)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', ...getAuthHeader() },
      body: JSON.stringify(req),
    });
    const data = await handleResponse<Record<string, unknown>>(res);
    const inner = (data.user as Record<string, unknown> | undefined) ?? data;
    return normalizeUser(inner);
  },

  async deleteUser(username: string): Promise<void> {
    const res = await authorizedFetch(`${API_BASE}/users/${encodeURIComponent(username)}`, {
      method: 'DELETE',
      headers: { ...getAuthHeader() },
    });
    await handleResponse<unknown>(res);
  },

  async getPermissionGroups(): Promise<PermissionGroupItem[]> {
    const res = await authorizedFetch(`${API_BASE}/users/groups`, {
      headers: { ...getAuthHeader() },
    });
    return handleResponse<PermissionGroupItem[]>(res);
  },

  async createPermissionGroup(payload: UpsertPermissionGroupRequest): Promise<PermissionGroupItem> {
    const res = await authorizedFetch(`${API_BASE}/users/groups`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...getAuthHeader() },
      body: JSON.stringify(payload),
    });
    return handleResponse<PermissionGroupItem>(res);
  },

  async updatePermissionGroup(
    groupId: string,
    payload: UpsertPermissionGroupRequest
  ): Promise<PermissionGroupItem> {
    const res = await authorizedFetch(`${API_BASE}/users/groups/${encodeURIComponent(groupId)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', ...getAuthHeader() },
      body: JSON.stringify(payload),
    });
    return handleResponse<PermissionGroupItem>(res);
  },

  async addUserToPermissionGroup(groupId: string, username: string): Promise<PermissionGroupItem> {
    const res = await authorizedFetch(
      `${API_BASE}/users/groups/${encodeURIComponent(groupId)}/members/${encodeURIComponent(username)}`,
      {
        method: 'POST',
        headers: { ...getAuthHeader() },
      }
    );
    return handleResponse<PermissionGroupItem>(res);
  },

  async removeUserFromPermissionGroup(groupId: string, username: string): Promise<PermissionGroupItem> {
    const res = await authorizedFetch(
      `${API_BASE}/users/groups/${encodeURIComponent(groupId)}/members/${encodeURIComponent(username)}`,
      {
        method: 'DELETE',
        headers: { ...getAuthHeader() },
      }
    );
    return handleResponse<PermissionGroupItem>(res);
  },

  async deletePermissionGroup(groupId: string): Promise<void> {
    const res = await authorizedFetch(`${API_BASE}/users/groups/${encodeURIComponent(groupId)}`, {
      method: 'DELETE',
      headers: { ...getAuthHeader() },
    });
    await handleResponse<unknown>(res);
  },

  // --- Alert Channels ---
  async getAlertChannels(): Promise<AlertChannelItem[]> {
    const res = await authorizedFetch(`${API_BASE}/alerts/channels`, {
      headers: { ...getAuthHeader() },
    });
    const data = await handleResponse<unknown>(res);
    const list = Array.isArray(data)
      ? data
      : data && typeof data === 'object' && Array.isArray((data as Record<string, unknown>).channels)
      ? ((data as Record<string, unknown>).channels as unknown[])
      : [];
    return list.map((item) => normalizeChannel((item ?? {}) as Record<string, unknown>));
  },

  async createAlertChannel(req: CreateAlertChannelRequest): Promise<AlertChannelItem> {
    const res = await authorizedFetch(`${API_BASE}/alerts/channels`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...getAuthHeader() },
      body: JSON.stringify({
        name: req.name,
        type: req.channelType,
        endpointUrl: req.endpointUrl,
        enabled: req.enabled,
        minRiskScore: req.minRiskScore ?? severityToRiskScore(req.minSeverity),
      }),
    });
    const data = await handleResponse<Record<string, unknown>>(res);
    const inner = (data.channel as Record<string, unknown> | undefined) ?? data;
    return normalizeChannel(inner);
  },

  async updateAlertChannel(id: string, req: UpdateAlertChannelRequest): Promise<AlertChannelItem> {
    const payload: Record<string, unknown> = {};
    if (req.name !== undefined) payload.name = req.name;
    if (req.channelType !== undefined) payload.type = req.channelType;
    if (req.endpointUrl !== undefined) payload.endpointUrl = req.endpointUrl;
    if (req.enabled !== undefined) payload.enabled = req.enabled;
    if (req.minRiskScore !== undefined) payload.minRiskScore = req.minRiskScore;
    else if (req.minSeverity !== undefined) payload.minRiskScore = severityToRiskScore(req.minSeverity);

    const res = await authorizedFetch(`${API_BASE}/alerts/channels/${encodeURIComponent(id)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', ...getAuthHeader() },
      body: JSON.stringify(payload),
    });
    const data = await handleResponse<Record<string, unknown>>(res);
    const inner = (data.channel as Record<string, unknown> | undefined) ?? data;
    return normalizeChannel(inner);
  },

  async deleteAlertChannel(id: string): Promise<void> {
    const res = await authorizedFetch(`${API_BASE}/alerts/channels/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      headers: { ...getAuthHeader() },
    });
    await handleResponse<unknown>(res);
  },

  async testAlertChannel(id: string): Promise<TestAlertChannelResult> {
    const res = await authorizedFetch(`${API_BASE}/alerts/channels/${encodeURIComponent(id)}/test`, {
      method: 'POST',
      headers: { ...getAuthHeader() },
    });
    const data = await handleResponse<Record<string, unknown>>(res);
    return {
      success: Boolean(data.success),
      statusCode: typeof data.statusCode === 'number' ? data.statusCode : 0,
      latencyMs: typeof data.latencyMs === 'number' ? data.latencyMs : 0,
      message: String(data.message ?? (data.success ? 'Test notification delivered' : 'Delivery failed')),
      testedAtUtc: typeof data.testedAtUtc === 'string' ? data.testedAtUtc : null,
    };
  },

  // --- System Settings ---
  async getSystemSettings(): Promise<SystemSettingsConfig> {
    const res = await authorizedFetch(`${API_BASE}/settings/system`, {
      headers: { ...getAuthHeader() },
    });
    return handleResponse<SystemSettingsConfig>(res);
  },

  async updateSystemSettings(req: SystemSettingsConfig): Promise<SystemSettingsConfig> {
    const res = await authorizedFetch(`${API_BASE}/settings/system`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', ...getAuthHeader() },
      body: JSON.stringify(req),
    });
    return handleResponse<SystemSettingsConfig>(res);
  },

  // --- Detection Rules Toggle & Log Sandbox ---
  async toggleSigmaRule(ruleId: string, enabled: boolean): Promise<ToggleSigmaRuleResult> {
    const res = await authorizedFetch(`${API_BASE}/sigma/rules/${encodeURIComponent(ruleId)}/toggle`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', ...getAuthHeader() },
      body: JSON.stringify({ enabled }),
    });
    return handleResponse<ToggleSigmaRuleResult>(res);
  },

  async getSigmaRuleGroups(): Promise<SigmaRuleGroupSummary[]> {
    const res = await authorizedFetch(`${API_BASE}/sigma/groups`, {
      headers: { ...getAuthHeader() },
    });
    return handleResponse<SigmaRuleGroupSummary[]>(res);
  },

  async toggleSigmaRuleGroup(group: string, enabled: boolean): Promise<ToggleSigmaRuleGroupResult> {
    const res = await authorizedFetch(`${API_BASE}/sigma/groups/${encodeURIComponent(group)}/toggle`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', ...getAuthHeader() },
      body: JSON.stringify({ enabled }),
    });
    return handleResponse<ToggleSigmaRuleGroupResult>(res);
  },

  async testSigmaRules(req: SigmaRuleTestRequest): Promise<SigmaRuleTestResult> {
    const res = await authorizedFetch(`${API_BASE}/sigma/rules/test`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...getAuthHeader() },
      body: JSON.stringify(req),
    });
    const data = await handleResponse<Record<string, unknown>>(res);
    const rawMatches = Array.isArray(data.matches)
      ? data.matches
      : Array.isArray(data.matchedRules)
      ? data.matchedRules
      : [];

    const matchedRules: SigmaRuleTestMatch[] = rawMatches.map((m) => {
      const obj = (m ?? {}) as Record<string, unknown>;
      return {
        ruleId: String(obj.ruleId ?? obj.id ?? ''),
        title: String(obj.title ?? ''),
        level: String(obj.level ?? 'medium').toLowerCase(),
        mitreTechniques: Array.isArray(obj.mitreTechniques)
          ? obj.mitreTechniques.map(String)
          : [],
        condition: typeof obj.condition === 'string' ? obj.condition : undefined,
      };
    });

    const mitreSet = new Set<string>();
    if (Array.isArray(data.mitreTechniques)) {
      for (const t of data.mitreTechniques) mitreSet.add(String(t));
    }
    for (const m of matchedRules) {
      for (const t of m.mitreTechniques) mitreSet.add(t);
    }

    return {
      matchedCount: typeof data.matchedCount === 'number' ? data.matchedCount : matchedRules.length,
      matchedRules,
      mitreTechniques: Array.from(mitreSet),
      riskScore: typeof data.riskScore === 'number' ? data.riskScore : 0,
      severityBand: String(data.severityBand ?? 'Informational'),
      piiRedactedCount: typeof data.piiRedactedCount === 'number' ? data.piiRedactedCount : 0,
      payloadSanitized: String(data.sanitizedPayload ?? data.payloadSanitized ?? req.rawLog ?? ''),
    };
  },

  // --- Endpoint Agent Fleet ---
  async getAgents(): Promise<AgentsFleetSummary> {
    const res = await authorizedFetch(`${API_BASE}/agents`, {
      headers: { ...getAuthHeader() },
    });
    const data = await handleResponse<unknown>(res);
    const envelope = (data && typeof data === 'object' ? data : {}) as Record<string, unknown>;
    const rawList = Array.isArray(data)
      ? data
      : Array.isArray(envelope.agents)
      ? (envelope.agents as unknown[])
      : [];
    const agents = rawList.map((item) => normalizeAgent((item ?? {}) as Record<string, unknown>));

    return {
      agents,
      totalCount:
        typeof envelope.totalAgents === 'number'
          ? envelope.totalAgents
          : typeof envelope.totalCount === 'number'
          ? envelope.totalCount
          : agents.length,
      activeCount:
        typeof envelope.activeAgents === 'number'
          ? envelope.activeAgents
          : typeof envelope.activeCount === 'number'
          ? envelope.activeCount
          : agents.filter((a) => a.status === 'active').length,
      disconnectedCount:
        typeof envelope.disconnectedAgents === 'number'
          ? envelope.disconnectedAgents
          : typeof envelope.disconnectedCount === 'number'
          ? envelope.disconnectedCount
          : agents.filter((a) => a.status === 'disconnected').length,
      pendingCount:
        typeof envelope.pendingAgents === 'number'
          ? envelope.pendingAgents
          : typeof envelope.pendingCount === 'number'
          ? envelope.pendingCount
          : agents.filter((a) => a.status === 'pending').length,
    };
  },

  async enrollAgent(req: EnrollAgentRequest): Promise<EnrollAgentResult> {
    const res = await authorizedFetch(`${API_BASE}/agents/enroll`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...getAuthHeader() },
      body: JSON.stringify(req),
    });
    const data = await handleResponse<Record<string, unknown>>(res);
    const nestedAgent =
      data.agent && typeof data.agent === 'object'
        ? (data.agent as Record<string, unknown>)
        : data;

    return {
      agentId: String(nestedAgent.agentId ?? data.agentId ?? data.id ?? ''),
      hostname: String(nestedAgent.hostname ?? data.hostname ?? req.hostname),
      agentGroup: String(nestedAgent.agentGroup ?? data.agentGroup ?? req.agentGroup),
      osPlatform: String(nestedAgent.osPlatform ?? data.osPlatform ?? req.osPlatform),
      enrollmentToken: String(data.enrollmentToken ?? data.token ?? data.agentToken ?? ''),
      heartbeatEndpoint: typeof data.heartbeatEndpoint === 'string' ? data.heartbeatEndpoint : undefined,
      curlCommand: typeof data.curlCommand === 'string' ? data.curlCommand : undefined,
      powerShellCommand: typeof data.powerShellCommand === 'string' ? data.powerShellCommand : undefined,
      linuxInstallCommand: typeof data.linuxInstallCommand === 'string' ? data.linuxInstallCommand : undefined,
      windowsInstallCommand: typeof data.windowsInstallCommand === 'string' ? data.windowsInstallCommand : undefined,
      bootstrapExpiresAtUtc: typeof data.bootstrapExpiresAtUtc === 'string' ? data.bootstrapExpiresAtUtc : undefined,
      enrolledAtUtc:
        typeof nestedAgent.enrolledAtUtc === 'string'
          ? nestedAgent.enrolledAtUtc
          : typeof data.enrolledAtUtc === 'string'
          ? data.enrolledAtUtc
          : undefined,
    };
  },

  async deleteAgent(agentId: string): Promise<void> {
    const res = await authorizedFetch(`${API_BASE}/agents/${encodeURIComponent(agentId)}`, {
      method: 'DELETE',
      headers: { ...getAuthHeader() },
    });
    await handleResponse<unknown>(res);
  },

  // --- Security Incidents ---
  async getIncidents(filters?: string | IncidentListFilters): Promise<IncidentsListResult> {
    const params = new URLSearchParams();
    if (typeof filters === 'string') {
      if (filters && filters !== 'all') params.set('status', filters);
    } else if (filters) {
      if (filters.status && filters.status !== 'all') params.set('status', filters.status);
      // An assignee is a user name, and 'all' can be one: the console sends undefined for every assignee.
      if (filters.assignee) params.set('assignee', filters.assignee);
      if (filters.tier && filters.tier !== 'all') params.set('tier', filters.tier);
      if (filters.sla && filters.sla !== 'all') params.set('sla', filters.sla);
    }
    const qs = params.toString() ? `?${params.toString()}` : '';
    const res = await authorizedFetch(`${API_BASE}/incidents${qs}`, {
      headers: { ...getAuthHeader() },
    });
    const data = await handleResponse<unknown>(res);
    const envelope = (data && typeof data === 'object' ? data : {}) as Record<string, unknown>;
    const rawList = Array.isArray(data)
      ? data
      : Array.isArray(envelope.items)
      ? (envelope.items as unknown[])
      : Array.isArray(envelope.incidents)
      ? (envelope.incidents as unknown[])
      : [];
    const incidents = rawList.map((item) => normalizeIncident((item ?? {}) as Record<string, unknown>));
    const resolutionReasonCodes = Array.isArray(envelope.resolutionReasonCodes)
      ? envelope.resolutionReasonCodes.map((c) => String(c)).filter(Boolean)
      : [];

    return {
      incidents,
      totalCount: typeof envelope.totalCount === 'number' ? envelope.totalCount : incidents.length,
      openCount:
        typeof envelope.openCount === 'number'
          ? envelope.openCount
          : incidents.filter((i) => i.status === 'open').length,
      investigatingCount:
        typeof envelope.investigatingCount === 'number'
          ? envelope.investigatingCount
          : incidents.filter((i) => i.status === 'investigating').length,
      containedCount:
        typeof envelope.containedCount === 'number'
          ? envelope.containedCount
          : incidents.filter((i) => i.status === 'contained').length,
      resolvedCount:
        typeof envelope.resolvedCount === 'number'
          ? envelope.resolvedCount
          : incidents.filter((i) => i.status === 'resolved').length,
      falsePositiveCount:
        typeof envelope.falsePositiveCount === 'number'
          ? envelope.falsePositiveCount
          : incidents.filter((i) => i.status === 'false_positive').length,
      slaOkCount:
        typeof envelope.slaOkCount === 'number'
          ? envelope.slaOkCount
          : incidents.filter((i) => i.sla?.status === 'ok').length,
      slaAtRiskCount:
        typeof envelope.slaAtRiskCount === 'number'
          ? envelope.slaAtRiskCount
          : incidents.filter((i) => i.sla?.status === 'at_risk').length,
      slaBreachedCount:
        typeof envelope.slaBreachedCount === 'number'
          ? envelope.slaBreachedCount
          : incidents.filter((i) => i.sla?.status === 'breached').length,
      resolutionReasonCodes,
    };
  },

  async createIncident(req: CreateIncidentRequest): Promise<IncidentItem> {
    const res = await authorizedFetch(`${API_BASE}/incidents`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...getAuthHeader() },
      body: JSON.stringify({
        title: req.title,
        description: req.description,
        severity: canonicalSeverity(req.severity),
        assignedTo: req.assignee || undefined,
        assignedTier: req.assignedTier || undefined,
        sourceIp: req.sourceIp || undefined,
        mitreTechniques: req.mitreTechniques ?? [],
        relatedLogIds: req.relatedLogIds ?? [],
      }),
    });
    const data = await handleResponse<Record<string, unknown>>(res);
    const inner = (data.incident as Record<string, unknown> | undefined) ?? data;
    return normalizeIncident(inner);
  },

  async updateIncident(incidentId: string, req: UpdateIncidentRequest): Promise<IncidentItem> {
    const payload: Record<string, unknown> = {};
    if (req.status !== undefined) payload.status = req.status;
    if (req.assignee !== undefined) payload.assignedTo = req.assignee;
    if (req.assignedTier !== undefined) payload.assignedTier = req.assignedTier;
    if (req.assignmentReason !== undefined) payload.assignmentReason = req.assignmentReason;
    if (req.resolutionReasonCode !== undefined) payload.resolutionReasonCode = req.resolutionReasonCode;
    if (req.severity !== undefined) payload.severity = canonicalSeverity(req.severity);
    if (req.appendNote !== undefined && req.appendNote.trim()) {
      payload.appendNote = req.appendNote.trim();
    }

    const res = await authorizedFetch(`${API_BASE}/incidents/${encodeURIComponent(incidentId)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', ...getAuthHeader() },
      body: JSON.stringify(payload),
    });
    const data = await handleResponse<Record<string, unknown>>(res);
    const inner = (data.incident as Record<string, unknown> | undefined) ?? data;
    return normalizeIncident(inner);
  },

  async assignIncident(incidentId: string, req: AssignIncidentRequest): Promise<IncidentItem> {
    const res = await authorizedFetch(`${API_BASE}/incidents/${encodeURIComponent(incidentId)}/assign`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...getAuthHeader() },
      body: JSON.stringify(req),
    });
    const data = await handleResponse<Record<string, unknown>>(res);
    return normalizeIncident(data);
  },

  async transitionIncident(incidentId: string, req: TransitionIncidentRequest): Promise<IncidentItem> {
    const res = await authorizedFetch(`${API_BASE}/incidents/${encodeURIComponent(incidentId)}/transition`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...getAuthHeader() },
      body: JSON.stringify(req),
    });
    const data = await handleResponse<Record<string, unknown>>(res);
    return normalizeIncident(data);
  },

  async addIncidentNote(incidentId: string, req: AddIncidentNoteRequest): Promise<IncidentItem> {
    const res = await authorizedFetch(`${API_BASE}/incidents/${encodeURIComponent(incidentId)}/notes`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...getAuthHeader() },
      body: JSON.stringify(req),
    });
    const data = await handleResponse<Record<string, unknown>>(res);
    return normalizeIncident(data);
  },

  async getIncidentSlaConfig(): Promise<IncidentSlaConfig> {
    const res = await authorizedFetch(`${API_BASE}/incidents/sla-config`, {
      headers: { ...getAuthHeader() },
    });
    return handleResponse<IncidentSlaConfig>(res);
  },

  async updateIncidentSlaConfig(req: UpdateIncidentSlaConfigRequest): Promise<IncidentSlaConfig> {
    const res = await authorizedFetch(`${API_BASE}/incidents/sla-config`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', ...getAuthHeader() },
      body: JSON.stringify(req),
    });
    return handleResponse<IncidentSlaConfig>(res);
  },

  async deleteIncident(incidentId: string): Promise<void> {
    const res = await authorizedFetch(`${API_BASE}/incidents/${encodeURIComponent(incidentId)}`, {
      method: 'DELETE',
      headers: { ...getAuthHeader() },
    });
    await handleResponse<unknown>(res);
  },

  async getNotificationDraft(incidentId: string, form: NotificationForm): Promise<NotificationDraft> {
    const res = await authorizedFetch(
      `${API_BASE}/incidents/${encodeURIComponent(incidentId)}/notification-draft?form=${form}`,
      { headers: { ...getAuthHeader() } }
    );
    return handleResponse<NotificationDraft>(res);
  },

  // --- Appliance Self-Diagnostics ---
  async getDiagnostics(): Promise<DiagnosticsReport> {
    const res = await authorizedFetch(`${API_BASE}/diagnostics`, {
      headers: { ...getAuthHeader() },
    });
    return handleResponse<DiagnosticsReport>(res);
  },
};
