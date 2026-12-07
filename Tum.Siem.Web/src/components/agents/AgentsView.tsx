// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useState, useEffect, useCallback } from 'react';
import {
  Server,
  Plus,
  RefreshCw,
  Copy,
  Check,
  Trash2,
  AlertCircle,
  KeyRound,
  Search,
  Terminal,
  X,
  Layers,
  Eye,
  Bug,
  Cpu,
  Network,
  Package,
  FileCheck2,
} from 'lucide-react';
import {
  operationsApi,
  ApiError,
  type AgentItem,
  type AgentsFleetSummary,
  type EnrollAgentResult,
} from '../../api/operationsApi';
import {
  endpointDepthApi,
  type AgentExploreDetailResponse,
  type AgentGroupItem,
  type DeployAgentWizardResponse,
} from '../../api/endpointDepthApi';
import type { UserProfile } from '../../types/auth';
import { AiRuntimesPanel } from './AiRuntimesPanel';
import { fmt, tr, type Language } from '../../i18n/translations';
import { hasPermission, PERMISSIONS } from '../../utils/permissions';

interface AgentsViewProps {
  lang: Language;
  user: UserProfile | null;
}

const AGENT_GROUPS = ['default', 'web-servers', 'database', 'endpoints'] as const;
const OS_PLATFORMS = ['Linux', 'Windows', 'macOS'] as const;

function getAgentStatusStamp(status: string): { cls: string; label: string } {
  const s = status.toLowerCase();
  if (s === 'active') return { cls: 'stamp-verified', label: 'ACTIVE' };
  if (s === 'disconnected') return { cls: 'stamp-critical', label: 'DISCONNECTED' };
  return { cls: 'stamp-warning', label: 'PENDING' };
}

function getGaugeBarClass(pct: number): string {
  if (pct >= 85) return 'bg-[var(--state-critical)]';
  if (pct >= 70) return 'bg-[var(--state-warning)]';
  return 'bg-[var(--accent-dispatch)]';
}

const ResourceGauge: React.FC<{ label: string; value?: number | null }> = ({ label, value }) => {
  const hasVal = typeof value === 'number' && Number.isFinite(value);
  const clamped = hasVal ? Math.min(100, Math.max(0, value)) : 0;

  return (
    <div className="min-w-[64px]">
      <div className="flex items-center justify-between gap-1 text-[10px] font-tabular">
        <span className="text-[var(--ink-muted)]">{label}</span>
        <span className="text-[var(--ink-primary)]">{hasVal ? `${Math.round(clamped)}%` : '—'}</span>
      </div>
      <div className="h-1.5 mt-0.5 rounded-[1px] bg-[var(--bg-well)] border border-[var(--border-hairline)] overflow-hidden">
        {hasVal && (
          <div
            className={`h-full ${getGaugeBarClass(clamped)}`}
            style={{ width: `${clamped}%` }}
          />
        )}
      </div>
    </div>
  );
};

export const AgentsView: React.FC<AgentsViewProps> = ({ lang, user }) => {
  const canManageAgents = hasPermission(user, PERMISSIONS.AGENTS_MANAGE);

  const [fleet, setFleet] = useState<AgentsFleetSummary | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState<'all' | 'active' | 'disconnected' | 'pending'>('all');
  const [searchTerm, setSearchTerm] = useState<string>('');

  // Enrollment state
  const [showEnrollPanel, setShowEnrollPanel] = useState<boolean>(false);
  const [hostname, setHostname] = useState<string>('');
  const [agentGroup, setAgentGroup] = useState<string>('default');
  const [osPlatform, setOsPlatform] = useState<string>('Linux');
  const [enrolling, setEnrolling] = useState<boolean>(false);
  const [enrollError, setEnrollError] = useState<string | null>(null);
  const [enrolledResult, setEnrolledResult] = useState<EnrollAgentResult | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // Revoke / Delete state
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);

  // Wave A: Sub-tabs (Fleet, Deploy Wizard, Agent Groups) & Explore Agent Detail
  const [subView, setSubView] = useState<'fleet' | 'wizard' | 'groups'>('fleet');
  const [groups, setGroups] = useState<AgentGroupItem[]>([]);
  const [wizardOs, setWizardOs] = useState<'linux' | 'windows' | 'macos'>('linux');
  const [wizardGroup, setWizardGroup] = useState<string>('default');
  const [wizardData, setWizardData] = useState<DeployAgentWizardResponse | null>(null);
  const [newGroupName, setNewGroupName] = useState<string>('');
  const [newGroupDesc, setNewGroupDesc] = useState<string>('');
  const [newGroupPaths, setNewGroupPaths] = useState<string>('/etc/passwd, /etc/ssh/sshd_config');
  const [groupNotice, setGroupNotice] = useState<string | null>(null);

  const [exploreAgentId, setExploreAgentId] = useState<string | null>(null);
  const [exploreDetail, setExploreDetail] = useState<AgentExploreDetailResponse | null>(null);
  const [exploreLoading, setExploreLoading] = useState<boolean>(false);
  const [exploreTab, setExploreTab] = useState<'packages' | 'ports' | 'processes' | 'nics' | 'fim' | 'logs'>('packages');
  const [scanningCve, setScanningCve] = useState<boolean>(false);
  const [cveNotice, setCveNotice] = useState<string | null>(null);

  const loadAgents = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await operationsApi.getAgents();
      setFleet(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to fetch agents fleet');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const timer = setTimeout(() => {
      void loadAgents();
    }, 0);
    return () => clearTimeout(timer);
  }, [loadAgents]);

  const handleCopy = (key: string, text: string) => {
    void navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 2000);
  };

  const loadGroups = useCallback(async () => {
    try {
      const list = await endpointDepthApi.getAgentGroups();
      setGroups(list);
    } catch {
      // Non-fatal fallback
    }
  }, []);

  const loadWizard = useCallback(async (os: string, group: string) => {
    if (!canManageAgents) return;
    try {
      const wiz = await endpointDepthApi.getDeployWizard(os, group);
      setWizardData(wiz);
    } catch {
      // Non-fatal
    }
  }, [canManageAgents]);

  useEffect(() => {
    const timer = setTimeout(() => {
      void loadGroups();
    }, 0);
    return () => clearTimeout(timer);
  }, [loadGroups]);

  useEffect(() => {
    if (subView === 'wizard') {
      const timer = setTimeout(() => {
        void loadWizard(wizardOs, wizardGroup);
      }, 0);
      return () => clearTimeout(timer);
    }
    return undefined;
  }, [subView, wizardOs, wizardGroup, loadWizard]);

  const handleOpenExplore = async (agentId: string) => {
    setExploreAgentId(agentId);
    setExploreLoading(true);
    setCveNotice(null);
    try {
      const detail = await endpointDepthApi.getAgentDetail(agentId);
      setExploreDetail(detail);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load agent detail');
    } finally {
      setExploreLoading(false);
    }
  };

  const handleScanExploreAgentCves = async () => {
    if (!exploreAgentId) return;
    setScanningCve(true);
    setCveNotice(null);
    try {
      const res = await endpointDepthApi.scanAgentVulnerabilities(exploreAgentId);
      setCveNotice(`OSV.dev scan completed: ${res.findingsCount} vulnerability finding(s) across ${res.packagesEvaluated} package(s).`);
      const detail = await endpointDepthApi.getAgentDetail(exploreAgentId);
      setExploreDetail(detail);
    } catch (err) {
      setCveNotice(err instanceof Error ? err.message : 'CVE scan failed');
    } finally {
      setScanningCve(false);
    }
  };

  const handleCreateGroup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newGroupName.trim()) return;
    setGroupNotice(null);
    try {
      await endpointDepthApi.createAgentGroup({
        name: newGroupName.trim(),
        description: newGroupDesc.trim(),
        fimMonitoredPaths: newGroupPaths.split(',').map((s) => s.trim()).filter(Boolean),
        collectInventory: true,
        heartbeatIntervalSeconds: 30,
      });
      setNewGroupName('');
      setNewGroupDesc('');
      setGroupNotice('Agent group created.');
      await loadGroups();
    } catch (err) {
      setGroupNotice(err instanceof Error ? err.message : 'Unable to create group');
    }
  };

  const handleDeleteGroup = async (groupId: string) => {
    setGroupNotice(null);
    try {
      await endpointDepthApi.deleteAgentGroup(groupId);
      await loadGroups();
    } catch (err) {
      setGroupNotice(err instanceof Error ? err.message : 'Unable to delete group');
    }
  };

  const handleEnroll = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!hostname.trim()) return;
    setEnrolling(true);
    setEnrollError(null);
    try {
      const res = await operationsApi.enrollAgent({
        hostname: hostname.trim(),
        agentGroup,
        osPlatform,
      });
      setEnrolledResult(res);
      setHostname('');
      await loadAgents();
    } catch (err) {
      const msg =
        err instanceof ApiError && err.status === 403
          ? tr(lang).agentsAdministratorPrivilegesRequiredToEnrollAgents
          : err instanceof Error
          ? err.message
          : 'Failed to enroll agent';
      setEnrollError(msg);
    } finally {
      setEnrolling(false);
    }
  };

  const handleDeleteAgent = async (agent: AgentItem) => {
    if (confirmDeleteId !== agent.agentId) {
      setConfirmDeleteId(agent.agentId);
      return;
    }
    setDeletingId(agent.agentId);
    setError(null);
    try {
      await operationsApi.deleteAgent(agent.agentId);
      setConfirmDeleteId(null);
      await loadAgents();
    } catch (err) {
      setError(
        err instanceof ApiError && err.status === 403
          ? tr(lang).agentsAdministratorPrivilegesRequiredToRevokeAgents
          : err instanceof Error
          ? err.message
          : 'Failed to revoke agent'
      );
    } finally {
      setDeletingId(null);
    }
  };

  const agents = fleet?.agents ?? [];
  const filteredAgents = agents.filter((a) => {
    if (statusFilter !== 'all' && a.status.toLowerCase() !== statusFilter) return false;
    if (!searchTerm.trim()) return true;
    const q = searchTerm.toLowerCase();
    return (
      a.hostname.toLowerCase().includes(q) ||
      a.agentId.toLowerCase().includes(q) ||
      (a.ipAddress ?? '').toLowerCase().includes(q) ||
      a.agentGroup.toLowerCase().includes(q) ||
      a.osPlatform.toLowerCase().includes(q)
    );
  });

  const serverOrigin = typeof window !== 'undefined' ? window.location.origin : 'http://localhost:5000';
  const heartbeatUrl = enrolledResult
    ? `${serverOrigin}${enrolledResult.heartbeatEndpoint || `/api/agents/${enrolledResult.agentId}/heartbeat`}`
    : '';

  const curlCmd = enrolledResult
    ? enrolledResult.curlCommand ||
      `curl -X POST "${heartbeatUrl}" \\\n  -H "Content-Type: application/json" \\\n  -H "X-Agent-Token: ${enrolledResult.enrollmentToken}" \\\n  -d '{"ipAddress":"10.0.1.25","osVersion":"Ubuntu 24.04 LTS","cpuUsagePercent":18.4,"memoryUsagePercent":42.1,"diskUsagePercent":35.0,"installedPackagesCount":612}'`
    : '';

  const psCmd = enrolledResult
    ? enrolledResult.powerShellCommand ||
      `$headers = @{ "X-Agent-Token" = "${enrolledResult.enrollmentToken}" }\n$body = @{ ipAddress = "10.0.1.25"; osVersion = "Windows Server 2022"; cpuUsagePercent = 22.5; memoryUsagePercent = 48.0; diskUsagePercent = 41.2; installedPackagesCount = 148 } | ConvertTo-Json\nInvoke-RestMethod -Uri "${heartbeatUrl}" -Method Post -Headers $headers -ContentType "application/json" -Body $body`
    : '';

  return (
    <div className="space-y-5">
      {/* 4-column Summary Strip */}
      <section className="dispatch-surface overflow-hidden grid grid-cols-2 lg:grid-cols-4 gap-px bg-[var(--border-hairline)]">
        <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-4 min-w-0">
          <span className="text-xs text-[var(--ink-secondary)]">
            {tr(lang).agentsTotalAgents}
          </span>
          <div className="text-2xl font-semibold text-[var(--ink-primary)] font-tabular mt-1">
            {fleet ? fleet.totalCount : '—'}
          </div>
          <span className="text-[11px] text-[var(--ink-muted)] font-tabular">
            {tr(lang).agentsRegisteredFleet}
          </span>
        </div>

        <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-4 min-w-0">
          <span className="text-xs text-[var(--ink-secondary)]">
            {tr(lang).agentsActive}
          </span>
          <div className="text-2xl font-semibold text-[var(--state-verified)] font-tabular mt-1">
            {fleet ? fleet.activeCount : '—'}
          </div>
          <span className="text-[11px] text-[var(--ink-muted)] font-tabular">
            {tr(lang).agentsHeartbeat5m}
          </span>
        </div>

        <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-4 min-w-0">
          <span className="text-xs text-[var(--ink-secondary)]">
            {tr(lang).agentsDisconnected}
          </span>
          <div className="text-2xl font-semibold text-[var(--state-critical)] font-tabular mt-1">
            {fleet ? fleet.disconnectedCount : '—'}
          </div>
          <span className="text-[11px] text-[var(--ink-muted)] font-tabular">
            {tr(lang).agentsStaleHeartbeat}
          </span>
        </div>

        <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-4 min-w-0">
          <span className="text-xs text-[var(--ink-secondary)]">
            {tr(lang).agentsPending}
          </span>
          <div className="text-2xl font-semibold text-[var(--state-warning)] font-tabular mt-1">
            {fleet ? fleet.pendingCount : '—'}
          </div>
          <span className="text-[11px] text-[var(--ink-muted)] font-tabular">
            {tr(lang).agentsAwaitingFirstCheckIn}
          </span>
        </div>
      </section>

      <AiRuntimesPanel lang={lang} />

      {error && (
        <div className="px-4 py-3 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs font-tabular flex items-center gap-2 break-words">
          <AlertCircle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Sub-view switcher (Fleet, 5-step Deploy Wizard, Agent Groups) */}
      <div className="flex flex-wrap items-center gap-1.5 border-b border-[var(--border-hairline)] pb-3">
        <button
          type="button"
          onClick={() => setSubView('fleet')}
          className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[3px] text-xs font-medium cursor-pointer border ${
            subView === 'fleet'
              ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)] border-[var(--border-strong)]'
              : 'bg-[var(--bg-surface)] text-[var(--ink-secondary)] border-[var(--border-hairline)]'
          }`}
        >
          <Server className="w-3.5 h-3.5" />
          <span>{fmt(tr(lang).agentsFleetInventory, { agentsCount: agents.length })}</span>
        </button>

        {canManageAgents && (
          <button
            type="button"
            onClick={() => setSubView('wizard')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[3px] text-xs font-medium cursor-pointer border ${
              subView === 'wizard'
                ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)] border-[var(--border-strong)]'
                : 'bg-[var(--bg-surface)] text-[var(--ink-secondary)] border-[var(--border-hairline)]'
            }`}
          >
            <Terminal className="w-3.5 h-3.5" />
            <span>{tr(lang).agentsDeployAgentWizard}</span>
          </button>
        )}

        <button
          type="button"
          onClick={() => setSubView('groups')}
          className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[3px] text-xs font-medium cursor-pointer border ${
            subView === 'groups'
              ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)] border-[var(--border-strong)]'
              : 'bg-[var(--bg-surface)] text-[var(--ink-secondary)] border-[var(--border-hairline)]'
          }`}
        >
          <Layers className="w-3.5 h-3.5" />
          <span>{fmt(tr(lang).agentsAgentGroups, { groupsCount: groups.length })}</span>
        </button>
      </div>

      {subView === 'wizard' && canManageAgents && (
        <section className="dispatch-surface p-4 sm:p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
                {tr(lang).agents5StepEndpointAgentDeploymentWizard}
              </h2>
              <p className="text-xs text-[var(--ink-muted)] mt-0.5">
                {tr(lang).agentsSelectTargetOSAndGroupTo}
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2 text-xs">
              {(['linux', 'windows', 'macos'] as const).map((os) => (
                <button
                  key={os}
                  type="button"
                  onClick={() => setWizardOs(os)}
                  className={`px-3 py-1.5 rounded-[3px] font-tabular uppercase cursor-pointer border ${
                    wizardOs === os
                      ? 'bg-[var(--accent-dispatch)] text-[var(--accent-dispatch-ink)] border-transparent font-semibold'
                      : 'bg-[var(--bg-well)] text-[var(--ink-secondary)] border-[var(--border-hairline)]'
                  }`}
                >
                  {os}
                </button>
              ))}
              <select
                value={wizardGroup}
                onChange={(e) => setWizardGroup(e.target.value)}
                className="px-2.5 py-1.5 rounded-[3px] bg-[var(--bg-well)] border border-[var(--border-strong)] text-xs text-[var(--ink-primary)]"
              >
                {(groups.length > 0 ? groups.map((g) => g.name) : [...AGENT_GROUPS]).map((g) => (
                  <option key={g} value={g}>{g}</option>
                ))}
              </select>
            </div>
          </div>

          <div className="space-y-3">
            {(wizardData?.steps ?? []).map((step) => (
              <div key={step.stepNumber} className="dispatch-well p-3.5 space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <div className="font-semibold text-xs text-[var(--ink-primary)]">
                    <span className="stamp stamp-info mr-2">STEP {step.stepNumber}</span>
                    {step.title}
                  </div>
                  <button
                    type="button"
                    onClick={() => handleCopy(`wiz-${step.stepNumber}`, step.commandSnippet)}
                    className="text-[11px] font-tabular text-[var(--ink-secondary)] hover:text-[var(--accent-dispatch)] inline-flex items-center gap-1 cursor-pointer"
                  >
                    {copiedKey === `wiz-${step.stepNumber}` ? <Check className="w-3 h-3 text-[var(--state-verified)]" /> : <Copy className="w-3 h-3" />}
                    <span>{copiedKey === `wiz-${step.stepNumber}` ? 'Copied' : 'Copy'}</span>
                  </button>
                </div>
                <p className="text-[11px] text-[var(--ink-secondary)]">{step.description}</p>
                <pre className="p-2.5 rounded-[2px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] font-tabular text-[11px] text-[var(--ink-primary)] overflow-x-auto whitespace-pre-wrap break-all">
                  {step.commandSnippet}
                </pre>
              </div>
            ))}
          </div>
        </section>
      )}

      {subView === 'groups' && (
        <section className="space-y-4">
          {canManageAgents && (
            <form onSubmit={(e) => void handleCreateGroup(e)} className="dispatch-surface p-4 grid grid-cols-1 md:grid-cols-4 gap-3 items-end text-xs">
              <div>
                <label htmlFor="agent-group-name" className="block text-[11px] text-[var(--ink-secondary)] mb-1">Group Name *</label>
                <input
                  id="agent-group-name"
                  type="text"
                  required
                  value={newGroupName}
                  onChange={(e) => setNewGroupName(e.target.value)}
                  placeholder="pci-cardholder"
                  className="w-full px-3 py-1.5 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] font-tabular"
                />
              </div>
              <div>
                <label htmlFor="agent-group-desc" className="block text-[11px] text-[var(--ink-secondary)] mb-1">Description</label>
                <input
                  id="agent-group-desc"
                  type="text"
                  value={newGroupDesc}
                  onChange={(e) => setNewGroupDesc(e.target.value)}
                  placeholder="Cardholder segment servers"
                  className="w-full px-3 py-1.5 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px]"
                />
              </div>
              <div>
                <label htmlFor="agent-group-fim-paths" className="block text-[11px] text-[var(--ink-secondary)] mb-1">FIM Paths (comma separated)</label>
                <input
                  id="agent-group-fim-paths"
                  type="text"
                  value={newGroupPaths}
                  onChange={(e) => setNewGroupPaths(e.target.value)}
                  className="w-full px-3 py-1.5 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] font-tabular"
                />
              </div>
              <button
                type="submit"
                className="px-3.5 py-1.5 rounded-[3px] bg-[var(--accent-dispatch)] text-[var(--accent-dispatch-ink)] font-semibold cursor-pointer inline-flex items-center justify-center gap-1.5"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>{tr(lang).agentsCreateGroup}</span>
              </button>
            </form>
          )}
          {groupNotice && (
            <div className="px-3 py-2 rounded-[3px] bg-[var(--bg-elevated)] border border-[var(--border-hairline)] text-xs font-tabular">
              {groupNotice}
            </div>
          )}
          <div className="dispatch-surface divide-y divide-[var(--border-hairline)]">
            {groups.map((grp) => (
              <div key={grp.groupId} className="p-4 flex flex-wrap items-center justify-between gap-3 text-xs">
                <div className="space-y-1 min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="font-tabular font-semibold text-[var(--ink-primary)]">{grp.name}</span>
                    {grp.isSystemDefault && <span className="stamp stamp-info">SYSTEM DEFAULT</span>}
                    <span className="stamp stamp-verified">{grp.assignedAgentCount} agents</span>
                  </div>
                  <p className="text-[11px] text-[var(--ink-secondary)]">{grp.description || '—'}</p>
                  <div className="text-[11px] font-tabular text-[var(--ink-muted)]">
                    FIM Paths: {grp.fimMonitoredPaths.join(', ') || 'None'} · Heartbeat {grp.heartbeatIntervalSeconds}s
                  </div>
                </div>
                {canManageAgents && !grp.isSystemDefault && (
                  <button
                    type="button"
                    onClick={() => void handleDeleteGroup(grp.groupId)}
                    className="px-2.5 py-1 rounded-[3px] bg-[var(--state-critical-tint)] text-[var(--state-critical)] border border-[var(--state-critical-border)] text-[11px] cursor-pointer inline-flex items-center gap-1"
                  >
                    <Trash2 className="w-3 h-3" />
                    <span>Delete</span>
                  </button>
                )}
              </div>
            ))}
          </div>
        </section>
      )}

      {subView === 'fleet' && (
        <>

      {/* Enroll Agent Panel (Requires agents:manage) */}
      {canManageAgents && (
      <section className="dispatch-surface overflow-hidden">
        <div className="px-4 py-3 border-b border-[var(--border-hairline)] flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 min-w-0">
            <KeyRound className="w-4 h-4 text-[var(--accent-dispatch)] shrink-0" />
            <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
              {tr(lang).agentsEnrollNewEndpointAgent}
            </h2>
          </div>

          <button
            type="button"
            onClick={() => setShowEnrollPanel((p) => !p)}
            className="px-3 py-1.5 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] font-semibold text-xs inline-flex items-center gap-1.5 cursor-pointer transition-colors"
          >
            {showEnrollPanel ? <X className="w-3.5 h-3.5" /> : <Plus className="w-3.5 h-3.5" />}
            <span>
              {showEnrollPanel
                ? tr(lang).agentsHideEnrollment
                : tr(lang).agentsEnrollAgent}
            </span>
          </button>
        </div>

        {(showEnrollPanel || enrolledResult) && (
          <div className="p-4 space-y-4">
            <form
              onSubmit={(e) => void handleEnroll(e)}
              className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 items-end text-xs"
            >
              <div>
                <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                  {tr(lang).agentsHostname} *
                </label>
                <input
                  type="text"
                  required
                  value={hostname}
                  onChange={(e) => setHostname(e.target.value)}
                  placeholder="web-prod-01.corp.local"
                  className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none"
                />
              </div>

              <div>
                <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                  {tr(lang).agentsAgentGroup}
                </label>
                <select
                  value={agentGroup}
                  onChange={(e) => setAgentGroup(e.target.value)}
                  className="w-full px-2.5 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none"
                >
                  {AGENT_GROUPS.map((g) => (
                    <option key={g} value={g}>
                      {g}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                  {tr(lang).agentsOSPlatform}
                </label>
                <select
                  value={osPlatform}
                  onChange={(e) => setOsPlatform(e.target.value)}
                  className="w-full px-2.5 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none"
                >
                  {OS_PLATFORMS.map((os) => (
                    <option key={os} value={os}>
                      {os}
                    </option>
                  ))}
                </select>
              </div>

              <button
                type="submit"
                disabled={enrolling}
                className="w-full px-4 py-2 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] font-semibold text-xs cursor-pointer transition-colors disabled:opacity-50"
              >
                {enrolling
                  ? tr(lang).agentsIssuingToken
                  : tr(lang).agentsGenerateEnrollmentToken}
              </button>
            </form>

            {enrollError && (
              <div className="px-3 py-2 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs font-tabular">
                {enrollError}
              </div>
            )}

            {enrolledResult && (
              <div className="dispatch-well p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="stamp stamp-warning">ONE-TIME TOKEN</span>
                    <span className="text-xs font-semibold text-[var(--ink-primary)]">
                      {enrolledResult.hostname} ({enrolledResult.agentId})
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => setEnrolledResult(null)}
                    className="text-xs text-[var(--ink-muted)] hover:text-[var(--ink-primary)] cursor-pointer"
                  >
                    {tr(lang).agentsDismiss}
                  </button>
                </div>

                <p className="text-[11px] text-[var(--state-warning)]">
                  {tr(lang).agentsSecurityNoticeThisCsprngTokenIs}
                </p>

                <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2">
                  <code className="flex-1 px-3 py-2 rounded-[2px] bg-[var(--bg-surface)] border border-[var(--border-strong)] font-tabular text-xs text-[var(--accent-dispatch)] break-all">
                    {enrolledResult.enrollmentToken}
                  </code>
                  <button
                    type="button"
                    onClick={() => handleCopy('token', enrolledResult.enrollmentToken)}
                    className="px-3 py-2 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-xs text-[var(--ink-primary)] inline-flex items-center justify-center gap-1.5 cursor-pointer shrink-0"
                  >
                    {copiedKey === 'token' ? (
                      <Check className="w-3.5 h-3.5 text-[var(--state-verified)]" />
                    ) : (
                      <Copy className="w-3.5 h-3.5" />
                    )}
                    <span>{copiedKey === 'token' ? (tr(lang).agentsCopied) : tr(lang).agentsCopyToken}</span>
                  </button>
                </div>

                {(enrolledResult.linuxInstallCommand || enrolledResult.windowsInstallCommand) && (
                  <div className="space-y-2 pt-1 border-t border-[var(--border-hairline)]">
                    <div className="flex flex-wrap items-center justify-between gap-2 pt-2">
                      <span className="text-[11px] font-semibold uppercase tracking-wider text-[var(--accent-dispatch)]">
                        One-Liner Unattended Installer (Single-Use · 15m TTL)
                      </span>
                      {enrolledResult.bootstrapExpiresAtUtc && (
                        <span className="text-[10px] font-tabular text-[var(--ink-muted)]">
                          Expires {new Date(enrolledResult.bootstrapExpiresAtUtc).toLocaleTimeString()}
                        </span>
                      )}
                    </div>
                    <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
                      {enrolledResult.linuxInstallCommand && (
                        <div className="space-y-1.5 min-w-0">
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-[11px] font-tabular text-[var(--ink-secondary)] inline-flex items-center gap-1.5">
                              <Terminal className="w-3.5 h-3.5 text-[var(--accent-dispatch)]" />
                              Linux (systemd + appsettings.json)
                            </span>
                            <button
                              type="button"
                              onClick={() => handleCopy('linux-install', enrolledResult.linuxInstallCommand!)}
                              className="text-[11px] font-tabular text-[var(--ink-secondary)] hover:text-[var(--accent-dispatch)] inline-flex items-center gap-1 cursor-pointer"
                            >
                              {copiedKey === 'linux-install' ? (
                                <Check className="w-3 h-3 text-[var(--state-verified)]" />
                              ) : (
                                <Copy className="w-3 h-3" />
                              )}
                              <span>{copiedKey === 'linux-install' ? 'Copied' : 'Copy'}</span>
                            </button>
                          </div>
                          <pre className="p-2.5 rounded-[2px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] font-tabular text-[11px] text-[var(--ink-primary)] overflow-x-auto whitespace-pre-wrap break-all">
                            {enrolledResult.linuxInstallCommand}
                          </pre>
                        </div>
                      )}
                      {enrolledResult.windowsInstallCommand && (
                        <div className="space-y-1.5 min-w-0">
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-[11px] font-tabular text-[var(--ink-secondary)] inline-flex items-center gap-1.5">
                              <Terminal className="w-3.5 h-3.5 text-[var(--state-info)]" />
                              Windows (Service + appsettings.json)
                            </span>
                            <button
                              type="button"
                              onClick={() => handleCopy('win-install', enrolledResult.windowsInstallCommand!)}
                              className="text-[11px] font-tabular text-[var(--ink-secondary)] hover:text-[var(--accent-dispatch)] inline-flex items-center gap-1 cursor-pointer"
                            >
                              {copiedKey === 'win-install' ? (
                                <Check className="w-3 h-3 text-[var(--state-verified)]" />
                              ) : (
                                <Copy className="w-3 h-3" />
                              )}
                              <span>{copiedKey === 'win-install' ? 'Copied' : 'Copy'}</span>
                            </button>
                          </div>
                          <pre className="p-2.5 rounded-[2px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] font-tabular text-[11px] text-[var(--ink-primary)] overflow-x-auto whitespace-pre-wrap break-all">
                            {enrolledResult.windowsInstallCommand}
                          </pre>
                        </div>
                      )}
                    </div>
                  </div>
                )}

                <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 pt-1">
                  <div className="space-y-1.5 min-w-0">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[11px] font-tabular text-[var(--ink-secondary)] inline-flex items-center gap-1.5">
                        <Terminal className="w-3.5 h-3.5 text-[var(--accent-dispatch)]" />
                        Linux / macOS (curl Heartbeat)
                      </span>
                      <button
                        type="button"
                        onClick={() => handleCopy('curl', curlCmd)}
                        className="text-[11px] font-tabular text-[var(--ink-secondary)] hover:text-[var(--accent-dispatch)] inline-flex items-center gap-1 cursor-pointer"
                      >
                        {copiedKey === 'curl' ? (
                          <Check className="w-3 h-3 text-[var(--state-verified)]" />
                        ) : (
                          <Copy className="w-3 h-3" />
                        )}
                        <span>{copiedKey === 'curl' ? 'Copied' : 'Copy'}</span>
                      </button>
                    </div>
                    <pre className="p-2.5 rounded-[2px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] font-tabular text-[11px] text-[var(--ink-primary)] overflow-x-auto whitespace-pre-wrap break-all">
                      {curlCmd}
                    </pre>
                  </div>

                  <div className="space-y-1.5 min-w-0">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[11px] font-tabular text-[var(--ink-secondary)] inline-flex items-center gap-1.5">
                        <Terminal className="w-3.5 h-3.5 text-[var(--state-info)]" />
                        Windows (PowerShell Heartbeat)
                      </span>
                      <button
                        type="button"
                        onClick={() => handleCopy('ps', psCmd)}
                        className="text-[11px] font-tabular text-[var(--ink-secondary)] hover:text-[var(--accent-dispatch)] inline-flex items-center gap-1 cursor-pointer"
                      >
                        {copiedKey === 'ps' ? (
                          <Check className="w-3 h-3 text-[var(--state-verified)]" />
                        ) : (
                          <Copy className="w-3 h-3" />
                        )}
                        <span>{copiedKey === 'ps' ? 'Copied' : 'Copy'}</span>
                      </button>
                    </div>
                    <pre className="p-2.5 rounded-[2px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] font-tabular text-[11px] text-[var(--ink-primary)] overflow-x-auto whitespace-pre-wrap break-all">
                      {psCmd}
                    </pre>
                  </div>
                </div>
              </div>
            )}
          </div>
        )}
      </section>
      )}

      {/* Agent Fleet Inventory */}
      <section className="dispatch-surface overflow-hidden">
        <div className="px-4 py-3 border-b border-[var(--border-hairline)] flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Server className="w-4 h-4 text-[var(--accent-dispatch)] shrink-0" />
            <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
              {fmt(tr(lang).agentsEndpointAgentsFleet, { filteredAgentsCount: filteredAgents.length, agentsCount: agents.length })}
            </h2>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="flex flex-wrap items-center gap-1 bg-[var(--bg-well)] p-0.5 rounded-[3px] border border-[var(--border-hairline)]">
              {(['all', 'active', 'disconnected', 'pending'] as const).map((st) => (
                <button
                  key={st}
                  type="button"
                  onClick={() => setStatusFilter(st)}
                  className={`px-2 py-0.5 rounded-[2px] text-[11px] font-tabular capitalize cursor-pointer transition-colors ${
                    statusFilter === st
                      ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)] font-semibold'
                      : 'text-[var(--ink-muted)] hover:text-[var(--ink-primary)]'
                  }`}
                >
                  {st}
                </button>
              ))}
            </div>

            <button
              type="button"
              onClick={() => void loadAgents()}
              disabled={loading}
              className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-xs text-[var(--ink-primary)] inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              <span>{tr(lang).agentsRefresh}</span>
            </button>
          </div>
        </div>

        <div className="px-4 py-2.5 border-b border-[var(--border-hairline)] bg-[var(--bg-rail)]">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-[var(--ink-muted)] absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              placeholder={
                tr(lang).agentsSearchHostnameAgentIDIPGroup
              }
              className="w-full pl-8 pr-3 py-1.5 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-[var(--ink-primary)] text-xs focus:outline-none placeholder:text-[var(--ink-muted)]"
            />
          </div>
        </div>

        {/* Mobile Stacked List */}
        <div className="md:hidden divide-y divide-[var(--border-hairline)]">
          {filteredAgents.length === 0 ? (
            <div className="py-10 px-4 text-center text-xs text-[var(--ink-muted)]">
              {loading
                ? tr(lang).agentsLoadingAgents
                : tr(lang).agentsNoMatchingEndpointAgentsFound}
            </div>
          ) : (
            filteredAgents.map((agent) => {
              const badge = getAgentStatusStamp(agent.status);
              const isConfirmDelete = confirmDeleteId === agent.agentId;

              return (
                <div key={agent.agentId} className="p-3.5 space-y-2.5">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="font-tabular text-xs font-semibold text-[var(--ink-primary)] break-all">
                        {agent.hostname}
                      </div>
                      <div className="font-tabular text-[11px] text-[var(--ink-muted)] break-all">
                        {agent.ipAddress || '—'} · {agent.osPlatform}
                        {agent.osVersion ? ` (${agent.osVersion})` : ''}
                      </div>
                    </div>
                    <span className={`stamp shrink-0 ${badge.cls}`}>{badge.label}</span>
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="stamp stamp-info">{agent.agentGroup}</span>
                    <span className="font-tabular text-[10px] text-[var(--ink-muted)] break-all">
                      {agent.agentId}
                    </span>
                  </div>

                  <div className="grid grid-cols-3 gap-2">
                    <ResourceGauge label="CPU" value={agent.cpuUsagePercent} />
                    <ResourceGauge label="RAM" value={agent.memoryUsagePercent} />
                    <ResourceGauge label="DISK" value={agent.diskUsagePercent} />
                  </div>

                  <div className="flex items-center justify-between gap-2 pt-1 text-[11px] font-tabular text-[var(--ink-muted)]">
                    <span className="truncate">
                      {agent.lastHeartbeatUtc
                        ? new Date(agent.lastHeartbeatUtc).toISOString().replace('T', ' ').slice(0, 19)
                        : tr(lang).agentsNever}
                    </span>

                    {canManageAgents && (
                      <div className="flex items-center gap-1.5 shrink-0">
                        {isConfirmDelete && (
                          <button
                            type="button"
                            onClick={() => setConfirmDeleteId(null)}
                            className="px-2 py-1 rounded-[3px] bg-[var(--bg-elevated)] border border-[var(--border-strong)] text-[11px] text-[var(--ink-secondary)] cursor-pointer"
                          >
                            {tr(lang).agentsCancel}
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => void handleDeleteAgent(agent)}
                          disabled={deletingId === agent.agentId}
                          className={`px-2 py-1 rounded-[3px] text-[11px] font-semibold inline-flex items-center gap-1 cursor-pointer disabled:opacity-50 ${
                            isConfirmDelete
                              ? 'bg-[var(--state-critical)] text-[var(--bg-ground)]'
                              : 'bg-[var(--state-critical-tint)] text-[var(--state-critical)] border border-[var(--state-critical-border)]'
                          }`}
                        >
                          <Trash2 className="w-3 h-3" />
                          <span>{isConfirmDelete ? (tr(lang).agentsConfirm) : tr(lang).agentsRevoke}</span>
                        </button>
                      </div>
                    )}
                  </div>
                </div>
              );
            })
          )}
        </div>

        {/* Desktop Table */}
        <div className="hidden md:block overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead className="bg-[var(--bg-rail)] border-b border-[var(--border-hairline)] text-[11px] font-medium text-[var(--ink-muted)]">
              <tr>
                <th className="py-2.5 px-3.5">{tr(lang).agentsHostnameID}</th>
                <th className="py-2.5 px-3.5">IP / OS</th>
                <th className="py-2.5 px-3.5">{tr(lang).agentsGroup}</th>
                <th className="py-2.5 px-3.5">{tr(lang).agentsStatus}</th>
                <th className="py-2.5 px-3.5">{tr(lang).agentsTelemetryCPURAMDisk}</th>
                <th className="py-2.5 px-3.5">{tr(lang).agentsLastHeartbeat}</th>
                <th className="py-2.5 px-3.5 text-right">{tr(lang).agentsAction}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-hairline)] text-xs">
              {filteredAgents.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-10 text-center text-[var(--ink-muted)]">
                    {loading
                      ? tr(lang).agentsLoadingAgents
                      : tr(lang).agentsNoMatchingEndpointAgentsFound}
                  </td>
                </tr>
              ) : (
                filteredAgents.map((agent) => {
                  const badge = getAgentStatusStamp(agent.status);
                  const isConfirmDelete = confirmDeleteId === agent.agentId;

                  return (
                    <tr key={agent.agentId} className="hover:bg-[var(--bg-elevated)]/60">
                      <td className="py-2.5 px-3.5 font-tabular">
                        <div className="font-semibold text-[var(--ink-primary)]">{agent.hostname}</div>
                        <div className="text-[11px] text-[var(--ink-muted)] truncate max-w-[180px]">
                          {agent.agentId}
                        </div>
                      </td>
                      <td className="py-2.5 px-3.5 font-tabular">
                        <div className="text-[var(--ink-primary)]">{agent.ipAddress || '—'}</div>
                        <div className="text-[11px] text-[var(--ink-muted)]">
                          {agent.osPlatform}
                          {agent.osVersion ? ` · ${agent.osVersion}` : ''}
                        </div>
                      </td>
                      <td className="py-2.5 px-3.5 whitespace-nowrap">
                        <span className="stamp stamp-info">{agent.agentGroup}</span>
                      </td>
                      <td className="py-2.5 px-3.5 whitespace-nowrap">
                        <span className={`stamp ${badge.cls}`}>{badge.label}</span>
                      </td>
                      <td className="py-2.5 px-3.5">
                        <div className="grid grid-cols-3 gap-2.5 max-w-[260px]">
                          <ResourceGauge label="CPU" value={agent.cpuUsagePercent} />
                          <ResourceGauge label="RAM" value={agent.memoryUsagePercent} />
                          <ResourceGauge label="DISK" value={agent.diskUsagePercent} />
                        </div>
                      </td>
                      <td className="py-2.5 px-3.5 font-tabular text-[11px] text-[var(--ink-secondary)] whitespace-nowrap">
                        {agent.lastHeartbeatUtc
                          ? new Date(agent.lastHeartbeatUtc).toISOString().replace('T', ' ').slice(0, 19)
                          : tr(lang).agentsNever2}
                      </td>
                      <td className="py-2.5 px-3.5 whitespace-nowrap text-right">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => void handleOpenExplore(agent.agentId)}
                            className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-[11px] font-medium text-[var(--ink-primary)] inline-flex items-center gap-1 cursor-pointer"
                          >
                            <Eye className="w-3 h-3 text-[var(--accent-dispatch)]" />
                            <span>{tr(lang).agentsExplore}</span>
                          </button>
                          {canManageAgents && (
                            <>
                              {isConfirmDelete && (
                                <button
                                  type="button"
                                  onClick={() => setConfirmDeleteId(null)}
                                  className="px-2 py-1 rounded-[3px] bg-[var(--bg-elevated)] border border-[var(--border-strong)] text-[11px] text-[var(--ink-secondary)] cursor-pointer"
                                >
                                  {tr(lang).agentsCancel}
                                </button>
                              )}
                              <button
                                type="button"
                                onClick={() => void handleDeleteAgent(agent)}
                                disabled={deletingId === agent.agentId}
                                className={`px-2.5 py-1 rounded-[3px] text-[11px] font-semibold inline-flex items-center gap-1 cursor-pointer disabled:opacity-50 ${
                                  isConfirmDelete
                                    ? 'bg-[var(--state-critical)] text-[var(--bg-ground)]'
                                    : 'bg-[var(--state-critical-tint)] hover:bg-[var(--state-critical)] hover:text-[var(--bg-ground)] text-[var(--state-critical)] border border-[var(--state-critical-border)]'
                                }`}
                              >
                                <Trash2 className="w-3 h-3" />
                                <span>
                                  {isConfirmDelete
                                    ? tr(lang).agentsConfirm2
                                    : tr(lang).agentsRevoke}
                                </span>
                              </button>
                            </>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Explore Agent Deep Inspector (IT Hygiene + FIM + Logs) */}
      {exploreAgentId && (
        <section className="dispatch-surface overflow-hidden">
          <div className="px-4 py-3 border-b border-[var(--border-hairline)] flex flex-wrap items-center justify-between gap-2 bg-[var(--bg-elevated)]">
            <div className="flex items-center gap-2 min-w-0">
              <Server className="w-4 h-4 text-[var(--accent-dispatch)]" />
              <h3 className="text-sm font-semibold text-[var(--ink-primary)] truncate">
                {tr(lang).agentsExploreAgent}
                {exploreDetail?.agent.hostname ?? exploreAgentId}
              </h3>
              {exploreDetail?.inventory && (
                <span className="stamp stamp-info">{exploreDetail.inventory.architecture}</span>
              )}
            </div>
            <div className="flex items-center gap-2">
              {hasPermission(user, PERMISSIONS.POSTURE_SCAN) && (
                <button
                  type="button"
                  disabled={scanningCve || !exploreDetail?.inventory?.packages.length}
                  onClick={() => void handleScanExploreAgentCves()}
                  className="px-2.5 py-1 rounded-[3px] bg-[var(--accent-dispatch)] text-[var(--accent-dispatch-ink)] font-semibold text-[11px] inline-flex items-center gap-1 cursor-pointer disabled:opacity-45"
                >
                  <Bug className="w-3 h-3" />
                  <span>{scanningCve ? 'Scanning…' : 'Scan Agent CVEs'}</span>
                </button>
              )}
              <button
                type="button"
                onClick={() => {
                  setExploreAgentId(null);
                  setExploreDetail(null);
                }}
                className="p-1 text-[var(--ink-muted)] hover:text-[var(--ink-primary)] cursor-pointer"
                aria-label="Close explore agent drawer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          </div>

          {cveNotice && (
            <div className="px-4 py-2 bg-[var(--bg-well)] border-b border-[var(--border-hairline)] text-xs font-tabular text-[var(--accent-dispatch)]">
              {cveNotice}
            </div>
          )}

          {exploreLoading || !exploreDetail ? (
            <div className="p-8 text-center text-xs text-[var(--ink-muted)]">
              {tr(lang).agentsLoadingAuthenticOSInventoryAndTelemetry}
            </div>
          ) : (
            <div className="p-4 space-y-4">
              <div className="flex flex-wrap items-center gap-1.5 border-b border-[var(--border-hairline)] pb-2.5 text-xs">
                {[
                  { id: 'packages', label: `Packages (${exploreDetail.inventory?.packages.length ?? 0})`, icon: Package },
                  { id: 'ports', label: `Listening Ports (${exploreDetail.inventory?.listeningPorts.length ?? 0})`, icon: Network },
                  { id: 'processes', label: `Processes (${exploreDetail.inventory?.processes.length ?? 0})`, icon: Cpu },
                  { id: 'nics', label: `Interfaces (${exploreDetail.inventory?.networkInterfaces.length ?? 0})`, icon: Network },
                  { id: 'fim', label: `FIM Files (${exploreDetail.fimSnapshot?.files.length ?? 0})`, icon: FileCheck2 },
                  { id: 'logs', label: `Recent Logs (${exploreDetail.recentLogs.length})`, icon: Terminal },
                ].map((t) => {
                  const Icon = t.icon;
                  return (
                    <button
                      key={t.id}
                      type="button"
                      onClick={() => setExploreTab(t.id as typeof exploreTab)}
                      className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-[3px] font-tabular cursor-pointer border ${
                        exploreTab === t.id
                          ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)] border-[var(--border-strong)] font-semibold'
                          : 'bg-[var(--bg-well)] text-[var(--ink-secondary)] border-[var(--border-hairline)]'
                      }`}
                    >
                      <Icon className="w-3 h-3" />
                      <span>{t.label}</span>
                    </button>
                  );
                })}
              </div>

              {exploreTab === 'packages' && (
                <div className="overflow-x-auto max-h-72">
                  <table className="w-full text-left border-collapse text-xs font-tabular">
                    <thead className="bg-[var(--bg-rail)] border-b border-[var(--border-hairline)] text-[11px] text-[var(--ink-muted)]">
                      <tr>
                        <th className="py-2 px-3">Ecosystem</th>
                        <th className="py-2 px-3">Package</th>
                        <th className="py-2 px-3">Version</th>
                        <th className="py-2 px-3">Arch</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--border-hairline)]">
                      {(exploreDetail.inventory?.packages ?? []).length === 0 ? (
                        <tr><td colSpan={4} className="py-6 text-center text-[var(--ink-muted)]">No package inventory reported yet.</td></tr>
                      ) : (
                        exploreDetail.inventory!.packages.map((p, idx) => (
                          <tr key={`${p.name}-${p.version}-${idx}`}>
                            <td className="py-1.5 px-3"><span className="stamp stamp-info">{p.ecosystem}</span></td>
                            <td className="py-1.5 px-3 font-semibold text-[var(--ink-primary)]">{p.name}</td>
                            <td className="py-1.5 px-3 text-[var(--ink-secondary)]">{p.version}</td>
                            <td className="py-1.5 px-3 text-[var(--ink-muted)]">{p.architecture || '—'}</td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              )}

              {exploreTab === 'ports' && (
                <div className="overflow-x-auto max-h-72">
                  <table className="w-full text-left border-collapse text-xs font-tabular">
                    <thead className="bg-[var(--bg-rail)] border-b border-[var(--border-hairline)] text-[11px] text-[var(--ink-muted)]">
                      <tr>
                        <th className="py-2 px-3">Proto</th>
                        <th className="py-2 px-3">Local Address</th>
                        <th className="py-2 px-3">Port</th>
                        <th className="py-2 px-3">State</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--border-hairline)]">
                      {(exploreDetail.inventory?.listeningPorts ?? []).length === 0 ? (
                        <tr><td colSpan={4} className="py-6 text-center text-[var(--ink-muted)]">No socket inventory reported yet.</td></tr>
                      ) : (
                        exploreDetail.inventory!.listeningPorts.map((p, idx) => (
                          <tr key={`${p.protocol}-${p.localPort}-${idx}`}>
                            <td className="py-1.5 px-3"><span className="stamp stamp-info">{p.protocol}</span></td>
                            <td className="py-1.5 px-3 text-[var(--ink-primary)]">{p.localAddress}</td>
                            <td className="py-1.5 px-3 font-semibold text-[var(--accent-dispatch)]">{p.localPort}</td>
                            <td className="py-1.5 px-3 text-[var(--ink-muted)]">{p.state}</td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              )}

              {exploreTab === 'processes' && (
                <div className="overflow-x-auto max-h-72">
                  <table className="w-full text-left border-collapse text-xs font-tabular">
                    <thead className="bg-[var(--bg-rail)] border-b border-[var(--border-hairline)] text-[11px] text-[var(--ink-muted)]">
                      <tr>
                        <th className="py-2 px-3">PID</th>
                        <th className="py-2 px-3">Process Name</th>
                        <th className="py-2 px-3">Working Set (MB)</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--border-hairline)]">
                      {(exploreDetail.inventory?.processes ?? []).length === 0 ? (
                        <tr><td colSpan={3} className="py-6 text-center text-[var(--ink-muted)]">No process inventory reported yet.</td></tr>
                      ) : (
                        exploreDetail.inventory!.processes.map((pr) => (
                          <tr key={pr.pid}>
                            <td className="py-1.5 px-3 text-[var(--ink-muted)]">{pr.pid}</td>
                            <td className="py-1.5 px-3 font-semibold text-[var(--ink-primary)]">{pr.name}</td>
                            <td className="py-1.5 px-3 text-[var(--ink-secondary)]">{pr.workingSetMb.toFixed(1)} MB</td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              )}

              {exploreTab === 'nics' && (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-xs font-tabular">
                  {(exploreDetail.inventory?.networkInterfaces ?? []).map((nic) => (
                    <div key={nic.name} className="dispatch-well p-3 space-y-1">
                      <div className="flex items-center justify-between">
                        <span className="font-semibold text-[var(--ink-primary)]">{nic.name}</span>
                        <span className="stamp stamp-verified">{nic.status}</span>
                      </div>
                      <div className="text-[11px] text-[var(--ink-muted)]">{nic.interfaceType} · MAC {nic.macAddress || 'n/a'}</div>
                      <div className="text-[11px] text-[var(--accent-dispatch)] break-all">{nic.ipAddresses.join(', ') || 'No IP'}</div>
                    </div>
                  ))}
                </div>
              )}

              {exploreTab === 'fim' && (
                <div className="overflow-x-auto max-h-72">
                  <table className="w-full text-left border-collapse text-xs font-tabular">
                    <thead className="bg-[var(--bg-rail)] border-b border-[var(--border-hairline)] text-[11px] text-[var(--ink-muted)]">
                      <tr>
                        <th className="py-2 px-3">File Path</th>
                        <th className="py-2 px-3">SHA-256</th>
                        <th className="py-2 px-3">Bytes</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--border-hairline)]">
                      {(exploreDetail.fimSnapshot?.files ?? []).length === 0 ? (
                        <tr><td colSpan={3} className="py-6 text-center text-[var(--ink-muted)]">No FIM baseline uploaded for this agent yet.</td></tr>
                      ) : (
                        exploreDetail.fimSnapshot!.files.map((f) => (
                          <tr key={f.filePath}>
                            <td className="py-1.5 px-3 text-[var(--ink-primary)] break-all">{f.filePath}</td>
                            <td className="py-1.5 px-3 text-[var(--accent-dispatch)] break-all">{f.sha256Hex}</td>
                            <td className="py-1.5 px-3 text-[var(--ink-muted)]">{f.sizeBytes}</td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              )}

              {exploreTab === 'logs' && (
                <div className="overflow-x-auto max-h-72">
                  <table className="w-full text-left border-collapse text-xs font-tabular">
                    <thead className="bg-[var(--bg-rail)] border-b border-[var(--border-hairline)] text-[11px] text-[var(--ink-muted)]">
                      <tr>
                        <th className="py-2 px-3">Timestamp</th>
                        <th className="py-2 px-3">Event</th>
                        <th className="py-2 px-3">Payload</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--border-hairline)]">
                      {exploreDetail.recentLogs.length === 0 ? (
                        <tr><td colSpan={3} className="py-6 text-center text-[var(--ink-muted)]">No ingested logs from this agent yet.</td></tr>
                      ) : (
                        exploreDetail.recentLogs.map((l) => (
                          <tr key={l.logId}>
                            <td className="py-1.5 px-3 whitespace-nowrap text-[var(--ink-muted)]">
                              {new Date(l.timestampUtc).toISOString().replace('T', ' ').slice(0, 19)}
                            </td>
                            <td className="py-1.5 px-3 whitespace-nowrap font-semibold text-[var(--ink-primary)]">{l.eventName}</td>
                            <td className="py-1.5 px-3 text-[var(--ink-secondary)] break-all">{l.payloadSanitized}</td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}
        </section>
      )}
        </>
      )}
    </div>
  );
};
