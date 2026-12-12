// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useState, useEffect, useCallback, useRef } from 'react';
import {
  Briefcase,
  Plus,
  RefreshCw,
  ChevronDown,
  ChevronRight,
  Cpu,
  Trash2,
  AlertCircle,
  CheckCircle,
  Save,
  X,
  MessageSquarePlus,
  FileText,
  Copy,
  Clock,
  Sliders,
  UserCheck,
  RotateCcw,
  Play,
  ShieldCheck,
  Ban,
} from 'lucide-react';
import {
  operationsApi,
  ApiError,
  type NotificationDraft,
  type NotificationForm,
  type IncidentItem,
  type IncidentsListResult,
  type IncidentSeverity,
  type IncidentStatus,
  type IncidentSlaConfig,
  type IncidentSlaStatus,
  type IncidentTier,
} from '../../api/operationsApi';
import type { TumLogEntry } from '../../types/siem';
import type { UserProfile } from '../../types/auth';
import { fmt, tr, type Language } from '../../i18n/translations';
import { hasPermission, PERMISSIONS } from '../../utils/permissions';
import { buildIncidentDraftFromEntries } from '../explorer/explorerState';
import {
  createLatestGuard,
  formatLifecycleStatusLabel,
  formatReasonCodeLabel,
  formatSlaStatusLabel,
  formatSlaTimeLabel,
  getSlaStampClass,
  LIFECYCLE_FILTER_OPTIONS,
} from './incidentWorkflowUtils';

interface IncidentsViewProps {
  lang: Language;
  user: UserProfile | null;
  prefillEvent: TumLogEntry | null;
  prefillEvents?: TumLogEntry[];
  onClearPrefillEvent: () => void;
  onAnalyzeEvent?: (event: TumLogEntry) => void;
}

const SLA_FILTER_OPTIONS: IncidentSlaStatus[] = ['ok', 'at_risk', 'breached'];
const TIER_OPTIONS: IncidentTier[] = ['L1', 'L2', 'L3'];
const SEVERITY_ORDER = ['Critical', 'High', 'Medium', 'Low'] as const;

function mapLogSeverityToIncident(sev?: string): IncidentSeverity {
  const s = (sev ?? '').toLowerCase();
  if (s === 'critical') return 'critical';
  if (s === 'error' || s === 'high') return 'high';
  if (s === 'warning' || s === 'medium') return 'medium';
  return 'low';
}

/** Plain text the organization pastes into the authority's own form and completes there. */
function formatNotificationDraft(d: NotificationDraft): string {
  const list = (items: string[]) => (items.length ? items.map((i) => `  - ${i}`).join('\n') : '  -');
  return [
    `${d.authority}`,
    `${d.legalBasis}`,
    '',
    `Incident: ${d.incidentId} ${d.title}`,
    `Severity: ${d.severity}    Status: ${d.status}`,
    d.form === 'csa' ? `Proposed CSA level: ${d.proposedCsaLevel}` : '',
    `Case opened: ${d.caseOpenedAtUtc}`,
    `Deadline: ${d.deadline}${d.notifyByUtc ? ` (estimate: ${d.notifyByUtc})` : ''}`,
    d.sourceIp ? `Source IP: ${d.sourceIp}` : '',
    'MITRE ATT&CK:',
    list(d.mitreTechniques),
    'Related log IDs:',
    list(d.relatedLogIds),
    'Timeline:',
    list(d.timeline),
    'To complete before submitting:',
    list(d.fieldsToComplete),
    '',
    d.disclaimer,
  ]
    .filter((line, i, all) => line !== '' || all[i - 1] !== '')
    .join('\n');
}

function getSeverityStamp(severity: string): string {
  const s = severity.toLowerCase();
  if (s === 'critical') return 'stamp-critical';
  if (s === 'high') return 'stamp-warning';
  if (s === 'medium') return 'stamp-info';
  return '';
}

function getStatusStamp(status: string): string {
  const s = status.toLowerCase();
  if (s === 'open') return 'stamp-critical';
  if (s === 'investigating') return 'stamp-warning';
  if (s === 'contained') return 'stamp-info';
  if (s === 'resolved') return 'stamp-verified';
  return '';
}

function formatUtcShort(iso?: string | null): string {
  if (!iso) return '—';
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return iso;
  return `${dt.toISOString().replace('T', ' ').slice(0, 19)} UTC`;
}

function formatSeverityLabel(sev: string, lang: Language): string {
  const dict = tr(lang);
  switch (sev.toLowerCase()) {
    case 'critical':
      return dict.incidentsSeverityCritical;
    case 'high':
      return dict.incidentsSeverityHigh;
    case 'medium':
      return dict.incidentsSeverityMedium;
    default:
      return dict.incidentsSeverityLow;
  }
}

function buildPrefillValues(ev: TumLogEntry, defaultAssignee: string) {
  const mitreSet = new Set<string>();
  const mitrePattern = /\bT\d{4}(?:\.\d{3})?\b/gi;
  for (const threat of ev.securityThreats ?? []) {
    const matches = `${threat.threatType} ${threat.description}`.match(mitrePattern);
    if (matches) {
      for (const m of matches) mitreSet.add(m.toUpperCase());
    }
  }
  const title = `[${ev.severity}] ${ev.eventName}${ev.clientIp ? ` — ${ev.clientIp}` : ''}`;
  const lines = [
    `Source Log ID: ${ev.logId}`,
    `Timestamp (UTC): ${ev.timestampUtc}`,
    `Client IP: ${ev.clientIp || 'N/A'}`,
    ev.requestPath ? `Request: ${ev.httpMethod ?? ''} ${ev.requestPath}`.trim() : null,
    `Sanitized Payload: ${ev.payloadSanitized || ev.eventName}`,
    ev.tamperProofHash ? `WORM SHA-256: ${ev.tamperProofHash}` : null,
  ].filter(Boolean);

  return {
    title,
    description: lines.join('\n'),
    severity: mapLogSeverityToIncident(ev.severity),
    sourceIp: ev.clientIp || '',
    mitreCsv: Array.from(mitreSet).join(', '),
    relatedLogIdsCsv: ev.logId,
    assignee: defaultAssignee,
  };
}

export const IncidentsView: React.FC<IncidentsViewProps> = ({
  lang,
  user,
  prefillEvent,
  prefillEvents,
  onClearPrefillEvent,
  onAnalyzeEvent,
}) => {
  const dict = tr(lang);
  const canWrite = hasPermission(user, PERMISSIONS.INCIDENTS_WRITE);
  const canDelete = hasPermission(user, PERMISSIONS.INCIDENTS_DELETE);
  const canReadSla = hasPermission(user, PERMISSIONS.SETTINGS_READ);
  const canManageSla = hasPermission(user, PERMISSIONS.SETTINGS_MANAGE);
  const canReassignOthers = canManageSla || canDelete;
  const currentUsername = user?.username ?? '';

  const [data, setData] = useState<IncidentsListResult | null>(null);
  const [summaryCounts, setSummaryCounts] = useState({
    open: 0,
    investigating: 0,
    resolved: 0,
    falsePositive: 0,
    slaBreached: 0,
    slaAtRisk: 0,
  });
  const [statusFilter, setStatusFilter] = useState<'all' | IncidentStatus>('all');
  const [slaFilter, setSlaFilter] = useState<'all' | IncidentSlaStatus>('all');
  const [tierFilter, setTierFilter] = useState<'all' | IncidentTier>('all');
  const [assigneeFilterMode, setAssigneeFilterMode] = useState<'all' | 'me' | 'unassigned' | 'custom'>('all');
  const [assigneeFilterInput, setAssigneeFilterInput] = useState<string>('');
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  // SLA Policy editor state
  const [showSlaPanel, setShowSlaPanel] = useState<boolean>(false);
  const [slaConfig, setSlaConfig] = useState<IncidentSlaConfig | null>(null);
  const [slaReasonCodesInput, setSlaReasonCodesInput] = useState<string>('');
  const [savingSla, setSavingSla] = useState<boolean>(false);

  const initialPrefill = (() => {
    if (prefillEvents && prefillEvents.length > 1) {
      const draft = buildIncidentDraftFromEntries(prefillEvents);
      return {
        title: draft.title,
        description: draft.description,
        severity: draft.severity,
        sourceIp: draft.sourceIp ?? '',
        mitreCsv: '',
        relatedLogIdsCsv: draft.relatedLogIds.join(', '),
        assignee: currentUsername,
      };
    }
    if (prefillEvent) return buildPrefillValues(prefillEvent, currentUsername);
    return null;
  })();

  // Create form state
  const [showCreateForm, setShowCreateForm] = useState<boolean>(() => Boolean(initialPrefill) && canWrite);
  const [title, setTitle] = useState<string>(() => initialPrefill?.title ?? '');
  const [description, setDescription] = useState<string>(() => initialPrefill?.description ?? '');
  const [severity, setSeverity] = useState<IncidentSeverity>(() => initialPrefill?.severity ?? 'high');
  const [assignee, setAssignee] = useState<string>(() => currentUsername);
  const [createTier, setCreateTier] = useState<string>('');
  const [sourceIp, setSourceIp] = useState<string>(() => initialPrefill?.sourceIp ?? '');
  const [mitreCsv, setMitreCsv] = useState<string>(() => initialPrefill?.mitreCsv ?? '');
  const [relatedLogIdsCsv, setRelatedLogIdsCsv] = useState<string>(() => initialPrefill?.relatedLogIdsCsv ?? '');
  const [creating, setCreating] = useState<boolean>(false);

  // Expanded & inline workflow state
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [draftAssignee, setDraftAssignee] = useState<Record<string, string>>({});
  const [draftTier, setDraftTier] = useState<Record<string, string>>({});
  const [draftAssignReason, setDraftAssignReason] = useState<Record<string, string>>({});
  const [draftNote, setDraftNote] = useState<Record<string, string>>({});
  const [closingTarget, setClosingTarget] = useState<{ incidentId: string; status: 'resolved' | 'false_positive' } | null>(null);
  const [closeReasonCode, setCloseReasonCode] = useState<string>('');
  const [closeNote, setCloseNote] = useState<string>('');
  // The close form as it is now, for a request that finishes later and must not clear a form opened since.
  const closingTargetRef = useRef(closingTarget);
  useEffect(() => {
    closingTargetRef.current = closingTarget;
  }, [closingTarget]);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [notificationDraft, setNotificationDraft] = useState<{ incidentId: string; text: string } | null>(null);
  const [draftingId, setDraftingId] = useState<string | null>(null);
  const latestDraftRequest = useRef(0);

  const effectiveAssigneeFilter =
    assigneeFilterMode === 'me'
      ? currentUsername || undefined
      : assigneeFilterMode === 'unassigned'
      ? 'unassigned'
      : assigneeFilterMode === 'custom'
      ? assigneeFilterInput.trim() || undefined
      : undefined;

  const [listRequests] = useState(createLatestGuard);

  const loadIncidents = useCallback(async () => {
    const isLatest = listRequests.begin();
    setLoading(true);
    setError(null);
    try {
      const res = await operationsApi.getIncidents({
        status: statusFilter === 'all' ? undefined : statusFilter,
        sla: slaFilter === 'all' ? undefined : slaFilter,
        tier: tierFilter === 'all' ? undefined : tierFilter,
        assignee: effectiveAssigneeFilter,
      });
      if (!isLatest()) return;
      setData(res);
      setSummaryCounts({
        open: res.openCount,
        investigating: res.investigatingCount,
        resolved: res.resolvedCount,
        falsePositive: res.falsePositiveCount,
        slaBreached: res.slaBreachedCount,
        slaAtRisk: res.slaAtRiskCount,
      });
    } catch (err) {
      if (!isLatest()) return;
      setError(err instanceof Error ? err.message : 'Unable to load incidents');
    } finally {
      if (isLatest()) setLoading(false);
    }
  }, [listRequests, statusFilter, slaFilter, tierFilter, effectiveAssigneeFilter]);

  // A mutation can outlive the filters it started under: reload with the ones on screen now.
  const latestLoad = useRef(loadIncidents);
  useEffect(() => {
    latestLoad.current = loadIncidents;
  }, [loadIncidents]);

  useEffect(() => {
    const timer = setTimeout(() => {
      void loadIncidents();
    }, 0);
    return () => {
      clearTimeout(timer);
      listRequests.invalidate();
    };
  }, [listRequests, loadIncidents]);

  const loadSlaConfig = useCallback(async () => {
    if (!canReadSla) return;
    try {
      const cfg = await operationsApi.getIncidentSlaConfig();
      setSlaConfig(cfg);
      setSlaReasonCodesInput((cfg.resolutionReasonCodes ?? []).join(', '));
    } catch (err) {
      setNotice({ type: 'error', text: err instanceof Error ? err.message : String(err) });
    }
  }, [canReadSla]);

  const handleToggleSlaPanel = () => {
    const next = !showSlaPanel;
    setShowSlaPanel(next);
    if (next && !slaConfig) {
      void loadSlaConfig();
    }
  };

  const handleSaveSlaConfig = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!slaConfig || !canManageSla) return;
    setSavingSla(true);
    setNotice(null);
    try {
      const reasonCodes = slaReasonCodesInput
        .split(',')
        .map((c) => c.trim().toLowerCase())
        .filter(Boolean);
      const saved = await operationsApi.updateIncidentSlaConfig({
        atRiskThresholdPercent: slaConfig.atRiskThresholdPercent,
        targets: slaConfig.targets,
        resolutionReasonCodes: reasonCodes,
      });
      setSlaConfig(saved);
      setSlaReasonCodesInput(saved.resolutionReasonCodes.join(', '));
      setNotice({ type: 'success', text: dict.incidentsSlaPolicySaved });
      await latestLoad.current();
    } catch (err) {
      setNotice({ type: 'error', text: err instanceof Error ? err.message : String(err) });
    } finally {
      setSavingSla(false);
    }
  };

  // Sync prefillEvent / prefillEvents if passed after mount
  useEffect(() => {
    if (!prefillEvent && !(prefillEvents && prefillEvents.length > 0)) return;
    const timer = setTimeout(() => {
      const pre =
        prefillEvents && prefillEvents.length > 1
          ? (() => {
              const draft = buildIncidentDraftFromEntries(prefillEvents);
              return {
                title: draft.title,
                description: draft.description,
                severity: draft.severity,
                sourceIp: draft.sourceIp ?? '',
                mitreCsv: '',
                relatedLogIdsCsv: draft.relatedLogIds.join(', '),
                assignee: currentUsername,
              };
            })()
          : buildPrefillValues(prefillEvent ?? prefillEvents![0], currentUsername);
      setTitle(pre.title);
      setDescription(pre.description);
      setSeverity(pre.severity);
      setSourceIp(pre.sourceIp);
      setMitreCsv(pre.mitreCsv);
      setRelatedLogIdsCsv(pre.relatedLogIdsCsv);
      setAssignee(pre.assignee);
      setShowCreateForm(true);
    }, 0);
    return () => clearTimeout(timer);
  }, [prefillEvent, prefillEvents, currentUsername]);

  const handleNotificationDraft = async (inc: IncidentItem, form: NotificationForm) => {
    const request = ++latestDraftRequest.current;
    setDraftingId(inc.incidentId);
    setNotice(null);
    try {
      const draft = await operationsApi.getNotificationDraft(inc.incidentId, form);
      if (request !== latestDraftRequest.current) return;
      setNotificationDraft({ incidentId: inc.incidentId, text: formatNotificationDraft(draft) });
    } catch (err) {
      if (request !== latestDraftRequest.current) return;
      setNotice({ type: 'error', text: err instanceof Error ? err.message : String(err) });
    } finally {
      if (request === latestDraftRequest.current) setDraftingId(null);
    }
  };

  const handleExpand = (inc: IncidentItem) => {
    const next = expandedId === inc.incidentId ? null : inc.incidentId;
    setExpandedId(next);
    setConfirmDeleteId(null);
    if (closingTarget?.incidentId !== next) {
      setClosingTarget(null);
    }
    if (next) {
      setDraftAssignee((prev) => ({ ...prev, [inc.incidentId]: inc.assignee }));
      setDraftTier((prev) => ({ ...prev, [inc.incidentId]: inc.assignedTier ?? '' }));
      setDraftAssignReason((prev) => ({ ...prev, [inc.incidentId]: prev[inc.incidentId] ?? '' }));
      setDraftNote((prev) => ({ ...prev, [inc.incidentId]: prev[inc.incidentId] ?? '' }));
    }
  };

  const handleCreateIncident = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!title.trim()) return;
    setCreating(true);
    setNotice(null);
    try {
      const mitreTechniques = mitreCsv
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const relatedLogIds = relatedLogIdsCsv
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);

      const created = await operationsApi.createIncident({
        title: title.trim(),
        description: description.trim(),
        severity,
        assignee: assignee.trim() || undefined,
        assignedTier: canReassignOthers && createTier ? createTier : undefined,
        sourceIp: sourceIp.trim() || undefined,
        mitreTechniques,
        relatedLogIds,
      });

      setTitle('');
      setDescription('');
      setSourceIp('');
      setMitreCsv('');
      setRelatedLogIdsCsv('');
      setCreateTier('');
      setShowCreateForm(false);
      onClearPrefillEvent();
      setNotice({
        type: 'success',
        text: fmt(dict.incidentsIncidentCaseCreated, { title: created.title }),
      });
      await latestLoad.current();
      if (created.incidentId) {
        setExpandedId(created.incidentId);
        setDraftAssignee((prev) => ({ ...prev, [created.incidentId]: created.assignee }));
        setDraftTier((prev) => ({ ...prev, [created.incidentId]: created.assignedTier ?? '' }));
      }
    } catch (err) {
      setNotice({
        type: 'error',
        text: err instanceof Error ? err.message : 'Unable to create incident',
      });
    } finally {
      setCreating(false);
    }
  };

  const handleAssignSelf = async (inc: IncidentItem) => {
    if (!currentUsername) return;
    setBusyId(inc.incidentId);
    setNotice(null);
    try {
      const updated = await operationsApi.assignIncident(inc.incidentId, {
        assignedTo: currentUsername,
      });
      setDraftAssignee((prev) => ({ ...prev, [inc.incidentId]: updated.assignee }));
      setNotice({
        type: 'success',
        text: fmt(dict.incidentsAssignmentUpdated, { incidentId: inc.incidentId }),
      });
      await latestLoad.current();
    } catch (err) {
      setNotice({ type: 'error', text: err instanceof Error ? err.message : String(err) });
    } finally {
      setBusyId(null);
    }
  };

  const handleAssignAdmin = async (inc: IncidentItem) => {
    setBusyId(inc.incidentId);
    setNotice(null);
    try {
      const nextAssignee = (draftAssignee[inc.incidentId] ?? '').trim();
      const nextTier = (draftTier[inc.incidentId] ?? '').trim();
      const reason = (draftAssignReason[inc.incidentId] ?? '').trim();
      const updated = await operationsApi.assignIncident(inc.incidentId, {
        assignedTo: nextAssignee || undefined,
        clearAssignee: !nextAssignee,
        assignedTier: nextTier || undefined,
        clearTier: !nextTier,
        reason: reason || undefined,
      });
      setDraftAssignee((prev) => ({ ...prev, [inc.incidentId]: updated.assignee }));
      setDraftTier((prev) => ({ ...prev, [inc.incidentId]: updated.assignedTier ?? '' }));
      setDraftAssignReason((prev) => ({ ...prev, [inc.incidentId]: '' }));
      setNotice({
        type: 'success',
        text: fmt(dict.incidentsAssignmentUpdated, { incidentId: inc.incidentId }),
      });
      await latestLoad.current();
    } catch (err) {
      setNotice({ type: 'error', text: err instanceof Error ? err.message : String(err) });
    } finally {
      setBusyId(null);
    }
  };

  const handleTransition = async (
    inc: IncidentItem,
    targetStatus: IncidentStatus,
    resolutionReasonCode?: string,
    note?: string,
  ) => {
    setBusyId(inc.incidentId);
    setNotice(null);
    try {
      await operationsApi.transitionIncident(inc.incidentId, {
        targetStatus,
        resolutionReasonCode: resolutionReasonCode || undefined,
        note: note?.trim() || undefined,
      });
      // Clear the close form only if it still belongs to the action that just finished: the analyst may have opened the
      // form for another case, or another status, while this request was running.
      const openForm = closingTargetRef.current;
      if (openForm?.incidentId === inc.incidentId && openForm.status === targetStatus) {
        setClosingTarget(null);
        setCloseReasonCode('');
        setCloseNote('');
      }
      setNotice({
        type: 'success',
        text: fmt(dict.incidentsTransitionUpdated, {
          incidentId: inc.incidentId,
          status: formatLifecycleStatusLabel(targetStatus, lang),
        }),
      });
      await latestLoad.current();
    } catch (err) {
      setNotice({ type: 'error', text: err instanceof Error ? err.message : String(err) });
    } finally {
      setBusyId(null);
    }
  };

  const handleAddNote = async (inc: IncidentItem) => {
    const content = (draftNote[inc.incidentId] ?? '').trim();
    if (!content) return;
    setBusyId(inc.incidentId);
    setNotice(null);
    try {
      await operationsApi.addIncidentNote(inc.incidentId, { content });
      // Text typed while the request ran is a new draft, not the note that was just saved.
      setDraftNote((prev) =>
        (prev[inc.incidentId] ?? '').trim() === content ? { ...prev, [inc.incidentId]: '' } : prev,
      );
      setNotice({
        type: 'success',
        text: fmt(dict.incidentsNoteAdded, { incidentId: inc.incidentId }),
      });
      await latestLoad.current();
    } catch (err) {
      setNotice({ type: 'error', text: err instanceof Error ? err.message : String(err) });
    } finally {
      setBusyId(null);
    }
  };

  const handleDeleteIncident = async (inc: IncidentItem) => {
    if (confirmDeleteId !== inc.incidentId) {
      setConfirmDeleteId(inc.incidentId);
      return;
    }
    setDeletingId(inc.incidentId);
    setNotice(null);
    try {
      await operationsApi.deleteIncident(inc.incidentId);
      setConfirmDeleteId(null);
      if (expandedId === inc.incidentId) setExpandedId(null);
      setNotice({
        type: 'success',
        text: fmt(dict.incidentsIncidentDeleted, { incidentId: inc.incidentId }),
      });
      await latestLoad.current();
    } catch (err) {
      setNotice({
        type: 'error',
        text:
          err instanceof ApiError && err.status === 403
            ? dict.incidentsAdministratorPrivilegesRequiredToDeleteIncidents
            : err instanceof Error
            ? err.message
            : 'Unable to delete incident',
      });
    } finally {
      setDeletingId(null);
    }
  };

  const handleSendIncidentToAi = (inc: IncidentItem) => {
    if (!onAnalyzeEvent) return;
    const syntheticContext: TumLogEntry = {
      logId: inc.relatedLogIds[0] || inc.incidentId,
      timestampUtc: inc.createdAtUtc,
      eventName: inc.title,
      category: 'SecurityIncident',
      severity:
        inc.severity === 'critical'
          ? 'Critical'
          : inc.severity === 'high'
          ? 'Error'
          : inc.severity === 'medium'
          ? 'Warning'
          : 'Information',
      applicationName: 'TUM-OpenSIEM-Case',
      environment: 'Operations',
      clientIp: inc.sourceIp || '',
      executionDurationMs: 0,
      payloadSanitized: [
        inc.description,
        inc.mitreTechniques.length > 0 ? `MITRE: ${inc.mitreTechniques.join(', ')}` : '',
        inc.notes.length > 0 ? `Notes:\n${inc.notes.map((n) => `- ${n.content}`).join('\n')}` : '',
      ]
        .filter(Boolean)
        .join('\n\n'),
      piiRedactedCount: 0,
      redactedDetails: [],
      securityThreats: inc.mitreTechniques.map((m) => ({
        threatType: m,
        description: inc.title,
        severity: inc.severity,
        confidenceScore: 1,
      })),
      tamperProofHash: '',
      previousEntryHash: '',
      merkleRoot: '',
      correlationId: inc.incidentId,
    };
    onAnalyzeEvent(syntheticContext);
  };

  const incidents = data?.incidents ?? [];
  const reasonCodes =
    data?.resolutionReasonCodes && data.resolutionReasonCodes.length > 0
      ? data.resolutionReasonCodes
      : ['remediated', 'mitigated', 'benign_true_positive', 'false_positive_rule', 'duplicate_case', 'unable_to_reproduce'];

  return (
    <div className="space-y-5">
      {/* 4-column Status & SLA Summary Strip */}
      <section className="dispatch-surface overflow-hidden grid grid-cols-2 lg:grid-cols-4 gap-px bg-[var(--border-hairline)]">
        <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-4 min-w-0">
          <span className="text-xs text-[var(--ink-secondary)]">{dict.incidentsStateNew}</span>
          <div className="text-2xl font-semibold text-[var(--state-critical)] font-tabular mt-1">
            {summaryCounts.open}
          </div>
          <span className="text-[11px] text-[var(--ink-muted)] font-tabular">
            {dict.incidentsAwaitingTriage}
          </span>
        </div>

        <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-4 min-w-0">
          <span className="text-xs text-[var(--ink-secondary)]">
            {dict.incidentsInvestigating}
          </span>
          <div className="text-2xl font-semibold text-[var(--state-warning)] font-tabular mt-1">
            {summaryCounts.investigating}
          </div>
          <span className="text-[11px] text-[var(--ink-muted)] font-tabular">
            {dict.incidentsActiveForensics}
          </span>
        </div>

        <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-4 min-w-0">
          <span className="text-xs text-[var(--ink-secondary)]">
            {dict.incidentsResolved}
          </span>
          <div className="text-2xl font-semibold text-[var(--state-verified)] font-tabular mt-1">
            {summaryCounts.resolved + summaryCounts.falsePositive}
          </div>
          <span className="text-[11px] text-[var(--ink-muted)] font-tabular">
            {dict.incidentsRemediationClosed}
          </span>
        </div>

        <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-4 min-w-0">
          <span className="text-xs text-[var(--ink-secondary)]">
            {dict.incidentsSlaBreachedSummary}
          </span>
          <div className="text-2xl font-semibold text-[var(--state-critical)] font-tabular mt-1">
            {summaryCounts.slaBreached}
          </div>
          <span className="text-[11px] text-[var(--ink-muted)] font-tabular">
            {fmt(dict.incidentsSlaAtRiskSummary, { atRiskCount: summaryCounts.slaAtRisk })}
          </span>
        </div>
      </section>

      {error && (
        <div className="px-4 py-3 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs font-tabular flex items-center gap-2 break-words">
          <AlertCircle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {notice && (
        <div
          className={`px-4 py-3 rounded-[3px] border text-xs font-tabular flex items-start gap-2 break-words ${
            notice.type === 'success'
              ? 'bg-[var(--state-verified-tint)] border-[var(--state-verified-border)] text-[var(--state-verified)]'
              : 'bg-[var(--state-critical-tint)] border-[var(--state-critical-border)] text-[var(--state-critical)]'
          }`}
        >
          {notice.type === 'success' ? (
            <CheckCircle className="w-4 h-4 shrink-0 mt-0.5" />
          ) : (
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
          )}
          <span>{notice.text}</span>
        </div>
      )}

      {/* Filter & Actions Header */}
      <section className="dispatch-surface px-4 py-3 space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2.5">
          {/* Lifecycle State Filter Pills */}
          <div className="flex flex-wrap items-center gap-1 bg-[var(--bg-well)] p-0.5 rounded-[3px] border border-[var(--border-hairline)] max-w-full">
            {(['all', ...LIFECYCLE_FILTER_OPTIONS] as const).map((st) => (
              <button
                key={st}
                type="button"
                onClick={() => setStatusFilter(st)}
                className={`px-2.5 py-1 rounded-[2px] text-[11px] font-tabular cursor-pointer transition-colors ${
                  statusFilter === st
                    ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)] font-semibold'
                    : 'text-[var(--ink-muted)] hover:text-[var(--ink-primary)]'
                }`}
              >
                {st === 'all' ? dict.incidentsAll : formatLifecycleStatusLabel(st, lang)}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {canReadSla && (
              <button
                type="button"
                onClick={handleToggleSlaPanel}
                className="px-2.5 py-1.5 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-xs text-[var(--ink-primary)] inline-flex items-center gap-1.5 cursor-pointer"
              >
                <Sliders className="w-3.5 h-3.5 text-[var(--accent-dispatch)]" />
                <span>{dict.incidentsSlaPolicyButton}</span>
              </button>
            )}

            <button
              type="button"
              onClick={() => void loadIncidents()}
              disabled={loading}
              className="px-2.5 py-1.5 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-xs text-[var(--ink-primary)] inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              <span>{dict.incidentsRefresh}</span>
            </button>

            {canWrite && (
              <button
                type="button"
                onClick={() => setShowCreateForm((v) => !v)}
                className="px-3 py-1.5 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] font-semibold text-xs inline-flex items-center gap-1.5 cursor-pointer transition-colors"
              >
                {showCreateForm ? <X className="w-3.5 h-3.5" /> : <Plus className="w-3.5 h-3.5" />}
                <span>{showCreateForm ? dict.incidentsCloseForm : dict.incidentsNewIncident}</span>
              </button>
            )}
          </div>
        </div>

        {/* Secondary Filters: SLA, Assignee, Tier */}
        <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-[var(--border-hairline)] text-xs">
          <div className="flex items-center gap-1 bg-[var(--bg-well)] p-0.5 rounded-[3px] border border-[var(--border-hairline)]">
            {(['all', ...SLA_FILTER_OPTIONS] as const).map((sl) => (
              <button
                key={sl}
                type="button"
                onClick={() => setSlaFilter(sl)}
                className={`px-2 py-1 rounded-[2px] text-[11px] font-tabular cursor-pointer transition-colors ${
                  slaFilter === sl
                    ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)] font-semibold'
                    : 'text-[var(--ink-muted)] hover:text-[var(--ink-primary)]'
                }`}
              >
                {sl === 'all' ? dict.incidentsSlaAll : formatSlaStatusLabel(sl, lang)}
              </button>
            ))}
          </div>

          <select
            aria-label={dict.incidentsTier}
            value={tierFilter}
            onChange={(e) => setTierFilter(e.target.value as 'all' | IncidentTier)}
            className="px-2.5 py-1.5 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] text-[11px] font-tabular text-[var(--ink-primary)] focus:outline-none"
          >
            <option value="all">{dict.incidentsAllTiers}</option>
            {TIER_OPTIONS.map((t) => (
              <option key={t} value={t}>
                {t}
              </option>
            ))}
          </select>

          <select
            aria-label={dict.incidentsFilterAssignee}
            value={assigneeFilterMode}
            onChange={(e) =>
              setAssigneeFilterMode(e.target.value as 'all' | 'me' | 'unassigned' | 'custom')
            }
            className="px-2.5 py-1.5 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] text-[11px] font-tabular text-[var(--ink-primary)] focus:outline-none"
          >
            <option value="all">{dict.incidentsFilterAssigneeAll}</option>
            {currentUsername && <option value="me">{dict.incidentsFilterAssignedToMe}</option>}
            <option value="unassigned">{dict.incidentsUnassigned}</option>
            <option value="custom">{dict.incidentsAssignee}</option>
          </select>

          {assigneeFilterMode === 'custom' && (
            <input
              type="text"
              value={assigneeFilterInput}
              onChange={(e) => setAssigneeFilterInput(e.target.value)}
              placeholder={dict.incidentsFilterAssigneePlaceholder}
              className="px-2.5 py-1 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-[11px] text-[var(--ink-primary)] focus:outline-none w-36"
            />
          )}
        </div>
      </section>

      {/* SLA Policy Configuration Panel (Admin / Settings Permission) */}
      {showSlaPanel && canReadSla && slaConfig && (
        <section className="dispatch-surface overflow-hidden">
          <div className="px-4 py-3 border-b border-[var(--border-hairline)] flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Clock className="w-4 h-4 text-[var(--accent-dispatch)] shrink-0" />
              <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
                {dict.incidentsSlaPolicyTitle}
              </h2>
            </div>
            <button
              type="button"
              onClick={() => setShowSlaPanel(false)}
              className="p-1 text-[var(--ink-muted)] hover:text-[var(--ink-primary)] cursor-pointer"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          <form onSubmit={(e) => void handleSaveSlaConfig(e)} className="p-4 space-y-3.5 text-xs">
            {!canManageSla && (
              <div className="text-[11px] text-[var(--ink-muted)]">{dict.incidentsSlaReadOnlyPolicy}</div>
            )}

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
              <div>
                <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                  {dict.incidentsSlaAtRiskThreshold}
                </label>
                <input
                  type="number"
                  min={1}
                  max={99}
                  disabled={!canManageSla}
                  value={slaConfig.atRiskThresholdPercent}
                  onChange={(e) =>
                    setSlaConfig((prev) =>
                      prev ? { ...prev, atRiskThresholdPercent: Number(e.target.value) || 80 } : prev,
                    )
                  }
                  className="w-full px-2.5 py-1.5 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)]"
                />
              </div>

              {SEVERITY_ORDER.map((sev) => {
                const target = slaConfig.targets[sev] ?? { responseMinutes: 60, resolutionMinutes: 480 };
                return (
                  <div key={sev} className="p-2.5 rounded-[3px] bg-[var(--bg-well)] border border-[var(--border-hairline)] space-y-2">
                    <span className={`stamp uppercase ${getSeverityStamp(sev)}`}>
                      {formatSeverityLabel(sev, lang)}
                    </span>
                    <div className="grid grid-cols-2 gap-1.5">
                      <div>
                        <label className="block text-[10px] text-[var(--ink-muted)]">
                          {dict.incidentsSlaResponseMins}
                        </label>
                        <input
                          type="number"
                          min={1}
                          max={43200}
                          disabled={!canManageSla}
                          value={target.responseMinutes}
                          onChange={(e) =>
                            setSlaConfig((prev) =>
                              prev
                                ? {
                                    ...prev,
                                    targets: {
                                      ...prev.targets,
                                      [sev]: {
                                        ...target,
                                        responseMinutes: Number(e.target.value) || 1,
                                      },
                                    },
                                  }
                                : prev,
                            )
                          }
                          className="w-full px-2 py-1 bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[2px] font-tabular text-xs text-[var(--ink-primary)]"
                        />
                      </div>
                      <div>
                        <label className="block text-[10px] text-[var(--ink-muted)]">
                          {dict.incidentsSlaResolutionMins}
                        </label>
                        <input
                          type="number"
                          min={1}
                          max={129600}
                          disabled={!canManageSla}
                          value={target.resolutionMinutes}
                          onChange={(e) =>
                            setSlaConfig((prev) =>
                              prev
                                ? {
                                    ...prev,
                                    targets: {
                                      ...prev.targets,
                                      [sev]: {
                                        ...target,
                                        resolutionMinutes: Number(e.target.value) || 1,
                                      },
                                    },
                                  }
                                : prev,
                            )
                          }
                          className="w-full px-2 py-1 bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[2px] font-tabular text-xs text-[var(--ink-primary)]"
                        />
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>

            <div>
              <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                {dict.incidentsSlaReasonCodesLabel}
              </label>
              <input
                type="text"
                disabled={!canManageSla}
                value={slaReasonCodesInput}
                onChange={(e) => setSlaReasonCodesInput(e.target.value)}
                className="w-full px-3 py-1.5 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)]"
              />
            </div>

            {canManageSla && (
              <div className="flex justify-end">
                <button
                  type="submit"
                  disabled={savingSla}
                  className="px-4 py-1.5 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] font-semibold text-xs inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
                >
                  <Save className="w-3.5 h-3.5" />
                  <span>{savingSla ? dict.incidentsSaving : dict.incidentsSlaSavePolicy}</span>
                </button>
              </div>
            )}
          </form>
        </section>
      )}

      {/* Create Incident Form */}
      {showCreateForm && canWrite && (
        <section className="dispatch-surface overflow-hidden">
          <div className="px-4 py-3 border-b border-[var(--border-hairline)] flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Briefcase className="w-4 h-4 text-[var(--accent-dispatch)] shrink-0" />
              <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
                {dict.incidentsCreateSecurityIncidentCase}
              </h2>
            </div>
            {prefillEvent && (
              <div className="flex items-center gap-2">
                <span className="stamp stamp-info">FROM LOG: {prefillEvent.logId.slice(0, 12)}</span>
                <button
                  type="button"
                  onClick={onClearPrefillEvent}
                  className="text-xs text-[var(--ink-muted)] hover:text-[var(--ink-primary)] cursor-pointer"
                >
                  {dict.incidentsClearLink}
                </button>
              </div>
            )}
          </div>

          <form onSubmit={(e) => void handleCreateIncident(e)} className="p-4 space-y-3.5 text-xs">
            <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
              <div className="md:col-span-5">
                <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                  {dict.incidentsIncidentTitle} *
                </label>
                <input
                  type="text"
                  required
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  placeholder={dict.incidentsEGSuspectedSQLInjectionAttempt}
                  className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs text-[var(--ink-primary)] focus:outline-none"
                />
              </div>

              <div className="md:col-span-2">
                <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                  {dict.incidentsSeverity}
                </label>
                <select
                  value={severity}
                  onChange={(e) => setSeverity(e.target.value as IncidentSeverity)}
                  className="w-full px-2.5 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs text-[var(--ink-primary)] focus:outline-none"
                >
                  <option value="critical">{dict.incidentsSeverityCritical}</option>
                  <option value="high">{dict.incidentsSeverityHigh}</option>
                  <option value="medium">{dict.incidentsSeverityMedium}</option>
                  <option value="low">{dict.incidentsSeverityLow}</option>
                </select>
              </div>

              <div className="md:col-span-3">
                <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                  {dict.incidentsAssignee}
                </label>
                <input
                  type="text"
                  value={assignee}
                  onChange={(e) => setAssignee(e.target.value)}
                  readOnly={!canReassignOthers}
                  placeholder={currentUsername || 'analyst'}
                  className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none disabled:opacity-60"
                />
              </div>

              {canReassignOthers && (
                <div className="md:col-span-2">
                  <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                    {dict.incidentsTier}
                  </label>
                  <select
                    value={createTier}
                    onChange={(e) => setCreateTier(e.target.value)}
                    className="w-full px-2.5 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none"
                  >
                    <option value="">{dict.incidentsTierNone}</option>
                    {TIER_OPTIONS.map((t) => (
                      <option key={t} value={t}>
                        {t}
                      </option>
                    ))}
                  </select>
                </div>
              )}
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              <div>
                <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                  {dict.incidentsSourceIP}
                </label>
                <input
                  type="text"
                  value={sourceIp}
                  onChange={(e) => setSourceIp(e.target.value)}
                  placeholder="203.0.113.45"
                  className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none"
                />
              </div>
              <div>
                <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                  {dict.incidentsMitreTechniquesCommaSeparated}
                </label>
                <input
                  type="text"
                  value={mitreCsv}
                  onChange={(e) => setMitreCsv(e.target.value)}
                  placeholder="T1190, T1059"
                  className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none"
                />
              </div>
              <div>
                <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                  {dict.incidentsRelatedLogIdsCommaSeparated}
                </label>
                <input
                  type="text"
                  value={relatedLogIdsCsv}
                  onChange={(e) => setRelatedLogIdsCsv(e.target.value)}
                  placeholder="log-uuid-1, log-uuid-2"
                  className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none"
                />
              </div>
            </div>

            <div>
              <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                {dict.incidentsDescriptionInitialEvidence}
              </label>
              <textarea
                rows={4}
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder={dict.incidentsRecordObservedEvidenceAndTriageContext}
                className="w-full p-3 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none leading-relaxed"
              />
            </div>

            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setShowCreateForm(false)}
                className="px-3.5 py-2 rounded-[3px] bg-[var(--bg-elevated)] border border-[var(--border-strong)] text-xs text-[var(--ink-secondary)] cursor-pointer"
              >
                {dict.incidentsCancel}
              </button>
              <button
                type="submit"
                disabled={creating}
                className="px-4 py-2 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] font-semibold text-xs cursor-pointer disabled:opacity-50"
              >
                {creating ? dict.incidentsCreatingCase : dict.incidentsCreateIncidentCase}
              </button>
            </div>
          </form>
        </section>
      )}

      {/* Incident List */}
      <section className="dispatch-surface overflow-hidden">
        <div className="px-4 py-3 border-b border-[var(--border-hairline)] flex items-center justify-between gap-2">
          <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
            {fmt(dict.incidentsSecurityIncidentTriageQueue, { incidentsCount: incidents.length })}
          </h2>
        </div>

        <div className="divide-y divide-[var(--border-hairline)]">
          {incidents.length === 0 ? (
            <div className="py-12 px-6 text-center text-xs text-[var(--ink-muted)]">
              {loading ? dict.incidentsLoadingIncidentCases : dict.incidentsNoIncidentCasesInThisFilter}
            </div>
          ) : (
            incidents.map((inc) => {
              const isExpanded = expandedId === inc.incidentId;
              const isConfirmDelete = confirmDeleteId === inc.incidentId;
              const isBusy = busyId === inc.incidentId;
              const currentAssigneeDraft = draftAssignee[inc.incidentId] ?? inc.assignee;
              const currentTierDraft = draftTier[inc.incidentId] ?? (inc.assignedTier ?? '');
              const currentAssignReasonDraft = draftAssignReason[inc.incidentId] ?? '';
              const currentNoteDraft = draftNote[inc.incidentId] ?? '';
              const canAnalystSelfAssign =
                canWrite &&
                Boolean(currentUsername) &&
                (!inc.assignee || inc.assignee.toLowerCase() === currentUsername.toLowerCase());
              const isClosingThis = closingTarget?.incidentId === inc.incidentId;

              return (
                <div key={inc.incidentId}>
                  <button
                    type="button"
                    onClick={() => handleExpand(inc)}
                    aria-expanded={isExpanded}
                    className={`w-full text-left px-4 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2.5 cursor-pointer transition-colors ${
                      isExpanded ? 'bg-[var(--bg-elevated)]' : 'hover:bg-[var(--bg-elevated)]/60'
                    }`}
                  >
                    <div className="flex items-start gap-2 min-w-0 flex-1">
                      {isExpanded ? (
                        <ChevronDown className="w-4 h-4 text-[var(--accent-dispatch)] shrink-0 mt-0.5" />
                      ) : (
                        <ChevronRight className="w-4 h-4 text-[var(--ink-muted)] shrink-0 mt-0.5" />
                      )}
                      <div className="min-w-0">
                        <div className="text-xs font-semibold text-[var(--ink-primary)] leading-snug break-words">
                          {inc.title}
                        </div>
                        <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 mt-1 font-tabular text-[11px] text-[var(--ink-muted)]">
                          <span>{inc.incidentId}</span>
                          {inc.sourceIp && <span className="text-[var(--ink-secondary)]">IP: {inc.sourceIp}</span>}
                          <span>
                            {dict.incidentsAssignee2}{' '}
                            <strong className="text-[var(--ink-primary)] font-medium">
                              {inc.assignee || dict.incidentsUnassigned}
                            </strong>
                          </span>
                          {inc.assignedTier && (
                            <span className="stamp stamp-info">{inc.assignedTier}</span>
                          )}
                          <span>{formatUtcShort(inc.updatedAtUtc)}</span>
                        </div>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5 pl-6 sm:pl-0 shrink-0">
                      {inc.category && (
                        <span className="stamp stamp-info uppercase">
                          {inc.category === 'SELF_MONITORING'
                            ? dict.incidentsCategorySelfMonitoring
                            : inc.category}
                        </span>
                      )}
                      {inc.sla && (
                        <span
                          className={`stamp inline-flex items-center gap-1 font-tabular ${getSlaStampClass(
                            inc.sla.status,
                          )}`}
                        >
                          <Clock className="w-3 h-3" />
                          <span>
                            {formatSlaStatusLabel(inc.sla.status, lang)} · {formatSlaTimeLabel(inc.sla, lang)}
                          </span>
                        </span>
                      )}
                      <span className={`stamp uppercase ${getSeverityStamp(inc.severity)}`}>
                        {formatSeverityLabel(inc.severity, lang)}
                      </span>
                      <span className={`stamp uppercase ${getStatusStamp(inc.status)}`}>
                        {formatLifecycleStatusLabel(inc.status, lang)}
                      </span>
                    </div>
                  </button>

                  {isExpanded && (
                    <div className="px-4 py-4 bg-[var(--bg-well)] border-t border-[var(--border-hairline)] space-y-4 text-xs">
                      {/* SLA Status Strip */}
                      {inc.sla && (
                        <div className="p-3 rounded-[3px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] flex flex-wrap items-center justify-between gap-3 font-tabular text-[11px]">
                          <div className="flex flex-wrap items-center gap-3">
                            <span>
                              <span className="text-[var(--ink-muted)]">{dict.incidentsSlaResponseDue}: </span>
                              <strong className="text-[var(--ink-primary)]">
                                {formatUtcShort(inc.sla.responseDueUtc)}
                              </strong>{' '}
                              <span className={`stamp ${getSlaStampClass(inc.sla.responseStatus)}`}>
                                {formatSlaStatusLabel(inc.sla.responseStatus, lang)}
                              </span>
                            </span>
                            <span>
                              <span className="text-[var(--ink-muted)]">{dict.incidentsSlaResolutionDue}: </span>
                              <strong className="text-[var(--ink-primary)]">
                                {formatUtcShort(inc.sla.resolutionDueUtc)}
                              </strong>{' '}
                              <span className={`stamp ${getSlaStampClass(inc.sla.resolutionStatus)}`}>
                                {formatSlaStatusLabel(inc.sla.resolutionStatus, lang)}
                              </span>
                            </span>
                          </div>
                          {inc.sla.breachEscalated && (
                            <span className="stamp stamp-critical">{dict.incidentsSlaEscalated}</span>
                          )}
                        </div>
                      )}

                      {inc.resolutionReasonCode && (
                        <div className="px-3 py-2 rounded-[3px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] flex flex-wrap items-center gap-2 text-[11px] font-tabular">
                          <span className="stamp stamp-verified">
                            {fmt(dict.incidentsResolvedWithReason, {
                              reason: formatReasonCodeLabel(inc.resolutionReasonCode, lang),
                            })}
                          </span>
                          {inc.resolvedBy && <span className="text-[var(--ink-muted)]">{inc.resolvedBy}</span>}
                          {inc.resolvedAtUtc && (
                            <span className="text-[var(--ink-muted)]">{formatUtcShort(inc.resolvedAtUtc)}</span>
                          )}
                        </div>
                      )}

                      {inc.description && (
                        <div>
                          <span className="text-[11px] text-[var(--ink-muted)] block mb-1">
                            {dict.incidentsIncidentDetails}
                          </span>
                          <pre className="p-3 rounded-[2px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] font-tabular text-xs text-[var(--ink-primary)] whitespace-pre-wrap break-words">
                            {inc.description}
                          </pre>
                        </div>
                      )}

                      {/* MITRE & Related Logs */}
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                        <div>
                          <span className="text-[11px] text-[var(--ink-muted)] block mb-1">
                            {dict.incidentsMitreLabel}
                          </span>
                          {inc.mitreTechniques.length > 0 ? (
                            <div className="flex flex-wrap gap-1.5">
                              {inc.mitreTechniques.map((m) => (
                                <span key={m} className="stamp stamp-warning">
                                  {m}
                                </span>
                              ))}
                            </div>
                          ) : (
                            <span className="font-tabular text-[11px] text-[var(--ink-muted)]">—</span>
                          )}
                        </div>

                        <div>
                          <span className="text-[11px] text-[var(--ink-muted)] block mb-1">
                            {dict.incidentsRelatedLogsLabel}
                          </span>
                          {inc.relatedLogIds.length > 0 ? (
                            <div className="flex flex-wrap gap-1.5">
                              {inc.relatedLogIds.map((logId) => (
                                <span key={logId} className="stamp stamp-info break-all">
                                  {logId}
                                </span>
                              ))}
                            </div>
                          ) : (
                            <span className="font-tabular text-[11px] text-[var(--ink-muted)]">—</span>
                          )}
                        </div>
                      </div>

                      {/* Workflow Controls: Lifecycle Transitions + Assignment */}
                      <div className="p-3.5 rounded-[3px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] space-y-4">
                        {canWrite ? (
                          <>
                            {/* Allowed State Transition Buttons */}
                            <div className="space-y-2">
                              <span className="text-[11px] text-[var(--ink-secondary)] block">
                                {dict.incidentsLifecycleActions}
                              </span>
                              <div className="flex flex-wrap items-center gap-2">
                                {inc.allowedNextStatuses.includes('investigating') && (
                                  <button
                                    type="button"
                                    disabled={isBusy}
                                    onClick={() => void handleTransition(inc, 'investigating')}
                                    className="px-3 py-1.5 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] font-semibold text-xs inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
                                  >
                                    {inc.status === 'resolved' || inc.status === 'false_positive' ? (
                                      <RotateCcw className="w-3.5 h-3.5" />
                                    ) : (
                                      <Play className="w-3.5 h-3.5" />
                                    )}
                                    <span>
                                      {inc.status === 'resolved' || inc.status === 'false_positive'
                                        ? dict.incidentsReopenCase
                                        : dict.incidentsStartInvestigation}
                                    </span>
                                  </button>
                                )}

                                {inc.allowedNextStatuses.includes('resolved') && (
                                  <button
                                    type="button"
                                    disabled={isBusy}
                                    onClick={() => {
                                      setClosingTarget({ incidentId: inc.incidentId, status: 'resolved' });
                                      setCloseReasonCode(reasonCodes[0] ?? 'remediated');
                                      setCloseNote('');
                                    }}
                                    className="px-3 py-1.5 rounded-[3px] bg-[var(--state-verified-tint)] hover:bg-[var(--state-verified)] hover:text-[var(--bg-ground)] text-[var(--state-verified)] border border-[var(--state-verified-border)] font-semibold text-xs inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
                                  >
                                    <ShieldCheck className="w-3.5 h-3.5" />
                                    <span>{dict.incidentsResolveCase}</span>
                                  </button>
                                )}

                                {inc.allowedNextStatuses.includes('false_positive') && (
                                  <button
                                    type="button"
                                    disabled={isBusy}
                                    onClick={() => {
                                      setClosingTarget({ incidentId: inc.incidentId, status: 'false_positive' });
                                      setCloseReasonCode(
                                        reasonCodes.includes('false_positive_rule')
                                          ? 'false_positive_rule'
                                          : reasonCodes[0] ?? '',
                                      );
                                      setCloseNote('');
                                    }}
                                    className="px-3 py-1.5 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-[var(--ink-primary)] font-semibold text-xs inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
                                  >
                                    <Ban className="w-3.5 h-3.5" />
                                    <span>{dict.incidentsMarkFalsePositive}</span>
                                  </button>
                                )}
                              </div>

                              {/* Reason Picker on Close */}
                              {isClosingThis && closingTarget && (
                                <div className="mt-2 p-3 rounded-[3px] bg-[var(--bg-well)] border border-[var(--border-strong)] space-y-2.5">
                                  <div className="flex items-center justify-between gap-2">
                                    <span className="font-semibold text-[var(--ink-primary)]">
                                      {fmt(dict.incidentsCloseCaseTitle, {
                                        targetState: formatLifecycleStatusLabel(closingTarget.status, lang),
                                      })}
                                    </span>
                                    <button
                                      type="button"
                                      onClick={() => setClosingTarget(null)}
                                      className="text-[var(--ink-muted)] hover:text-[var(--ink-primary)] cursor-pointer"
                                    >
                                      <X className="w-3.5 h-3.5" />
                                    </button>
                                  </div>
                                  <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                                    <div>
                                      <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                                        {dict.incidentsResolutionReason} *
                                      </label>
                                      <select
                                        value={closeReasonCode}
                                        onChange={(e) => setCloseReasonCode(e.target.value)}
                                        className="w-full px-2.5 py-2 bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px] text-xs text-[var(--ink-primary)]"
                                      >
                                        <option value="">{dict.incidentsSelectResolutionReason}</option>
                                        {reasonCodes.map((code) => (
                                          <option key={code} value={code}>
                                            {formatReasonCodeLabel(code, lang)}
                                          </option>
                                        ))}
                                      </select>
                                    </div>
                                    <div>
                                      <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                                        {dict.incidentsClosingNoteOptional}
                                      </label>
                                      <input
                                        type="text"
                                        value={closeNote}
                                        onChange={(e) => setCloseNote(e.target.value)}
                                        placeholder={dict.incidentsAddInvestigationFindingsContainmentStepsOr}
                                        className="w-full px-2.5 py-2 bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px] text-xs text-[var(--ink-primary)]"
                                      />
                                    </div>
                                  </div>
                                  <div className="flex justify-end gap-2">
                                    <button
                                      type="button"
                                      onClick={() => setClosingTarget(null)}
                                      className="px-3 py-1.5 rounded-[3px] bg-[var(--bg-elevated)] border border-[var(--border-strong)] text-xs text-[var(--ink-secondary)] cursor-pointer"
                                    >
                                      {dict.incidentsCancel}
                                    </button>
                                    <button
                                      type="button"
                                      disabled={!closeReasonCode || isBusy}
                                      onClick={() =>
                                        void handleTransition(inc, closingTarget.status, closeReasonCode, closeNote)
                                      }
                                      className="px-3.5 py-1.5 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] font-semibold text-xs cursor-pointer disabled:opacity-50"
                                    >
                                      {dict.incidentsConfirmClose}
                                    </button>
                                  </div>
                                </div>
                              )}
                            </div>

                            {/* Assignment Controls */}
                            <div className="pt-3 border-t border-[var(--border-hairline)] space-y-2.5">
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <span className="text-[11px] text-[var(--ink-secondary)]">
                                  {dict.incidentsAssignee} &amp; {dict.incidentsTier}
                                </span>
                                {canAnalystSelfAssign &&
                                  inc.assignee.toLowerCase() !== currentUsername.toLowerCase() && (
                                    <button
                                      type="button"
                                      disabled={isBusy}
                                      onClick={() => void handleAssignSelf(inc)}
                                      className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-[11px] text-[var(--ink-primary)] inline-flex items-center gap-1 cursor-pointer disabled:opacity-50"
                                    >
                                      <UserCheck className="w-3.5 h-3.5 text-[var(--accent-dispatch)]" />
                                      <span>{dict.incidentsAssignToMe}</span>
                                    </button>
                                  )}
                              </div>

                              {canReassignOthers ? (
                                <div className="grid grid-cols-1 md:grid-cols-12 gap-2.5 items-end">
                                  <div className="md:col-span-4">
                                    <label className="block text-[11px] text-[var(--ink-muted)] mb-1">
                                      {dict.incidentsAssignee}
                                    </label>
                                    <input
                                      type="text"
                                      value={currentAssigneeDraft}
                                      onChange={(e) =>
                                        setDraftAssignee((prev) => ({
                                          ...prev,
                                          [inc.incidentId]: e.target.value,
                                        }))
                                      }
                                      placeholder={dict.incidentsUnassigned}
                                      className="w-full px-2.5 py-1.5 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)]"
                                    />
                                  </div>
                                  <div className="md:col-span-2">
                                    <label className="block text-[11px] text-[var(--ink-muted)] mb-1">
                                      {dict.incidentsTier}
                                    </label>
                                    <select
                                      value={currentTierDraft}
                                      onChange={(e) =>
                                        setDraftTier((prev) => ({
                                          ...prev,
                                          [inc.incidentId]: e.target.value,
                                        }))
                                      }
                                      className="w-full px-2 py-1.5 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)]"
                                    >
                                      <option value="">{dict.incidentsTierNone}</option>
                                      {TIER_OPTIONS.map((t) => (
                                        <option key={t} value={t}>
                                          {t}
                                        </option>
                                      ))}
                                    </select>
                                  </div>
                                  <div className="md:col-span-4">
                                    <label className="block text-[11px] text-[var(--ink-muted)] mb-1">
                                      {dict.incidentsAssignReason}
                                    </label>
                                    <input
                                      type="text"
                                      value={currentAssignReasonDraft}
                                      onChange={(e) =>
                                        setDraftAssignReason((prev) => ({
                                          ...prev,
                                          [inc.incidentId]: e.target.value,
                                        }))
                                      }
                                      placeholder={dict.incidentsAssignReasonPlaceholder}
                                      className="w-full px-2.5 py-1.5 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] text-xs text-[var(--ink-primary)]"
                                    />
                                  </div>
                                  <div className="md:col-span-2">
                                    <button
                                      type="button"
                                      disabled={isBusy}
                                      onClick={() => void handleAssignAdmin(inc)}
                                      className="w-full px-3 py-1.5 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-xs font-semibold text-[var(--ink-primary)] cursor-pointer disabled:opacity-50"
                                    >
                                      {dict.incidentsAssignButton}
                                    </button>
                                  </div>
                                </div>
                              ) : (
                                <p className="text-[11px] text-[var(--ink-muted)]">
                                  {dict.incidentsAssignSelfOnlyHint}
                                </p>
                              )}
                            </div>
                          </>
                        ) : (
                          <div className="text-[11px] font-tabular text-[var(--ink-muted)]">
                            {dict.incidentsReadOnlyAccessIncidentsReadIncidents}
                          </div>
                        )}
                      </div>

                      {/* Assignment Audit History */}
                      {inc.assignmentHistory.length > 0 && (
                        <div className="space-y-1.5">
                          <span className="text-[11px] text-[var(--ink-muted)] block">
                            {fmt(dict.incidentsAssignmentHistory, { count: inc.assignmentHistory.length })}
                          </span>
                          <div className="divide-y divide-[var(--border-hairline)] border border-[var(--border-hairline)] rounded-[2px] bg-[var(--bg-surface)] font-tabular text-[11px]">
                            {inc.assignmentHistory.map((h) => (
                              <div key={h.auditId} className="px-3 py-1.5 flex flex-wrap items-center justify-between gap-2">
                                <span className="text-[var(--ink-primary)]">
                                  <strong>{h.actor}</strong>:{' '}
                                  {h.fromAssignee || dict.incidentsUnassigned}
                                  {h.fromTier ? ` [${h.fromTier}]` : ''} →{' '}
                                  {h.toAssignee || dict.incidentsUnassigned}
                                  {h.toTier ? ` [${h.toTier}]` : ''}
                                  {h.reason ? ` — ${h.reason}` : ''}
                                </span>
                                <span className="text-[10px] text-[var(--ink-muted)]">
                                  {formatUtcShort(h.changedAtUtc)}
                                </span>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}

                      {/* Append-Only Investigation Notes Timeline */}
                      <div className="space-y-2">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="text-[11px] text-[var(--ink-muted)]">
                            {fmt(dict.incidentsTriageNotesTimeline, { notesCount: inc.notes.length })}
                          </span>
                          <span className="text-[10px] text-[var(--ink-muted)]">
                            {dict.incidentsNotesAppendOnlyHint}
                          </span>
                        </div>
                        {inc.notes.length > 0 ? (
                          <div className="divide-y divide-[var(--border-hairline)] border border-[var(--border-hairline)] rounded-[2px] bg-[var(--bg-surface)]">
                            {inc.notes.map((n, idx) => (
                              <div key={n.noteId ?? `${inc.incidentId}-note-${idx}`} className="px-3 py-2 space-y-0.5">
                                <div className="flex items-center justify-between gap-2 font-tabular text-[10px] text-[var(--ink-muted)]">
                                  <span>{n.author || 'Operator'}</span>
                                  <span>{formatUtcShort(n.timestampUtc)}</span>
                                </div>
                                <p className="text-xs text-[var(--ink-primary)] whitespace-pre-wrap break-words">
                                  {n.content}
                                </p>
                              </div>
                            ))}
                          </div>
                        ) : (
                          <div className="px-3 py-2 border border-[var(--border-hairline)] rounded-[2px] bg-[var(--bg-surface)] text-[11px] text-[var(--ink-muted)]">
                            {dict.incidentsNoNotesYet}
                          </div>
                        )}

                        {canWrite && (
                          <div className="space-y-2 pt-1">
                            <label className="block text-[11px] text-[var(--ink-secondary)] inline-flex items-center gap-1">
                              <MessageSquarePlus className="w-3.5 h-3.5 text-[var(--accent-dispatch)]" />
                              <span>{dict.incidentsAppendTriageNote}</span>
                            </label>
                            <div className="flex flex-col sm:flex-row gap-2">
                              <textarea
                                rows={2}
                                value={currentNoteDraft}
                                onChange={(e) =>
                                  setDraftNote((prev) => ({ ...prev, [inc.incidentId]: e.target.value }))
                                }
                                placeholder={dict.incidentsAddInvestigationFindingsContainmentStepsOr}
                                className="flex-1 p-2.5 bg-[var(--bg-surface)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs text-[var(--ink-primary)] focus:outline-none"
                              />
                              <button
                                type="button"
                                disabled={isBusy || !currentNoteDraft.trim()}
                                onClick={() => void handleAddNote(inc)}
                                className="self-end px-3.5 py-2 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] font-semibold text-xs inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
                              >
                                <MessageSquarePlus className="w-3.5 h-3.5" />
                                <span>{dict.incidentsAddNoteButton}</span>
                              </button>
                            </div>
                          </div>
                        )}
                      </div>

                      {/* Secondary Actions: AI, Notification Drafts, Delete */}
                      <div className="flex flex-wrap items-center justify-between gap-2 pt-3 border-t border-[var(--border-hairline)]">
                        <div className="flex flex-wrap items-center gap-2">
                          {onAnalyzeEvent && (
                            <button
                              type="button"
                              onClick={() => handleSendIncidentToAi(inc)}
                              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[3px] text-xs font-medium bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] hover:border-[var(--accent-dispatch)] text-[var(--ink-primary)] transition-colors cursor-pointer"
                            >
                              <Cpu className="w-3.5 h-3.5 text-[var(--accent-dispatch)] shrink-0" />
                              <span>{dict.incidentsAnalyzeWithAI}</span>
                            </button>
                          )}

                          {(['pdpa', 'csa'] as const).map((form) => (
                            <button
                              key={form}
                              type="button"
                              onClick={() => void handleNotificationDraft(inc, form)}
                              disabled={draftingId === inc.incidentId}
                              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[3px] text-xs font-medium bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] hover:border-[var(--accent-dispatch)] text-[var(--ink-primary)] transition-colors cursor-pointer disabled:opacity-50"
                            >
                              <FileText className="w-3.5 h-3.5 text-[var(--accent-dispatch)] shrink-0" />
                              <span>
                                {form === 'pdpa' ? dict.incidentsPDPCNoticeDraft : dict.incidentsNCSANoticeDraft}
                              </span>
                            </button>
                          ))}

                          {canDelete && (
                            <>
                              {isConfirmDelete && (
                                <button
                                  type="button"
                                  onClick={() => setConfirmDeleteId(null)}
                                  className="px-2.5 py-1.5 rounded-[3px] bg-[var(--bg-elevated)] border border-[var(--border-strong)] text-xs text-[var(--ink-secondary)] cursor-pointer"
                                >
                                  {dict.incidentsCancel}
                                </button>
                              )}
                              <button
                                type="button"
                                onClick={() => void handleDeleteIncident(inc)}
                                disabled={deletingId === inc.incidentId}
                                className={`px-3 py-1.5 rounded-[3px] text-xs font-semibold inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50 ${
                                  isConfirmDelete
                                    ? 'bg-[var(--state-critical)] text-[var(--bg-ground)]'
                                    : 'bg-[var(--state-critical-tint)] hover:bg-[var(--state-critical)] hover:text-[var(--bg-ground)] text-[var(--state-critical)] border border-[var(--state-critical-border)]'
                                }`}
                              >
                                <Trash2 className="w-3.5 h-3.5" />
                                <span>
                                  {isConfirmDelete ? dict.incidentsConfirmDelete : dict.incidentsDelete}
                                </span>
                              </button>
                            </>
                          )}
                        </div>
                      </div>

                      {notificationDraft?.incidentId === inc.incidentId && (
                        <div className="space-y-2 pt-2 border-t border-[var(--border-hairline)]">
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-[11px] text-[var(--ink-secondary)]">
                              {dict.incidentsDraftToCopyIntoTheAuthority}
                            </span>
                            <div className="flex items-center gap-2">
                              <button
                                type="button"
                                onClick={() => void navigator.clipboard.writeText(notificationDraft.text)}
                                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-[3px] bg-[var(--bg-elevated)] border border-[var(--border-strong)] text-xs text-[var(--ink-primary)] cursor-pointer"
                              >
                                <Copy className="w-3.5 h-3.5" />
                                <span>{dict.incidentsCopy}</span>
                              </button>
                              <button
                                type="button"
                                onClick={() => setNotificationDraft(null)}
                                aria-label={dict.incidentsCloseDraft}
                                className="p-1 rounded-[3px] text-[var(--ink-secondary)] cursor-pointer"
                              >
                                <X className="w-3.5 h-3.5" />
                              </button>
                            </div>
                          </div>
                          <textarea
                            readOnly
                            rows={14}
                            value={notificationDraft.text}
                            aria-label={dict.incidentsNotificationDraft}
                            className="w-full p-2.5 bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none"
                          />
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>
      </section>
    </div>
  );
};
