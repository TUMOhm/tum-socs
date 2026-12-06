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
} from '../../api/operationsApi';
import type { TumLogEntry } from '../../types/siem';
import type { UserProfile } from '../../types/auth';
import type { Language } from '../../i18n/translations';
import { hasPermission, PERMISSIONS } from '../../utils/permissions';
import { buildIncidentDraftFromEntries } from '../explorer/explorerState';

interface IncidentsViewProps {
  lang: Language;
  user: UserProfile | null;
  prefillEvent: TumLogEntry | null;
  prefillEvents?: TumLogEntry[];
  onClearPrefillEvent: () => void;
  onAnalyzeEvent?: (event: TumLogEntry) => void;
}

const STATUS_OPTIONS: IncidentStatus[] = [
  'open',
  'investigating',
  'contained',
  'resolved',
  'false_positive',
];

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

function formatStatusLabel(status: string, isTh: boolean): string {
  switch (status.toLowerCase()) {
    case 'open':
      return isTh ? 'เปิดเคส (Open)' : 'Open';
    case 'investigating':
      return isTh ? 'กำลังสืบสวน (Investigating)' : 'Investigating';
    case 'contained':
      return isTh ? 'ควบคุมวงจำกัด (Contained)' : 'Contained';
    case 'resolved':
      return isTh ? 'ปิดเคสแล้ว (Resolved)' : 'Resolved';
    case 'false_positive':
      return isTh ? 'แจ้งเตือนลวง (False Positive)' : 'False Positive';
    default:
      return status;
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
  const isTh = lang === 'th';
  const canWrite = hasPermission(user, PERMISSIONS.INCIDENTS_WRITE);
  const canDelete = hasPermission(user, PERMISSIONS.INCIDENTS_DELETE);
  const defaultAssignee = user?.username ?? '';

  const [data, setData] = useState<IncidentsListResult | null>(null);
  const [summaryCounts, setSummaryCounts] = useState<{
    open: number;
    investigating: number;
    contained: number;
    resolved: number;
  }>({ open: 0, investigating: 0, contained: 0, resolved: 0 });
  const [statusFilter, setStatusFilter] = useState<'all' | IncidentStatus>('all');
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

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
        assignee: defaultAssignee,
      };
    }
    if (prefillEvent) return buildPrefillValues(prefillEvent, defaultAssignee);
    return null;
  })();

  // Create form state
  const [showCreateForm, setShowCreateForm] = useState<boolean>(() => Boolean(initialPrefill) && canWrite);
  const [title, setTitle] = useState<string>(() => initialPrefill?.title ?? '');
  const [description, setDescription] = useState<string>(() => initialPrefill?.description ?? '');
  const [severity, setSeverity] = useState<IncidentSeverity>(() => initialPrefill?.severity ?? 'high');
  const [assignee, setAssignee] = useState<string>(() => defaultAssignee);
  const [sourceIp, setSourceIp] = useState<string>(() => initialPrefill?.sourceIp ?? '');
  const [mitreCsv, setMitreCsv] = useState<string>(() => initialPrefill?.mitreCsv ?? '');
  const [relatedLogIdsCsv, setRelatedLogIdsCsv] = useState<string>(() => initialPrefill?.relatedLogIdsCsv ?? '');
  const [creating, setCreating] = useState<boolean>(false);

  // Expanded & inline triage draft state
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [draftStatus, setDraftStatus] = useState<Record<string, IncidentStatus>>({});
  const [draftAssignee, setDraftAssignee] = useState<Record<string, string>>({});
  const [draftNote, setDraftNote] = useState<Record<string, string>>({});
  const [savingId, setSavingId] = useState<string | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [notificationDraft, setNotificationDraft] = useState<{ incidentId: string; text: string } | null>(null);
  const [draftingId, setDraftingId] = useState<string | null>(null);
  // Only the latest draft request may update the panel or the loading marker; earlier ones finish silently.
  const latestDraftRequest = useRef(0);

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
                assignee: defaultAssignee,
              };
            })()
          : buildPrefillValues(prefillEvent ?? prefillEvents![0], defaultAssignee);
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
  }, [prefillEvent, prefillEvents, defaultAssignee]);

  const loadIncidents = useCallback(async (filter: 'all' | IncidentStatus) => {
    setLoading(true);
    setError(null);
    try {
      const res = await operationsApi.getIncidents(filter === 'all' ? undefined : filter);
      setData(res);
      if (filter === 'all') {
        setSummaryCounts({
          open: res.openCount,
          investigating: res.investigatingCount,
          contained: res.containedCount,
          resolved: res.resolvedCount,
        });
      } else {
        // Also refresh summary counts without filter when filtered
        const allRes = await operationsApi.getIncidents();
        setSummaryCounts({
          open: allRes.openCount,
          investigating: allRes.investigatingCount,
          contained: allRes.containedCount,
          resolved: allRes.resolvedCount,
        });
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load incidents');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const timer = setTimeout(() => {
      void loadIncidents(statusFilter);
    }, 0);
    return () => clearTimeout(timer);
  }, [statusFilter, loadIncidents]);

  const handleExpand = (inc: IncidentItem) => {
    const next = expandedId === inc.incidentId ? null : inc.incidentId;
    setExpandedId(next);
    setConfirmDeleteId(null);
    if (next) {
      setDraftStatus((prev) => ({ ...prev, [inc.incidentId]: inc.status }));
      setDraftAssignee((prev) => ({ ...prev, [inc.incidentId]: inc.assignee }));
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
        status: 'open',
        assignee: assignee.trim() || undefined,
        sourceIp: sourceIp.trim() || undefined,
        mitreTechniques,
        relatedLogIds,
      });

      setTitle('');
      setDescription('');
      setSourceIp('');
      setMitreCsv('');
      setRelatedLogIdsCsv('');
      setShowCreateForm(false);
      onClearPrefillEvent();
      setNotice({
        type: 'success',
        text: isTh
          ? `สร้างเคสเหตุการณ์ "${created.title}" เรียบร้อยแล้ว`
          : `Incident case "${created.title}" created.`,
      });
      await loadIncidents(statusFilter);
      if (created.incidentId) {
        setExpandedId(created.incidentId);
        setDraftStatus((prev) => ({ ...prev, [created.incidentId]: created.status }));
        setDraftAssignee((prev) => ({ ...prev, [created.incidentId]: created.assignee }));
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

  const handleSaveTriage = async (inc: IncidentItem) => {
    setSavingId(inc.incidentId);
    setNotice(null);
    try {
      const noteText = (draftNote[inc.incidentId] ?? '').trim();
      await operationsApi.updateIncident(inc.incidentId, {
        status: draftStatus[inc.incidentId] ?? inc.status,
        assignee: draftAssignee[inc.incidentId] ?? inc.assignee,
        ...(noteText ? { appendNote: noteText } : {}),
      });
      setDraftNote((prev) => ({ ...prev, [inc.incidentId]: '' }));
      setNotice({
        type: 'success',
        text: isTh
          ? `อัปเดตเคส ${inc.incidentId} เรียบร้อยแล้ว`
          : `Incident ${inc.incidentId} updated.`,
      });
      await loadIncidents(statusFilter);
    } catch (err) {
      setNotice({
        type: 'error',
        text: err instanceof Error ? err.message : 'Unable to update incident',
      });
    } finally {
      setSavingId(null);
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
        text: isTh ? `ลบเคส ${inc.incidentId} เรียบร้อยแล้ว` : `Incident ${inc.incidentId} deleted.`,
      });
      await loadIncidents(statusFilter);
    } catch (err) {
      setNotice({
        type: 'error',
        text:
          err instanceof ApiError && err.status === 403
            ? isTh
              ? 'ต้องใช้สิทธิ์ผู้ดูแลระบบ (Administrator) เพื่อลบเคสเหตุการณ์'
              : 'Administrator privileges required to delete incidents.'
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

  return (
    <div className="space-y-5">
      {/* 4-column Status Summary Strip */}
      <section className="dispatch-surface overflow-hidden grid grid-cols-2 lg:grid-cols-4 gap-px bg-[var(--border-hairline)]">
        <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-4 min-w-0">
          <span className="text-xs text-[var(--ink-secondary)]">{isTh ? 'เปิดเคส (Open)' : 'Open'}</span>
          <div className="text-2xl font-semibold text-[var(--state-critical)] font-tabular mt-1">
            {summaryCounts.open}
          </div>
          <span className="text-[11px] text-[var(--ink-muted)] font-tabular">
            {isTh ? 'รอการคัดแยกและตรวจสอบ' : 'Awaiting Triage'}
          </span>
        </div>

        <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-4 min-w-0">
          <span className="text-xs text-[var(--ink-secondary)]">
            {isTh ? 'กำลังสืบสวน (Investigating)' : 'Investigating'}
          </span>
          <div className="text-2xl font-semibold text-[var(--state-warning)] font-tabular mt-1">
            {summaryCounts.investigating}
          </div>
          <span className="text-[11px] text-[var(--ink-muted)] font-tabular">
            {isTh ? 'อยู่ระหว่างวิเคราะห์หลักฐาน' : 'Active Forensics'}
          </span>
        </div>

        <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-4 min-w-0">
          <span className="text-xs text-[var(--ink-secondary)]">
            {isTh ? 'ควบคุมวงจำกัด (Contained)' : 'Contained'}
          </span>
          <div className="text-2xl font-semibold text-[var(--state-info)] font-tabular mt-1">
            {summaryCounts.contained}
          </div>
          <span className="text-[11px] text-[var(--ink-muted)] font-tabular">
            {isTh ? 'ยับยั้งผลกระทบแล้ว' : 'Threat Isolated'}
          </span>
        </div>

        <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-4 min-w-0">
          <span className="text-xs text-[var(--ink-secondary)]">
            {isTh ? 'ปิดเคสแล้ว (Resolved)' : 'Resolved'}
          </span>
          <div className="text-2xl font-semibold text-[var(--state-verified)] font-tabular mt-1">
            {summaryCounts.resolved}
          </div>
          <span className="text-[11px] text-[var(--ink-muted)] font-tabular">
            {isTh ? 'ดำเนินการแก้ไขเสร็จสิ้น' : 'Remediation Closed'}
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

      {/* Filter & Create Header */}
      <section className="dispatch-surface px-4 py-3 flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex flex-wrap items-center gap-1 bg-[var(--bg-well)] p-0.5 rounded-[3px] border border-[var(--border-hairline)] max-w-full">
          {(['all', ...STATUS_OPTIONS] as const).map((st) => (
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
              {st === 'all' ? (isTh ? 'ทั้งหมด' : 'All') : st.replace('_', ' ')}
            </button>
          ))}
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void loadIncidents(statusFilter)}
            disabled={loading}
            className="px-2.5 py-1.5 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-xs text-[var(--ink-primary)] inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>{isTh ? 'รีเฟรช' : 'Refresh'}</span>
          </button>

          {canWrite && (
            <button
              type="button"
              onClick={() => setShowCreateForm((v) => !v)}
              className="px-3 py-1.5 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] font-semibold text-xs inline-flex items-center gap-1.5 cursor-pointer transition-colors"
            >
              {showCreateForm ? <X className="w-3.5 h-3.5" /> : <Plus className="w-3.5 h-3.5" />}
              <span>{showCreateForm ? (isTh ? 'ปิดฟอร์ม' : 'Close Form') : isTh ? 'สร้างเคสใหม่' : 'New Incident'}</span>
            </button>
          )}
        </div>
      </section>

      {/* Create Incident Form */}
      {showCreateForm && canWrite && (
        <section className="dispatch-surface overflow-hidden">
          <div className="px-4 py-3 border-b border-[var(--border-hairline)] flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Briefcase className="w-4 h-4 text-[var(--accent-dispatch)] shrink-0" />
              <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
                {isTh ? 'เปิดเคสเหตุการณ์ความมั่นคงใหม่ (Create Security Incident)' : 'Create Security Incident Case'}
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
                  {isTh ? 'ล้างการผูก Log' : 'Clear link'}
                </button>
              </div>
            )}
          </div>

          <form onSubmit={(e) => void handleCreateIncident(e)} className="p-4 space-y-3.5 text-xs">
            <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
              <div className="md:col-span-6">
                <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                  {isTh ? 'หัวข้อเคส (Title)' : 'Incident Title'} *
                </label>
                <input
                  type="text"
                  required
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  placeholder={isTh ? 'เช่น ตรวจพบ SQL Injection จากภายนอก' : 'e.g. Suspected SQL Injection attempt'}
                  className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs text-[var(--ink-primary)] focus:outline-none"
                />
              </div>

              <div className="md:col-span-3">
                <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                  {isTh ? 'ระดับความรุนแรง (Severity)' : 'Severity'}
                </label>
                <select
                  value={severity}
                  onChange={(e) => setSeverity(e.target.value as IncidentSeverity)}
                  className="w-full px-2.5 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs text-[var(--ink-primary)] focus:outline-none"
                >
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                </select>
              </div>

              <div className="md:col-span-3">
                <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                  {isTh ? 'ผู้รับผิดชอบ (Assignee)' : 'Assignee'}
                </label>
                <input
                  type="text"
                  value={assignee}
                  onChange={(e) => setAssignee(e.target.value)}
                  placeholder="analyst"
                  className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              <div>
                <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                  {isTh ? 'ไอพีต้นทาง (Source IP)' : 'Source IP'}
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
                  {isTh ? 'เทคนิค MITRE ATT&CK (คั่นด้วยลูกน้ำ)' : 'MITRE Techniques (comma-separated)'}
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
                  {isTh ? 'Log IDs ที่เกี่ยวข้อง (คั่นด้วยลูกน้ำ)' : 'Related Log IDs (comma-separated)'}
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
                {isTh ? 'รายละเอียดและหลักฐานเบื้องต้น' : 'Description & Initial Evidence'}
              </label>
              <textarea
                rows={4}
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder={isTh ? 'บันทึกรายละเอียดเหตุการณ์และบริบทที่พบ...' : 'Record observed evidence and triage context...'}
                className="w-full p-3 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none leading-relaxed"
              />
            </div>

            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setShowCreateForm(false)}
                className="px-3.5 py-2 rounded-[3px] bg-[var(--bg-elevated)] border border-[var(--border-strong)] text-xs text-[var(--ink-secondary)] cursor-pointer"
              >
                {isTh ? 'ยกเลิก' : 'Cancel'}
              </button>
              <button
                type="submit"
                disabled={creating}
                className="px-4 py-2 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] font-semibold text-xs cursor-pointer disabled:opacity-50"
              >
                {creating
                  ? isTh
                    ? 'กำลังสร้างเคส...'
                    : 'Creating Case...'
                  : isTh
                  ? 'บันทึกเปิดเคสเหตุการณ์'
                  : 'Create Incident Case'}
              </button>
            </div>
          </form>
        </section>
      )}

      {/* Incident List */}
      <section className="dispatch-surface overflow-hidden">
        <div className="px-4 py-3 border-b border-[var(--border-hairline)] flex items-center justify-between gap-2">
          <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
            {isTh
              ? `คิวจัดการเหตุการณ์ความมั่นคง (${incidents.length})`
              : `Security Incident Triage Queue (${incidents.length})`}
          </h2>
        </div>

        <div className="divide-y divide-[var(--border-hairline)]">
          {incidents.length === 0 ? (
            <div className="py-12 px-6 text-center text-xs text-[var(--ink-muted)]">
              {loading
                ? isTh
                  ? 'กำลังโหลดรายการเคส...'
                  : 'Loading incident cases...'
                : isTh
                ? 'ยังไม่มีเคสเหตุการณ์ในสถานะนี้ กด "สร้างเคสใหม่" หรือเปิดเคสจาก Live Feed / Log Explorer'
                : 'No incident cases in this filter. Click "New Incident" or escalate directly from Live Feed / Log Explorer.'}
            </div>
          ) : (
            incidents.map((inc) => {
              const isExpanded = expandedId === inc.incidentId;
              const isConfirmDelete = confirmDeleteId === inc.incidentId;
              const currentStatusDraft = draftStatus[inc.incidentId] ?? inc.status;
              const currentAssigneeDraft = draftAssignee[inc.incidentId] ?? inc.assignee;
              const currentNoteDraft = draftNote[inc.incidentId] ?? '';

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
                            {isTh ? 'ผู้รับผิดชอบ:' : 'Assignee:'}{' '}
                            <strong className="text-[var(--ink-primary)] font-medium">
                              {inc.assignee || (isTh ? 'ยังไม่มอบหมาย' : 'Unassigned')}
                            </strong>
                          </span>
                          <span>
                            {new Date(inc.updatedAtUtc).toISOString().replace('T', ' ').slice(0, 19)} UTC
                          </span>
                        </div>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5 pl-6 sm:pl-0 shrink-0">
                      {inc.mitreTechniques.slice(0, 2).map((tech) => (
                        <span key={tech} className="stamp">
                          {tech}
                        </span>
                      ))}
                      <span className={`stamp uppercase ${getSeverityStamp(inc.severity)}`}>
                        {inc.severity}
                      </span>
                      <span className={`stamp uppercase ${getStatusStamp(inc.status)}`}>
                        {inc.status.replace('_', ' ')}
                      </span>
                    </div>
                  </button>

                  {isExpanded && (
                    <div className="px-4 py-4 bg-[var(--bg-well)] border-t border-[var(--border-hairline)] space-y-4 text-xs">
                      {inc.description && (
                        <div>
                          <span className="text-[11px] text-[var(--ink-muted)] block mb-1">
                            {isTh ? 'รายละเอียดหลักฐาน (Description)' : 'Incident Details'}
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
                            MITRE ATT&amp;CK Techniques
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
                            {isTh ? 'Related Log IDs' : 'Related Log IDs'}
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

                      {/* Notes / Timeline */}
                      <div className="space-y-2">
                        <span className="text-[11px] text-[var(--ink-muted)] block">
                          {isTh ? `บันทึกการสืบสวน & ไทม์ไลน์ (${inc.notes.length})` : `Triage Notes & Timeline (${inc.notes.length})`}
                        </span>
                        {inc.notes.length > 0 && (
                          <div className="divide-y divide-[var(--border-hairline)] border border-[var(--border-hairline)] rounded-[2px] bg-[var(--bg-surface)]">
                            {inc.notes.map((n, idx) => (
                              <div key={`${inc.incidentId}-note-${idx}`} className="px-3 py-2 space-y-0.5">
                                <div className="flex items-center justify-between gap-2 font-tabular text-[10px] text-[var(--ink-muted)]">
                                  <span>{n.author || 'Operator'}</span>
                                  <span>
                                    {n.timestampUtc
                                      ? new Date(n.timestampUtc).toISOString().replace('T', ' ').slice(0, 19)
                                      : ''}
                                  </span>
                                </div>
                                <p className="text-xs text-[var(--ink-primary)] whitespace-pre-wrap break-words">
                                  {n.content}
                                </p>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>

                      {/* Inline Triage Controls */}
                      <div className="p-3.5 rounded-[3px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] space-y-3">
                        {canWrite ? (
                          <>
                            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                              <div>
                                <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                                  {isTh ? 'อัปเดตสถานะเคส (Status)' : 'Update Status'}
                                </label>
                                <select
                                  value={currentStatusDraft}
                                  onChange={(e) =>
                                    setDraftStatus((prev) => ({
                                      ...prev,
                                      [inc.incidentId]: e.target.value as IncidentStatus,
                                    }))
                                  }
                                  className="w-full px-2.5 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs text-[var(--ink-primary)] focus:outline-none"
                                >
                                  {STATUS_OPTIONS.map((opt) => (
                                    <option key={opt} value={opt}>
                                      {formatStatusLabel(opt, isTh)}
                                    </option>
                                  ))}
                                </select>
                              </div>

                              <div>
                                <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                                  {isTh ? 'ผู้รับผิดชอบ (Assignee)' : 'Assignee'}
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
                                  placeholder="analyst"
                                  className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none"
                                />
                              </div>
                            </div>

                            <div>
                              <label className="block text-[11px] text-[var(--ink-secondary)] mb-1 inline-flex items-center gap-1">
                                <MessageSquarePlus className="w-3.5 h-3.5 text-[var(--accent-dispatch)]" />
                                <span>{isTh ? 'เพิ่มบันทึกการสืบสวน (Append Note)' : 'Append Triage Note'}</span>
                              </label>
                              <textarea
                                rows={2}
                                value={currentNoteDraft}
                                onChange={(e) =>
                                  setDraftNote((prev) => ({ ...prev, [inc.incidentId]: e.target.value }))
                                }
                                placeholder={
                                  isTh
                                    ? 'บันทึกผลการตรวจสอบ, การบล็อก IP หรือมาตรการแก้ไข...'
                                    : 'Add investigation findings, containment steps, or resolution note...'
                                }
                                className="w-full p-2.5 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs text-[var(--ink-primary)] focus:outline-none"
                              />
                            </div>
                          </>
                        ) : (
                          <div className="text-[11px] font-tabular text-[var(--ink-muted)]">
                            {isTh
                              ? 'สิทธิ์อ่านอย่างเดียว (incidents:read) — ต้องมีสิทธิ์ incidents:write เพื่อแก้ไขสถานะหรือเพิ่มบันทึก'
                              : 'Read-only access (incidents:read) — incidents:write permission required to modify triage state.'}
                          </div>
                        )}

                        <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-[var(--border-hairline)]">
                          <div className="flex flex-wrap items-center gap-2">
                            {onAnalyzeEvent && (
                              <button
                                type="button"
                                onClick={() => handleSendIncidentToAi(inc)}
                                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[3px] text-xs font-medium bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] hover:border-[var(--accent-dispatch)] text-[var(--ink-primary)] transition-colors cursor-pointer"
                              >
                                <Cpu className="w-3.5 h-3.5 text-[var(--accent-dispatch)] shrink-0" />
                                <span>{isTh ? 'วิเคราะห์ด้วย AI' : 'Analyze with AI'}</span>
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
                                  {form === 'pdpa'
                                    ? isTh
                                      ? 'ร่างแจ้ง สคส. (PDPA)'
                                      : 'PDPC notice draft'
                                    : isTh
                                    ? 'ร่างแจ้ง สกมช. (CSA)'
                                    : 'NCSA notice draft'}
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
                                    {isTh ? 'ยกเลิก' : 'Cancel'}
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
                                    {isConfirmDelete
                                      ? isTh
                                        ? 'ยืนยันลบเคส'
                                        : 'Confirm Delete'
                                      : isTh
                                      ? 'ลบเคส'
                                      : 'Delete'}
                                  </span>
                                </button>
                              </>
                            )}
                          </div>

                          {canWrite && (
                            <button
                              type="button"
                              onClick={() => void handleSaveTriage(inc)}
                              disabled={savingId === inc.incidentId}
                              className="px-4 py-1.5 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] font-semibold text-xs inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
                            >
                              <Save className="w-3.5 h-3.5" />
                              <span>
                                {savingId === inc.incidentId
                                  ? isTh
                                    ? 'กำลังบันทึก...'
                                    : 'Saving...'
                                  : isTh
                                  ? 'บันทึกการอัปเดตเคส'
                                  : 'Save Triage Update'}
                              </span>
                            </button>
                          )}
                        </div>

                        {notificationDraft?.incidentId === inc.incidentId && (
                          <div className="space-y-2 pt-2 border-t border-[var(--border-hairline)]">
                            <div className="flex items-center justify-between gap-2">
                              <span className="text-[11px] text-[var(--ink-secondary)]">
                                {isTh
                                  ? 'ร่างสำหรับคัดลอกไปกรอกในแบบฟอร์มของหน่วยงาน ระบบไม่ได้ส่งให้'
                                  : 'Draft to copy into the authority’s own form. The SIEM does not send it.'}
                              </span>
                              <div className="flex items-center gap-2">
                                <button
                                  type="button"
                                  onClick={() => void navigator.clipboard.writeText(notificationDraft.text)}
                                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded-[3px] bg-[var(--bg-elevated)] border border-[var(--border-strong)] text-xs text-[var(--ink-primary)] cursor-pointer"
                                >
                                  <Copy className="w-3.5 h-3.5" />
                                  <span>{isTh ? 'คัดลอก' : 'Copy'}</span>
                                </button>
                                <button
                                  type="button"
                                  onClick={() => setNotificationDraft(null)}
                                  aria-label={isTh ? 'ปิดร่าง' : 'Close draft'}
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
                              aria-label={isTh ? 'ร่างหนังสือแจ้งเหตุ' : 'Notification draft'}
                              className="w-full p-2.5 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none"
                            />
                          </div>
                        )}
                      </div>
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
