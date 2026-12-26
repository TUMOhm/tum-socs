// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useState, useEffect, useCallback, useRef } from 'react';
import {
  CheckCircle,
  AlertCircle,
  Search,
  Trash2,
  Plus,
  Pencil,
  ChevronDown,
  ChevronRight,
  Upload,
  FileText,
  Download,
  X,
  FlaskConical,
  Play,
  Power,
} from 'lucide-react';
import { siemApi } from '../../api/siemApi';
import { operationsApi, type SigmaRuleGroupSummary, type SigmaRuleTestResult } from '../../api/operationsApi';
import type { SigmaRuleItem, SigmaRulesSummary, UploadSigmaRulesResult } from '../../types/siem';
import type { UserProfile } from '../../types/auth';
import { fmt, tr, type Language } from '../../i18n/translations';
import { getQueryParam, setQueryParam } from '../../utils/router';
import { hasPermission, PERMISSIONS } from '../../utils/permissions';
import { SigmaBacktestPanel } from './SigmaBacktestPanel';
import { SigmaExternalReportPanel } from './SigmaExternalReportPanel';
import { SigmaExplainPanel } from './SigmaExplainPanel';
import { SigmaLogsourceHealthBanner } from './SigmaLogsourceHealthBanner';

interface SigmaRulesViewProps {
  user?: UserProfile | null;
  lang?: Language;
}

type RightPanelMode = 'editor' | 'upload' | 'test';

interface SandboxPreset {
  id: string;
  label: string;
  eventName: string;
  clientIp: string;
  httpMethod: string;
  requestPath: string;
  severity: string;
  rawLog: string;
}

const SANDBOX_PRESETS: SandboxPreset[] = [
  {
    id: 'sqli',
    label: 'SQL Injection',
    eventName: 'HTTP.REQUEST.SUSPICIOUS',
    clientIp: '203.0.113.45',
    httpMethod: 'GET',
    requestPath: "/api/v1/users?id=1' UNION SELECT username,password FROM users--",
    severity: 'Warning',
    rawLog: "GET /api/v1/users?id=1' UNION SELECT username,password FROM users-- HTTP/1.1 sqlmap/1.7",
  },
  {
    id: 'probe',
    label: '.env / Passwd Probe',
    eventName: 'WEB.PATH.TRAVERSAL',
    clientIp: '198.51.100.88',
    httpMethod: 'GET',
    requestPath: '/../../etc/passwd',
    severity: 'Warning',
    rawLog: 'GET /../../etc/passwd /.env /wp-login.php HTTP/1.1 curl/8.5',
  },
  {
    id: 'powershell',
    label: 'PowerShell Encoded',
    eventName: 'PROCESS.CREATE',
    clientIp: '192.0.2.18',
    httpMethod: '',
    requestPath: '/winrm/exec',
    severity: 'Error',
    rawLog: 'powershell.exe -NoP -NonI -W Hidden -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=',
  },
  {
    id: 'pii',
    label: 'Thai PII + Auth',
    eventName: 'AUTH.LOGIN.FAILED',
    clientIp: '198.51.100.77',
    httpMethod: 'POST',
    requestPath: '/api/auth/login',
    severity: 'Warning',
    rawLog: 'Failed login for citizen 1-1002-00123-45-6 phone 081-234-5678 card 4532-1234-5678-9012',
  },
];

function parseInitialRightMode(): RightPanelMode {
  const param = getQueryParam('panel');
  if (param === 'upload' || param === 'test') return param;
  return 'editor';
}

function createNewRuleTemplate(): string {
  const uuid =
    typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
      ? crypto.randomUUID()
      : `custom-${Date.now()}`;
  return `title: Custom Web Probe Detection
id: ${uuid}
status: experimental
description: Detects access to sensitive administrative or secret paths
level: high
logsource:
    category: webserver
tags:
    - attack.reconnaissance
    - attack.t1595.002
detection:
    selection:
        requestPath|contains:
            - '/etc/passwd'
            - '/wp-login.php'
            - '/.env'
    condition: selection
falsepositives:
    - Authorized security testing`;
}

function serializeRuleToYaml(rule: SigmaRuleItem): string {
  const lines: string[] = [
    `title: ${rule.title}`,
    `id: ${rule.id}`,
    `status: ${rule.status || 'stable'}`,
    `description: ${rule.description || ''}`,
    `level: ${rule.level || 'medium'}`,
  ];

  if (rule.logSourceCategory || rule.logSourceProduct || rule.logSourceService) {
    lines.push('logsource:');
    if (rule.logSourceCategory) lines.push(`    category: ${rule.logSourceCategory}`);
    if (rule.logSourceProduct) lines.push(`    product: ${rule.logSourceProduct}`);
    if (rule.logSourceService) lines.push(`    service: ${rule.logSourceService}`);
  }

  if (rule.tags && rule.tags.length > 0) {
    lines.push('tags:');
    for (const tag of rule.tags) {
      lines.push(`    - ${tag}`);
    }
  }

  lines.push('detection:');
  for (const [selName, fields] of Object.entries(rule.selections || {})) {
    lines.push(`    ${selName}:`);
    for (const [fieldKey, values] of Object.entries(fields || {})) {
      if (values.length === 1) {
        lines.push(`        ${fieldKey}: '${values[0].replace(/'/g, "''")}'`);
      } else {
        lines.push(`        ${fieldKey}:`);
        for (const v of values) {
          lines.push(`            - '${v.replace(/'/g, "''")}'`);
        }
      }
    }
  }
  lines.push(`    condition: ${rule.condition || 'selection'}`);

  if (rule.falsePositives && rule.falsePositives.length > 0) {
    lines.push('falsepositives:');
    for (const fp of rule.falsePositives) {
      lines.push(`    - ${fp}`);
    }
  }

  return lines.join('\n');
}

export const SigmaRulesView: React.FC<SigmaRulesViewProps> = ({ user = null, lang = 'th' }) => {
  const canWriteRules = hasPermission(user, PERMISSIONS.RULES_WRITE);

  const [yamlInput, setYamlInput] = useState<string>(() => createNewRuleTemplate());
  const [editingRuleId, setEditingRuleId] = useState<string | null>(null);
  const [rulesSummary, setRulesSummary] = useState<SigmaRulesSummary | null>(null);
  const [summaryError, setSummaryError] = useState<string | null>(null);
  const [registering, setRegistering] = useState<boolean>(false);
  const [togglingId, setTogglingId] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [expandedRuleId, setExpandedRuleId] = useState<string | null>(null);
  const [searchTerm, setSearchTerm] = useState<string>('');
  const [levelFilter, setLevelFilter] = useState<'all' | 'critical' | 'high' | 'medium' | 'low'>('all');
  const [statusMessage, setStatusMessage] = useState<{ type: 'success' | 'error'; text: string } | null>(null);
  const [rightMode, setRightMode] = useState<RightPanelMode>(() =>
    canWriteRules ? parseInitialRightMode() : 'test'
  );

  const effectiveRightMode: RightPanelMode = canWriteRules ? rightMode : 'test';

  const handleRightModeChange = (mode: RightPanelMode) => {
    if (!canWriteRules && mode !== 'test') return;
    setRightMode(mode);
    setQueryParam('panel', mode === 'editor' ? null : mode);
  };

  // Upload state
  const [queuedFiles, setQueuedFiles] = useState<File[]>([]);
  const [uploading, setUploading] = useState<boolean>(false);
  const [isDragging, setIsDragging] = useState<boolean>(false);
  const [uploadResult, setUploadResult] = useState<UploadSigmaRulesResult | null>(null);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const editorFileInputRef = useRef<HTMLInputElement | null>(null);

  // Log Sandbox state
  const [sandboxRawLog, setSandboxRawLog] = useState<string>(SANDBOX_PRESETS[0].rawLog);
  const [sandboxEventName, setSandboxEventName] = useState<string>(SANDBOX_PRESETS[0].eventName);
  const [sandboxClientIp, setSandboxClientIp] = useState<string>(SANDBOX_PRESETS[0].clientIp);
  const [sandboxHttpMethod, setSandboxHttpMethod] = useState<string>(SANDBOX_PRESETS[0].httpMethod);
  const [sandboxRequestPath, setSandboxRequestPath] = useState<string>(SANDBOX_PRESETS[0].requestPath);
  const [sandboxSeverity, setSandboxSeverity] = useState<string>(SANDBOX_PRESETS[0].severity);
  const [testingSandbox, setTestingSandbox] = useState<boolean>(false);
  const [sandboxError, setSandboxError] = useState<string | null>(null);
  const [sandboxResult, setSandboxResult] = useState<SigmaRuleTestResult | null>(null);

  const [ruleGroups, setRuleGroups] = useState<SigmaRuleGroupSummary[]>([]);
  const [togglingGroup, setTogglingGroup] = useState<string | null>(null);

  const loadRulesSummary = useCallback(async () => {
    try {
      const [data, groups] = await Promise.all([
        siemApi.getSigmaRulesSummary(),
        operationsApi.getSigmaRuleGroups().catch(() => [] as SigmaRuleGroupSummary[]),
      ]);
      setRulesSummary(data);
      setRuleGroups(groups);
      setSummaryError(null);
    } catch (err) {
      setSummaryError(err instanceof Error ? err.message : 'Unable to fetch detection rules summary');
    }
  }, []);

  const handleToggleGroup = async (group: string, enabled: boolean) => {
    if (!canWriteRules) return;
    setTogglingGroup(group);
    try {
      await operationsApi.toggleSigmaRuleGroup(group, enabled);
      await loadRulesSummary();
    } catch (err) {
      setSummaryError(err instanceof Error ? err.message : `Failed to toggle ${group} group`);
    } finally {
      setTogglingGroup(null);
    }
  };

  useEffect(() => {
    let active = true;
    siemApi
      .getSigmaRulesSummary()
      .then((data) => {
        if (!active) return;
        setRulesSummary(data);
        setSummaryError(null);
      })
      .catch((err) => {
        if (!active) return;
        setSummaryError(err instanceof Error ? err.message : 'Unable to fetch detection rules summary');
      });

    operationsApi
      .getSigmaRuleGroups()
      .then((groups) => {
        if (!active) return;
        setRuleGroups(groups);
      })
      .catch(() => {
        if (!active) return;
        setRuleGroups([]);
      });

    return () => {
      active = false;
    };
  }, []);

  const handleRegister = async () => {
    setRegistering(true);
    setStatusMessage(null);
    try {
      const res = await siemApi.registerSigmaRule(yamlInput);
      setStatusMessage({
        type: 'success',
        text: fmt(tr(lang).sigmaRulesCompiledAndRegisteredRuleID, { title: res.title, ruleId: res.ruleId }),
      });
      setEditingRuleId(res.ruleId);
      setExpandedRuleId(res.ruleId);
      await loadRulesSummary();
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Compilation failed';
      setStatusMessage({
        type: 'error',
        text: fmt(tr(lang).sigmaRulesRuleCompilationError, { msg }),
      });
    } finally {
      setRegistering(false);
    }
  };

  const handleToggleRule = async (rule: SigmaRuleItem) => {
    const nextEnabled = !(rule.enabled ?? true);
    setTogglingId(rule.id);
    setStatusMessage(null);
    try {
      const res = await operationsApi.toggleSigmaRule(rule.id, nextEnabled);
      setStatusMessage({
        type: 'success',
        text: fmt(res.enabled ? tr(lang).sigmaRulesRuleEnabled : tr(lang).sigmaRulesRuleDisabled, { title: rule.title, activeRuleCount: res.activeRuleCount }),
      });
      await loadRulesSummary();
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Toggle failed';
      setStatusMessage({
        type: 'error',
        text: fmt(tr(lang).sigmaRulesUnableToToggleRuleState, { msg }),
      });
    } finally {
      setTogglingId(null);
    }
  };

  const handleDeleteRule = async (rule: SigmaRuleItem) => {
    if (confirmDeleteId !== rule.id) {
      setConfirmDeleteId(rule.id);
      return;
    }

    setDeletingId(rule.id);
    setStatusMessage(null);
    try {
      const res = await siemApi.deleteSigmaRule(rule.id);
      setStatusMessage({
        type: 'success',
        text: fmt(tr(lang).sigmaRulesDeletedRuleRemaining, { title: rule.title, activeRuleCount: res.activeRuleCount }),
      });
      setConfirmDeleteId(null);
      if (expandedRuleId === rule.id) setExpandedRuleId(null);
      if (editingRuleId === rule.id) setEditingRuleId(null);
      await loadRulesSummary();
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Delete failed';
      setStatusMessage({
        type: 'error',
        text: fmt(tr(lang).sigmaRulesUnableToDeleteRule, { msg }),
      });
    } finally {
      setDeletingId(null);
    }
  };

  const handleLoadIntoEditor = (rule: SigmaRuleItem) => {
    setYamlInput(serializeRuleToYaml(rule));
    setEditingRuleId(rule.id);
    handleRightModeChange('editor');
    setStatusMessage(null);
  };

  const handleNewRule = () => {
    setYamlInput(createNewRuleTemplate());
    setEditingRuleId(null);
    handleRightModeChange('editor');
    setStatusMessage(null);
  };

  const handleLoadYamlFileToEditor = async (file: File | undefined) => {
    if (!file) return;
    try {
      const text = await file.text();
      setYamlInput(text);
      setEditingRuleId(null);
      handleRightModeChange('editor');
      setStatusMessage({
        type: 'success',
        text: fmt(tr(lang).sigmaRulesLoadedIntoTheYAMLEditorClick, { name: file.name }),
      });
    } catch {
      setStatusMessage({
        type: 'error',
        text: fmt(tr(lang).sigmaRulesUnableToReadFile, { name: file.name }),
      });
    }
  };

  const handleAddUploadFiles = (fileList: FileList | null) => {
    if (!fileList || fileList.length === 0) return;
    const incoming = Array.from(fileList);
    setQueuedFiles((prev) => {
      const existingKeys = new Set(prev.map((f) => `${f.name}:${f.size}`));
      const unique = incoming.filter((f) => !existingKeys.has(`${f.name}:${f.size}`));
      return [...prev, ...unique];
    });
    setUploadError(null);
  };

  const handleRemoveQueuedFile = (index: number) => {
    setQueuedFiles((prev) => prev.filter((_, idx) => idx !== index));
  };

  const handleUploadFiles = async () => {
    if (queuedFiles.length === 0) return;
    setUploading(true);
    setUploadError(null);
    setUploadResult(null);
    try {
      const res = await siemApi.uploadSigmaRuleFiles(queuedFiles);
      setUploadResult(res);
      if (res.importedCount > 0) {
        setQueuedFiles([]);
        await loadRulesSummary();
      }
    } catch (err: unknown) {
      setUploadError(err instanceof Error ? err.message : 'File upload failed');
    } finally {
      setUploading(false);
    }
  };

  const handleExportAllRulesJson = () => {
    const rules = rulesSummary?.rules ?? [];
    if (rules.length === 0) return;
    const payload = {
      exportedAtUtc: new Date().toISOString(),
      rules: rules.map((r) => ({
        id: r.id,
        title: r.title,
        status: r.status,
        description: r.description,
        level: r.level,
        enabled: r.enabled ?? true,
        source: r.source ?? 'standard',
        logsource: {
          ...(r.logSourceCategory ? { category: r.logSourceCategory } : {}),
          ...(r.logSourceProduct ? { product: r.logSourceProduct } : {}),
          ...(r.logSourceService ? { service: r.logSourceService } : {}),
        },
        tags: r.tags,
        detection: {
          ...r.selections,
          condition: r.condition,
        },
        falsepositives: r.falsePositives,
      })),
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `tum-siem-detection-rules-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleApplySandboxPreset = (preset: SandboxPreset) => {
    setSandboxEventName(preset.eventName);
    setSandboxClientIp(preset.clientIp);
    setSandboxHttpMethod(preset.httpMethod);
    setSandboxRequestPath(preset.requestPath);
    setSandboxSeverity(preset.severity);
    setSandboxRawLog(preset.rawLog);
    setSandboxError(null);
  };

  const handleRunSandboxTest = async () => {
    setTestingSandbox(true);
    setSandboxError(null);
    try {
      const res = await operationsApi.testSigmaRules({
        rawLog: sandboxRawLog,
        eventName: sandboxEventName,
        clientIp: sandboxClientIp,
        httpMethod: sandboxHttpMethod || undefined,
        requestPath: sandboxRequestPath || undefined,
        severity: sandboxSeverity,
      });
      setSandboxResult(res);
    } catch (err: unknown) {
      setSandboxError(err instanceof Error ? err.message : 'Rule sandbox evaluation failed');
    } finally {
      setTestingSandbox(false);
    }
  };

  const allRules = rulesSummary?.rules ?? [];
  const totalRulesCount = rulesSummary?.totalRuleCount ?? allRules.length;
  const filteredRules = allRules.filter((rule) => {
    const levelMatch = levelFilter === 'all' || rule.level.toLowerCase() === levelFilter;
    if (!levelMatch) return false;
    if (!searchTerm.trim()) return true;
    const q = searchTerm.toLowerCase();
    return (
      rule.title.toLowerCase().includes(q) ||
      rule.id.toLowerCase().includes(q) ||
      rule.description.toLowerCase().includes(q) ||
      rule.tags.some((tag) => tag.toLowerCase().includes(q)) ||
      (rule.logSourceCategory ?? '').toLowerCase().includes(q) ||
      (rule.source ?? 'standard').toLowerCase().includes(q)
    );
  });

  const criticalCount = allRules.filter((r) => r.level === 'critical').length;
  const highCount = allRules.filter((r) => r.level === 'high').length;
  const customCount = allRules.filter((r) => (r.source ?? 'standard').toLowerCase() === 'custom').length;

  return (
    <div className="space-y-5">
      <SigmaLogsourceHealthBanner
        lang={lang}
        canApplyFix={user?.role === 'Administrator' && hasPermission(user, PERMISSIONS.SETTINGS_MANAGE)}
        canOpenExplain={canWriteRules}
        refreshKey={rulesSummary}
      />
      {canWriteRules && <SigmaExternalReportPanel lang={lang} onReloaded={loadRulesSummary} />}
      {canWriteRules && <SigmaBacktestPanel lang={lang} />}
      {canWriteRules && (
        <SigmaExplainPanel
          lang={lang}
          canReadLogs={hasPermission(user, PERMISSIONS.LOGS_READ)}
          canApplyFix={user?.role === 'Administrator' && hasPermission(user, PERMISSIONS.SETTINGS_MANAGE)}
        />
      )}
      {summaryError && (
        <div className="px-4 py-3 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs font-tabular flex items-center gap-2">
          <AlertCircle className="w-4 h-4 shrink-0" />
          <span>Detection rules summary unavailable: {summaryError}</span>
        </div>
      )}

      {statusMessage && rightMode !== 'editor' && (
        <div
          className={`px-4 py-3 rounded-[3px] border text-xs font-tabular flex items-start gap-2 break-words ${
            statusMessage.type === 'success'
              ? 'bg-[var(--state-verified-tint)] border-[var(--state-verified-border)] text-[var(--state-verified)]'
              : 'bg-[var(--state-critical-tint)] border-[var(--state-critical-border)] text-[var(--state-critical)]'
          }`}
        >
          {statusMessage.type === 'success' ? (
            <CheckCircle className="w-4 h-4 shrink-0 mt-0.5" />
          ) : (
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
          )}
          <span>{statusMessage.text}</span>
        </div>
      )}

      {/* Horizontal Status Strip */}
      <section className="dispatch-surface overflow-hidden grid grid-cols-1 md:grid-cols-3 gap-px bg-[var(--border-hairline)]">
        <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-4 min-w-0">
          <span className="text-xs text-[var(--ink-secondary)]">
            {tr(lang).sigmaRulesEnabledTotalRules}
          </span>
          <div className="text-2xl font-semibold text-[var(--ink-primary)] font-tabular mt-1">
            {rulesSummary ? `${rulesSummary.activeRuleCount} / ${totalRulesCount}` : 'N/A'}
          </div>
          <span className="text-[11px] text-[var(--ink-muted)] font-tabular">
            {rulesSummary
              ? `${criticalCount} critical · ${highCount} high · ${customCount} custom`
              : 'Detection Rules API'}
          </span>
        </div>
        <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-4 min-w-0">
          <span className="text-xs text-[var(--ink-secondary)]">
            {tr(lang).sigmaRulesEngineStatus}
          </span>
          <div className="mt-2">
            <span
              className={`stamp ${
                summaryError ? 'stamp-critical' : rulesSummary ? 'stamp-verified' : ''
              }`}
            >
              {summaryError ? 'UNAVAILABLE' : rulesSummary ? 'ACTIVE' : 'LOADING'}
            </span>
          </div>
          <span className="text-[11px] text-[var(--ink-muted)] font-tabular block mt-1.5">
            .NET Expression Trees
          </span>
        </div>
        <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-4 min-w-0">
          <span className="text-xs text-[var(--ink-secondary)]">
            {tr(lang).sigmaRulesSupportedFormatsRuleTesting}
          </span>
          <div className="text-sm font-semibold text-[var(--ink-primary)] mt-1.5">
            {tr(lang).sigmaRulesHotReloadToggleFileImportLog}
          </div>
          <span className="text-[11px] text-[var(--ink-muted)] font-tabular break-all">
            YAML, JSON, ZIP (Open Rule Schema)
          </span>
        </div>
      </section>

      {/* Split Workspace: Live Active Rules Inventory (Left/Primary) + Editor / Upload / Log Sandbox (Right) */}
      <div data-tour="rules-workspace" className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        {/* Live Active Rules List */}
        <section className="xl:col-span-7 dispatch-surface flex flex-col min-w-0 overflow-hidden">
          <div className="px-4 py-3 border-b border-[var(--border-hairline)] flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 min-w-0">
              <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
                {fmt(tr(lang).sigmaRulesDetectionRules, { filteredRulesCount: filteredRules.length, allRulesCount: allRules.length })}
              </h2>
              <span
                className="text-[11px] text-[var(--ink-muted)]"
                title={
                  lang === 'th'
                    ? 'อีก 2.7% (86 กฎ) ถูกบล็อกเพื่อกัน ReDoS/regex ผิดพลาด และ filter ค่าว่าง'
                    : 'Remaining 2.7% (86 rules) are blocked to prevent ReDoS/invalid regexes and empty-filter ambiguity.'
                }
              >
                {lang === 'th'
                  ? 'SigmaHQ: รองรับ 97.3% (3,077 / 3,163 กฎ)'
                  : 'SigmaHQ: 97.3% (3,077 / 3,163 rules)'}
              </span>
            </div>

            {ruleGroups.length > 0 && (
              <div className="flex flex-wrap items-center gap-1.5">
                {ruleGroups.map((g) => {
                  const allEnabled = g.totalRules > 0 && g.enabledRules === g.totalRules;
                  const label = `${g.group.toUpperCase()} (${g.enabledRules}/${g.totalRules})`;
                  if (!canWriteRules) {
                    return (
                      <span
                        key={g.group}
                        className={`px-2 py-0.5 rounded-[3px] border text-[11px] font-medium ${
                          allEnabled
                            ? 'bg-[var(--accent-dispatch)]/15 border-[var(--accent-dispatch)] text-[var(--ink-primary)]'
                            : 'bg-[var(--bg-well)] border-[var(--border-hairline)] text-[var(--ink-muted)]'
                        }`}
                      >
                        {label}
                      </span>
                    );
                  }
                  return (
                    <button
                      key={g.group}
                      type="button"
                      disabled={g.totalRules === 0 || togglingGroup === g.group}
                      onClick={() => void handleToggleGroup(g.group, !allEnabled)}
                      className={`px-2 py-0.5 rounded-[3px] border text-[11px] font-medium transition cursor-pointer disabled:opacity-40 ${
                        allEnabled
                          ? 'bg-[var(--accent-dispatch)]/15 border-[var(--accent-dispatch)] text-[var(--ink-primary)]'
                          : 'bg-[var(--bg-well)] border-[var(--border-hairline)] text-[var(--ink-muted)] hover:text-[var(--ink-primary)]'
                      }`}
                    >
                      {label}
                    </button>
                  );
                })}
              </div>
            )}

            <div className="flex flex-wrap items-center gap-1 bg-[var(--bg-well)] p-0.5 rounded-[3px] border border-[var(--border-hairline)] max-w-full">
              {(['all', 'critical', 'high', 'medium', 'low'] as const).map((lvl) => (
                <button
                  key={lvl}
                  type="button"
                  onClick={() => setLevelFilter(lvl)}
                  className={`px-2 py-0.5 rounded-[2px] text-[11px] font-tabular capitalize cursor-pointer transition-colors ${
                    levelFilter === lvl
                      ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)] font-semibold'
                      : 'text-[var(--ink-muted)] hover:text-[var(--ink-primary)]'
                  }`}
                >
                  {lvl}
                </button>
              ))}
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
                  tr(lang).sigmaRulesFilterByTitleRuleIDMitre
                }
                className="w-full pl-8 pr-3 py-1.5 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-[var(--ink-primary)] text-xs focus:outline-none placeholder:text-[var(--ink-muted)]"
              />
            </div>
          </div>

          <div className="divide-y divide-[var(--border-hairline)] max-h-[460px] xl:max-h-[620px] overflow-y-auto">
            {filteredRules.length === 0 ? (
              <div className="py-12 px-6 text-center text-xs text-[var(--ink-muted)]">
                {allRules.length === 0
                  ? tr(lang).sigmaRulesNoDetectionRulesLoaded
                  : tr(lang).sigmaRulesNoRulesMatchTheCurrentSearch}
              </div>
            ) : (
              filteredRules.map((rule) => {
                const isExpanded = expandedRuleId === rule.id;
                const isConfirmingDelete = confirmDeleteId === rule.id;
                const isDeleting = deletingId === rule.id;
                const isEnabled = rule.enabled ?? true;
                const isToggling = togglingId === rule.id;
                const sourceLabel = (rule.source || 'standard').toLowerCase();

                return (
                  <div key={rule.id} className={isEnabled ? '' : 'opacity-70'}>
                    <div
                      className={`px-3 sm:px-4 py-2.5 flex items-start justify-between gap-2 transition-colors ${
                        isExpanded ? 'bg-[var(--bg-elevated)]' : 'hover:bg-[var(--bg-elevated)]/60'
                      }`}
                    >
                      <button
                        type="button"
                        onClick={() => {
                          setExpandedRuleId(isExpanded ? null : rule.id);
                          setConfirmDeleteId(null);
                        }}
                        aria-expanded={isExpanded}
                        className="flex items-start gap-2 min-w-0 flex-1 text-left cursor-pointer"
                      >
                        {isExpanded ? (
                          <ChevronDown className="w-4 h-4 text-[var(--accent-dispatch)] shrink-0 mt-0.5" />
                        ) : (
                          <ChevronRight className="w-4 h-4 text-[var(--ink-muted)] shrink-0 mt-0.5" />
                        )}
                        <div className="min-w-0">
                          <div className="text-xs font-medium text-[var(--ink-primary)] leading-snug break-words">
                            {rule.title}
                          </div>
                          <div className="flex flex-wrap items-center gap-2 mt-1 font-tabular text-[11px] text-[var(--ink-muted)]">
                            {rule.mitreTechniques.length > 0 && (
                              <span className="text-[var(--accent-dispatch)]">
                                {rule.mitreTechniques.join(', ')}
                              </span>
                            )}
                            {rule.logSourceCategory && <span>{rule.logSourceCategory}</span>}
                            <span className="truncate max-w-[160px]">{rule.id}</span>
                          </div>
                        </div>
                      </button>

                      <div className="flex flex-wrap items-center justify-end gap-1.5 shrink-0">
                        <span
                          className={`stamp uppercase ${
                            sourceLabel === 'custom'
                              ? 'stamp-warning'
                              : sourceLabel === 'external'
                              ? 'stamp-info'
                              : ''
                          }`}
                        >
                          {sourceLabel}
                        </span>
                        <span
                          className={`stamp ${
                            rule.level === 'critical'
                              ? 'stamp-critical'
                              : rule.level === 'high'
                              ? 'stamp-warning'
                              : 'stamp-info'
                          }`}
                        >
                          {rule.level}
                        </span>
                        {canWriteRules ? (
                          <button
                            type="button"
                            onClick={() => void handleToggleRule(rule)}
                            disabled={isToggling}
                            title={
                              isEnabled
                                ? tr(lang).sigmaRulesClickToDisableThisRule
                                : tr(lang).sigmaRulesClickToEnableThisRule
                            }
                            className={`stamp cursor-pointer transition-colors disabled:opacity-50 ${
                              isEnabled ? 'stamp-verified' : ''
                            }`}
                          >
                            <Power className="w-2.5 h-2.5" />
                            <span>{isToggling ? '...' : isEnabled ? (tr(lang).sigmaRulesON) : tr(lang).sigmaRulesOFF}</span>
                          </button>
                        ) : (
                          <span className={`stamp ${isEnabled ? 'stamp-verified' : ''}`}>
                            {isEnabled ? (tr(lang).sigmaRulesON) : tr(lang).sigmaRulesOFF}
                          </span>
                        )}
                      </div>
                    </div>

                    {isExpanded && (
                      <div className="px-4 py-3.5 bg-[var(--bg-well)] border-t border-[var(--border-hairline)] space-y-3 text-xs">
                        {rule.description && (
                          <p className="text-[var(--ink-secondary)] leading-relaxed">
                            {rule.description}
                          </p>
                        )}

                        <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 font-tabular text-[11px]">
                          <div>
                            <span className="text-[var(--ink-muted)] block">Rule ID</span>
                            <span className="text-[var(--ink-primary)] break-all">{rule.id}</span>
                          </div>
                          <div>
                            <span className="text-[var(--ink-muted)] block">Condition</span>
                            <span className="text-[var(--accent-dispatch)]">{rule.condition}</span>
                          </div>
                          <div>
                            <span className="text-[var(--ink-muted)] block">Source / State</span>
                            <span className="text-[var(--ink-primary)]">
                              {sourceLabel} · {isEnabled ? 'enabled' : 'disabled'}
                            </span>
                          </div>
                        </div>

                        <div>
                          <span className="text-[var(--ink-muted)] block text-[11px] mb-1">
                            Detection Selections
                          </span>
                          <pre className="p-2.5 rounded-[2px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] font-tabular text-[11px] text-[var(--ink-primary)] overflow-x-auto">
                            {JSON.stringify(rule.selections, null, 2)}
                          </pre>
                        </div>

                        {canWriteRules && (
                        <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-[var(--border-hairline)]">
                          <div className="flex flex-wrap items-center gap-2">
                            <button
                              type="button"
                              onClick={() => handleLoadIntoEditor(rule)}
                              className="px-3 py-1.5 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-[var(--ink-primary)] text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer"
                            >
                              <Pencil className="w-3.5 h-3.5 text-[var(--accent-dispatch)]" />
                              <span>{tr(lang).sigmaRulesLoadIntoYAMLEditor}</span>
                            </button>

                            <button
                              type="button"
                              onClick={() => void handleToggleRule(rule)}
                              disabled={isToggling}
                              className="px-3 py-1.5 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-[var(--ink-primary)] text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
                            >
                              <Power className="w-3.5 h-3.5 text-[var(--state-verified)]" />
                              <span>
                                {isEnabled
                                  ? tr(lang).sigmaRulesDisableRule
                                  : tr(lang).sigmaRulesEnableRule}
                              </span>
                            </button>
                          </div>

                          <div className="flex items-center gap-2">
                            {isConfirmingDelete && (
                              <button
                                type="button"
                                onClick={() => setConfirmDeleteId(null)}
                                className="px-2.5 py-1.5 rounded-[3px] bg-[var(--bg-elevated)] text-[var(--ink-secondary)] text-xs cursor-pointer border border-[var(--border-strong)]"
                              >
                                {tr(lang).sigmaRulesCancel}
                              </button>
                            )}
                            <button
                              type="button"
                              onClick={() => handleDeleteRule(rule)}
                              disabled={isDeleting}
                              className={`px-3 py-1.5 rounded-[3px] text-xs font-semibold inline-flex items-center gap-1.5 cursor-pointer transition-colors disabled:opacity-50 ${
                                isConfirmingDelete
                                  ? 'bg-[var(--state-critical)] text-[var(--bg-ground)]'
                                  : 'bg-[var(--state-critical-tint)] hover:bg-[var(--state-critical)] hover:text-[var(--bg-ground)] text-[var(--state-critical)] border border-[var(--state-critical-border)]'
                              }`}
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                              <span>
                                {isDeleting
                                  ? tr(lang).sigmaRulesDeleting
                                  : isConfirmingDelete
                                  ? tr(lang).sigmaRulesConfirmDelete
                                  : tr(lang).sigmaRulesDeleteRule}
                              </span>
                            </button>
                          </div>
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

        {/* Right Workspace: YAML Editor, Rule File Import & Log Sandbox Tester */}
        <section className="xl:col-span-5 dispatch-surface flex flex-col min-w-0 overflow-hidden">
          <div className="px-4 py-3 border-b border-[var(--border-hairline)] flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-1 bg-[var(--bg-well)] p-0.5 rounded-[3px] border border-[var(--border-hairline)] max-w-full">
              {canWriteRules && (
                <>
                  <button
                    type="button"
                    onClick={() => handleRightModeChange('editor')}
                    className={`px-2.5 py-1 rounded-[2px] text-xs font-medium cursor-pointer transition-colors ${
                      effectiveRightMode === 'editor'
                        ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)] font-semibold'
                        : 'text-[var(--ink-muted)] hover:text-[var(--ink-primary)]'
                    }`}
                  >
                    YAML Editor
                  </button>
                  <button
                    type="button"
                    onClick={() => handleRightModeChange('upload')}
                    className={`px-2.5 py-1 rounded-[2px] text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer transition-colors ${
                      effectiveRightMode === 'upload'
                        ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)] font-semibold'
                        : 'text-[var(--ink-muted)] hover:text-[var(--ink-primary)]'
                    }`}
                  >
                    <Upload className="w-3.5 h-3.5 text-[var(--accent-dispatch)]" />
                    <span>{tr(lang).sigmaRulesUploadRules}</span>
                  </button>
                </>
              )}
              <button
                type="button"
                onClick={() => handleRightModeChange('test')}
                className={`px-2.5 py-1 rounded-[2px] text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer transition-colors ${
                  effectiveRightMode === 'test'
                    ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)] font-semibold'
                    : 'text-[var(--ink-muted)] hover:text-[var(--ink-primary)]'
                }`}
              >
                <FlaskConical className="w-3.5 h-3.5 text-[var(--state-verified)]" />
                <span>{tr(lang).sigmaRulesRuleSandbox}</span>
              </button>
            </div>

            <div className="flex items-center gap-1.5 shrink-0">
              {canWriteRules && effectiveRightMode === 'editor' && (
                <>
                  <input
                    ref={editorFileInputRef}
                    type="file"
                    accept=".yml,.yaml,.txt"
                    className="hidden"
                    onChange={(e) => {
                      void handleLoadYamlFileToEditor(e.target.files?.[0]);
                      e.target.value = '';
                    }}
                  />
                  <button
                    type="button"
                    onClick={() => editorFileInputRef.current?.click()}
                    className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-[var(--ink-primary)] text-xs font-medium inline-flex items-center gap-1 cursor-pointer"
                    title={tr(lang).sigmaRulesLoadYAMLFileIntoEditor}
                  >
                    <FileText className="w-3.5 h-3.5 text-[var(--ink-secondary)]" />
                    <span>{tr(lang).sigmaRulesOpenFile}</span>
                  </button>
                  <button
                    type="button"
                    onClick={handleNewRule}
                    className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-[var(--ink-primary)] text-xs font-medium inline-flex items-center gap-1 cursor-pointer"
                  >
                    <Plus className="w-3.5 h-3.5 text-[var(--accent-dispatch)]" />
                    <span>{tr(lang).sigmaRulesNewRule}</span>
                  </button>
                </>
              )}
              {(effectiveRightMode === 'upload' || !canWriteRules) && allRules.length > 0 && (
                <button
                  type="button"
                  onClick={handleExportAllRulesJson}
                  className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-[var(--ink-primary)] text-xs font-medium inline-flex items-center gap-1 cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5 text-[var(--accent-dispatch)]" />
                  <span>{tr(lang).sigmaRulesExportJson}</span>
                </button>
              )}
            </div>
          </div>

          {canWriteRules && effectiveRightMode === 'editor' && (
            <div className="p-4 flex-1 flex flex-col gap-3">
              {editingRuleId && (
                <div className="text-[11px] font-tabular text-[var(--ink-muted)] break-all">
                  {tr(lang).sigmaRulesEditingRuleID}
                  <span className="text-[var(--accent-dispatch)]">{editingRuleId}</span>
                </div>
              )}

              <textarea
                aria-label="Sigma rule YAML"
                value={yamlInput}
                onChange={(e) => setYamlInput(e.target.value)}
                rows={15}
                spellCheck={false}
                className="w-full min-h-[260px] sm:min-h-[340px] p-3 sm:p-3.5 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-[var(--ink-primary)] font-tabular text-xs focus:outline-none leading-relaxed"
              />

              {statusMessage && (
                <div
                  className={`p-3 rounded-[3px] border text-xs font-tabular flex items-start gap-2 break-words ${
                    statusMessage.type === 'success'
                      ? 'bg-[var(--state-verified-tint)] border-[var(--state-verified-border)] text-[var(--state-verified)]'
                      : 'bg-[var(--state-critical-tint)] border-[var(--state-critical-border)] text-[var(--state-critical)]'
                  }`}
                >
                  {statusMessage.type === 'success' ? (
                    <CheckCircle className="w-4 h-4 shrink-0 mt-0.5" />
                  ) : (
                    <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                  )}
                  <span>{statusMessage.text}</span>
                </div>
              )}

              <div className="flex justify-end">
                <button
                  type="button"
                  onClick={handleRegister}
                  disabled={registering}
                  className="w-full sm:w-auto px-4 py-2 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] font-semibold text-xs cursor-pointer transition-colors disabled:opacity-50"
                >
                  {registering
                    ? tr(lang).sigmaRulesCompiling
                    : editingRuleId
                    ? tr(lang).sigmaRulesSaveOverwriteRule
                    : tr(lang).sigmaRulesCompileRegisterRule}
                </button>
              </div>
            </div>
          )}

          {canWriteRules && effectiveRightMode === 'upload' && (
            <div className="p-4 flex-1 flex flex-col gap-3.5">
              <input
                ref={fileInputRef}
                type="file"
                multiple
                accept=".yml,.yaml,.json,.zip"
                className="hidden"
                onChange={(e) => {
                  handleAddUploadFiles(e.target.files);
                  e.target.value = '';
                }}
              />

              <div
                role="button"
                tabIndex={0}
                onClick={() => fileInputRef.current?.click()}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    fileInputRef.current?.click();
                  }
                }}
                onDragOver={(e) => {
                  e.preventDefault();
                  setIsDragging(true);
                }}
                onDragLeave={() => setIsDragging(false)}
                onDrop={(e) => {
                  e.preventDefault();
                  setIsDragging(false);
                  handleAddUploadFiles(e.dataTransfer.files);
                }}
                className={`p-6 rounded-[3px] border border-dashed text-center cursor-pointer transition-colors ${
                  isDragging
                    ? 'bg-[var(--accent-dispatch-tint)] border-[var(--accent-dispatch)]'
                    : 'bg-[var(--bg-well)] border-[var(--border-strong)] hover:border-[var(--accent-dispatch)]'
                }`}
              >
                <Upload className="w-6 h-6 text-[var(--accent-dispatch)] mx-auto mb-2" />
                <p className="text-xs font-semibold text-[var(--ink-primary)]">
                  {tr(lang).sigmaRulesClickToSelectFilesOrDrag}
                </p>
                <p className="text-[11px] text-[var(--ink-secondary)] mt-1">
                  {tr(lang).sigmaRulesSupports}
                  <span className="font-tabular text-[var(--ink-primary)]">.yml / .yaml</span>{' '}
                  {tr(lang).sigmaRulesSingleOrMultiDocumentSeparatedBy}
                  <code className="font-tabular">---</code>),{' '}
                  <span className="font-tabular text-[var(--ink-primary)]">.json</span>{' '}
                  {tr(lang).sigmaRulesSingleRuleArrayBundleAnd}
                  <span className="font-tabular text-[var(--ink-primary)]">.zip</span>{' '}
                  {tr(lang).sigmaRulesDetectionRulePackArchive}
                </p>
                <p className="text-[11px] font-tabular text-[var(--ink-muted)] mt-1">
                  {tr(lang).sigmaRulesMax50Files5MBPer}
                </p>
              </div>

              {queuedFiles.length > 0 && (
                <div className="border border-[var(--border-hairline)] rounded-[3px] bg-[var(--bg-well)] divide-y divide-[var(--border-hairline)]">
                  <div className="px-3 py-2 flex items-center justify-between text-[11px] text-[var(--ink-muted)] font-tabular">
                    <span>
                      {fmt(tr(lang).sigmaRulesQueuedFiles, { queuedFilesCount: queuedFiles.length })}
                    </span>
                    <button
                      type="button"
                      onClick={() => setQueuedFiles([])}
                      className="text-[var(--ink-secondary)] hover:text-[var(--state-critical)] cursor-pointer"
                    >
                      {tr(lang).sigmaRulesClearAll}
                    </button>
                  </div>
                  {queuedFiles.map((file, idx) => (
                    <div
                      key={`${file.name}-${file.size}`}
                      className="px-3 py-2 flex items-center justify-between gap-2 text-xs"
                    >
                      <div className="flex items-center gap-2 min-w-0">
                        <FileText className="w-3.5 h-3.5 text-[var(--accent-dispatch)] shrink-0" />
                        <span className="font-tabular text-[var(--ink-primary)] truncate">{file.name}</span>
                        <span className="font-tabular text-[11px] text-[var(--ink-muted)] shrink-0">
                          ({(file.size / 1024).toFixed(1)} KB)
                        </span>
                      </div>
                      <button
                        type="button"
                        onClick={() => handleRemoveQueuedFile(idx)}
                        aria-label={`Remove ${file.name}`}
                        className="p-0.5 text-[var(--ink-muted)] hover:text-[var(--state-critical)] cursor-pointer shrink-0"
                      >
                        <X className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  ))}
                </div>
              )}

              {uploadError && (
                <div className="p-3 rounded-[3px] border bg-[var(--state-critical-tint)] border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs font-tabular flex items-start gap-2 break-words">
                  <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>{uploadError}</span>
                </div>
              )}

              {uploadResult && (
                <div className="space-y-2.5 text-xs">
                  <div
                    className={`p-3 rounded-[3px] border font-tabular flex items-start gap-2 ${
                      uploadResult.importedCount > 0 && uploadResult.failedCount === 0
                        ? 'bg-[var(--state-verified-tint)] border-[var(--state-verified-border)] text-[var(--state-verified)]'
                        : uploadResult.importedCount > 0
                        ? 'bg-[var(--state-warning-tint)] border-[var(--state-warning-border)] text-[var(--state-warning)]'
                        : 'bg-[var(--state-critical-tint)] border-[var(--state-critical-border)] text-[var(--state-critical)]'
                    }`}
                  >
                    {uploadResult.importedCount > 0 ? (
                      <CheckCircle className="w-4 h-4 shrink-0 mt-0.5" />
                    ) : (
                      <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                    )}
                    <div>
                      {fmt(tr(lang).sigmaRulesImportedRuleSFailedActiveTotal, { importedCount: uploadResult.importedCount, failedCount: uploadResult.failedCount, activeRuleCount: uploadResult.activeRuleCount })}
                    </div>
                  </div>

                  {uploadResult.imported.length > 0 && (
                    <div className="p-3 rounded-[3px] bg-[var(--bg-well)] border border-[var(--border-hairline)] space-y-1 max-h-36 overflow-y-auto font-tabular text-[11px]">
                      {uploadResult.imported.map((item) => (
                        <div key={`${item.sourceFile}-${item.ruleId}`} className="text-[var(--state-verified)] break-words">
                          + [{item.level}] {item.title} ({item.sourceFile})
                        </div>
                      ))}
                    </div>
                  )}

                  {uploadResult.errors.length > 0 && (
                    <div className="p-3 rounded-[3px] bg-[var(--bg-well)] border border-[var(--state-critical-border)] space-y-1 max-h-36 overflow-y-auto font-tabular text-[11px]">
                      {uploadResult.errors.map((err, idx) => (
                        <div key={`${err.sourceFile}-${idx}`} className="text-[var(--state-critical)] break-words">
                          ! {err.sourceFile}: {err.error}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              <div className="flex justify-end">
                <button
                  type="button"
                  onClick={handleUploadFiles}
                  disabled={uploading || queuedFiles.length === 0}
                  className="w-full sm:w-auto px-4 py-2 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] font-semibold text-xs inline-flex items-center justify-center gap-1.5 cursor-pointer transition-colors disabled:opacity-50"
                >
                  <Upload className="w-3.5 h-3.5" />
                  <span>
                    {uploading
                      ? tr(lang).sigmaRulesUploadingCompiling
                      : fmt(tr(lang).sigmaRulesUploadCompileFileS, { queuedFilesCount: queuedFiles.length })}
                  </span>
                </button>
              </div>
            </div>
          )}

          {effectiveRightMode === 'test' && (
            <div className="p-4 flex-1 flex flex-col gap-3.5 text-xs">
              <div>
                <span className="block text-[11px] text-[var(--ink-muted)] mb-1.5">
                  {tr(lang).sigmaRulesSampleAttackPresetsNotPersistedTo}
                </span>
                <div className="flex flex-wrap gap-1.5">
                  {SANDBOX_PRESETS.map((preset) => (
                    <button
                      key={preset.id}
                      type="button"
                      onClick={() => handleApplySandboxPreset(preset)}
                      className="px-2.5 py-1 rounded-[2px] bg-[var(--bg-well)] hover:bg-[var(--bg-elevated)] border border-[var(--border-hairline)] text-[11px] font-tabular text-[var(--ink-secondary)] hover:text-[var(--ink-primary)] cursor-pointer transition-colors"
                    >
                      {preset.label}
                    </button>
                  ))}
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                <div>
                  <label htmlFor="sigma-sandbox-event" className="block text-[11px] text-[var(--ink-secondary)] mb-1">EventName</label>
                  <input
                    id="sigma-sandbox-event"
                    type="text"
                    value={sandboxEventName}
                    onChange={(e) => setSandboxEventName(e.target.value)}
                    placeholder="HTTP.REQUEST"
                    className="w-full px-2.5 py-1.5 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none"
                  />
                </div>
                <div>
                  <label htmlFor="sigma-sandbox-ip" className="block text-[11px] text-[var(--ink-secondary)] mb-1">Client IP</label>
                  <input
                    id="sigma-sandbox-ip"
                    type="text"
                    value={sandboxClientIp}
                    onChange={(e) => setSandboxClientIp(e.target.value)}
                    placeholder="203.0.113.45"
                    className="w-full px-2.5 py-1.5 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none"
                  />
                </div>
                <div>
                  <label htmlFor="sigma-sandbox-path" className="block text-[11px] text-[var(--ink-secondary)] mb-1">RequestPath</label>
                  <input
                    id="sigma-sandbox-path"
                    type="text"
                    value={sandboxRequestPath}
                    onChange={(e) => setSandboxRequestPath(e.target.value)}
                    placeholder="/api/v1/login"
                    className="w-full px-2.5 py-1.5 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none"
                  />
                </div>
                <div className="grid grid-cols-2 gap-2">
                  <div>
                    <label htmlFor="sigma-sandbox-method" className="block text-[11px] text-[var(--ink-secondary)] mb-1">Method</label>
                    <input
                      id="sigma-sandbox-method"
                      type="text"
                      value={sandboxHttpMethod}
                      onChange={(e) => setSandboxHttpMethod(e.target.value)}
                      placeholder="GET"
                      className="w-full px-2 py-1.5 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none"
                    />
                  </div>
                  <div>
                    <label htmlFor="sigma-sandbox-severity" className="block text-[11px] text-[var(--ink-secondary)] mb-1">Severity</label>
                    <select
                      id="sigma-sandbox-severity"
                      value={sandboxSeverity}
                      onChange={(e) => setSandboxSeverity(e.target.value)}
                      className="w-full px-2 py-1.5 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none"
                    >
                      <option value="Information">Information</option>
                      <option value="Warning">Warning</option>
                      <option value="Error">Error</option>
                      <option value="Critical">Critical</option>
                    </select>
                  </div>
                </div>
              </div>

              <div>
                <label htmlFor="sigma-sandbox-rawlog" className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                  Raw Log / Payload
                </label>
                <textarea
                  id="sigma-sandbox-rawlog"
                  rows={4}
                  value={sandboxRawLog}
                  onChange={(e) => setSandboxRawLog(e.target.value)}
                  spellCheck={false}
                  placeholder={
                    tr(lang).sigmaRulesPasteRawLogTextToEvaluate
                  }
                  className="w-full p-2.5 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none leading-relaxed"
                />
              </div>

              <div className="flex justify-end">
                <button
                  type="button"
                  onClick={() => void handleRunSandboxTest()}
                  disabled={testingSandbox}
                  className="w-full sm:w-auto px-4 py-2 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] font-semibold text-xs inline-flex items-center justify-center gap-1.5 cursor-pointer transition-colors disabled:opacity-50"
                >
                  <Play className="w-3.5 h-3.5" />
                  <span>
                    {testingSandbox
                      ? tr(lang).sigmaRulesEvaluatingRules
                      : tr(lang).sigmaRulesEvaluateRules}
                  </span>
                </button>
              </div>

              {sandboxError && (
                <div className="p-3 rounded-[3px] border bg-[var(--state-critical-tint)] border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs font-tabular flex items-start gap-2 break-words">
                  <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>{sandboxError}</span>
                </div>
              )}

              {sandboxResult && (
                <div className="dispatch-well p-3.5 space-y-3">
                  {/* Sandbox Metrics Strip */}
                  <div className="grid grid-cols-3 gap-px bg-[var(--border-hairline)] border border-[var(--border-hairline)] rounded-[2px] overflow-hidden">
                    <div className="bg-[var(--bg-surface)] px-3 py-2 min-w-0">
                      <span className="text-[10px] text-[var(--ink-muted)] block">Matched Rules</span>
                      <span
                        className={`text-base font-semibold font-tabular ${
                          sandboxResult.matchedCount > 0
                            ? 'text-[var(--state-critical)]'
                            : 'text-[var(--state-verified)]'
                        }`}
                      >
                        {sandboxResult.matchedCount}
                      </span>
                    </div>
                    <div className="bg-[var(--bg-surface)] px-3 py-2 min-w-0">
                      <span className="text-[10px] text-[var(--ink-muted)] block">Risk Score</span>
                      <span className="text-base font-semibold font-tabular text-[var(--accent-dispatch)]">
                        {Math.round(sandboxResult.riskScore)}/100
                      </span>
                    </div>
                    <div className="bg-[var(--bg-surface)] px-3 py-2 min-w-0">
                      <span className="text-[10px] text-[var(--ink-muted)] block">PII Redacted</span>
                      <span className="text-base font-semibold font-tabular text-[var(--state-verified)]">
                        {sandboxResult.piiRedactedCount}
                      </span>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5">
                    <span
                      className={`stamp ${
                        sandboxResult.riskScore >= 75
                          ? 'stamp-critical'
                          : sandboxResult.riskScore >= 40
                          ? 'stamp-warning'
                          : 'stamp-verified'
                      }`}
                    >
                      {sandboxResult.severityBand.toUpperCase()}
                    </span>
                    {sandboxResult.mitreTechniques.map((tech) => (
                      <span key={tech} className="stamp stamp-info">
                        {tech}
                      </span>
                    ))}
                  </div>

                  <div>
                    <span className="text-[11px] text-[var(--ink-muted)] block mb-1">
                      {tr(lang).sigmaRulesSanitizedPayloadAfterPDPAPIIRedaction}
                    </span>
                    <pre className="p-2.5 rounded-[2px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] font-tabular text-[11px] text-[var(--ink-primary)] whitespace-pre-wrap break-all">
                      {sandboxResult.payloadSanitized || '—'}
                    </pre>
                  </div>

                  <div>
                    <span className="text-[11px] text-[var(--ink-muted)] block mb-1">
                      {fmt(tr(lang).sigmaRulesMatchedRules, { matchedRulesCount: sandboxResult.matchedRules.length })}
                    </span>
                    {sandboxResult.matchedRules.length === 0 ? (
                      <div className="p-2.5 rounded-[2px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] text-[11px] text-[var(--ink-secondary)]">
                        {tr(lang).sigmaRulesNoDetectionRulesMatchedThisTest}
                      </div>
                    ) : (
                      <div className="divide-y divide-[var(--border-hairline)] border border-[var(--border-hairline)] rounded-[2px] bg-[var(--bg-surface)]">
                        {sandboxResult.matchedRules.map((m) => (
                          <div key={m.ruleId} className="p-2.5 space-y-1">
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-semibold text-[var(--ink-primary)] break-words">
                                {m.title}
                              </span>
                              <span
                                className={`stamp shrink-0 ${
                                  m.level === 'critical'
                                    ? 'stamp-critical'
                                    : m.level === 'high'
                                    ? 'stamp-warning'
                                    : 'stamp-info'
                                }`}
                              >
                                {m.level}
                              </span>
                            </div>
                            <div className="flex flex-wrap items-center gap-2 font-tabular text-[10px] text-[var(--ink-muted)]">
                              <span className="break-all">{m.ruleId}</span>
                              {m.mitreTechniques.length > 0 && (
                                <span className="text-[var(--accent-dispatch)]">
                                  {m.mitreTechniques.join(', ')}
                                </span>
                              )}
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              )}
            </div>
          )}
        </section>
      </div>
    </div>
  );
};
