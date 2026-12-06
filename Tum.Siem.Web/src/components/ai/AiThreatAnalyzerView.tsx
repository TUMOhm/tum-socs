// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useState, useEffect, useCallback } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Cloud,
  Copy,
  Cpu,
  Eye,
  EyeOff,
  FileCode,
  Lock,
  Play,
  Plus,
  RefreshCw,
  Server,
  Settings,
  ShieldAlert,
  X,
} from 'lucide-react';
import { siemApi } from '../../api/siemApi';
import type {
  AiConnectionTestResult,
  AiProviderConfig,
  AiProviderType,
  AiThreatAnalysisResult,
  AnalyzeAttackEventInput,
  AnalyzeAttackRequest,
  TumLogEntry,
  UpdateAiProviderConfigRequest,
} from '../../types/siem';
import type { UserProfile } from '../../types/auth';
import type { Language } from '../../i18n/translations';
import { getQueryParam, setQueryParam } from '../../utils/router';
import { hasPermission, PERMISSIONS } from '../../utils/permissions';
import { ContainmentProposalCards } from './ContainmentProposalCards';
import { buildAnalyzeRequestFromEntries } from '../explorer/explorerState';

interface AiThreatAnalyzerViewProps {
  lang: Language;
  user: UserProfile | null;
  preselectedEvent: TumLogEntry | null;
  preselectedEvents?: TumLogEntry[];
  onClearPreselectedEvent: () => void;
  liveEvents: TumLogEntry[];
  onRuleRegistered?: () => void;
}

type SubMode = 'analyze' | 'config';
type AnalysisScope = 'batch' | 'event';

interface ProviderPreset {
  id: string;
  label: string;
  locality: 'local' | 'cloud';
  provider: AiProviderType;
  baseUrl: string;
  model: string;
}

const PROVIDER_PRESETS: ProviderPreset[] = [
  {
    id: 'ollama',
    label: 'Ollama (Local)',
    locality: 'local',
    provider: 'ollama',
    baseUrl: 'http://localhost:11434',
    model: 'llama3.1:8b',
  },
  {
    id: 'lmstudio',
    label: 'LM Studio / LocalAI',
    locality: 'local',
    provider: 'openai-compatible',
    baseUrl: 'http://localhost:1234/v1',
    model: 'local-model',
  },
  {
    id: 'openai',
    label: 'OpenAI API',
    locality: 'cloud',
    provider: 'openai-compatible',
    baseUrl: 'https://api.openai.com/v1',
    model: 'gpt-4o-mini',
  },
  {
    id: 'gemini',
    label: 'Google Gemini',
    locality: 'cloud',
    provider: 'gemini',
    baseUrl: 'https://generativelanguage.googleapis.com',
    model: 'gemini-2.5-flash',
  },
  {
    id: 'anthropic',
    label: 'Anthropic Claude',
    locality: 'cloud',
    provider: 'anthropic',
    baseUrl: 'https://api.anthropic.com',
    model: 'claude-sonnet-4-20250514',
  },
  {
    id: 'custom-oai',
    label: 'Custom OpenAI-Compatible',
    locality: 'cloud',
    provider: 'openai-compatible',
    baseUrl: 'https://openrouter.ai/api/v1',
    model: 'meta-llama/llama-3.1-70b-instruct',
  },
];

function formatProviderLabel(provider: string): string {
  switch (provider) {
    case 'ollama':
      return 'Ollama';
    case 'openai-compatible':
      return 'OpenAI-Compatible';
    case 'gemini':
      return 'Google Gemini';
    case 'anthropic':
      return 'Anthropic';
    default:
      return provider || 'Unknown';
  }
}

function getSeverityStampClass(severity: string): string {
  const normalized = severity.trim().toLowerCase();
  if (normalized.includes('critical') || normalized.includes('high') || normalized.includes('วิกฤต') || normalized.includes('สูง')) {
    return 'stamp-critical';
  }
  if (normalized.includes('medium') || normalized.includes('moderate') || normalized.includes('ปานกลาง')) {
    return 'stamp-warning';
  }
  if (normalized.includes('low') || normalized.includes('info') || normalized.includes('ต่ำ')) {
    return 'stamp-info';
  }
  return '';
}

function toCategoryNumber(category: number | string | undefined): number | undefined {
  if (typeof category === 'number' && Number.isFinite(category)) return category;
  if (typeof category === 'string' && category.trim() !== '') {
    const parsed = Number(category);
    if (Number.isFinite(parsed)) return parsed;
  }
  return undefined;
}

function mapLogEntryToEventInput(ev: TumLogEntry): AnalyzeAttackEventInput {
  return {
    eventName: ev.eventName,
    severity: ev.severity,
    clientIp: ev.clientIp,
    httpMethod: ev.httpMethod,
    requestPath: ev.requestPath,
    payloadSanitized: ev.payloadSanitized,
    timestampUtc: ev.timestampUtc,
    category: toCategoryNumber(ev.category),
    tamperProofHash: ev.tamperProofHash,
  };
}

export const AiThreatAnalyzerView: React.FC<AiThreatAnalyzerViewProps> = ({
  lang,
  user,
  preselectedEvent,
  preselectedEvents,
  onClearPreselectedEvent,
  liveEvents,
  onRuleRegistered,
}) => {
  const isTh = lang === 'th';
  const canConfigureAi = hasPermission(user, PERMISSIONS.AI_CONFIGURE);
  const canWriteRules = hasPermission(user, PERMISSIONS.RULES_WRITE);
  const canDecideContainment = hasPermission(user, PERMISSIONS.INCIDENTS_WRITE);

  const [subMode, setSubMode] = useState<SubMode>(() => {
    if (preselectedEvent || !canConfigureAi) return 'analyze';
    return getQueryParam('mode') === 'config' ? 'config' : 'analyze';
  });

  const effectiveSubMode: SubMode = canConfigureAi ? subMode : 'analyze';

  const handleSubModeChange = useCallback(
    (next: SubMode) => {
      if (next === 'config' && !canConfigureAi) return;
      setSubMode(next);
      setQueryParam('mode', next === 'config' ? 'config' : null);
    },
    [canConfigureAi]
  );

  // Provider config state
  const [config, setConfig] = useState<AiProviderConfig | null>(null);
  const [configLoading, setConfigLoading] = useState<boolean>(true);
  const [configError, setConfigError] = useState<string | null>(null);

  // Config form state
  const [formEnabled, setFormEnabled] = useState<boolean>(false);
  const [formProvider, setFormProvider] = useState<AiProviderType>('ollama');
  const [formBaseUrl, setFormBaseUrl] = useState<string>('http://localhost:11434');
  const [formModel, setFormModel] = useState<string>('llama3.1:8b');
  const [formApiKey, setFormApiKey] = useState<string>('');
  const [showApiKey, setShowApiKey] = useState<boolean>(false);
  const [clearApiKey, setClearApiKey] = useState<boolean>(false);
  const [formTimeout, setFormTimeout] = useState<number>(60);
  const [formTemperature, setFormTemperature] = useState<number>(0.2);
  const [formMaxTokens, setFormMaxTokens] = useState<number>(2048);

  const [savingConfig, setSavingConfig] = useState<boolean>(false);
  const [saveMessage, setSaveMessage] = useState<{ type: 'success' | 'error'; text: string } | null>(null);
  const [testingConn, setTestingConn] = useState<boolean>(false);
  const [testResult, setTestResult] = useState<AiConnectionTestResult | null>(null);
  const [testError, setTestError] = useState<string | null>(null);

  // Analysis state
  const [scope, setScope] = useState<AnalysisScope>(() => (preselectedEvent ? 'event' : 'batch'));
  const [recentLimit, setRecentLimit] = useState<number>(15);
  const [pickedLogId, setPickedLogId] = useState<string>('');
  const [manualEventName, setManualEventName] = useState<string>('');
  const [manualSeverity, setManualSeverity] = useState<string>('Critical');
  const [manualClientIp, setManualClientIp] = useState<string>('');
  const [manualMethod, setManualMethod] = useState<string>('GET');
  const [manualPath, setManualPath] = useState<string>('');
  const [manualPayload, setManualPayload] = useState<string>('');
  const [customQuestion, setCustomQuestion] = useState<string>('');

  const [analyzing, setAnalyzing] = useState<boolean>(false);
  const [analyzeError, setAnalyzeError] = useState<string | null>(null);
  // The single event the last analysis looked at: the lab capture the suggested rule must detect.
  const [analyzedEvent, setAnalyzedEvent] = useState<AnalyzeAttackEventInput | null>(null);
  const [analysisResult, setAnalysisResult] = useState<AiThreatAnalysisResult | null>(null);
  const [checkedActions, setCheckedActions] = useState<Record<number, boolean>>({});
  const [showRawOutput, setShowRawOutput] = useState<boolean>(false);

  // Rule registration & clipboard state
  const [registeringRule, setRegisteringRule] = useState<boolean>(false);
  const [ruleStatus, setRuleStatus] = useState<{ type: 'success' | 'error'; text: string } | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const hydrateFormFromConfig = useCallback((cfg: AiProviderConfig) => {
    setFormEnabled(cfg.enabled);
    setFormProvider(cfg.provider);
    setFormBaseUrl(cfg.baseUrl || '');
    setFormModel(cfg.model || '');
    setFormTimeout(cfg.timeoutSeconds || 60);
    setFormTemperature(typeof cfg.temperature === 'number' ? cfg.temperature : 0.2);
    setFormMaxTokens(cfg.maxTokens || 2048);
    setFormApiKey('');
    setClearApiKey(false);
  }, []);

  const fetchConfig = useCallback(async () => {
    setConfigLoading(true);
    setConfigError(null);
    try {
      const cfg = await siemApi.getAiConfig();
      setConfig(cfg);
      hydrateFormFromConfig(cfg);
    } catch (err) {
      setConfig(null);
      setConfigError(err instanceof Error ? err.message : 'Unable to load AI provider configuration');
    } finally {
      setConfigLoading(false);
    }
  }, [hydrateFormFromConfig]);

  useEffect(() => {
    let active = true;
    siemApi
      .getAiConfig()
      .then((cfg) => {
        if (!active) return;
        setConfig(cfg);
        hydrateFormFromConfig(cfg);
        setConfigError(null);
      })
      .catch((err) => {
        if (!active) return;
        setConfig(null);
        setConfigError(err instanceof Error ? err.message : 'Unable to load AI provider configuration');
      })
      .finally(() => {
        if (active) setConfigLoading(false);
      });
    return () => {
      active = false;
    };
  }, [hydrateFormFromConfig]);

  // Clear ?mode=config query param when arriving via one-click event handoff
  useEffect(() => {
    if (preselectedEvent) {
      setQueryParam('mode', null);
    }
  }, [preselectedEvent]);

  const copyText = (key: string, text: string) => {
    if (!navigator.clipboard) return;
    navigator.clipboard
      .writeText(text)
      .then(() => {
        setCopiedKey(key);
        setTimeout(() => {
          setCopiedKey((prev) => (prev === key ? null : prev));
        }, 1800);
      })
      .catch(() => {});
  };

  const buildConfigPayload = (): UpdateAiProviderConfigRequest => {
    const payload: UpdateAiProviderConfigRequest = {
      enabled: formEnabled,
      provider: formProvider,
      baseUrl: formBaseUrl.trim(),
      model: formModel.trim(),
      timeoutSeconds: Number.isFinite(formTimeout) ? formTimeout : 60,
      temperature: Number.isFinite(formTemperature) ? formTemperature : 0.2,
      maxTokens: Number.isFinite(formMaxTokens) ? formMaxTokens : 2048,
    };
    if (formApiKey.trim() !== '') {
      payload.apiKey = formApiKey.trim();
    }
    if (clearApiKey) {
      payload.clearApiKey = true;
    }
    return payload;
  };

  const handleApplyPreset = (preset: ProviderPreset) => {
    setFormProvider(preset.provider);
    setFormBaseUrl(preset.baseUrl);
    setFormModel(preset.model);
    if (!formEnabled && !config?.isConfigured) {
      setFormEnabled(true);
    }
    setSaveMessage(null);
    setTestResult(null);
    setTestError(null);
  };

  const handleTestConnection = async () => {
    if (!canConfigureAi) return;
    setTestingConn(true);
    setTestError(null);
    setTestResult(null);
    try {
      const result = await siemApi.testAiConnection(buildConfigPayload());
      setTestResult(result);
    } catch (err) {
      setTestError(err instanceof Error ? err.message : 'Connection test failed');
    } finally {
      setTestingConn(false);
    }
  };

  const handleSaveConfig = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canConfigureAi) return;
    setSavingConfig(true);
    setSaveMessage(null);
    try {
      const updated = await siemApi.updateAiConfig(buildConfigPayload());
      setConfig(updated);
      hydrateFormFromConfig(updated);
      setSaveMessage({
        type: 'success',
        text: isTh
          ? `บันทึกการตั้งค่าแล้ว (${formatProviderLabel(updated.provider)} / ${updated.model || '—'})`
          : `Configuration saved (${formatProviderLabel(updated.provider)} / ${updated.model || '—'})`,
      });
    } catch (err) {
      setSaveMessage({
        type: 'error',
        text: err instanceof Error ? err.message : 'Failed to save configuration',
      });
    } finally {
      setSavingConfig(false);
    }
  };

  const pickedEvent: TumLogEntry | null = preselectedEvent
    ? preselectedEvent
    : pickedLogId
    ? liveEvents.find((ev) => ev.logId === pickedLogId) ?? null
    : null;

  const hasManualEvent =
    manualEventName.trim() !== '' ||
    manualPayload.trim() !== '' ||
    manualPath.trim() !== '';

  const canRunAnalysis =
    Boolean(config?.isConfigured) &&
    !analyzing &&
    (scope === 'batch' || Boolean(pickedEvent) || hasManualEvent);

  const handleRunAnalysis = async () => {
    if (!config?.isConfigured) return;
    setAnalyzing(true);
    setAnalyzeError(null);
    setRuleStatus(null);
    setCheckedActions({});
    setShowRawOutput(false);

    try {
      const request: AnalyzeAttackRequest = {
        mode: scope,
        language: lang,
        customQuestion: customQuestion.trim() !== '' ? customQuestion.trim() : undefined,
      };

      if (scope === 'batch') {
        request.recentLimit = recentLimit;
      } else if (preselectedEvents && preselectedEvents.length > 1) {
        const multiReq = buildAnalyzeRequestFromEntries(preselectedEvents, lang, customQuestion);
        request.mode = multiReq.mode;
        request.logId = multiReq.logId;
        request.event = multiReq.event;
        request.events = multiReq.events;
      } else if (pickedEvent) {
        request.logId = pickedEvent.logId;
        request.event = mapLogEntryToEventInput(pickedEvent);
      } else {
        request.event = {
          eventName: manualEventName.trim() || 'ManualEventInspection',
          severity: manualSeverity,
          clientIp: manualClientIp.trim() || undefined,
          httpMethod: manualMethod.trim() || undefined,
          requestPath: manualPath.trim() || undefined,
          payloadSanitized: manualPayload.trim() || undefined,
          timestampUtc: new Date().toISOString(),
        };
      }

      const res = await siemApi.analyzeThreatsWithAi(request);
      setAnalyzedEvent(request.event ?? null);
      setAnalysisResult(res);
    } catch (err) {
      setAnalyzeError(err instanceof Error ? err.message : 'Analysis request failed');
    } finally {
      setAnalyzing(false);
    }
  };

  const handleRegisterSuggestedRule = async () => {
    const yaml = analysisResult?.suggestedRuleYaml?.trim();
    if (!yaml) return;
    setRegisteringRule(true);
    setRuleStatus(null);
    try {
      // Server-side AI gate: it must detect the analysed event, survive evasion and benign replay, and is staged
      // disabled. A batch analysis has no single event to prove it against, so the gate refuses it (fail closed).
      const reg = await siemApi.registerSigmaRule(yaml, 'ai-suggested', analyzedEvent ? [analyzedEvent] : []);
      setRuleStatus({
        type: 'success',
        text: isTh
          ? `กฎผ่านการตรวจและถูกพักไว้แบบปิดใช้งาน: ${reg.title} (${reg.ruleId}) ผู้ดูแลระบบต้องเปิดใช้งานเอง`
          : `Rule passed the gate and is staged disabled: ${reg.title} (${reg.ruleId}). An Administrator must enable it.`,
      });
      onRuleRegistered?.();
    } catch (err) {
      setRuleStatus({
        type: 'error',
        text: err instanceof Error ? err.message : 'Failed to register detection rule',
      });
    } finally {
      setRegisteringRule(false);
    }
  };

  const isLocalProviderChoice =
    formProvider === 'ollama' ||
    formBaseUrl.includes('localhost') ||
    formBaseUrl.includes('127.0.0.1');

  return (
    <div className="space-y-5 min-w-0">
      {/* Top Status Strip (3-col continuous hairline-divided calibration strip) */}
      <section
        aria-label={isTh ? 'สถานะระบบวิเคราะห์ภัยคุกคามด้วย AI' : 'AI Threat Analyzer status strip'}
        className="dispatch-surface overflow-hidden grid grid-cols-1 md:grid-cols-3 gap-px bg-[var(--border-hairline)]"
      >
        {/* 1. Active Provider & Model */}
        <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-4 flex flex-col justify-between gap-2 min-w-0">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-medium text-[var(--ink-secondary)]">
              {isTh ? 'ผู้ให้บริการ & โมเดลที่เชื่อมต่อ' : 'Active Provider & Model'}
            </span>
            {configLoading ? (
              <span className="stamp">LOADING</span>
            ) : configError ? (
              <span className="stamp stamp-critical">UNAVAILABLE</span>
            ) : config?.isConfigured ? (
              <span className="stamp stamp-verified">ACTIVE</span>
            ) : (
              <span className="stamp stamp-warning">UNCONFIGURED</span>
            )}
          </div>
          <div className="text-sm sm:text-base font-semibold text-[var(--ink-primary)] font-tabular truncate">
            {config?.isConfigured
              ? `${formatProviderLabel(config.provider)} / ${config.model}`
              : 'UNCONFIGURED'}
          </div>
          <div className="text-xs font-tabular text-[var(--ink-muted)] truncate">
            {config?.isConfigured
              ? config.baseUrl
              : isTh
              ? 'ยังไม่ได้เชื่อมต่อ Local หรือ Cloud Model'
              : 'No Local or Cloud model bound'}
          </div>
        </div>

        {/* 2. Data Residency & Privacy */}
        <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-4 flex flex-col justify-between gap-2 min-w-0">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-medium text-[var(--ink-secondary)]">
              {isTh ? 'ถิ่นที่อยู่ข้อมูล & ความเป็นส่วนตัว' : 'Data Residency & Privacy'}
            </span>
            {config?.isConfigured ? (
              config.isLocalEndpoint ? (
                <span className="stamp stamp-verified">
                  <Server className="w-3 h-3" />
                  LOCAL ON-PREM
                </span>
              ) : (
                <span className="stamp stamp-warning">
                  <Cloud className="w-3 h-3" />
                  CLOUD API (PII MASKED)
                </span>
              )
            ) : (
              <span className="stamp">NO EGRESS</span>
            )}
          </div>
          <div className="text-sm font-medium text-[var(--ink-primary)]">
            {config?.isConfigured
              ? config.isLocalEndpoint
                ? isTh
                  ? 'ประมวลผลภายในองค์กร (On-Premise)'
                  : 'On-Premise Local Inference'
                : isTh
                ? 'ส่งออกเฉพาะข้อมูลที่ตัดกำบัง PII แล้ว'
                : 'External API with PII Sanitization'
              : isTh
              ? 'ไม่มีการส่งข้อมูลออกจากระบบ'
              : 'Zero Telemetry Egress'}
          </div>
          <div className="text-xs text-[var(--ink-muted)]">
            {isTh
              ? 'เลขบัตรประชาชน/บัตรเครดิตถูกปิดบังก่อนส่งให้ Model ทุกครั้ง'
              : 'Thai Citizen ID & PAN are masked before model submission'}
          </div>
        </div>

        {/* 3. Last Analysis Latency / Status */}
        <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-4 flex flex-col justify-between gap-2 min-w-0">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-medium text-[var(--ink-secondary)]">
              {isTh ? 'สถานะ & เวลาประมวลผลล่าสุด' : 'Last Analysis Latency / Status'}
            </span>
            {analyzing ? (
              <span className="stamp stamp-info">ANALYZING</span>
            ) : analysisResult ? (
              <span className="stamp stamp-verified">COMPLETED</span>
            ) : config?.isConfigured ? (
              <span className="stamp">IDLE</span>
            ) : (
              <span className="stamp stamp-warning">LOCKED</span>
            )}
          </div>
          <div className="flex items-baseline gap-2 flex-wrap">
            <span className="text-sm sm:text-base font-semibold text-[var(--ink-primary)] font-tabular">
              {analyzing
                ? isTh
                  ? 'กำลังรอผลลัพธ์...'
                  : 'Awaiting response...'
                : analysisResult
                ? `${analysisResult.latencyMs.toLocaleString()} ms`
                : '—'}
            </span>
            {analysisResult && !analyzing && (
              <span className="text-xs font-tabular text-[var(--ink-secondary)]">
                ({analysisResult.eventsAnalyzedCount}{' '}
                {isTh ? 'เหตุการณ์' : 'events'})
              </span>
            )}
          </div>
          <div className="text-xs font-tabular text-[var(--ink-muted)] truncate">
            {analysisResult
              ? `UTC ${new Date(analysisResult.analyzedAtUtc).toISOString().replace('T', ' ').slice(0, 19)}`
              : config?.updatedAtUtc
              ? `${isTh ? 'อัปเดตคอนฟิก' : 'Config updated'}: ${new Date(config.updatedAtUtc).toISOString().replace('T', ' ').slice(0, 19)} UTC`
              : isTh
              ? 'ยังไม่มีการวิเคราะห์ในเซสชันนี้'
              : 'No analysis executed in this session'}
          </div>
        </div>
      </section>

      {/* Sub-mode switcher bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div
          role="tablist"
          aria-label={isTh ? 'โหมดการทำงาน AI' : 'AI Workspace Mode'}
          className="inline-flex flex-wrap items-center gap-1 bg-[var(--bg-well)] p-1 rounded-[3px] border border-[var(--border-hairline)] max-w-full"
        >
          <button
            type="button"
            role="tab"
            aria-selected={effectiveSubMode === 'analyze'}
            onClick={() => handleSubModeChange('analyze')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[2px] text-xs font-medium transition-colors cursor-pointer ${
              effectiveSubMode === 'analyze'
                ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)]'
                : 'text-[var(--ink-secondary)] hover:text-[var(--ink-primary)]'
            }`}
          >
            <Cpu className={`w-3.5 h-3.5 ${effectiveSubMode === 'analyze' ? 'text-[var(--accent-dispatch)]' : 'text-[var(--ink-muted)]'}`} />
            <span>{isTh ? 'วิเคราะห์ภัยคุกคาม' : 'Threat Analyzer'}</span>
          </button>
          {canConfigureAi && (
            <button
              type="button"
              role="tab"
              aria-selected={effectiveSubMode === 'config'}
              onClick={() => handleSubModeChange('config')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[2px] text-xs font-medium transition-colors cursor-pointer ${
                effectiveSubMode === 'config'
                  ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)]'
                  : 'text-[var(--ink-secondary)] hover:text-[var(--ink-primary)]'
              }`}
            >
              <Settings className={`w-3.5 h-3.5 ${effectiveSubMode === 'config' ? 'text-[var(--accent-dispatch)]' : 'text-[var(--ink-muted)]'}`} />
              <span>{isTh ? 'ตั้งค่า AI / Model Provider' : 'AI / Model Provider Settings'}</span>
              <span className="stamp">ai:configure</span>
            </button>
          )}
        </div>

        <button
          type="button"
          onClick={() => void fetchConfig()}
          disabled={configLoading}
          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-[3px] text-xs bg-[var(--bg-surface)] hover:bg-[var(--bg-elevated)] border border-[var(--border-hairline)] text-[var(--ink-secondary)] hover:text-[var(--ink-primary)] transition-colors cursor-pointer disabled:opacity-50"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${configLoading ? 'animate-spin' : ''}`} />
          <span>{isTh ? 'รีเฟรชสถานะ' : 'Refresh Status'}</span>
        </button>
      </div>

      {/* Config fetch failure banner */}
      {configError && (
        <div className="px-4 py-3 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs font-tabular break-words">
          {isTh ? 'ไม่สามารถโหลดการตั้งค่า AI Provider: ' : 'Failed to load AI provider config: '}
          {configError}
        </div>
      )}

      {/* TAB 1: THREAT ANALYZER */}
      {effectiveSubMode === 'analyze' && (
        <div className="space-y-5 min-w-0">
          {/* Fail-closed unconfigured guidance banner */}
          {!configLoading && !configError && (!config || !config.isConfigured) && (
            <section className="dispatch-surface p-4 sm:p-5 border-[var(--state-warning-border)] space-y-3">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="flex items-start gap-3 min-w-0">
                  <AlertTriangle className="w-5 h-5 text-[var(--state-warning)] shrink-0 mt-0.5" />
                  <div className="space-y-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
                        {isTh
                          ? 'ยังไม่ได้ตั้งค่า AI Model Provider'
                          : 'AI Model Provider Not Configured'}
                      </h2>
                      <span className="stamp stamp-warning">UNCONFIGURED</span>
                    </div>
                    <p className="text-xs text-[var(--ink-secondary)] leading-relaxed">
                      {isTh
                        ? 'ระบบจะไม่สร้างผลการวิเคราะห์จำลอง กรุณาให้ผู้ดูแลระบบตั้งค่า Local Model (เช่น Ollama หรือ LM Studio) หรือ Cloud API Key (เช่น OpenAI, Google Gemini, Anthropic หรือ OpenAI-Compatible) เพื่อเริ่มการวิเคราะห์จริง'
                        : 'No synthetic analysis is generated when unconfigured. An Administrator must configure either a Local Model (e.g., Ollama, LM Studio) or a Cloud API Key (e.g., OpenAI, Google Gemini, Anthropic, or OpenAI-Compatible endpoint) before running analysis.'}
                    </p>
                  </div>
                </div>
                {canConfigureAi && (
                  <button
                    type="button"
                    onClick={() => handleSubModeChange('config')}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[3px] text-xs font-semibold bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] transition-colors cursor-pointer shrink-0"
                  >
                    <Settings className="w-3.5 h-3.5" />
                    <span>{isTh ? 'ไปหน้าตั้งค่า Model Provider' : 'Configure Model Provider'}</span>
                  </button>
                )}
              </div>
            </section>
          )}

          {/* Analysis Request Builder */}
          <section className="dispatch-surface p-4 sm:p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-[var(--border-hairline)]">
              <div>
                <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
                  {isTh ? 'กำหนดขอบเขตการวิเคราะห์ภัยคุกคาม' : 'Threat Analysis Scope'}
                </h2>
                <p className="text-xs text-[var(--ink-muted)] mt-0.5">
                  {isTh
                    ? 'เลือกวิเคราะห์ภาพรวมจากเหตุการณ์ล่าสุด หรือเจาะลึกเหตุการณ์เดี่ยวจากกระแส Log'
                    : 'Analyze a batch of recent telemetry events or inspect a single security event in depth'}
                </p>
              </div>

              {/* Scope switcher */}
              <div className="inline-flex flex-wrap items-center gap-1 bg-[var(--bg-well)] p-0.5 rounded-[3px] border border-[var(--border-hairline)] max-w-full">
                <button
                  type="button"
                  onClick={() => setScope('batch')}
                  className={`px-2.5 py-1.5 rounded-[2px] text-xs font-medium transition-colors cursor-pointer ${
                    scope === 'batch'
                      ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)]'
                      : 'text-[var(--ink-secondary)] hover:text-[var(--ink-primary)]'
                  }`}
                >
                  {isTh ? 'วิเคราะห์ภาพรวมเหตุการณ์ล่าสุด (Batch)' : 'Recent Events Overview (Batch)'}
                </button>
                <button
                  type="button"
                  onClick={() => setScope('event')}
                  className={`px-2.5 py-1.5 rounded-[2px] text-xs font-medium transition-colors cursor-pointer ${
                    scope === 'event'
                      ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)]'
                      : 'text-[var(--ink-secondary)] hover:text-[var(--ink-primary)]'
                  }`}
                >
                  {isTh ? 'วิเคราะห์เหตุการณ์เฉพาะรายการ (Single Event)' : 'Single Event Analysis'}
                </button>
              </div>
            </div>

            {/* Batch mode controls */}
            {scope === 'batch' && (
              <div className="flex flex-wrap items-center justify-between gap-3 p-3.5 dispatch-well">
                <div className="space-y-0.5">
                  <div className="text-xs font-medium text-[var(--ink-primary)]">
                    {isTh ? 'จำนวนเหตุการณ์ล่าสุดที่ส่งวิเคราะห์' : 'Recent Telemetry Window'}
                  </div>
                  <div className="text-[11px] text-[var(--ink-muted)]">
                    {isTh
                      ? `เหตุการณ์ที่พร้อมในบัฟเฟอร์สดปัจจุบัน: ${liveEvents.length} รายการ`
                      : `Events currently in live buffer: ${liveEvents.length}`}
                  </div>
                </div>
                <div className="flex items-center gap-1.5">
                  {[10, 15, 25].map((count) => (
                    <button
                      key={count}
                      type="button"
                      onClick={() => setRecentLimit(count)}
                      className={`px-3 py-1.5 rounded-[2px] font-tabular text-xs font-medium border transition-colors cursor-pointer ${
                        recentLimit === count
                          ? 'bg-[var(--bg-elevated)] border-[var(--accent-dispatch)] text-[var(--ink-primary)]'
                          : 'bg-[var(--bg-surface)] border-[var(--border-hairline)] text-[var(--ink-secondary)] hover:text-[var(--ink-primary)]'
                      }`}
                    >
                      {count} {isTh ? 'รายการ' : 'events'}
                    </button>
                  ))}
                </div>
              </div>
            )}

            {/* Single Event mode controls */}
            {scope === 'event' && (
              <div className="space-y-3">
                {pickedEvent ? (
                  <div className="dispatch-well p-3.5 space-y-2.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2 min-w-0">
                        <span className={`stamp ${getSeverityStampClass(pickedEvent.severity)}`}>
                          {pickedEvent.severity}
                        </span>
                        <span className="font-tabular text-xs font-semibold text-[var(--ink-primary)] truncate">
                          {pickedEvent.eventName}
                        </span>
                        {preselectedEvent && (
                          <span className="stamp stamp-info">
                            {preselectedEvents && preselectedEvents.length > 1
                              ? isTh
                                ? `ส่งต่อ ${preselectedEvents.length} รายการ`
                                : `HANDOFF (${preselectedEvents.length} EVENTS)`
                              : isTh
                                ? 'ส่งต่อจาก Log Feed'
                                : 'HANDOFF EVENT'}
                          </span>
                        )}
                      </div>
                      <button
                        type="button"
                        onClick={() => {
                          if (preselectedEvent) onClearPreselectedEvent();
                          setPickedLogId('');
                        }}
                        className="inline-flex items-center gap-1 px-2 py-1 rounded-[2px] text-[11px] bg-[var(--bg-surface)] hover:bg-[var(--bg-elevated)] border border-[var(--border-hairline)] text-[var(--ink-secondary)] hover:text-[var(--ink-primary)] cursor-pointer"
                      >
                        <X className="w-3 h-3" />
                        <span>{isTh ? 'ล้างเหตุการณ์' : 'Clear'}</span>
                      </button>
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 font-tabular text-[11px]">
                      <div>
                        <span className="text-[var(--ink-muted)] block">Log ID</span>
                        <span className="text-[var(--ink-primary)] break-all">{pickedEvent.logId}</span>
                      </div>
                      <div>
                        <span className="text-[var(--ink-muted)] block">Source IP</span>
                        <span className="text-[var(--ink-primary)]">{pickedEvent.clientIp || '—'}</span>
                      </div>
                      <div>
                        <span className="text-[var(--ink-muted)] block">Request</span>
                        <span className="text-[var(--ink-primary)] break-all">
                          {pickedEvent.httpMethod ? `${pickedEvent.httpMethod} ` : ''}
                          {pickedEvent.requestPath || '—'}
                        </span>
                      </div>
                    </div>

                    <div>
                      <span className="text-[var(--ink-muted)] block text-[11px] mb-1">
                        {isTh ? 'Payload หลังปิดบัง PII' : 'Sanitized Payload'}
                      </span>
                      <pre className="p-2.5 rounded-[2px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] font-tabular text-xs text-[var(--ink-primary)] whitespace-pre-wrap break-all max-h-36 overflow-y-auto">
                        {pickedEvent.payloadSanitized || pickedEvent.eventName}
                      </pre>
                    </div>
                  </div>
                ) : (
                  <div className="space-y-3">
                    {/* Quick pick from live events */}
                    {liveEvents.length > 0 && (
                      <div className="space-y-1.5">
                        <label
                          htmlFor="ai-select-live-event"
                          className="block text-xs font-medium text-[var(--ink-secondary)]"
                        >
                          {isTh ? 'เลือกจากเหตุการณ์สดล่าสุด' : 'Select from Recent Live Events'}
                        </label>
                        <select
                          id="ai-select-live-event"
                          value={pickedLogId}
                          onChange={(e) => setPickedLogId(e.target.value)}
                          className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs font-tabular text-[var(--ink-primary)] focus:outline-none"
                        >
                          <option value="">
                            {isTh
                              ? '-- เลือกเหตุการณ์ หรือกรอกรายละเอียดด้วยตนเองด้านล่าง --'
                              : '-- Pick an event or enter manual details below --'}
                          </option>
                          {liveEvents.map((ev) => (
                            <option key={ev.logId} value={ev.logId}>
                              [{ev.severity}] {ev.clientIp || '—'} · {ev.eventName} ·{' '}
                              {(ev.requestPath || ev.payloadSanitized || '').slice(0, 60)}
                            </option>
                          ))}
                        </select>
                      </div>
                    )}

                    {/* Manual event entry */}
                    <div className="dispatch-well p-3.5 space-y-3">
                      <div className="text-xs font-medium text-[var(--ink-secondary)]">
                        {isTh
                          ? 'หรือวางรายละเอียดเหตุการณ์ด้วยตนเอง'
                          : 'Or Enter / Paste Event Details Manually'}
                      </div>
                      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                        <div>
                          <label htmlFor="ai-manual-name" className="block text-[11px] text-[var(--ink-muted)] mb-1">
                            {isTh ? 'ชื่อเหตุการณ์' : 'Event Name'}
                          </label>
                          <input
                            id="ai-manual-name"
                            type="text"
                            value={manualEventName}
                            onChange={(e) => setManualEventName(e.target.value)}
                            placeholder="SqlInjectionAttempt"
                            className="w-full px-2.5 py-1.5 bg-[var(--bg-surface)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs font-tabular text-[var(--ink-primary)] focus:outline-none placeholder:text-[var(--ink-muted)]"
                          />
                        </div>
                        <div>
                          <label htmlFor="ai-manual-severity" className="block text-[11px] text-[var(--ink-muted)] mb-1">
                            {isTh ? 'ระดับความรุนแรง' : 'Severity'}
                          </label>
                          <select
                            id="ai-manual-severity"
                            value={manualSeverity}
                            onChange={(e) => setManualSeverity(e.target.value)}
                            className="w-full px-2.5 py-1.5 bg-[var(--bg-surface)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs font-tabular text-[var(--ink-primary)] focus:outline-none"
                          >
                            <option value="Critical">Critical</option>
                            <option value="Error">Error</option>
                            <option value="Warning">Warning</option>
                            <option value="Information">Information</option>
                          </select>
                        </div>
                        <div>
                          <label htmlFor="ai-manual-ip" className="block text-[11px] text-[var(--ink-muted)] mb-1">
                            {isTh ? 'IP ต้นทาง' : 'Client IP'}
                          </label>
                          <input
                            id="ai-manual-ip"
                            type="text"
                            value={manualClientIp}
                            onChange={(e) => setManualClientIp(e.target.value)}
                            placeholder="203.0.113.42"
                            className="w-full px-2.5 py-1.5 bg-[var(--bg-surface)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs font-tabular text-[var(--ink-primary)] focus:outline-none placeholder:text-[var(--ink-muted)]"
                          />
                        </div>
                      </div>

                      <div className="grid grid-cols-1 sm:grid-cols-4 gap-3">
                        <div>
                          <label htmlFor="ai-manual-method" className="block text-[11px] text-[var(--ink-muted)] mb-1">
                            HTTP Method
                          </label>
                          <input
                            id="ai-manual-method"
                            type="text"
                            value={manualMethod}
                            onChange={(e) => setManualMethod(e.target.value)}
                            placeholder="POST"
                            className="w-full px-2.5 py-1.5 bg-[var(--bg-surface)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs font-tabular text-[var(--ink-primary)] focus:outline-none"
                          />
                        </div>
                        <div className="sm:col-span-3">
                          <label htmlFor="ai-manual-path" className="block text-[11px] text-[var(--ink-muted)] mb-1">
                            Request Path
                          </label>
                          <input
                            id="ai-manual-path"
                            type="text"
                            value={manualPath}
                            onChange={(e) => setManualPath(e.target.value)}
                            placeholder="/api/v1/auth/login"
                            className="w-full px-2.5 py-1.5 bg-[var(--bg-surface)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs font-tabular text-[var(--ink-primary)] focus:outline-none placeholder:text-[var(--ink-muted)]"
                          />
                        </div>
                      </div>

                      <div>
                        <label htmlFor="ai-manual-payload" className="block text-[11px] text-[var(--ink-muted)] mb-1">
                          {isTh ? 'Payload / ข้อความ Log' : 'Event Payload / Log Line'}
                        </label>
                        <textarea
                          id="ai-manual-payload"
                          rows={3}
                          value={manualPayload}
                          onChange={(e) => setManualPayload(e.target.value)}
                          placeholder={
                            isTh
                              ? "วางข้อความ Log หรือ Payload ที่ต้องการวิเคราะห์ (ระบบจะปิดบังข้อมูล PII อัตโนมัติก่อนส่ง)"
                              : 'Paste log line or payload to inspect (PII is sanitized automatically before submission)'
                          }
                          className="w-full px-2.5 py-2 bg-[var(--bg-surface)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs font-tabular text-[var(--ink-primary)] focus:outline-none placeholder:text-[var(--ink-muted)] resize-y"
                        />
                      </div>
                    </div>
                  </div>
                )}
              </div>
            )}

            {/* Optional Custom Analyst Question */}
            <div className="space-y-1.5">
              <label
                htmlFor="ai-custom-question"
                className="block text-xs font-medium text-[var(--ink-secondary)]"
              >
                {isTh ? 'คำถามเพิ่มเติมจากนักวิเคราะห์ (ไม่บังคับ)' : 'Custom Analyst Question (Optional)'}
              </label>
              <input
                id="ai-custom-question"
                type="text"
                value={customQuestion}
                onChange={(e) => setCustomQuestion(e.target.value)}
                placeholder={
                  isTh
                    ? 'สรุปผลกระทบและแนะนำกฎตรวจจับสำหรับเหตุการณ์นี้'
                    : 'Summarize impact and recommend a detection rule for this activity'
                }
                className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs text-[var(--ink-primary)] focus:outline-none placeholder:text-[var(--ink-muted)]"
              />
            </div>

            {/* Action bar */}
            <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-[var(--border-hairline)]">
              <div className="flex items-center gap-2 text-xs text-[var(--ink-muted)]">
                <Lock className="w-3.5 h-3.5 text-[var(--state-verified)] shrink-0" />
                <span>
                  {isTh
                    ? 'ปิดบังข้อมูล PII ตาม PDPA ก่อนส่งไปยัง Model ทุกครั้ง'
                    : 'PDPA PII sanitization enforced before every model request'}
                </span>
              </div>

              <button
                type="button"
                onClick={() => void handleRunAnalysis()}
                disabled={!canRunAnalysis}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-[3px] text-xs font-semibold bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] transition-colors cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed"
              >
                {analyzing ? (
                  <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <Play className="w-3.5 h-3.5" />
                )}
                <span>
                  {analyzing
                    ? isTh
                      ? 'กำลังวิเคราะห์ด้วย Model...'
                      : 'Analyzing with Model...'
                    : isTh
                    ? 'เริ่มวิเคราะห์ด้วย Model'
                    : 'Analyze with Model'}
                </span>
              </button>
            </div>

            {analyzeError && (
              <div className="px-3.5 py-2.5 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs font-tabular break-words">
                {analyzeError}
              </div>
            )}
          </section>

          {/* Structured Analysis Result View */}
          {analysisResult && (
            <section className="dispatch-surface overflow-hidden">
              {/* Metadata Bar */}
              <div className="px-4 sm:px-5 py-3 bg-[var(--bg-rail)] border-b border-[var(--border-hairline)] flex flex-wrap items-center justify-between gap-2 text-xs">
                <div className="flex flex-wrap items-center gap-2 font-tabular">
                  <span className="text-[var(--ink-primary)] font-semibold">
                    {formatProviderLabel(analysisResult.provider)} / {analysisResult.model}
                  </span>
                  <span className="text-[var(--ink-muted)]">·</span>
                  <span className="text-[var(--ink-secondary)]">
                    {analysisResult.latencyMs.toLocaleString()} ms
                  </span>
                  <span className="text-[var(--ink-muted)]">·</span>
                  <span className="text-[var(--ink-secondary)]">
                    {analysisResult.eventsAnalyzedCount} {isTh ? 'เหตุการณ์' : 'events'}
                  </span>
                </div>

                <div className="flex flex-wrap items-center gap-1.5">
                  <span
                    className={`stamp ${
                      analysisResult.isLocalEndpoint ? 'stamp-verified' : 'stamp-warning'
                    }`}
                  >
                    {analysisResult.isLocalEndpoint ? 'LOCAL ON-PREM' : 'CLOUD API'}
                  </span>
                  <span
                    className={`stamp ${
                      analysisResult.piiSanitizedBeforeSend ? 'stamp-verified' : 'stamp-warning'
                    }`}
                  >
                    <Lock className="w-2.5 h-2.5" />
                    {analysisResult.piiSanitizedBeforeSend ? 'PII SANITIZED' : 'PII UNVERIFIED'}
                  </span>
                </div>
              </div>

              {/* Classification & Executive Summary */}
              <div className="p-4 sm:p-5 space-y-5">
                <div className="space-y-2.5 pb-4 border-b border-[var(--border-hairline)]">
                  <div className="flex flex-wrap items-center gap-2">
                    <ShieldAlert className="w-4 h-4 text-[var(--accent-dispatch)] shrink-0" />
                    <h3 className="text-base font-semibold text-[var(--ink-primary)]">
                      {analysisResult.attackClassification ||
                        (isTh ? 'ผลการประเมินภัยคุกคาม' : 'Threat Assessment')}
                    </h3>
                    {analysisResult.severityAssessment && (
                      <span
                        className={`stamp ${getSeverityStampClass(analysisResult.severityAssessment)}`}
                      >
                        {analysisResult.severityAssessment}
                      </span>
                    )}
                    {analysisResult.confidence && (
                      <span className="stamp stamp-info">
                        {isTh ? 'ความมั่นใจ' : 'CONF'}: {analysisResult.confidence}
                      </span>
                    )}
                  </div>

                  <div>
                    <div className="text-xs font-medium text-[var(--ink-muted)] mb-1">
                      {isTh ? 'สรุปสำหรับผู้บริหารและนักวิเคราะห์ (Executive Summary)' : 'Executive Summary'}
                    </div>
                    <p className="text-sm text-[var(--ink-primary)] leading-relaxed whitespace-pre-wrap">
                      {analysisResult.summary}
                    </p>
                  </div>
                </div>

                {/* MITRE + IOCs & Recommended Containment Actions */}
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                  {/* Left: MITRE ATT&CK + IOCs */}
                  <div className="space-y-4 min-w-0">
                    <div className="space-y-2">
                      <h4 className="text-xs font-semibold text-[var(--ink-secondary)]">
                        {isTh ? 'เทคนิค MITRE ATT&CK ที่เกี่ยวข้อง' : 'MITRE ATT&CK Techniques'}
                      </h4>
                      {analysisResult.mitreTechniques.length > 0 ? (
                        <div className="flex flex-wrap gap-1.5">
                          {analysisResult.mitreTechniques.map((tech) => (
                            <span key={tech} className="stamp stamp-warning">
                              {tech}
                            </span>
                          ))}
                        </div>
                      ) : (
                        <p className="text-xs text-[var(--ink-muted)]">
                          {isTh ? 'ไม่พบเทคนิคที่ระบุชัดเจน' : 'No MITRE techniques identified'}
                        </p>
                      )}
                    </div>

                    {(analysisResult.quarantinedFields?.length ?? 0) > 0 && (
                      <div role="status" className="dispatch-well px-3 py-2 text-xs border border-[var(--state-warning)] text-[var(--state-warning)]">
                        <strong>{isTh ? 'กักกันข้อมูลที่อาจเป็น Prompt Injection' : 'Prompt-injection quarantine'}</strong>
                        {': '}
                        {isTh
                          ? 'ฟิลด์เหล่านี้ไม่ถูกส่งให้โมเดล (บันทึกต้นฉบับใน WORM ไม่ถูกแก้ไข) '
                          : 'these fields were withheld from the model (the sealed WORM record is unchanged): '}
                        <span className="font-tabular break-all">{analysisResult.quarantinedFields!.join('; ')}</span>
                      </div>
                    )}
                    {analysisResult.hasUngroundedClaims && (
                      <div role="alert" className="dispatch-well px-3 py-2 text-xs border border-[var(--state-critical)] text-[var(--state-critical)]">
                        <strong>{isTh ? 'มีข้อกล่าวอ้างที่ไม่มีหลักฐานรองรับ' : 'Ungrounded Claim'}</strong>
                        {': '}
                        {analysisResult.evidenceRefsMissing
                          ? isTh
                            ? 'โมเดลไม่ได้อ้างอิงเหตุการณ์ใดในหลักฐาน'
                            : 'the model cited none of the analyzed events.'
                          : isTh
                            ? 'บางการอ้างอิงหรือ IOC ไม่พบในหลักฐานที่ส่งให้โมเดล'
                            : 'some citations or indicators are not in the evidence sent to the model.'}
                        {(analysisResult.ungroundedIndicators?.length ?? 0) > 0 && (
                          <div className="mt-1 font-tabular break-all">
                            {isTh ? 'IOC ที่ไม่มีหลักฐาน: ' : 'Unverified IOCs: '}
                            {analysisResult.ungroundedIndicators!.join(', ')}
                          </div>
                        )}
                      </div>
                    )}

                    {(analysisResult.evidenceRefs?.length ?? 0) > 0 && (
                      <div className="space-y-2">
                        <h4 className="text-xs font-semibold text-[var(--ink-secondary)]">
                          {isTh ? 'หลักฐานที่อ้างอิง' : 'Evidence Citations'}
                          {typeof analysisResult.groundingRatio === 'number' &&
                            ` (${Math.round(analysisResult.groundingRatio * 100)}% ${isTh ? 'ตรวจสอบได้' : 'verified'})`}
                        </h4>
                        <ul className="space-y-1">
                          {analysisResult.evidenceRefs!.map((ref, idx) => (
                            <li key={`${ref.logId}-${idx}`} className="text-xs flex items-start gap-2">
                              {ref.grounded ? (
                                <a
                                  href={`/explorer?q=${encodeURIComponent(`logid:${ref.logId}`)}${ref.timestampUtc ? `&at=${encodeURIComponent(ref.timestampUtc)}` : ''}`}
                                  className="stamp stamp-verified font-tabular shrink-0"
                                  title={isTh ? 'เปิดเหตุการณ์นี้ใน Log Explorer' : 'Open this event in Log Explorer'}
                                >
                                  {ref.logId}
                                </a>
                              ) : (
                                <span className="stamp stamp-critical font-tabular shrink-0" title={isTh ? 'ไม่พบในหลักฐาน' : 'Not in the evidence'}>
                                  {ref.logId || '?'} ✗
                                </span>
                              )}
                              <span className="text-[var(--ink-primary)]">{ref.claim}</span>
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}

                    <div className="space-y-2">
                      <h4 className="text-xs font-semibold text-[var(--ink-secondary)]">
                        {isTh ? 'ดัชนีบ่งชี้การบุกรุก (Indicators of Compromise)' : 'Indicators of Compromise (IOCs)'}
                      </h4>
                      {analysisResult.indicatorsOfCompromise.length > 0 ? (
                        <ul className="dispatch-well divide-y divide-[var(--border-hairline)]">
                          {analysisResult.indicatorsOfCompromise.map((ioc, idx) => {
                            const key = `ioc-${idx}`;
                            const isCopied = copiedKey === key;
                            return (
                              <li
                                key={`${ioc}-${idx}`}
                                className="px-3 py-2 flex items-center justify-between gap-2 text-xs font-tabular"
                              >
                                <span className="text-[var(--ink-primary)] break-all">{ioc}</span>
                                <button
                                  type="button"
                                  onClick={() => copyText(key, ioc)}
                                  aria-label={`Copy IOC ${ioc}`}
                                  className="text-[var(--ink-muted)] hover:text-[var(--accent-dispatch)] p-1 shrink-0 cursor-pointer"
                                >
                                  {isCopied ? (
                                    <Check className="w-3.5 h-3.5 text-[var(--state-verified)]" />
                                  ) : (
                                    <Copy className="w-3.5 h-3.5" />
                                  )}
                                </button>
                              </li>
                            );
                          })}
                        </ul>
                      ) : (
                        <p className="text-xs text-[var(--ink-muted)]">
                          {isTh ? 'ไม่พบ IOC ที่สกัดได้จากเหตุการณ์นี้' : 'No indicators of compromise extracted'}
                        </p>
                      )}
                    </div>
                  </div>

                  {/* Right: Recommended Containment Actions Checklist */}
                  <div className="space-y-2 min-w-0">
                    <h4 className="text-xs font-semibold text-[var(--ink-secondary)]">
                      {isTh ? 'แนวทางยับยั้งและตอบสนองที่แนะนำ (Containment Checklist)' : 'Recommended Containment Actions'}
                    </h4>
                    {analysisResult.recommendedActions.length > 0 ? (
                      <ul className="dispatch-well divide-y divide-[var(--border-hairline)]">
                        {analysisResult.recommendedActions.map((action, idx) => {
                          const checked = Boolean(checkedActions[idx]);
                          return (
                            <li key={`${action}-${idx}`} className="px-3 py-2.5">
                              <label className="flex items-start gap-2.5 cursor-pointer text-xs">
                                <input
                                  type="checkbox"
                                  checked={checked}
                                  onChange={() =>
                                    setCheckedActions((prev) => ({ ...prev, [idx]: !prev[idx] }))
                                  }
                                  className="mt-0.5 accent-[var(--accent-dispatch)] cursor-pointer shrink-0"
                                />
                                <span
                                  className={`leading-relaxed ${
                                    checked
                                      ? 'line-through text-[var(--ink-muted)]'
                                      : 'text-[var(--ink-primary)]'
                                  }`}
                                >
                                  {action}
                                </span>
                              </label>
                            </li>
                          );
                        })}
                      </ul>
                    ) : (
                      <p className="text-xs text-[var(--ink-muted)]">
                        {isTh ? 'ไม่มีรายการคำแนะนำเพิ่มเติม' : 'No containment actions returned'}
                      </p>
                    )}
                  </div>
                </div>

                {(analysisResult.containmentProposals?.length ?? 0) > 0 && (
                  <ContainmentProposalCards
                    proposals={analysisResult.containmentProposals!}
                    canDecide={canDecideContainment}
                    isTh={isTh}
                    onDecided={(updated) =>
                      setAnalysisResult((prev) =>
                        prev
                          ? { ...prev, containmentProposals: prev.containmentProposals?.map((p) => (p.id === updated.id ? updated : p)) }
                          : prev,
                      )
                    }
                  />
                )}

                {/* Suggested Detection Rule YAML */}
                {analysisResult.suggestedRuleYaml && analysisResult.suggestedRuleYaml.trim() !== '' && (
                  <div className="space-y-2.5 pt-4 border-t border-[var(--border-hairline)]">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <FileCode className="w-4 h-4 text-[var(--accent-dispatch)] shrink-0" />
                        <h4 className="text-xs font-semibold text-[var(--ink-primary)]">
                          {isTh ? 'กฎตรวจจับที่ Model แนะนำ (Suggested Detection Rule YAML)' : 'Suggested Detection Rule YAML'}
                        </h4>
                      </div>

                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          onClick={() => copyText('yaml', analysisResult.suggestedRuleYaml ?? '')}
                          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-[3px] text-xs bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-[var(--ink-primary)] transition-colors cursor-pointer"
                        >
                          {copiedKey === 'yaml' ? (
                            <Check className="w-3.5 h-3.5 text-[var(--state-verified)]" />
                          ) : (
                            <Copy className="w-3.5 h-3.5" />
                          )}
                          <span>
                            {copiedKey === 'yaml'
                              ? isTh
                                ? 'คัดลอกแล้ว'
                                : 'Copied'
                              : isTh
                              ? 'คัดลอก YAML'
                              : 'Copy YAML'}
                          </span>
                        </button>

                        {canWriteRules && (
                          <button
                            type="button"
                            onClick={() => void handleRegisterSuggestedRule()}
                            disabled={registeringRule}
                            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[3px] text-xs font-semibold bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] transition-colors cursor-pointer disabled:opacity-50"
                          >
                            {registeringRule ? (
                              <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                            ) : (
                              <Plus className="w-3.5 h-3.5" />
                            )}
                            <span>
                              {registeringRule
                                ? isTh
                                  ? 'กำลังลงทะเบียน...'
                                  : 'Registering...'
                                : isTh
                                ? 'ลงทะเบียนกฎนี้ทันที'
                                : 'Register Rule Now'}
                            </span>
                          </button>
                        )}
                      </div>
                    </div>

                    {ruleStatus && (
                      <div
                        className={`px-3 py-2 rounded-[2px] text-xs font-tabular flex items-center gap-2 ${
                          ruleStatus.type === 'success'
                            ? 'bg-[var(--state-verified-tint)] border border-[var(--state-verified-border)] text-[var(--state-verified)]'
                            : 'bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)]'
                        }`}
                      >
                        {ruleStatus.type === 'success' ? (
                          <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                        ) : (
                          <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                        )}
                        <span className="break-words">{ruleStatus.text}</span>
                      </div>
                    )}

                    <pre className="p-3.5 dispatch-well font-tabular text-xs text-[var(--ink-primary)] overflow-x-auto whitespace-pre leading-relaxed">
                      {analysisResult.suggestedRuleYaml}
                    </pre>
                  </div>
                )}

                {/* Collapsible Raw Model Output */}
                <div className="pt-3 border-t border-[var(--border-hairline)]">
                  <div className="flex items-center justify-between gap-2">
                    <button
                      type="button"
                      onClick={() => setShowRawOutput((prev) => !prev)}
                      aria-expanded={showRawOutput}
                      className="inline-flex items-center gap-1.5 text-xs font-medium text-[var(--ink-secondary)] hover:text-[var(--ink-primary)] cursor-pointer"
                    >
                      {showRawOutput ? (
                        <ChevronDown className="w-3.5 h-3.5 text-[var(--accent-dispatch)]" />
                      ) : (
                        <ChevronRight className="w-3.5 h-3.5 text-[var(--ink-muted)]" />
                      )}
                      <span>{isTh ? 'ผลลัพธ์ดิบจาก Model (Raw Model Output)' : 'Raw Model Output'}</span>
                    </button>

                    {showRawOutput && analysisResult.rawModelOutput && (
                      <button
                        type="button"
                        onClick={() => copyText('raw', analysisResult.rawModelOutput)}
                        className="inline-flex items-center gap-1 text-[11px] font-tabular text-[var(--ink-secondary)] hover:text-[var(--accent-dispatch)] cursor-pointer"
                      >
                        {copiedKey === 'raw' ? (
                          <Check className="w-3 h-3 text-[var(--state-verified)]" />
                        ) : (
                          <Copy className="w-3 h-3" />
                        )}
                        <span>{copiedKey === 'raw' ? 'Copied' : 'Copy'}</span>
                      </button>
                    )}
                  </div>

                  {showRawOutput && (
                    <pre className="mt-2.5 p-3 dispatch-well font-tabular text-[11px] text-[var(--ink-secondary)] whitespace-pre-wrap break-words max-h-72 overflow-y-auto">
                      {analysisResult.rawModelOutput || (isTh ? '(ไม่มีข้อมูลดิบ)' : '(Empty raw output)')}
                    </pre>
                  )}
                </div>
              </div>
            </section>
          )}
        </div>
      )}

      {/* TAB 2: AI / MODEL PROVIDER CONFIGURATION (REQUIRES ai:configure) */}
      {effectiveSubMode === 'config' && canConfigureAi && (
        <div className="space-y-5 min-w-0">

          {/* Quick Presets */}
          <section className="dispatch-surface p-4 sm:p-5 space-y-3">
            <div>
              <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
                {isTh ? 'ชุดตั้งค่าด่วนตามผู้ให้บริการ (Quick Provider Presets)' : 'Quick Provider Presets'}
              </h2>
              <p className="text-xs text-[var(--ink-muted)] mt-0.5">
                {isTh
                  ? 'เลือกต้นแบบเพื่อกรอก Provider, Base URL และชื่อ Model เริ่มต้นอัตโนมัติ (รองรับทั้ง Local On-Premise และ Cloud API)'
                  : 'One-click templates to fill Provider, Base URL, and default Model for Local On-Premise or Cloud endpoints'}
              </p>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
              {PROVIDER_PRESETS.map((preset) => {
                const isSelected =
                  formProvider === preset.provider &&
                  formBaseUrl.trim() === preset.baseUrl;
                return (
                  <button
                    key={preset.id}
                    type="button"
                    disabled={!canConfigureAi}
                    onClick={() => handleApplyPreset(preset)}
                    className={`p-3 rounded-[3px] text-left border transition-colors cursor-pointer disabled:opacity-60 disabled:cursor-not-allowed ${
                      isSelected
                        ? 'bg-[var(--bg-elevated)] border-[var(--accent-dispatch)]'
                        : 'bg-[var(--bg-well)] border-[var(--border-hairline)] hover:border-[var(--border-strong)] hover:bg-[var(--bg-elevated)]/60'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-[var(--ink-primary)] truncate">
                        {preset.label}
                      </span>
                      <span
                        className={`stamp shrink-0 ${
                          preset.locality === 'local' ? 'stamp-verified' : 'stamp-info'
                        }`}
                      >
                        {preset.locality === 'local' ? 'LOCAL' : 'CLOUD'}
                      </span>
                    </div>
                    <div className="font-tabular text-[11px] text-[var(--ink-muted)] truncate mt-1">
                      {preset.model}
                    </div>
                  </button>
                );
              })}
            </div>
          </section>

          {/* Provider Configuration Form */}
          <form onSubmit={handleSaveConfig} className="dispatch-surface p-4 sm:p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-[var(--border-hairline)]">
              <div>
                <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
                  {isTh ? 'รายละเอียดการเชื่อมต่อ Model Endpoint' : 'Model Endpoint Configuration'}
                </h2>
                <p className="text-xs text-[var(--ink-muted)] mt-0.5">
                  {isTh
                    ? 'ตั้งค่าปลายทางที่ต้องการใช้งานแบบ Model-Agnostic โดยไม่ผูกติดผู้ให้บริการรายใดรายหนึ่ง'
                    : 'Model-agnostic endpoint settings compatible with local runtimes and hosted APIs'}
                </p>
              </div>

              <label className="inline-flex items-center gap-2.5 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={formEnabled}
                  disabled={!canConfigureAi}
                  onChange={(e) => setFormEnabled(e.target.checked)}
                  className="w-4 h-4 accent-[var(--accent-dispatch)] cursor-pointer disabled:cursor-not-allowed"
                />
                <span className="text-xs font-medium text-[var(--ink-primary)]">
                  {isTh ? 'เปิดใช้งาน AI Threat Analyzer' : 'Enable AI Threat Analyzer'}
                </span>
                <span className={`stamp ${formEnabled ? 'stamp-verified' : ''}`}>
                  {formEnabled ? 'ENABLED' : 'DISABLED'}
                </span>
              </label>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {/* Provider Type */}
              <div className="space-y-1.5">
                <label htmlFor="ai-cfg-provider" className="block text-xs font-medium text-[var(--ink-secondary)]">
                  {isTh ? 'ประเภทโปรโตคอล (Provider Protocol)' : 'Provider Protocol'}
                </label>
                <select
                  id="ai-cfg-provider"
                  value={formProvider}
                  disabled={!canConfigureAi}
                  onChange={(e) => setFormProvider(e.target.value as AiProviderType)}
                  className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs font-tabular text-[var(--ink-primary)] focus:outline-none disabled:opacity-60"
                >
                  <option value="ollama">ollama (Local Ollama Native API)</option>
                  <option value="openai-compatible">openai-compatible (OpenAI / LM Studio / vLLM / OpenRouter)</option>
                  <option value="gemini">gemini (Google Gemini API)</option>
                  <option value="anthropic">anthropic (Anthropic Messages API)</option>
                </select>
              </div>

              {/* Model Name */}
              <div className="space-y-1.5">
                <label htmlFor="ai-cfg-model" className="block text-xs font-medium text-[var(--ink-secondary)]">
                  {isTh ? 'ชื่อ Model (Model Identifier)' : 'Model Identifier'}
                </label>
                <input
                  id="ai-cfg-model"
                  type="text"
                  required={formEnabled}
                  disabled={!canConfigureAi}
                  value={formModel}
                  onChange={(e) => setFormModel(e.target.value)}
                  placeholder="llama3.1:8b"
                  className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs font-tabular text-[var(--ink-primary)] focus:outline-none placeholder:text-[var(--ink-muted)] disabled:opacity-60"
                />
              </div>

              {/* Base URL */}
              <div className="space-y-1.5 md:col-span-2">
                <label htmlFor="ai-cfg-baseurl" className="block text-xs font-medium text-[var(--ink-secondary)]">
                  {isTh ? 'Base URL ของ Endpoint' : 'Endpoint Base URL'}
                </label>
                <input
                  id="ai-cfg-baseurl"
                  type="url"
                  required={formEnabled}
                  disabled={!canConfigureAi}
                  value={formBaseUrl}
                  onChange={(e) => setFormBaseUrl(e.target.value)}
                  placeholder="http://localhost:11434"
                  className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs font-tabular text-[var(--ink-primary)] focus:outline-none placeholder:text-[var(--ink-muted)] disabled:opacity-60"
                />
              </div>

              {/* API Key */}
              <div className="space-y-1.5 md:col-span-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <label htmlFor="ai-cfg-apikey" className="text-xs font-medium text-[var(--ink-secondary)]">
                    {isTh ? 'API Key (ไม่ต้องกรอกสำหรับ Local Ollama / LM Studio)' : 'API Key (Optional for Local Ollama / LM Studio)'}
                  </label>
                  {config?.hasApiKey && (
                    <span className="stamp stamp-verified">
                      KEY SAVED: {config.apiKeyMasked ?? '••••••••'}
                    </span>
                  )}
                </div>

                <div className="relative">
                  <input
                    id="ai-cfg-apikey"
                    type={showApiKey ? 'text' : 'password'}
                    disabled={!canConfigureAi}
                    value={formApiKey}
                    onChange={(e) => {
                      setFormApiKey(e.target.value);
                      if (e.target.value.trim() !== '') setClearApiKey(false);
                    }}
                    placeholder={
                      config?.hasApiKey
                        ? isTh
                          ? 'เว้นว่างไว้เพื่อคง API Key เดิม หรือกรอกใหม่เพื่อแทนที่'
                          : 'Leave blank to keep existing API key, or enter a new one'
                        : isLocalProviderChoice
                        ? isTh
                          ? 'ไม่จำเป็นสำหรับ Local Endpoint'
                          : 'Optional for local runtime'
                        : 'sk-...'
                    }
                    autoComplete="off"
                    className="w-full pl-3 pr-10 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs font-tabular text-[var(--ink-primary)] focus:outline-none placeholder:text-[var(--ink-muted)] disabled:opacity-60"
                  />
                  <button
                    type="button"
                    onClick={() => setShowApiKey((prev) => !prev)}
                    aria-label={showApiKey ? 'Hide API key' : 'Show API key'}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 text-[var(--ink-muted)] hover:text-[var(--ink-primary)] cursor-pointer"
                  >
                    {showApiKey ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                  </button>
                </div>

                {config?.hasApiKey && (
                  <label className="inline-flex items-center gap-2 text-xs text-[var(--ink-secondary)] pt-1 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={clearApiKey}
                      disabled={!canConfigureAi}
                      onChange={(e) => {
                        setClearApiKey(e.target.checked);
                        if (e.target.checked) setFormApiKey('');
                      }}
                      className="accent-[var(--state-critical)] cursor-pointer disabled:cursor-not-allowed"
                    />
                    <span>{isTh ? 'ล้าง API Key ที่บันทึกไว้ออกจากระบบ' : 'Clear saved API key'}</span>
                  </label>
                )}
              </div>

              {/* Advanced numeric controls */}
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 md:col-span-2 pt-2 border-t border-[var(--border-hairline)]">
                <div className="space-y-1">
                  <label htmlFor="ai-cfg-timeout" className="block text-xs font-medium text-[var(--ink-secondary)]">
                    {isTh ? 'Timeout (วินาที)' : 'Timeout (seconds)'}
                  </label>
                  <input
                    id="ai-cfg-timeout"
                    type="number"
                    min={5}
                    max={300}
                    disabled={!canConfigureAi}
                    value={formTimeout}
                    onChange={(e) => setFormTimeout(Number(e.target.value))}
                    className="w-full px-3 py-1.5 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs font-tabular text-[var(--ink-primary)] focus:outline-none disabled:opacity-60"
                  />
                </div>
                <div className="space-y-1">
                  <label htmlFor="ai-cfg-temp" className="block text-xs font-medium text-[var(--ink-secondary)]">
                    Temperature (0.0 – 2.0)
                  </label>
                  <input
                    id="ai-cfg-temp"
                    type="number"
                    min={0}
                    max={2}
                    step={0.1}
                    disabled={!canConfigureAi}
                    value={formTemperature}
                    onChange={(e) => setFormTemperature(Number(e.target.value))}
                    className="w-full px-3 py-1.5 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs font-tabular text-[var(--ink-primary)] focus:outline-none disabled:opacity-60"
                  />
                </div>
                <div className="space-y-1">
                  <label htmlFor="ai-cfg-maxtokens" className="block text-xs font-medium text-[var(--ink-secondary)]">
                    Max Tokens
                  </label>
                  <input
                    id="ai-cfg-maxtokens"
                    type="number"
                    min={128}
                    max={16384}
                    step={128}
                    disabled={!canConfigureAi}
                    value={formMaxTokens}
                    onChange={(e) => setFormMaxTokens(Number(e.target.value))}
                    className="w-full px-3 py-1.5 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs font-tabular text-[var(--ink-primary)] focus:outline-none disabled:opacity-60"
                  />
                </div>
              </div>
            </div>

            {/* Form Actions */}
            <div className="flex flex-wrap items-center justify-end gap-2.5 pt-3 border-t border-[var(--border-hairline)]">
              <button
                type="button"
                onClick={() => void handleTestConnection()}
                disabled={!canConfigureAi || testingConn || savingConfig}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-[3px] text-xs font-medium bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-[var(--ink-primary)] transition-colors cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${testingConn ? 'animate-spin' : ''}`} />
                <span>
                  {testingConn
                    ? isTh
                      ? 'กำลังทดสอบการเชื่อมต่อ...'
                      : 'Testing connection...'
                    : isTh
                    ? 'ทดสอบการเชื่อมต่อ (Test)'
                    : 'Test Connection'}
                </span>
              </button>

              <button
                type="submit"
                disabled={!canConfigureAi || savingConfig || testingConn}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-[3px] text-xs font-semibold bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] transition-colors cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed"
              >
                {savingConfig ? (
                  <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <Check className="w-3.5 h-3.5" />
                )}
                <span>
                  {savingConfig
                    ? isTh
                      ? 'กำลังบันทึก...'
                      : 'Saving...'
                    : isTh
                    ? 'บันทึกการตั้งค่า (Save)'
                    : 'Save Settings'}
                </span>
              </button>
            </div>

            {/* Save feedback */}
            {saveMessage && (
              <div
                className={`px-3.5 py-2.5 rounded-[3px] text-xs font-tabular flex items-center gap-2 ${
                  saveMessage.type === 'success'
                    ? 'bg-[var(--state-verified-tint)] border border-[var(--state-verified-border)] text-[var(--state-verified)]'
                    : 'bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)]'
                }`}
              >
                {saveMessage.type === 'success' ? (
                  <CheckCircle2 className="w-4 h-4 shrink-0" />
                ) : (
                  <AlertTriangle className="w-4 h-4 shrink-0" />
                )}
                <span className="break-words">{saveMessage.text}</span>
              </div>
            )}

            {/* Connection test feedback */}
            {testError && (
              <div className="px-3.5 py-2.5 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs font-tabular break-words">
                {testError}
              </div>
            )}

            {testResult && (
              <div
                className={`p-3.5 rounded-[3px] border space-y-2 text-xs ${
                  testResult.success
                    ? 'bg-[var(--state-verified-tint)] border-[var(--state-verified-border)]'
                    : 'bg-[var(--state-critical-tint)] border-[var(--state-critical-border)]'
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className={`stamp ${testResult.success ? 'stamp-verified' : 'stamp-critical'}`}>
                      {testResult.success ? 'CONNECTED' : 'CONNECTION FAILED'}
                    </span>
                    <span className="stamp">
                      {testResult.isLocalEndpoint ? 'LOCAL ON-PREM' : 'CLOUD API'}
                    </span>
                    <span className="font-tabular text-[var(--ink-primary)] font-semibold">
                      {testResult.latencyMs.toLocaleString()} ms
                    </span>
                  </div>
                  <span className="font-tabular text-[11px] text-[var(--ink-secondary)]">
                    {new Date(testResult.testedAtUtc).toISOString().replace('T', ' ').slice(0, 19)} UTC
                  </span>
                </div>
                <div className="font-tabular text-[11px] text-[var(--ink-secondary)] break-all">
                  {formatProviderLabel(testResult.provider)} / {testResult.model} · {testResult.endpoint}
                </div>
                <div className="text-xs text-[var(--ink-primary)] break-words">
                  {testResult.message}
                </div>
              </div>
            )}
          </form>
        </div>
      )}
    </div>
  );
};
