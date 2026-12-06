// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  ExternalLink,
  Loader2,
  ShieldAlert,
  X,
} from 'lucide-react';
import { siemApi } from '../../api/siemApi';
import {
  operationsApi,
  type IncidentItem,
  type IncidentSeverity,
} from '../../api/operationsApi';
import type { AiThreatAnalysisResult, TumLogEntry } from '../../types/siem';
import type { Language } from '../../i18n/translations';
import {
  MAX_AI_SELECTED_EVENTS,
  buildAnalyzeRequestFromEntries,
  buildIncidentDraftFromEntries,
} from './explorerState';

export type ExplorerDrawerMode = 'ai' | 'incident';

interface ExplorerActionDrawerProps {
  mode: ExplorerDrawerMode | null;
  selectedEntries: TumLogEntry[];
  lang: Language;
  onModeChange: (mode: ExplorerDrawerMode) => void;
  onClose: () => void;
  /** RBAC: false hides the AI tab (no ai permission). */
  canAnalyze: boolean;
  /** RBAC: false hides the incident tab (no incidents:write permission). */
  canCreateIncident: boolean;
  onOpenFullAi?: (entries: TumLogEntry[]) => void;
  onOpenFullIncident?: (entries: TumLogEntry[]) => void;
}

export const ExplorerActionDrawer: React.FC<ExplorerActionDrawerProps> = ({
  mode,
  selectedEntries,
  lang,
  onModeChange,
  onClose,
  canAnalyze,
  canCreateIncident,
  onOpenFullAi,
  onOpenFullIncident,
}) => {
  const isTh = lang === 'th';
  const drawerRef = useRef<HTMLElement | null>(null);
  const closeBtnRef = useRef<HTMLButtonElement | null>(null);
  const onCloseRef = useRef(onClose);
  useEffect(() => {
    onCloseRef.current = onClose;
  }, [onClose]);

  // AI tab state
  const [customQuestion, setCustomQuestion] = useState('');
  const [aiLoading, setAiLoading] = useState(false);
  const [aiError, setAiError] = useState<string | null>(null);
  const [aiResult, setAiResult] = useState<AiThreatAnalysisResult | null>(null);

  // Incident tab state (initialized from draft; parent keys drawer by selection)
  const draft = useMemo(
    () => buildIncidentDraftFromEntries(selectedEntries),
    [selectedEntries],
  );
  const [title, setTitle] = useState(draft.title);
  const [severity, setSeverity] = useState<IncidentSeverity>(draft.severity);
  const [sourceIp, setSourceIp] = useState(draft.sourceIp ?? '');
  const [description, setDescription] = useState(draft.description);
  const [incidentSubmitting, setIncidentSubmitting] = useState(false);
  const [incidentError, setIncidentError] = useState<string | null>(null);
  const [createdIncident, setCreatedIncident] = useState<IncidentItem | null>(null);

  // Focus management (trap Tab inside modal drawer, close on Escape, restore focus on close)
  const isOpen = Boolean(
    mode &&
      selectedEntries.length > 0 &&
      ((mode === 'ai' && canAnalyze) || (mode === 'incident' && canCreateIncident)),
  );
  useEffect(() => {
    if (!isOpen) return undefined;
    const prevFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    closeBtnRef.current?.focus();

    const getFocusable = () => {
      const root = drawerRef.current;
      if (!root) return [];
      return Array.from(
        root.querySelectorAll<HTMLElement>(
          'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
        ),
      ).filter((el) => el.offsetParent !== null || el === document.activeElement);
    };

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onCloseRef.current();
        return;
      }
      if (e.key !== 'Tab') return;
      const focusables = getFocusable();
      if (focusables.length === 0) {
        e.preventDefault();
        return;
      }
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      const active = document.activeElement as HTMLElement | null;
      if (e.shiftKey) {
        if (!active || active === first || !drawerRef.current?.contains(active)) {
          e.preventDefault();
          last.focus();
        }
      } else if (!active || active === last || !drawerRef.current?.contains(active)) {
        e.preventDefault();
        first.focus();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
      prevFocus?.focus();
    };
  }, [isOpen]);

  const runAiAnalysis = async () => {
    if (selectedEntries.length === 0 || selectedEntries.length > MAX_AI_SELECTED_EVENTS) return;
    setAiLoading(true);
    setAiError(null);
    try {
      const req = buildAnalyzeRequestFromEntries(
        selectedEntries,
        lang,
        customQuestion,
      );
      const res = await siemApi.analyzeThreatsWithAi(req);
      setAiResult(res);
    } catch (err) {
      setAiError(
        err instanceof Error
          ? err.message
          : isTh
            ? 'ไม่สามารถวิเคราะห์เหตุการณ์ด้วย AI ได้'
            : 'Unable to run AI threat analysis',
      );
    } finally {
      setAiLoading(false);
    }
  };

  const handleCreateIncident = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!title.trim() || selectedEntries.length === 0) return;
    setIncidentSubmitting(true);
    setIncidentError(null);
    try {
      const created = await operationsApi.createIncident({
        title: title.trim(),
        description: description.trim(),
        severity,
        sourceIp: sourceIp.trim() || undefined,
        relatedLogIds: selectedEntries.map((entry) => entry.logId),
      });
      setCreatedIncident(created);
    } catch (err) {
      setIncidentError(
        err instanceof Error
          ? err.message
          : isTh
            ? 'ไม่สามารถสร้าง Incident ได้'
            : 'Failed to create incident',
      );
    } finally {
      setIncidentSubmitting(false);
    }
  };

  if (!mode || selectedEntries.length === 0) return null;
  if ((mode === 'ai' && !canAnalyze) || (mode === 'incident' && !canCreateIncident)) return null;

  const exceedsAiLimit = selectedEntries.length > MAX_AI_SELECTED_EVENTS;

  return (
    <>
      {/* Backdrop overlay */}
      <div
        className="fixed inset-0 z-40 bg-black/45 backdrop-blur-[1px]"
        onClick={onClose}
        aria-hidden="true"
      />

      {/* Right-hand Floating Overlay Drawer */}
      <aside
        ref={drawerRef}
        tabIndex={-1}
        role="dialog"
        aria-modal="true"
        aria-label={isTh ? 'การดำเนินการจาก Log ที่เลือก' : 'Selected Event Actions'}
        className="fixed inset-y-0 right-0 z-50 w-full max-w-xl bg-[var(--bg-surface)] border-l border-[var(--border-strong)] shadow-2xl flex flex-col"
      >
        {/* Header with single close button + internal mode tabs */}
        <div className="px-4 py-3 border-b border-[var(--border-hairline)] bg-[var(--bg-rail)] flex items-center justify-between gap-3">
          <div className="flex items-center gap-2 min-w-0">
            <span className="px-2 py-0.5 rounded-[3px] bg-[var(--accent-dispatch)]/15 border border-[var(--accent-dispatch)]/35 text-[var(--accent-dispatch)] font-tabular text-xs font-semibold">
              {isTh
                ? `เลือก ${selectedEntries.length} รายการ`
                : `${selectedEntries.length} selected`}
            </span>
            <div role="tablist" className="flex items-center gap-1 bg-[var(--bg-well)] p-0.5 rounded-[3px] border border-[var(--border-hairline)]">
              {canAnalyze && (
              <button
                type="button"
                role="tab"
                aria-selected={mode === 'ai'}
                onClick={() => onModeChange('ai')}
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-[2px] text-xs font-medium cursor-pointer transition-colors ${
                  mode === 'ai'
                    ? 'bg-[var(--accent-dispatch)] text-[var(--accent-dispatch-ink)]'
                    : 'text-[var(--ink-secondary)] hover:text-[var(--ink-primary)]'
                }`}
              >
                <Bot className="w-3.5 h-3.5" />
                {isTh ? 'วิเคราะห์ด้วย AI' : 'Analyze with AI'}
              </button>
              )}
              {canCreateIncident && (
              <button
                type="button"
                role="tab"
                aria-selected={mode === 'incident'}
                onClick={() => onModeChange('incident')}
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-[2px] text-xs font-medium cursor-pointer transition-colors ${
                  mode === 'incident'
                    ? 'bg-[var(--accent-dispatch)] text-[var(--accent-dispatch-ink)]'
                    : 'text-[var(--ink-secondary)] hover:text-[var(--ink-primary)]'
                }`}
              >
                <ShieldAlert className="w-3.5 h-3.5" />
                {isTh ? 'เปิดเคส (Incident)' : 'Open Incident'}
              </button>
              )}
            </div>
          </div>

          <button
            ref={closeBtnRef}
            type="button"
            onClick={onClose}
            aria-label={isTh ? 'ปิด Drawer' : 'Close drawer'}
            className="p-1.5 rounded-[3px] text-[var(--ink-muted)] hover:text-[var(--ink-primary)] hover:bg-[var(--bg-well)] cursor-pointer transition-colors"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Selected Logs Summary Strip */}
        <div className="px-4 py-2.5 border-b border-[var(--border-hairline)] bg-[var(--bg-well)] max-h-36 overflow-y-auto">
          <div className="text-[11px] font-medium text-[var(--ink-muted)] mb-1.5 flex items-center justify-between">
            <span>{isTh ? 'เหตุการณ์ที่เลือก' : 'Selected Events'}</span>
            {mode === 'ai' && onOpenFullAi && !exceedsAiLimit && (
              <button
                type="button"
                onClick={() => onOpenFullAi(selectedEntries)}
                className="inline-flex items-center gap-1 text-[11px] text-[var(--accent-dispatch)] hover:underline cursor-pointer"
              >
                {isTh ? 'เปิดหน้าเต็ม' : 'Open Full View'}
                <ExternalLink className="w-3 h-3" />
              </button>
            )}
            {mode === 'incident' && onOpenFullIncident && (
              <button
                type="button"
                onClick={() => onOpenFullIncident(selectedEntries)}
                className="inline-flex items-center gap-1 text-[11px] text-[var(--accent-dispatch)] hover:underline cursor-pointer"
              >
                {isTh ? 'เปิดหน้าเต็ม' : 'Open Full View'}
                <ExternalLink className="w-3 h-3" />
              </button>
            )}
          </div>
          <div className="space-y-1">
            {selectedEntries.map((entry) => (
              <div
                key={entry.logId}
                className="flex items-center justify-between gap-2 text-[11px] font-tabular px-2 py-1 rounded-[2px] bg-[var(--bg-surface)] border border-[var(--border-hairline)]"
              >
                <span className="truncate text-[var(--ink-primary)]">
                  <span className="font-semibold">{entry.severity}</span> · {entry.eventName}
                </span>
                <span className="text-[var(--ink-muted)] shrink-0">
                  {entry.clientIp || entry.logId.slice(0, 8)}
                </span>
              </div>
            ))}
          </div>
        </div>

        {/* Drawer Body */}
        <div className="flex-1 overflow-y-auto p-4 space-y-4">
          {mode === 'ai' ? (
            <div className="space-y-3">
              <div>
                <label htmlFor="explorer-ai-question" className="block text-[11px] font-medium text-[var(--ink-muted)] mb-1">
                  {isTh ? 'คำถามเพิ่มเติมถึง AI (ไม่บังคับ)' : 'Investigation Question (Optional)'}
                </label>
                <textarea
                  id="explorer-ai-question"
                  rows={2}
                  maxLength={500}
                  value={customQuestion}
                  onChange={(e) => setCustomQuestion(e.target.value)}
                  placeholder={
                    isTh
                      ? 'เช่น ตรวจสอบว่ามีพฤติกรรม Lateral Movement หรือไม่...'
                      : 'e.g., Check whether these events indicate lateral movement...'
                  }
                  className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs text-[var(--ink-primary)] focus:outline-none"
                />
              </div>

              {exceedsAiLimit && (
                <div className="p-2.5 rounded-[3px] border border-amber-500/40 bg-amber-500/10 text-xs text-amber-300">
                  {isTh
                    ? `เลือกได้สูงสุด ${MAX_AI_SELECTED_EVENTS} รายการต่อการวิเคราะห์ 1 ครั้ง (ปัจจุบันเลือก ${selectedEntries.length} รายการ)`
                    : `Select at most ${MAX_AI_SELECTED_EVENTS} events per AI analysis (currently ${selectedEntries.length} selected).`}
                </div>
              )}

              <button
                type="button"
                disabled={aiLoading || exceedsAiLimit}
                onClick={runAiAnalysis}
                className="w-full inline-flex items-center justify-center gap-2 px-4 py-2 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] font-semibold text-xs cursor-pointer transition-colors disabled:opacity-50"
              >
                {aiLoading ? (
                  <>
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    {isTh ? 'กำลังวิเคราะห์ด้วย AI...' : 'Analyzing with AI...'}
                  </>
                ) : (
                  <>
                    <Bot className="w-3.5 h-3.5" />
                    {aiResult
                      ? isTh
                        ? 'วิเคราะห์ใหม่อีกครั้ง'
                        : 'Re-run AI Analysis'
                      : isTh
                        ? `วิเคราะห์ ${selectedEntries.length} รายการด้วย AI`
                        : `Analyze ${selectedEntries.length} Event${selectedEntries.length > 1 ? 's' : ''} with AI`}
                  </>
                )}
              </button>

              {aiError && (
                <div className="p-3 rounded-[3px] border border-red-500/40 bg-red-500/10 text-xs text-red-400 flex items-start gap-2">
                  <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>{aiError}</span>
                </div>
              )}

              {aiResult && (
                <div className="space-y-3 border border-[var(--border-hairline)] rounded-[4px] p-3 bg-[var(--bg-well)]">
                  <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-[var(--border-hairline)]">
                    <div className="text-xs font-semibold text-[var(--ink-primary)]">
                      {aiResult.attackClassification}
                    </div>
                    <div className="flex items-center gap-1.5 text-[10px] font-tabular">
                      <span className="px-1.5 py-0.5 rounded-[2px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] text-[var(--ink-secondary)]">
                        {aiResult.severityAssessment} · {aiResult.confidence}
                      </span>
                      <span className="px-1.5 py-0.5 rounded-[2px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] text-[var(--ink-muted)]">
                        {aiResult.provider}/{aiResult.model}
                      </span>
                    </div>
                  </div>

                  <p className="text-xs text-[var(--ink-primary)] leading-relaxed whitespace-pre-wrap">
                    {aiResult.summary}
                  </p>

                  {aiResult.mitreTechniques.length > 0 && (
                    <div>
                      <div className="text-[11px] font-medium text-[var(--ink-muted)] mb-1">
                        MITRE ATT&amp;CK
                      </div>
                      <div className="flex flex-wrap gap-1">
                        {aiResult.mitreTechniques.map((tech) => (
                          <span
                            key={tech}
                            className="px-2 py-0.5 rounded-[2px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] text-[11px] font-tabular text-[var(--ink-secondary)]"
                          >
                            {tech}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}

                  {aiResult.recommendedActions.length > 0 && (
                    <div>
                      <div className="text-[11px] font-medium text-[var(--ink-muted)] mb-1">
                        {isTh ? 'คำแนะนำการรับมือ' : 'Recommended Actions'}
                      </div>
                      <ul className="list-disc list-inside space-y-1 text-xs text-[var(--ink-secondary)]">
                        {aiResult.recommendedActions.map((act, idx) => (
                          <li key={idx}>{act}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              )}
            </div>
          ) : (
            <form onSubmit={handleCreateIncident} className="space-y-3">
              {createdIncident && (
                <div className="p-3 rounded-[3px] border border-emerald-500/40 bg-emerald-500/10 text-xs text-emerald-400 flex items-start gap-2">
                  <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
                  <div>
                    <div className="font-semibold">
                      {isTh ? 'สร้าง Incident สำเร็จ' : 'Incident Created'}
                    </div>
                    <div className="font-tabular mt-0.5">
                      ID: {createdIncident.incidentId} ({createdIncident.status})
                    </div>
                  </div>
                </div>
              )}

              {incidentError && (
                <div className="p-3 rounded-[3px] border border-red-500/40 bg-red-500/10 text-xs text-red-400 flex items-start gap-2">
                  <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>{incidentError}</span>
                </div>
              )}

              <div>
                <label htmlFor="explorer-incident-title" className="block text-[11px] font-medium text-[var(--ink-muted)] mb-1">
                  {isTh ? 'หัวข้อ Incident' : 'Incident Title'}
                </label>
                <input
                  id="explorer-incident-title"
                  type="text"
                  required
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs text-[var(--ink-primary)] focus:outline-none"
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label htmlFor="explorer-incident-severity" className="block text-[11px] font-medium text-[var(--ink-muted)] mb-1">
                    {isTh ? 'ระดับความรุนแรง' : 'Severity'}
                  </label>
                  <select
                    id="explorer-incident-severity"
                    value={severity}
                    onChange={(e) => setSeverity(e.target.value as IncidentSeverity)}
                    className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs text-[var(--ink-primary)] focus:outline-none"
                  >
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                  </select>
                </div>

                <div>
                  <label htmlFor="explorer-incident-source-ip" className="block text-[11px] font-medium text-[var(--ink-muted)] mb-1">
                    {isTh ? 'Source IP' : 'Source IP'}
                  </label>
                  <input
                    id="explorer-incident-source-ip"
                    type="text"
                    value={sourceIp}
                    onChange={(e) => setSourceIp(e.target.value)}
                    placeholder="—"
                    className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs font-tabular text-[var(--ink-primary)] focus:outline-none"
                  />
                </div>
              </div>

              <div>
                <label htmlFor="explorer-incident-description" className="block text-[11px] font-medium text-[var(--ink-muted)] mb-1">
                  {isTh ? 'รายละเอียดและหลักฐานจาก Log' : 'Description & Log Evidence'}
                </label>
                <textarea
                  id="explorer-incident-description"
                  rows={6}
                  required
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs font-tabular text-[var(--ink-primary)] focus:outline-none"
                />
              </div>

              <button
                type="submit"
                disabled={incidentSubmitting || !title.trim()}
                className="w-full inline-flex items-center justify-center gap-2 px-4 py-2 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] font-semibold text-xs cursor-pointer transition-colors disabled:opacity-50"
              >
                {incidentSubmitting ? (
                  <>
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    {isTh ? 'กำลังสร้าง Incident...' : 'Creating Incident...'}
                  </>
                ) : (
                  <>
                    <ShieldAlert className="w-3.5 h-3.5" />
                    {isTh
                      ? `เปิด Incident จาก ${selectedEntries.length} Log`
                      : `Create Incident (${selectedEntries.length} Log${selectedEntries.length > 1 ? 's' : ''})`}
                  </>
                )}
              </button>
            </form>
          )}
        </div>
      </aside>
    </>
  );
};
