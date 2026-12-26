// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { createContext, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { Node, mergeAttributes } from '@tiptap/core';
import {
  useEditor,
  EditorContent,
  ReactNodeViewRenderer,
  NodeViewWrapper,
  type JSONContent,
  type NodeViewProps,
} from '@tiptap/react';
import StarterKit from '@tiptap/starter-kit';
import { Table } from '@tiptap/extension-table';
import { TableRow } from '@tiptap/extension-table-row';
import { TableCell } from '@tiptap/extension-table-cell';
import { TableHeader } from '@tiptap/extension-table-header';
import {
  FileText,
  CalendarClock,
  ShieldCheck,
  Printer,
  Plus,
  Save,
  Trash2,
  Play,
  FileCode2,
  Bold,
  Italic,
  List,
  ListOrdered,
  Table as TableIcon,
  Heading1,
  Heading2,
  X,
} from 'lucide-react';
import { complianceApi, type PersonaReport, type PersonaReportKpi } from '../../api/complianceApi';
import {
  reportsCenterApi,
  type ReportAudience,
  type ReportDeliveryChannel,
  type ReportDeliveryRun,
  type ReportFontPreset,
  type ReportSchedule,
  type ReportScheduleFrequency,
  type ReportTemplate,
  type ReportsCenterOverview,
} from '../../api/reportsCenterApi';
import {
  importHtmlToTiptapAst,
  type TiptapDocumentAst,
} from './tiptapAst';
import { formatTimestamp } from '../../utils/dateFormat';
import { fmt, tr, type Language } from '../../i18n/translations';

type WorkspaceMode = 'compose' | 'schedules' | 'telemetry';

const STATUS_BG_CLASS: Record<string, string> = {
  green: 'bg-[var(--state-verified)]',
  amber: 'bg-[var(--state-warning)]',
  red: 'bg-[var(--state-critical)]',
};

const FONT_CLASS_MAP: Record<ReportFontPreset, string> = {
  sarabun: 'report-font-sarabun',
  'noto-sans-thai': 'report-font-noto-sans-thai',
  'ibm-plex-sans-thai': 'report-font-ibm-plex-sans-thai',
  prompt: 'report-font-prompt',
  system: 'report-font-system',
};

const FONT_LABELS: Record<ReportFontPreset, string> = {
  sarabun: 'Sarabun (TH/EN)',
  'noto-sans-thai': 'Noto Sans Thai (TH/EN)',
  'ibm-plex-sans-thai': 'IBM Plex Sans Thai (TH/EN)',
  prompt: 'Prompt (TH/EN)',
  system: 'System Sans',
};

function upsertBy<T>(items: T[], item: T, id: (x: T) => string): T[] {
  const at = items.findIndex((x) => id(x) === id(item));
  return at < 0 ? [...items, item] : items.map((x, i) => (i === at ? item : x));
}

/** Weekday names, Sunday first, in the console's language. */
function weekdayNames(lang: Language): string[] {
  const format = new Intl.DateTimeFormat(lang === 'th' ? 'th-TH' : 'en-GB', { weekday: 'long', timeZone: 'UTC' });
  return Array.from({ length: 7 }, (_, day) => format.format(new Date(Date.UTC(2023, 0, 1 + day))));
}

const KpiMapContext = createContext<Record<string, PersonaReportKpi>>({});

const KpiChipNodeView: React.FC<NodeViewProps> = ({ node }) => {
  const kpiMap = useContext(KpiMapContext);
  const kpiKey = String(node.attrs.kpiKey ?? 'serious-alerts');
  const kpi = kpiMap[kpiKey];

  return (
    <NodeViewWrapper className="my-2">
      <div
        contentEditable={false}
        className="dispatch-well px-3 py-2 rounded-[3px] border border-[var(--border-strong)] flex flex-wrap items-center justify-between gap-2 select-none"
      >
        <div className="flex items-center gap-2 text-xs">
          <span
            role="img"
            aria-label={kpi?.status ?? 'pending'}
            className={`inline-block w-2.5 h-2.5 rounded-full shrink-0 ${kpi ? STATUS_BG_CLASS[kpi.status] ?? 'bg-[var(--ink-muted)]' : 'bg-[var(--ink-muted)]'}`}
          />
          <span className="font-semibold text-[var(--ink-primary)]">
            {kpi ? kpi.label : kpiKey}
          </span>
          {kpi?.meaning && (
            <span className="text-[var(--ink-muted)] hidden sm:inline">— {kpi.meaning}</span>
          )}
        </div>
        <div className="text-sm font-semibold font-tabular text-[var(--ink-primary)]">
          {kpi ? kpi.display : '—'}
          {kpi && typeof kpi.trendPercent === 'number' && (
            <span className="ml-2 text-xs text-[var(--ink-muted)]">
              {kpi.trendPercent > 0 ? '\u25B2' : kpi.trendPercent < 0 ? '\u25BC' : '='} {Math.abs(kpi.trendPercent)}%
            </span>
          )}
        </div>
      </div>
    </NodeViewWrapper>
  );
};

const LiveKpiChipExtension = Node.create({
  name: 'kpiChip',
  group: 'block',
  atom: true,
  selectable: true,
  draggable: true,

  addAttributes() {
    return {
      kpiKey: { default: 'serious-alerts' },
      windowDays: { default: 30 },
    };
  },

  parseHTML() {
    return [{ tag: 'div[data-kpi-chip]' }];
  },

  renderHTML({ HTMLAttributes }) {
    return ['div', mergeAttributes(HTMLAttributes, { 'data-kpi-chip': 'true' })];
  },

  addNodeView() {
    return ReactNodeViewRenderer(KpiChipNodeView);
  },
});

const FontPresetPlaceholderView: React.FC<NodeViewProps> = ({ node }) => (
  <NodeViewWrapper className="my-1">
    <div contentEditable={false} className="text-[11px] text-[var(--ink-muted)]">
      Font preset: {String(node.attrs.fontPreset ?? 'sarabun')}
    </div>
  </NodeViewWrapper>
);

const LiveFontPresetExtension = Node.create({
  name: 'fontPreset',
  group: 'block',
  atom: true,

  addAttributes() {
    return {
      fontPreset: { default: 'sarabun' },
    };
  },

  parseHTML() {
    return [{ tag: 'div[data-font-preset]' }];
  },

  renderHTML({ HTMLAttributes }) {
    return ['div', mergeAttributes(HTMLAttributes, { 'data-font-preset': 'true' })];
  },

  addNodeView() {
    return ReactNodeViewRenderer(FontPresetPlaceholderView);
  },
});

export interface ReportsCenterViewProps {
  lang: Language;
  canWrite?: boolean;
}

export const ReportsCenterView: React.FC<ReportsCenterViewProps> = ({ lang, canWrite = false }) => {
  const t = tr(lang);
  const [mode, setMode] = useState<WorkspaceMode>('compose');
  const [days, setDays] = useState<number>(30);
  const [telemetryResult, setTelemetryResult] = useState<{ days: number; report?: PersonaReport; error?: string } | null>(null);
  const [overview, setOverview] = useState<ReportsCenterOverview | null>(null);
  const overviewRef = useRef<ReportsCenterOverview | null>(null);
  useEffect(() => {
    overviewRef.current = overview;
  }, [overview]);
  const recoverOverviewIfNull = async () => {
    if (overviewRef.current !== null) return;
    try {
      const fresh = await reportsCenterApi.getOverview();
      setOverview((curr) => curr ?? fresh);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to refresh reports overview');
    }
  };
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Active template draft state
  const [selectedTemplateId, setSelectedTemplateId] = useState<string>('');
  const [templateName, setTemplateName] = useState<string>('');
  const [templateDesc, setTemplateDesc] = useState<string>('');
  const [templateAudience, setTemplateAudience] = useState<ReportAudience>('executive');
  const [fontPreset, setFontPreset] = useState<ReportFontPreset>('sarabun');
  const [savingTemplate, setSavingTemplate] = useState<boolean>(false);
  const [selectedKpiInsert, setSelectedKpiInsert] = useState<string>('serious-alerts');

  // Safe HTML Import modal state
  const [showImportModal, setShowImportModal] = useState<boolean>(false);
  const [rawHtmlInput, setRawHtmlInput] = useState<string>('');

  // Schedule form state
  const [scheduleName, setScheduleName] = useState<string>('');
  const [scheduleTemplateId, setScheduleTemplateId] = useState<string>('');
  const [scheduleFrequency, setScheduleFrequency] = useState<ReportScheduleFrequency>('weekly');
  const [scheduleDayOfWeek, setScheduleDayOfWeek] = useState<number>(1);
  const [scheduleDayOfMonth, setScheduleDayOfMonth] = useState<number>(1);
  const [scheduleHourUtc, setScheduleHourUtc] = useState<number>(8);
  const [scheduleMinuteUtc, setScheduleMinuteUtc] = useState<number>(0);
  const [scheduleChannel, setScheduleChannel] = useState<ReportDeliveryChannel>('email');
  const [scheduleRecipientsText, setScheduleRecipientsText] = useState<string>('');
  const [scheduleS3Prefix, setScheduleS3Prefix] = useState<string>('reports');
  const [savingSchedule, setSavingSchedule] = useState<boolean>(false);
  const [runningScheduleId, setRunningScheduleId] = useState<string | null>(null);

  /** Counts how often another document was put in the editor, so a slow save can tell that the user moved on. */
  const documentEpoch = useRef(0);

  // Only a report built for the selected period is shown and printable; an older one must not pass for this one.
  const telemetryLoading = telemetryResult?.days !== days;
  const telemetry = telemetryLoading ? null : (telemetryResult?.report ?? null);
  const telemetryError = telemetryLoading ? null : (telemetryResult?.error ?? null);

  const editor = useEditor({
    injectCSS: false,
    extensions: [
      StarterKit,
      Table.configure({ resizable: false }),
      TableRow,
      TableHeader,
      TableCell,
      LiveKpiChipExtension,
      LiveFontPresetExtension,
    ],
    editable: canWrite,
    content: { type: 'doc', content: [{ type: 'paragraph', content: [] }] },
  });

  useEffect(() => {
    if (editor) {
      editor.setEditable(canWrite);
    }
  }, [editor, canWrite]);

  const applyTemplateToEditor = (tpl: ReportTemplate) => {
    documentEpoch.current++;
    setSelectedTemplateId(tpl.templateId);
    setTemplateName(tpl.name);
    setTemplateDesc(tpl.description);
    setTemplateAudience(tpl.audience);
    setFontPreset(tpl.fontPreset);
    setDays(tpl.windowDays || 30);
    if (editor && tpl.document) {
      editor.commands.setContent(tpl.document as unknown as JSONContent);
    }
  };

  useEffect(() => {
    let live = true;
    const timer = window.setTimeout(() => {
      void (async () => {
        try {
          const [centerRes] = await Promise.allSettled([reportsCenterApi.getOverview()]);
          if (!live) return;
          if (centerRes.status === 'fulfilled') {
            setOverview(centerRes.value);
            if (centerRes.value.templates.length > 0) {
              const first = centerRes.value.templates[0];
              setSelectedTemplateId(first.templateId);
              setTemplateName(first.name);
              setTemplateDesc(first.description);
              setTemplateAudience(first.audience);
              setFontPreset(first.fontPreset);
              setDays(first.windowDays || 30);
              setScheduleTemplateId(first.templateId);
              if (editor && first.document) {
                editor.commands.setContent(first.document as unknown as JSONContent);
              }
            }
            setError(null);
          } else {
            setError(centerRes.reason instanceof Error ? centerRes.reason.message : 'Unable to load Reports Center');
          }
        } finally {
          if (live) setLoading(false);
        }
      })();
    }, 0);
    return () => {
      live = false;
      window.clearTimeout(timer);
    };
  }, [editor]);

  useEffect(() => {
    let live = true;
    complianceApi
      .getPersonaReport(days)
      .then((report) => {
        if (live) setTelemetryResult({ days, report });
      })
      .catch((err) => {
        if (live) setTelemetryResult({ days, error: err instanceof Error ? err.message : 'Unable to build the report' });
      });
    return () => {
      live = false;
    };
  }, [days]);

  const kpiMap = useMemo(() => {
    const map: Record<string, PersonaReportKpi> = {};
    if (telemetry?.executive?.kpis) {
      for (const k of telemetry.executive.kpis) {
        map[k.key] = k;
      }
    }
    return map;
  }, [telemetry]);

  const activeTemplate = useMemo(
    () => overview?.templates.find((tpl) => tpl.templateId === selectedTemplateId) ?? null,
    [overview, selectedTemplateId]
  );

  const handleSelectTemplate = (templateId: string) => {
    const found = overview?.templates.find((tpl) => tpl.templateId === templateId);
    if (found) {
      applyTemplateToEditor(found);
      setNotice(null);
    }
  };

  const handleNewBlankTemplate = () => {
    documentEpoch.current++;
    setSelectedTemplateId('');
    setTemplateName(t.reportsCenterUntitledTemplate);
    setTemplateDesc('');
    setTemplateAudience('custom');
    setFontPreset('sarabun');
    if (editor) {
      editor.commands.setContent({
        type: 'doc',
        content: [
          { type: 'heading', attrs: { level: 1 }, content: [{ type: 'text', text: t.reportsCenterUntitledTemplate }] },
          { type: 'paragraph' },
        ],
      });
    }
  };

  const handleSaveTemplate = async () => {
    if (!editor || !canWrite) return;
    setSavingTemplate(true);
    setNotice(null);
    setError(null);
    const epoch = documentEpoch.current;
    const typedName = templateName.trim() || t.reportsCenterUntitledTemplate;
    // Built-in templates cannot be changed: saving one creates the user's own copy.
    const name =
      activeTemplate?.isBuiltIn && typedName === activeTemplate.name ? fmt(t.reportsCenterCopyName, { name: typedName }) : typedName;
    try {
      const payload = {
        name,
        description: templateDesc.trim(),
        audience: templateAudience,
        fontPreset,
        windowDays: days,
        document: editor.getJSON() as unknown as TiptapDocumentAst,
      };

      const saved =
        selectedTemplateId && !activeTemplate?.isBuiltIn
          ? await reportsCenterApi.updateTemplate(selectedTemplateId, payload)
          : await reportsCenterApi.createTemplate(payload);

      // The editor may hold newer edits, or another template by now: never load the saved version back into it.
      if (documentEpoch.current === epoch) {
        setSelectedTemplateId(saved.templateId);
        setTemplateName((current) => (current === templateName ? saved.name : current));
      }
      setOverview((prev) => prev && { ...prev, templates: upsertBy(prev.templates, saved, (tpl) => tpl.templateId) });
      setNotice(fmt(t.reportsCenterSavedTemplate, { name: saved.name }));
      await recoverOverviewIfNull();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save template');
    } finally {
      setSavingTemplate(false);
    }
  };

  const handleDeleteTemplate = async () => {
    if (!selectedTemplateId || !canWrite || activeTemplate?.isBuiltIn) return;
    setError(null);
    setNotice(null);
    try {
      await reportsCenterApi.deleteTemplate(selectedTemplateId);
      const remaining = (overview?.templates ?? []).filter((tpl) => tpl.templateId !== selectedTemplateId);
      setOverview((prev) => prev && { ...prev, templates: prev.templates.filter((tpl) => tpl.templateId !== selectedTemplateId) });
      setScheduleTemplateId((current) => (current === selectedTemplateId ? '' : current));
      if (remaining.length > 0) {
        applyTemplateToEditor(remaining[0]);
      } else {
        handleNewBlankTemplate();
      }
      setNotice(t.reportsCenterDeletedTemplate);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete template');
    }
  };

  const handleImportHtmlAst = () => {
    if (!editor || !rawHtmlInput.trim()) return;
    setError(null);
    try {
      const ast = importHtmlToTiptapAst(rawHtmlInput);
      editor.commands.setContent(ast as unknown as JSONContent);
      setRawHtmlInput('');
      setShowImportModal(false);
      setNotice(t.reportsCenterImportedHtmlSuccess);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Imported HTML exceeds allowed limits');
    }
  };

  const handleCreateSchedule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canWrite) return;
    setSavingSchedule(true);
    setError(null);
    setNotice(null);
    try {
      const recipients = scheduleRecipientsText
        .split(/[,;\n]/)
        .map((s) => s.trim())
        .filter(Boolean);
      const created = await reportsCenterApi.createSchedule({
        templateId: scheduleTemplateId || selectedTemplateId || overview?.templates[0]?.templateId || '',
        name: scheduleName.trim(),
        frequency: scheduleFrequency,
        dayOfWeek: scheduleFrequency === 'weekly' ? scheduleDayOfWeek : null,
        dayOfMonth: scheduleFrequency === 'monthly' ? scheduleDayOfMonth : null,
        hourUtc: scheduleHourUtc,
        minuteUtc: scheduleMinuteUtc,
        enabled: true,
        deliveryChannel: scheduleChannel,
        emailRecipients: recipients,
        s3Prefix: scheduleS3Prefix.trim() || 'reports',
      });
      setOverview((prev) => prev && { ...prev, schedules: upsertBy(prev.schedules, created, (sch) => sch.scheduleId) });
      setScheduleName('');
      setScheduleRecipientsText('');
      setNotice(fmt(t.reportsCenterScheduleCreated, { name: created.name }));
      await recoverOverviewIfNull();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create schedule');
    } finally {
      setSavingSchedule(false);
    }
  };

  const handleToggleSchedule = async (sch: ReportSchedule) => {
    if (!canWrite) return;
    setError(null);
    try {
      const updated = await reportsCenterApi.updateSchedule(sch.scheduleId, {
        templateId: sch.templateId,
        name: sch.name,
        frequency: sch.frequency,
        dayOfWeek: sch.dayOfWeek,
        dayOfMonth: sch.dayOfMonth,
        hourUtc: sch.hourUtc,
        minuteUtc: sch.minuteUtc,
        enabled: !sch.enabled,
        deliveryChannel: sch.deliveryChannel,
        emailRecipients: sch.emailRecipients,
        s3Prefix: sch.s3Prefix,
      });
      setOverview((prev) =>
        prev && {
          ...prev,
          schedules: prev.schedules.some((x) => x.scheduleId === updated.scheduleId)
            ? prev.schedules.map((x) => (x.scheduleId === updated.scheduleId ? updated : x))
            : prev.schedules,
        }
      );
      await recoverOverviewIfNull();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update schedule');
    }
  };

  const handleDeleteSchedule = async (scheduleId: string) => {
    if (!canWrite) return;
    setError(null);
    try {
      await reportsCenterApi.deleteSchedule(scheduleId);
      setOverview((prev) => prev && { ...prev, schedules: prev.schedules.filter((sch) => sch.scheduleId !== scheduleId) });
      await recoverOverviewIfNull();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete schedule');
    }
  };

  const handleRunScheduleNow = async (scheduleId: string) => {
    if (!canWrite) return;
    setRunningScheduleId(scheduleId);
    setError(null);
    setNotice(null);
    try {
      const run: ReportDeliveryRun = await reportsCenterApi.runScheduleNow(scheduleId);
      setOverview(
        (prev) =>
          prev && {
            ...prev,
            recentDeliveries: [run, ...prev.recentDeliveries],
            schedules: prev.schedules.map((sch) =>
              sch.scheduleId === scheduleId ? { ...sch, lastStatus: run.status, lastRunAtUtc: run.executedAtUtc } : sch
            ),
          }
      );
      setNotice(`${run.status.toUpperCase()}: ${run.summary}`);
      await recoverOverviewIfNull();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to run schedule');
    } finally {
      setRunningScheduleId(null);
    }
  };

  const weekdays = useMemo(() => weekdayNames(lang), [lang]);
  const fontClass = FONT_CLASS_MAP[fontPreset] ?? 'report-font-sarabun';

  return (
    <KpiMapContext.Provider value={kpiMap}>
      <section className="dispatch-surface p-4 sm:p-5 space-y-4 print:shadow-none">
        {/* Header Bar */}
        <div className="flex flex-wrap items-center justify-between gap-3 print:hidden">
          <div>
            <h3 className="text-sm font-semibold text-[var(--ink-primary)] flex items-center gap-2">
              <FileText className="w-4 h-4 text-[var(--accent-dispatch)]" />
              {t.reportsCenterTitle}
            </h3>
            <p className="text-xs text-[var(--ink-muted)]">{t.reportsCenterSubtitle}</p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div role="tablist" aria-label={t.reportsCenterWorkspaceModes} className="flex items-center gap-1">
              <button
                type="button"
                role="tab"
                aria-selected={mode === 'compose'}
                onClick={() => setMode('compose')}
                className={`px-2.5 py-1 text-xs rounded-[3px] border flex items-center gap-1.5 ${
                  mode === 'compose'
                    ? 'border-[var(--accent-dispatch)] text-[var(--accent-dispatch)] bg-[var(--accent-dispatch-tint)]'
                    : 'border-[var(--border-strong)] text-[var(--ink-secondary)]'
                }`}
              >
                <FileText className="w-3.5 h-3.5" />
                {t.reportsCenterTabCompose}
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={mode === 'schedules'}
                onClick={() => setMode('schedules')}
                className={`px-2.5 py-1 text-xs rounded-[3px] border flex items-center gap-1.5 ${
                  mode === 'schedules'
                    ? 'border-[var(--accent-dispatch)] text-[var(--accent-dispatch)] bg-[var(--accent-dispatch-tint)]'
                    : 'border-[var(--border-strong)] text-[var(--ink-secondary)]'
                }`}
              >
                <CalendarClock className="w-3.5 h-3.5" />
                {t.reportsCenterTabSchedules}
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={mode === 'telemetry'}
                onClick={() => setMode('telemetry')}
                className={`px-2.5 py-1 text-xs rounded-[3px] border flex items-center gap-1.5 ${
                  mode === 'telemetry'
                    ? 'border-[var(--accent-dispatch)] text-[var(--accent-dispatch)] bg-[var(--accent-dispatch-tint)]'
                    : 'border-[var(--border-strong)] text-[var(--ink-secondary)]'
                }`}
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                {t.reportsCenterTabTelemetry}
              </button>
            </div>

            <select
              aria-label={t.personaReportPanelPeriod}
              value={days}
              onChange={(e) => setDays(Number(e.target.value))}
              className="px-2 py-1 text-xs bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px]"
            >
              {[7, 30, 90].map((d) => (
                <option key={d} value={d}>
                  {fmt(t.personaReportPanelDays, { days: d })}
                </option>
              ))}
            </select>

            <button
              type="button"
              disabled={!telemetry}
              onClick={() => window.print()}
              className="px-2.5 py-1 text-xs rounded-[3px] border border-[var(--border-strong)] disabled:opacity-40 flex items-center gap-1.5 hover:border-[var(--accent-dispatch)]"
            >
              <Printer className="w-3.5 h-3.5" />
              {t.personaReportPanelPrintPDF}
            </button>
          </div>
        </div>

        {error && (
          <div className="px-3 py-2 text-xs rounded-[3px] border border-[var(--state-critical-border)] bg-[var(--state-critical-tint)] text-[var(--state-critical)] print:hidden">
            {error}
          </div>
        )}
        {notice && (
          <div className="px-3 py-2 text-xs rounded-[3px] border border-[var(--state-verified-border)] bg-[var(--state-verified-tint)] text-[var(--state-verified)] print:hidden">
            {notice}
          </div>
        )}
        {telemetryError && (
          <div role="alert" className="px-3 py-2 text-xs rounded-[3px] border border-[var(--state-critical-border)] bg-[var(--state-critical-tint)] text-[var(--state-critical)] print:hidden">
            {fmt(t.reportsCenterTelemetryFailed, { days })} {telemetryError}
          </div>
        )}
        {((loading && !overview) || telemetryLoading) && (
          <p role="status" className="text-xs text-[var(--ink-muted)]">
            {fmt(t.personaReportPanelBuildingTheDayReport, { days })}
          </p>
        )}

        {/* MODE 1: COMPOSE & LIVE PREVIEW */}
        {mode === 'compose' && (
          <div className="space-y-3">
            {/* Template & Font Bar */}
            <div className="dispatch-well p-3 flex flex-wrap items-end gap-3 print:hidden">
              <label className="flex flex-col gap-1 text-xs min-w-[200px] flex-1">
                <span className="text-[var(--ink-secondary)]">{t.reportsCenterTemplateLabel}</span>
                <select
                  aria-label={t.reportsCenterTemplateLabel}
                  value={selectedTemplateId}
                  onChange={(e) => handleSelectTemplate(e.target.value)}
                  className="px-2 py-1.5 text-xs bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px]"
                >
                  {!selectedTemplateId && <option value="">— {t.reportsCenterUntitledTemplate} —</option>}
                  {(overview?.templates ?? []).map((tpl) => (
                    <option key={tpl.templateId} value={tpl.templateId}>
                      {tpl.name} {tpl.isBuiltIn ? `(${t.reportsCenterBuiltIn})` : ''}
                    </option>
                  ))}
                </select>
              </label>

              <label className="flex flex-col gap-1 text-xs min-w-[180px] flex-1">
                <span className="text-[var(--ink-secondary)]">{t.reportsCenterTemplateName}</span>
                <input
                  type="text"
                  value={templateName}
                  disabled={!canWrite}
                  onChange={(e) => setTemplateName(e.target.value)}
                  className="px-2 py-1.5 text-xs bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px] disabled:opacity-60"
                />
              </label>

              <label className="flex flex-col gap-1 text-xs min-w-[180px]">
                <span className="text-[var(--ink-secondary)]">{t.reportsCenterThaiFontPreset}</span>
                <select
                  aria-label={t.reportsCenterThaiFontPreset}
                  value={fontPreset}
                  disabled={!canWrite}
                  onChange={(e) => setFontPreset(e.target.value as ReportFontPreset)}
                  className="px-2 py-1.5 text-xs bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px] disabled:opacity-60"
                >
                  {(overview?.availableFontPresets ?? ['sarabun', 'noto-sans-thai', 'ibm-plex-sans-thai', 'prompt', 'system']).map(
                    (fp) => (
                      <option key={fp} value={fp}>
                        {FONT_LABELS[fp] ?? fp}
                      </option>
                    )
                  )}
                </select>
              </label>

              {canWrite && (
                <div className="flex flex-wrap items-center gap-1.5">
                  <button
                    type="button"
                    onClick={handleNewBlankTemplate}
                    className="px-2.5 py-1.5 text-xs rounded-[3px] border border-[var(--border-strong)] flex items-center gap-1"
                  >
                    <Plus className="w-3.5 h-3.5" />
                    {t.reportsCenterNewTemplate}
                  </button>
                  <button
                    type="button"
                    onClick={() => setShowImportModal(true)}
                    className="px-2.5 py-1.5 text-xs rounded-[3px] border border-[var(--border-strong)] flex items-center gap-1"
                  >
                    <FileCode2 className="w-3.5 h-3.5" />
                    {t.reportsCenterImportHtml}
                  </button>
                  <button
                    type="button"
                    disabled={savingTemplate}
                    onClick={() => void handleSaveTemplate()}
                    className="px-2.5 py-1.5 text-xs rounded-[3px] border border-[var(--accent-dispatch)] text-[var(--accent-dispatch)] flex items-center gap-1 disabled:opacity-50"
                  >
                    <Save className="w-3.5 h-3.5" />
                    {savingTemplate ? t.reportsCenterSaving : activeTemplate?.isBuiltIn ? t.reportsCenterSaveAsCopy : t.reportsCenterSaveTemplate}
                  </button>
                  {selectedTemplateId && !activeTemplate?.isBuiltIn && (
                    <button
                      type="button"
                      onClick={() => void handleDeleteTemplate()}
                      className="px-2 py-1.5 text-xs rounded-[3px] border border-[var(--state-critical-border)] text-[var(--state-critical)] flex items-center gap-1"
                      title={t.reportsCenterDeleteTemplate}
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>
              )}
            </div>

            {/* Tiptap Formatting Toolbar */}
            {canWrite && editor && (
              <div className="flex flex-wrap items-center gap-1.5 px-2 py-1.5 dispatch-well rounded-[3px] print:hidden">
                <button
                  type="button"
                  onClick={() => editor.chain().focus().toggleHeading({ level: 1 }).run()}
                  className={`p-1.5 rounded-[3px] border text-xs ${
                    editor.isActive('heading', { level: 1 })
                      ? 'border-[var(--accent-dispatch)] text-[var(--accent-dispatch)]'
                      : 'border-transparent text-[var(--ink-secondary)]'
                  }`}
                  title="Heading 1"
                >
                  <Heading1 className="w-3.5 h-3.5" />
                </button>
                <button
                  type="button"
                  onClick={() => editor.chain().focus().toggleHeading({ level: 2 }).run()}
                  className={`p-1.5 rounded-[3px] border text-xs ${
                    editor.isActive('heading', { level: 2 })
                      ? 'border-[var(--accent-dispatch)] text-[var(--accent-dispatch)]'
                      : 'border-transparent text-[var(--ink-secondary)]'
                  }`}
                  title="Heading 2"
                >
                  <Heading2 className="w-3.5 h-3.5" />
                </button>
                <button
                  type="button"
                  onClick={() => editor.chain().focus().toggleBold().run()}
                  className={`p-1.5 rounded-[3px] border text-xs ${
                    editor.isActive('bold')
                      ? 'border-[var(--accent-dispatch)] text-[var(--accent-dispatch)]'
                      : 'border-transparent text-[var(--ink-secondary)]'
                  }`}
                  title="Bold"
                >
                  <Bold className="w-3.5 h-3.5" />
                </button>
                <button
                  type="button"
                  onClick={() => editor.chain().focus().toggleItalic().run()}
                  className={`p-1.5 rounded-[3px] border text-xs ${
                    editor.isActive('italic')
                      ? 'border-[var(--accent-dispatch)] text-[var(--accent-dispatch)]'
                      : 'border-transparent text-[var(--ink-secondary)]'
                  }`}
                  title="Italic"
                >
                  <Italic className="w-3.5 h-3.5" />
                </button>
                <button
                  type="button"
                  onClick={() => editor.chain().focus().toggleBulletList().run()}
                  className={`p-1.5 rounded-[3px] border text-xs ${
                    editor.isActive('bulletList')
                      ? 'border-[var(--accent-dispatch)] text-[var(--accent-dispatch)]'
                      : 'border-transparent text-[var(--ink-secondary)]'
                  }`}
                  title="Bullet List"
                >
                  <List className="w-3.5 h-3.5" />
                </button>
                <button
                  type="button"
                  onClick={() => editor.chain().focus().toggleOrderedList().run()}
                  className={`p-1.5 rounded-[3px] border text-xs ${
                    editor.isActive('orderedList')
                      ? 'border-[var(--accent-dispatch)] text-[var(--accent-dispatch)]'
                      : 'border-transparent text-[var(--ink-secondary)]'
                  }`}
                  title="Ordered List"
                >
                  <ListOrdered className="w-3.5 h-3.5" />
                </button>
                <button
                  type="button"
                  onClick={() => editor.chain().focus().insertTable({ rows: 3, cols: 3, withHeaderRow: true }).run()}
                  className="p-1.5 rounded-[3px] border border-transparent text-[var(--ink-secondary)] hover:border-[var(--border-strong)]"
                  title="Insert 3x3 Table"
                >
                  <TableIcon className="w-3.5 h-3.5" />
                </button>

                <div className="ml-auto flex items-center gap-1.5">
                  <select
                    aria-label={t.reportsCenterInsertKpiChip}
                    value={selectedKpiInsert}
                    onChange={(e) => setSelectedKpiInsert(e.target.value)}
                    className="px-2 py-1 text-xs bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px]"
                  >
                    {(overview?.availableKpiKeys ?? [
                      'serious-alerts',
                      'overdue-patches',
                      'exposed-systems',
                      'data-leaks-caught',
                      'monitoring-coverage',
                      'audit-trail',
                      'detections-in-force',
                    ]).map((k) => (
                      <option key={k} value={k}>
                        {kpiMap[k]?.label ?? k}
                      </option>
                    ))}
                  </select>
                  <button
                    type="button"
                    onClick={() =>
                      editor
                        .chain()
                        .focus()
                        .insertContent({ type: 'kpiChip', attrs: { kpiKey: selectedKpiInsert, windowDays: days } })
                        .run()
                    }
                    className="px-2 py-1 text-xs rounded-[3px] border border-[var(--border-strong)] hover:border-[var(--accent-dispatch)]"
                  >
                    + {t.reportsCenterInsertKpiChip}
                  </button>
                </div>
              </div>
            )}

            {/* Tiptap Document Canvas (Print-Ready + Selected Thai Font) */}
            <div className={`tiptap-reports-surface ${fontClass} dispatch-well p-5 rounded-[3px] border border-[var(--border-hairline)]`}>
              <div className="flex items-center justify-between border-b border-[var(--border-hairline)] pb-2 mb-3 text-xs text-[var(--ink-muted)]">
                <span>
                  TUM-OpenSIEM &middot; {templateName || t.reportsCenterUntitledTemplate}
                </span>
                <span>
                  {fmt(t.personaReportPanelDays, { days })} &middot; {FONT_LABELS[fontPreset]}
                </span>
              </div>
              <EditorContent editor={editor} />
            </div>
          </div>
        )}

        {/* MODE 2: SCHEDULED EMAIL / S3 DELIVERY */}
        {mode === 'schedules' && (
          <div className="space-y-4 print:hidden">
            <div className="flex flex-wrap gap-2 text-xs">
              <span
                className={`px-2.5 py-1 rounded-[3px] border ${
                  overview?.smtpConfigured
                    ? 'border-[var(--state-verified-border)] text-[var(--state-verified)]'
                    : 'border-[var(--border-strong)] text-[var(--ink-muted)]'
                }`}
              >
                SMTP Email: {overview?.smtpConfigured ? t.reportsCenterConfigured : t.reportsCenterNotConfigured}
              </span>
              <span
                className={`px-2.5 py-1 rounded-[3px] border ${
                  overview?.s3ArchiveConfigured
                    ? 'border-[var(--state-verified-border)] text-[var(--state-verified)]'
                    : 'border-[var(--border-strong)] text-[var(--ink-muted)]'
                }`}
              >
                Archive / S3: {overview?.s3ArchiveConfigured ? t.reportsCenterConfigured : t.reportsCenterNotConfigured}
              </span>
            </div>

            {canWrite && (
              <form onSubmit={(e) => void handleCreateSchedule(e)} className="dispatch-well p-3 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
                <label className="flex flex-col gap-1">
                  <span className="text-[var(--ink-secondary)]">{t.reportsCenterScheduleName}</span>
                  <input
                    type="text"
                    required
                    value={scheduleName}
                    onChange={(e) => setScheduleName(e.target.value)}
                    placeholder="Weekly Executive Brief"
                    className="px-2 py-1.5 bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px]"
                  />
                </label>

                <label className="flex flex-col gap-1">
                  <span className="text-[var(--ink-secondary)]">{t.reportsCenterTemplateLabel}</span>
                  <select
                    value={scheduleTemplateId || selectedTemplateId}
                    onChange={(e) => setScheduleTemplateId(e.target.value)}
                    className="px-2 py-1.5 bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px]"
                  >
                    {(overview?.templates ?? []).map((tpl) => (
                      <option key={tpl.templateId} value={tpl.templateId}>
                        {tpl.name}
                      </option>
                    ))}
                  </select>
                </label>

                <label className="flex flex-col gap-1">
                  <span className="text-[var(--ink-secondary)]">{t.reportsCenterFrequency}</span>
                  <select
                    value={scheduleFrequency}
                    onChange={(e) => setScheduleFrequency(e.target.value as ReportScheduleFrequency)}
                    className="px-2 py-1.5 bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px]"
                  >
                    <option value="daily">{t.reportsCenterFreqDaily}</option>
                    <option value="weekly">{t.reportsCenterFreqWeekly}</option>
                    <option value="monthly">{t.reportsCenterFreqMonthly}</option>
                  </select>
                </label>

                <div className="flex gap-2">
                  {scheduleFrequency === 'weekly' && (
                    <label className="flex flex-col gap-1 flex-1">
                      <span className="text-[var(--ink-secondary)]">{t.reportsCenterDayOfWeek}</span>
                      <select
                        value={scheduleDayOfWeek}
                        onChange={(e) => setScheduleDayOfWeek(Number(e.target.value))}
                        className="px-2 py-1.5 bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px]"
                      >
                        {weekdays.map((name, day) => (
                          <option key={day} value={day}>
                            {name}
                          </option>
                        ))}
                      </select>
                    </label>
                  )}
                  {scheduleFrequency === 'monthly' && (
                    <label className="flex flex-col gap-1 flex-1">
                      <span className="text-[var(--ink-secondary)]">{t.reportsCenterDayOfMonth}</span>
                      <input
                        type="number"
                        min={1}
                        max={31}
                        value={scheduleDayOfMonth}
                        onChange={(e) => setScheduleDayOfMonth(Number(e.target.value))}
                        className="px-2 py-1.5 bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px]"
                      />
                    </label>
                  )}
                  <label className="flex flex-col gap-1 flex-1">
                    <span className="text-[var(--ink-secondary)]">UTC Hour</span>
                    <input
                      type="number"
                      min={0}
                      max={23}
                      value={scheduleHourUtc}
                      onChange={(e) => setScheduleHourUtc(Number(e.target.value))}
                      className="px-2 py-1.5 bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px]"
                    />
                  </label>
                  <label className="flex flex-col gap-1 flex-1">
                    <span className="text-[var(--ink-secondary)]">UTC Min</span>
                    <input
                      type="number"
                      min={0}
                      max={59}
                      value={scheduleMinuteUtc}
                      onChange={(e) => setScheduleMinuteUtc(Number(e.target.value))}
                      className="px-2 py-1.5 bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px]"
                    />
                  </label>
                </div>

                <label className="flex flex-col gap-1">
                  <span className="text-[var(--ink-secondary)]">{t.reportsCenterDeliveryChannel}</span>
                  <select
                    value={scheduleChannel}
                    onChange={(e) => setScheduleChannel(e.target.value as ReportDeliveryChannel)}
                    className="px-2 py-1.5 bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px]"
                  >
                    <option value="email">SMTP Email</option>
                    <option value="s3">S3 / Archive Export</option>
                  </select>
                </label>

                {scheduleChannel === 'email' ? (
                  <label className="flex flex-col gap-1 sm:col-span-2">
                    <span className="text-[var(--ink-secondary)]">{t.reportsCenterEmailRecipients}</span>
                    <input
                      type="text"
                      required
                      value={scheduleRecipientsText}
                      onChange={(e) => setScheduleRecipientsText(e.target.value)}
                      placeholder="ciso@company.co.th, soc@company.co.th"
                      className="px-2 py-1.5 bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px]"
                    />
                  </label>
                ) : (
                  <label className="flex flex-col gap-1 sm:col-span-2">
                    <span className="text-[var(--ink-secondary)]">{t.reportsCenterS3Prefix}</span>
                    <input
                      type="text"
                      value={scheduleS3Prefix}
                      onChange={(e) => setScheduleS3Prefix(e.target.value)}
                      placeholder="reports/executive"
                      className="px-2 py-1.5 bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px]"
                    />
                  </label>
                )}

                <div className="flex items-end">
                  <button
                    type="submit"
                    disabled={savingSchedule}
                    className="w-full px-3 py-1.5 rounded-[3px] border border-[var(--accent-dispatch)] text-[var(--accent-dispatch)] font-semibold disabled:opacity-50"
                  >
                    {savingSchedule ? t.reportsCenterSaving : t.reportsCenterCreateSchedule}
                  </button>
                </div>
              </form>
            )}

            {/* Existing Schedules */}
            <div className="overflow-x-auto dispatch-well rounded-[3px]">
              <table className="w-full text-xs font-tabular">
                <thead className="text-left text-[var(--ink-muted)] border-b border-[var(--border-hairline)]">
                  <tr>
                    <th className="p-2.5">{t.reportsCenterScheduleName}</th>
                    <th className="p-2.5">{t.reportsCenterFrequency}</th>
                    <th className="p-2.5">{t.reportsCenterDeliveryChannel}</th>
                    <th className="p-2.5">{t.reportsCenterNextRun}</th>
                    <th className="p-2.5">{t.reportsCenterLastStatus}</th>
                    {canWrite && <th className="p-2.5 text-right">{t.reportsCenterActions}</th>}
                  </tr>
                </thead>
                <tbody>
                  {(overview?.schedules ?? []).length === 0 && (
                    <tr>
                      <td colSpan={canWrite ? 6 : 5} className="p-3 text-[var(--ink-muted)]">
                        {t.reportsCenterNoSchedules}
                      </td>
                    </tr>
                  )}
                  {(overview?.schedules ?? []).map((sch) => (
                    <tr key={sch.scheduleId} className="border-t border-[var(--border-hairline)]">
                      <td className="p-2.5 font-semibold text-[var(--ink-primary)]">{sch.name}</td>
                      <td className="p-2.5">
                        {sch.frequency}
                        {sch.frequency === 'weekly' && ` (${weekdays[sch.dayOfWeek ?? 1]})`}
                        {sch.frequency === 'monthly' && ` (${sch.dayOfMonth ?? 1})`} @ {String(sch.hourUtc).padStart(2, '0')}:{String(sch.minuteUtc).padStart(2, '0')} UTC
                      </td>
                      <td className="p-2.5">
                        {sch.deliveryChannel === 'email'
                          ? `Email (${sch.emailRecipients.join(', ')})`
                          : `S3 (${sch.s3Prefix ?? 'reports'})`}
                      </td>
                      <td className="p-2.5">{sch.enabled && sch.nextRunAtUtc ? formatTimestamp(sch.nextRunAtUtc) : '\u2014'}</td>
                      <td className="p-2.5">{sch.lastStatus ?? 'pending'}</td>
                      {canWrite && (
                        <td className="p-2.5 text-right space-x-1.5 whitespace-nowrap">
                          <button
                            type="button"
                            onClick={() => void handleToggleSchedule(sch)}
                            className="px-2 py-0.5 border border-[var(--border-strong)] rounded-[3px]"
                          >
                            {sch.enabled ? t.reportsCenterDisable : t.reportsCenterEnable}
                          </button>
                          <button
                            type="button"
                            disabled={runningScheduleId === sch.scheduleId}
                            onClick={() => void handleRunScheduleNow(sch.scheduleId)}
                            className="px-2 py-0.5 border border-[var(--accent-dispatch)] text-[var(--accent-dispatch)] rounded-[3px] inline-flex items-center gap-1"
                          >
                            <Play className="w-3 h-3" />
                            {t.reportsCenterRunNow}
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleDeleteSchedule(sch.scheduleId)}
                            className="px-2 py-0.5 border border-[var(--state-critical-border)] text-[var(--state-critical)] rounded-[3px]"
                          >
                            <Trash2 className="w-3 h-3 inline" />
                          </button>
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {/* Recent Delivery Runs */}
            <div className="space-y-1.5">
              <h4 className="text-xs font-semibold text-[var(--ink-secondary)]">{t.reportsCenterRecentDeliveries}</h4>
              <div className="overflow-x-auto dispatch-well rounded-[3px]">
                <table className="w-full text-xs font-tabular">
                  <thead className="text-left text-[var(--ink-muted)] border-b border-[var(--border-hairline)]">
                    <tr>
                      <th className="p-2">Time</th>
                      <th className="p-2">Channel</th>
                      <th className="p-2">Status</th>
                      <th className="p-2">Summary</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(overview?.recentDeliveries ?? []).length === 0 && (
                      <tr>
                        <td colSpan={4} className="p-2.5 text-[var(--ink-muted)]">
                          {t.reportsCenterNoDeliveries}
                        </td>
                      </tr>
                    )}
                    {(overview?.recentDeliveries ?? []).map((run) => (
                      <tr key={run.runId} className="border-t border-[var(--border-hairline)]">
                        <td className="p-2">{formatTimestamp(run.executedAtUtc)}</td>
                        <td className="p-2">{run.deliveryChannel}</td>
                        <td className="p-2">{run.status}</td>
                        <td className="p-2">{run.summary}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}

        {/* MODE 3: VERIFIED TELEMETRY APPENDIX */}
        {mode === 'telemetry' && telemetry && (
          <div className="space-y-4">
            <h4 className="text-xs font-semibold text-[var(--ink-secondary)]">
              {t.personaReportPanelBoardExecutive} {'\u00B7'} {fmt(t.personaReportPanelDays, { days: telemetry.windowDays })}
            </h4>
            <p className="text-sm font-semibold">{telemetry.executive.headline}</p>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
              {telemetry.executive.kpis.map((k) => (
                <div key={k.key} className="dispatch-well p-3 space-y-1">
                  <div className="flex items-center gap-2 text-xs text-[var(--ink-secondary)]">
                    <span role="img" aria-label={k.status} className={`inline-block w-2.5 h-2.5 rounded-full ${STATUS_BG_CLASS[k.status] ?? 'bg-[var(--ink-muted)]'}`} />
                    {k.label}
                  </div>
                  <div className="text-lg font-semibold font-tabular">{k.display}</div>
                  <p className="text-xs text-[var(--ink-muted)]">{k.meaning}</p>
                </div>
              ))}
            </div>

            <ul className="list-disc pl-5 text-sm space-y-1">
              {telemetry.executive.brief.map((line) => (
                <li key={line}>{line}</li>
              ))}
            </ul>
            <div>
              <h4 className="text-xs font-semibold text-[var(--ink-secondary)]">{t.personaReportPanelDecisionAsk}</h4>
              <ol className="list-decimal pl-5 text-sm space-y-1">
                {telemetry.executive.decisionsRequired.map((decision) => (
                  <li key={decision}>{decision}</li>
                ))}
              </ol>
            </div>

            <h4 className="text-xs font-semibold text-[var(--ink-secondary)]">{t.personaReportPanelITInfraOps}</h4>
            <ul className="dispatch-well divide-y divide-[var(--border-hairline)]">
              {telemetry.itOps.assets.length === 0 && (
                <li className="px-3 py-2 text-xs text-[var(--ink-muted)]">{t.personaReportPanelNoUrgentFixes}</li>
              )}
              {telemetry.itOps.assets.map((asset) => (
                <li key={asset.hostname} className="px-3 py-2.5 text-xs space-y-1">
                  <div className="flex flex-wrap gap-2 items-center">
                    <span className="font-semibold text-[var(--ink-primary)]">{asset.hostname}</span>
                    <span className="stamp">{asset.businessArea}</span>
                    {asset.overdue && <span className="stamp stamp-critical">{t.personaReportPanelOverdue}</span>}
                    <span className="text-[var(--ink-muted)]">{asset.businessImpact}</span>
                  </div>
                  <ul className="list-disc pl-5 font-tabular">
                    {asset.checklist.map((step) => (
                      <li key={step}>{step}</li>
                    ))}
                  </ul>
                </li>
              ))}
            </ul>

            <h4 className="text-xs font-semibold text-[var(--ink-secondary)]">{t.personaReportPanelSOCAuditorAppendix}</h4>
            <div className="space-y-1.5 text-xs">
              <p className="font-semibold text-[var(--ink-secondary)]">
                {t.personaReportPanelWORMChain}
                {telemetry.technical.ledgerChainIntact ? 'INTACT' : 'FAILED'} {' \u00B7 '} {telemetry.technical.eventsInWindow}{' '}
                {t.personaReportPanelEventsInWindow}
              </p>
              <div className="overflow-x-auto dispatch-well rounded-[3px]">
                <table className="w-full font-tabular">
                  <thead className="text-[var(--ink-muted)] text-left">
                    <tr>
                      <th className="p-2">Time</th>
                      <th className="p-2">EventId</th>
                      <th className="p-2">Event</th>
                      <th className="p-2">Sigma</th>
                      <th className="p-2">MITRE</th>
                      <th className="p-2">WORM hash</th>
                    </tr>
                  </thead>
                  <tbody>
                    {telemetry.technical.findings.map((f) => (
                      <tr key={f.logId} className="border-t border-[var(--border-hairline)]">
                        <td className="p-2">{formatTimestamp(f.timestampUtc)}</td>
                        <td className="p-2">{f.logId.slice(0, 12)}</td>
                        <td className="p-2">{f.eventName}</td>
                        <td className="p-2">{f.sigmaRuleIds.join(', ')}</td>
                        <td className="p-2">{f.mitreTechniques.join(', ')}</td>
                        <td className="p-2 break-all">{f.tamperProofHash.slice(0, 16)}{'\u2026'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}

        {/* Safe HTML -> Tiptap JSON AST Import Modal */}
        {showImportModal && (
          <div className="fixed inset-0 z-50 flex items-center justify-center bg-[var(--overlay-scrim)] p-4 print:hidden">
            <div className="dispatch-surface border border-[var(--border-strong)] rounded-[4px] max-w-lg w-full p-4 space-y-3">
              <div className="flex items-center justify-between">
                <h4 className="text-sm font-semibold">{t.reportsCenterImportHtmlTitle}</h4>
                <button type="button" onClick={() => setShowImportModal(false)} aria-label="Close">
                  <X className="w-4 h-4" />
                </button>
              </div>
              <p className="text-xs text-[var(--ink-muted)]">{t.reportsCenterImportHtmlHelp}</p>
              <textarea
                rows={7}
                value={rawHtmlInput}
                onChange={(e) => setRawHtmlInput(e.target.value)}
                placeholder="<h1>Monthly Security Summary</h1><p>All WORM checks passed.</p>"
                className="w-full p-2 text-xs font-mono bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px]"
              />
              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setShowImportModal(false)}
                  className="px-3 py-1.5 text-xs border border-[var(--border-strong)] rounded-[3px]"
                >
                  {t.reportsCenterCancel}
                </button>
                <button
                  type="button"
                  disabled={!rawHtmlInput.trim()}
                  onClick={handleImportHtmlAst}
                  className="px-3 py-1.5 text-xs border border-[var(--accent-dispatch)] text-[var(--accent-dispatch)] rounded-[3px] disabled:opacity-40"
                >
                  {t.reportsCenterConvertAndImport}
                </button>
              </div>
            </div>
          </div>
        )}
      </section>
    </KpiMapContext.Provider>
  );
};
