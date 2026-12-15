// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { PencilRuler, Plus, RefreshCw, RotateCcw, Trash2, Download, Upload, Wand2, X } from 'lucide-react';
import {
  decoderStudioApi,
  type DecoderStudioAnalyzeResponse,
  type DecoderStudioDraft,
  type DecoderStudioInventory,
  type DecoderStudioPackEntry,
  type DecoderStudioPreviewResponse,
  type DecoderStudioToken,
} from '../../api/decoderStudioApi';
import type { UserProfile } from '../../types/auth';
import { fmt, tr, type Language, type TranslationKey } from '../../i18n/translations';
import { hasPermission, PERMISSIONS } from '../../utils/permissions';
import {
  CORE_TARGETS,
  EXTENDED_TARGETS,
  MAX_SAMPLE_LENGTH,
  REGEX_FALLBACK_CANDIDATE,
  applyHintToDraft,
  assignToken,
  autoMapTokens,
  buildDraftFromCandidate,
  canAssignToLogsource,
  clearToken,
  emptyDraft,
  exportFileName,
  findTokenForTarget,
  mappingsForToken,
  normalizeSample,
  parseLiteralLines,
  regexCaptureTokens,
  targetId,
  toAttributeName,
  validateDraftLocally,
  type DraftIssueCode,
  type MappingTarget,
} from './decoderStudioState';

interface DecoderStudioViewProps {
  lang: Language;
  user?: UserProfile | null;
}

const PREVIEW_DEBOUNCE_MS = 500;

const inputClass =
  'w-full p-2 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)]';
const buttonClass =
  'inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[2px] border border-[var(--border-strong)] text-xs font-medium text-[var(--ink-primary)] cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed';
const primaryButtonClass =
  'inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[2px] border border-[var(--accent-dispatch)] bg-[var(--accent-dispatch)] text-[var(--accent-dispatch-ink)] text-xs font-semibold cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed';
const panelClass = 'dispatch-surface border border-[var(--border-hairline)] rounded-[3px] p-4 space-y-3 min-w-0';
const labelClass = 'block text-[11px] uppercase tracking-wider text-[var(--ink-muted)] font-semibold mb-1';

const ISSUE_KEYS: Record<DraftIssueCode, TranslationKey> = {
  id: 'decoderStudioIssueId',
  version: 'decoderStudioIssueVersion',
  vendor: 'decoderStudioIssueVendor',
  literals: 'decoderStudioIssueLiterals',
  literalLength: 'decoderStudioIssueLiteralLength',
  logsource: 'decoderStudioIssueLogsource',
  headers: 'decoderStudioIssueHeaders',
  pattern: 'decoderStudioIssuePattern',
  mappings: 'decoderStudioIssueMappings',
};

const SAMPLE_ERROR_KEYS = {
  empty: 'decoderStudioSampleEmpty',
  multiline: 'decoderStudioSampleMultiline',
  tooLong: 'decoderStudioSampleTooLong',
} as const satisfies Record<string, TranslationKey>;

function downloadText(fileName: string, text: string): void {
  const blob = new Blob([text], { type: 'application/x-yaml;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = fileName;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

/** Single-node authoring surface for declarative decoder packs: paste, detect, click-to-map, preview, save. */
export const DecoderStudioView: React.FC<DecoderStudioViewProps> = ({ lang, user = null }) => {
  const t = tr(lang);
  const allowed = hasPermission(user, PERMISSIONS.SETTINGS_MANAGE);

  const [sample, setSample] = useState('');
  const [analysis, setAnalysis] = useState<DecoderStudioAnalyzeResponse | null>(null);
  const [candidateIndex, setCandidateIndex] = useState(-1);
  const [draft, setDraft] = useState<DecoderStudioDraft>(() => emptyDraft());
  const [editingId, setEditingId] = useState<string | null>(null);
  const [parserLoaded, setParserLoaded] = useState(false);
  const [selectedToken, setSelectedToken] = useState<DecoderStudioToken | null>(null);
  const [attributeName, setAttributeName] = useState('');

  const [preview, setPreview] = useState<DecoderStudioPreviewResponse | null>(null);
  const [previewBusy, setPreviewBusy] = useState(false);
  const [previewError, setPreviewError] = useState<string | null>(null);

  const [inventory, setInventory] = useState<DecoderStudioInventory | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [importText, setImportText] = useState('');
  const [importReplace, setImportReplace] = useState(false);
  const [importOverride, setImportOverride] = useState(false);

  const [authorModalOpen, setAuthorModalOpen] = useState(false);
  const [importModalOpen, setImportModalOpen] = useState(false);
  const [packQuery, setPackQuery] = useState('');
  const [originFilter, setOriginFilter] = useState<'all' | 'local' | 'builtin'>('all');

  const previewSeq = useRef(0);
  // Bumped whenever the draft is replaced so an analysis that started earlier cannot apply to the new draft.
  const analysisSeq = useRef(0);
  const authorDialogRef = useRef<HTMLDivElement | null>(null);
  const importDialogRef = useRef<HTMLDivElement | null>(null);
  const openerRef = useRef<HTMLElement | null>(null);

  const candidate = analysis && candidateIndex >= 0 ? (analysis.candidates[candidateIndex] ?? null) : null;
  const isRegexDraft = draft.parse.primitive === 'regex';
  const regexPattern = draft.parse.pattern;
  const tokens = useMemo(
    () => (isRegexDraft ? regexCaptureTokens(regexPattern) : (candidate?.tokens ?? [])),
    [isRegexDraft, regexPattern, candidate],
  );
  const sampleCheck = normalizeSample(sample);
  const issues = useMemo(() => validateDraftLocally(draft), [draft]);
  const existing = inventory?.packs.find((p) => p.id.toLowerCase() === draft.id.trim().toLowerCase()) ?? null;

  const loadInventory = useCallback(async () => {
    try {
      setInventory(await decoderStudioApi.list());
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  useEffect(() => {
    if (!allowed) return;
    const timer = setTimeout(() => void loadInventory(), 0);
    return () => clearTimeout(timer);
  }, [allowed, loadInventory]);

  useEffect(() => {
    const activeDialog = importModalOpen ? importDialogRef.current : authorModalOpen ? authorDialogRef.current : null;
    if (!activeDialog) return;

    if (!openerRef.current && document.activeElement instanceof HTMLElement) {
      openerRef.current = document.activeElement;
    }

    const focusableSelector = 'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
    const raf = requestAnimationFrame(() => {
      const first = activeDialog.querySelector<HTMLElement>(focusableSelector);
      first?.focus();
    });

    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        if (busy) return;
        if (importModalOpen) setImportModalOpen(false);
        else if (authorModalOpen) setAuthorModalOpen(false);
        return;
      }
      if (event.key !== 'Tab') return;
      const focusables = Array.from(activeDialog.querySelectorAll<HTMLElement>(focusableSelector)).filter(
        (el) => el.offsetParent !== null || el === document.activeElement,
      );
      if (focusables.length === 0) return;
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };
    document.addEventListener('keydown', onKeyDown);
    return () => {
      cancelAnimationFrame(raf);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [authorModalOpen, importModalOpen, busy]);

  useEffect(() => {
    if (authorModalOpen || importModalOpen) return;
    const opener = openerRef.current;
    openerRef.current = null;
    opener?.focus();
  }, [authorModalOpen, importModalOpen]);

  // Live preview: debounced, and a response is dropped when a newer request has started since.
  useEffect(() => {
    if (!allowed || sampleCheck.error !== null || issues.length > 0) {
      previewSeq.current += 1;
      const reset = setTimeout(() => {
        setPreview(null);
        setPreviewBusy(false);
        setPreviewError(null);
      }, 0);
      return () => clearTimeout(reset);
    }

    const seq = ++previewSeq.current;
    const timer = setTimeout(() => {
      setPreviewBusy(true);
      setPreviewError(null);
      decoderStudioApi
        .preview(draft, undefined, sampleCheck.sample)
        .then((response) => {
          if (seq === previewSeq.current) setPreview(response);
        })
        .catch((err: unknown) => {
          if (seq === previewSeq.current) {
            setPreview(null);
            setPreviewError(err instanceof Error ? err.message : String(err));
          }
        })
        .finally(() => {
          if (seq === previewSeq.current) setPreviewBusy(false);
        });
    }, PREVIEW_DEBOUNCE_MS);
    return () => clearTimeout(timer);
    // sampleCheck is derived from sample; depending on its primitives keeps the effect stable.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [allowed, draft, sample, issues.length]);

  const guard = async (action: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await action();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const analyze = () => {
    const check = normalizeSample(sample);
    if (check.error) {
      setError(fmt(t[SAMPLE_ERROR_KEYS[check.error]], { max: MAX_SAMPLE_LENGTH }));
      return;
    }
    const seq = ++analysisSeq.current;
    void guard(async () => {
      // A loaded pack keeps its own parser: analyze with exactly that parser so the tokens carry the keys its mappings use.
      const result = await decoderStudioApi.analyze(check.sample, parserLoaded ? draft.parse : undefined);
      if (seq !== analysisSeq.current) return;
      setAnalysis(result);
      setSelectedToken(null);
      const index = parserLoaded ? (result.candidates.length > 0 ? 0 : -1) : result.recommendedIndex;
      setCandidateIndex(index);
      if (index >= 0) {
        setDraft((current) =>
          buildDraftFromCandidate(result.candidates[index], check.sample, current, { keepParser: parserLoaded }),
        );
      }
    });
  };

  const chooseCandidate = (index: number) => {
    if (!analysis) return;
    setCandidateIndex(index);
    setSelectedToken(null);
    // An explicit candidate choice is the separate "replace the parser" action.
    setParserLoaded(false);
    setDraft((current) => buildDraftFromCandidate(analysis.candidates[index], normalizeSample(sample).sample, current));
  };

  const useRegex = () => {
    const regex = analysis?.candidates.findIndex((c) => c.primitive === 'regex') ?? -1;
    if (regex >= 0) {
      chooseCandidate(regex);
      return;
    }

    // Retained-parser analysis returns only that parser's candidate, so switch to a regex draft explicitly.
    analysisSeq.current += 1;
    setCandidateIndex(-1);
    setSelectedToken(null);
    setParserLoaded(false);
    setDraft((current) => buildDraftFromCandidate(REGEX_FALLBACK_CANDIDATE, normalizeSample(sample).sample, current));
  };

  const mapToken = (target: MappingTarget) => {
    if (!selectedToken) return;
    setDraft((current) => assignToken(current, selectedToken, target));
  };

  const patchDraft = (patch: (d: DecoderStudioDraft) => DecoderStudioDraft) => setDraft((current) => patch(current));

  const startNewDraft = () => {
    analysisSeq.current += 1;
    setSample('');
    setDraft(emptyDraft());
    setParserLoaded(false);
    setEditingId(null);
    setAnalysis(null);
    setCandidateIndex(-1);
    setSelectedToken(null);
    setNotice(null);
    setError(null);
    setAuthorModalOpen(true);
  };

  const loadPack = (id: string, builtInOriginal: boolean, cloneAsNew: boolean) =>
    guard(async () => {
      const detail = await decoderStudioApi.get(id, builtInOriginal);
      if (!detail.draft) return;
      analysisSeq.current += 1;
      const loaded: DecoderStudioDraft = { ...detail.draft, id: cloneAsNew ? `${detail.draft.id}-copy`.slice(0, 64) : detail.draft.id };
      setDraft(loaded);
      setParserLoaded(true);
      setEditingId(cloneAsNew ? null : id);
      setAnalysis(null);
      setCandidateIndex(-1);
      setSelectedToken(null);
      setAuthorModalOpen(true);
    });

  const save = () =>
    guard(async () => {
      const id = draft.id.trim();
      const normalizedDraft: DecoderStudioDraft = { ...draft, id };
      const result =
        existing && existing.origin !== 'builtin'
          ? await decoderStudioApi.replace(id, { draft: normalizedDraft })
          : await decoderStudioApi.create({ draft: normalizedDraft, overrideBuiltIn: existing?.origin === 'builtin' });
      setEditingId(id);
      setNotice(fmt(existing?.origin === 'builtin' ? t.decoderStudioOverridden : t.decoderStudioSaved, { id: result.packId ?? id }));
      setAuthorModalOpen(false);
      await loadInventory();
    });

  const exportDraft = () => {
    if (preview?.canonicalYaml) downloadText(exportFileName(draft.id.trim()), preview.canonicalYaml);
  };

  const exportPack = (pack: DecoderStudioPackEntry) =>
    guard(async () => {
      downloadText(exportFileName(pack.id), await decoderStudioApi.exportYaml(pack.id, pack.origin === 'builtin'));
    });

  const overrideBuiltIn = (pack: DecoderStudioPackEntry) =>
    guard(async () => {
      const result = await decoderStudioApi.overrideBuiltIn(pack.id);
      setNotice(fmt(t.decoderStudioOverridden, { id: result.packId ?? pack.id }));
      await loadInventory();
    });

  const removePack = (pack: DecoderStudioPackEntry) => {
    const isOverride = pack.origin === 'override';
    const confirmMsg = isOverride ? fmt(t.decoderStudioRevertConfirm, { id: pack.id }) : fmt(t.decoderStudioDeleteConfirm, { id: pack.id });
    if (!window.confirm(confirmMsg)) return;
    void guard(async () => {
      await decoderStudioApi.remove(pack.id);
      setNotice(fmt(isOverride ? t.decoderStudioReverted : t.decoderStudioDeleted, { id: pack.id }));
      if (editingId === pack.id) setEditingId(null);
      await loadInventory();
    });
  };

  const importPack = () =>
    guard(async () => {
      const result = await decoderStudioApi.importPack({
        packText: importText,
        replaceExisting: importReplace,
        overrideBuiltIn: importOverride,
      });
      setNotice(fmt(t.decoderStudioSaved, { id: result.packId ?? '' }));
      setImportText('');
      setImportModalOpen(false);
      await loadInventory();
    });

  const loadImportFile = async (file: File | undefined) => {
    if (!file) return;
    setImportText(await file.text());
  };

  if (!allowed) {
    return (
      <div className="px-3.5 py-2.5 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs">
        {t.decoderStudioAdminOnly}
      </div>
    );
  }

  const originLabel = (origin: DecoderStudioPackEntry['origin']) =>
    origin === 'builtin' ? t.decoderStudioOriginBuiltin : origin === 'override' ? t.decoderStudioOriginOverride : t.decoderStudioOriginUser;

  const saveLabel = busy
    ? t.decoderStudioSaving
    : existing?.origin === 'builtin'
      ? t.decoderStudioSaveOverride
      : existing
        ? t.decoderStudioUpdate
        : t.decoderStudioSave;

  const renderTargetButton = (target: MappingTarget, label: string) => {
    const active = selectedToken ? mappingsForToken(draft, selectedToken.key).some((m) => targetId(m) === targetId(target)) : false;
    return (
      <button
        key={targetId(target)}
        type="button"
        disabled={!selectedToken || (target.kind === 'logsource' && !canAssignToLogsource(selectedToken))}
        onClick={() => mapToken(target)}
        className={`px-2 py-1 rounded-[2px] border text-[11px] font-tabular cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed ${
          active
            ? 'bg-[var(--accent-dispatch)] text-[var(--accent-dispatch-ink)] border-[var(--accent-dispatch)]'
            : 'bg-[var(--bg-well)] text-[var(--ink-secondary)] border-[var(--border-hairline)] hover:text-[var(--ink-primary)]'
        }`}
      >
        {label}
      </button>
    );
  };

  const result = preview?.result ?? null;
  const normalizedRows: [string, string | number | null | undefined][] = result
    ? [
        ['event_name', result.eventName],
        ['action', result.action],
        ['severity', result.severity],
        ['timestamp', result.timestampUtc],
        ['client_ip', result.clientIp],
        ['destination_ip', result.destinationIp],
        ['source_port', result.sourcePort],
        ['destination_port', result.destinationPort],
        ['protocol', result.protocol],
        ['user_id', result.userId],
        ['hostname', result.hostname],
        ['application_name', result.applicationName],
        ['http_method', result.httpMethod],
        ['request_path', result.requestPath],
        ['status_code', result.statusCode],
      ].filter(([, value]) => value !== null && value !== undefined && value !== '') as [string, string | number][]
    : [];

  const normalizedQuery = packQuery.trim().toLowerCase();
  const filteredPacks = (inventory?.packs ?? []).filter((pack) => {
    if (originFilter === 'local' && pack.origin === 'builtin') return false;
    if (originFilter === 'builtin' && pack.origin !== 'builtin') return false;
    if (!normalizedQuery) return true;
    const ls = [pack.logSource?.product, pack.logSource?.service, pack.logSource?.category].filter(Boolean).join(' / ').toLowerCase();
    return pack.id.toLowerCase().includes(normalizedQuery) || pack.vendor.toLowerCase().includes(normalizedQuery) || ls.includes(normalizedQuery);
  });

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h1 className="text-lg sm:text-xl font-bold tracking-tight text-[var(--ink-primary)] flex items-center gap-2">
            <PencilRuler className="w-5 h-5 text-[var(--accent-dispatch)]" />
            <span>{t.decoderStudioTitle}</span>
          </h1>
          <p className="text-xs text-[var(--ink-secondary)] mt-1">{t.decoderStudioSubtitle}</p>
          <p className="text-xs text-[var(--ink-muted)] mt-1">{t.decoderStudioLocalOnly}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button type="button" className={buttonClass} disabled={busy} onClick={() => setImportModalOpen(true)}>
            <Upload className="w-3.5 h-3.5" />
            {t.decoderStudioImport}
          </button>
          <button type="button" className={primaryButtonClass} disabled={busy} onClick={startNewDraft}>
            <Plus className="w-3.5 h-3.5" />
            {t.decoderStudioNewDraft}
          </button>
        </div>
      </div>

      {error && !authorModalOpen && !importModalOpen && (
        <div role="alert" className="px-3.5 py-2.5 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs">
          {error}
        </div>
      )}
      {notice && (
        <div role="status" className="px-3.5 py-2.5 rounded-[3px] bg-[var(--bg-well)] border border-[var(--border-strong)] text-[var(--ink-primary)] text-xs">
          {notice}
        </div>
      )}

      {/* Inventory (Table-First) */}
      <section className={panelClass} aria-label={t.decoderStudioInventoryTitle}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-semibold text-[var(--ink-primary)]">{t.decoderStudioInventoryTitle}</h2>
          <div className="flex flex-wrap items-center gap-2">
            {inventory && (
              <span className="text-[11px] text-[var(--ink-muted)] font-tabular">
                {fmt(t.decoderStudioUserPackCount, { count: inventory.userPackCount, max: inventory.maxUserPacks })}
              </span>
            )}
            <button type="button" className={buttonClass} onClick={() => void loadInventory()}>
              <RefreshCw className="w-3.5 h-3.5" />
              {t.decoderStudioRefresh}
            </button>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2">
          <input
            type="search"
            aria-label={t.decoderStudioSearchPlaceholder}
            placeholder={t.decoderStudioSearchPlaceholder}
            value={packQuery}
            onChange={(e) => setPackQuery(e.target.value)}
            className={`${inputClass} sm:!w-80`}
          />
          <div className="flex items-center gap-1.5">
            {(['all', 'local', 'builtin'] as const).map((filterKey) => (
              <button
                key={filterKey}
                type="button"
                aria-pressed={originFilter === filterKey}
                onClick={() => setOriginFilter(filterKey)}
                className={`px-2.5 py-1 rounded-[2px] border text-[11px] cursor-pointer ${
                  originFilter === filterKey
                    ? 'border-[var(--accent-dispatch)] bg-[var(--bg-elevated)] text-[var(--ink-primary)] font-semibold'
                    : 'border-[var(--border-hairline)] bg-[var(--bg-well)] text-[var(--ink-secondary)]'
                }`}
              >
                {filterKey === 'all' ? t.decoderStudioOriginAll : filterKey === 'local' ? `${t.decoderStudioOriginUser} / ${t.decoderStudioOriginOverride}` : t.decoderStudioOriginBuiltin}
              </button>
            ))}
          </div>
        </div>

        {inventory && inventory.errors.length > 0 && (
          <div className="text-xs text-[var(--state-critical)]">
            <div className={labelClass}>{t.decoderStudioPackErrors}</div>
            <ul className="space-y-0.5">
              {inventory.errors.map((e, i) => (
                <li key={`${e.source}-${e.code}-${i}`}>
                  <span className="font-tabular">{e.source}</span> {e.code}: {e.message}
                </li>
              ))}
            </ul>
          </div>
        )}
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead>
              <tr className="text-[var(--ink-muted)] uppercase tracking-wider text-[10px]">
                <th className="py-1.5 pr-3">{t.decoderStudioColId}</th>
                <th className="py-1.5 pr-3">{t.decoderStudioColVendor}</th>
                <th className="py-1.5 pr-3">{t.decoderStudioColPrimitive}</th>
                <th className="py-1.5 pr-3">{t.decoderStudioColLogsource}</th>
                <th className="py-1.5 pr-3">{t.decoderStudioColOrigin}</th>
                <th className="py-1.5">{t.decoderStudioColActions}</th>
              </tr>
            </thead>
            <tbody>
              {filteredPacks.map((pack) => (
                <tr key={pack.id} className="border-t border-[var(--border-hairline)] align-top">
                  <td className="py-1.5 pr-3 font-tabular text-[var(--ink-primary)]">{pack.id}</td>
                  <td className="py-1.5 pr-3">{pack.vendor}</td>
                  <td className="py-1.5 pr-3 font-tabular">{pack.primitive}</td>
                  <td className="py-1.5 pr-3 font-tabular">
                    {[pack.logSource?.product, pack.logSource?.service, pack.logSource?.category].filter(Boolean).join(' / ')}
                  </td>
                  <td className="py-1.5 pr-3">{originLabel(pack.origin)}</td>
                  <td className="py-1.5">
                    <div className="flex flex-wrap gap-1.5">
                      {pack.origin !== 'builtin' && (
                        <button type="button" className={buttonClass} disabled={busy} onClick={() => void loadPack(pack.id, false, false)}>
                          {t.decoderStudioEdit}
                        </button>
                      )}
                      {pack.origin === 'builtin' && (
                        <>
                          <button type="button" className={buttonClass} disabled={busy || !inventory?.enabled} onClick={() => void overrideBuiltIn(pack)}>
                            {t.decoderStudioOverrideBuiltIn}
                          </button>
                          <button type="button" className={buttonClass} disabled={busy} onClick={() => void loadPack(pack.id, true, true)}>
                            {t.decoderStudioCloneBuiltIn}
                          </button>
                        </>
                      )}
                      <button type="button" className={buttonClass} disabled={busy} onClick={() => void exportPack(pack)}>
                        {t.decoderStudioExport}
                      </button>
                      {pack.deletable && (
                        <button type="button" className={buttonClass} disabled={busy} onClick={() => removePack(pack)}>
                          {pack.origin === 'override' ? <RotateCcw className="w-3.5 h-3.5" /> : <Trash2 className="w-3.5 h-3.5" />}
                          {pack.origin === 'override' ? t.decoderStudioRevertBuiltIn : t.decoderStudioDelete}
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Wide Authoring Modal (Create / Edit / Clone) */}
      {authorModalOpen && (
        <div
          ref={authorDialogRef}
          role="dialog"
          aria-modal="true"
          aria-label={editingId ? fmt(t.decoderStudioEditingPack, { id: editingId }) : t.decoderStudioEditingNew}
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-3 sm:p-5"
        >
          <div className="w-[95vw] max-w-6xl max-h-[90vh] flex flex-col rounded-[4px] border border-[var(--border-strong)] bg-[var(--bg-surface)] shadow-2xl overflow-hidden">
            <div className="flex items-center justify-between gap-3 px-4 py-3 border-b border-[var(--border-hairline)] shrink-0">
              <div className="min-w-0">
                <h2 className="text-sm font-semibold text-[var(--ink-primary)] m-0">
                  {editingId ? fmt(t.decoderStudioEditingPack, { id: editingId }) : t.decoderStudioEditingNew}
                </h2>
                <p className="text-[11px] text-[var(--ink-muted)] m-0 mt-0.5">{t.decoderStudioSubtitle}</p>
              </div>
              <button
                type="button"
                aria-label={t.decoderStudioClose}
                disabled={busy}
                onClick={() => setAuthorModalOpen(false)}
                className="p-1 rounded-[2px] text-[var(--ink-muted)] hover:text-[var(--ink-primary)] cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="flex-1 overflow-y-auto p-4 sm:p-5 space-y-4">
              {error && (
                <div role="alert" className="px-3.5 py-2.5 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs">
                  {error}
                </div>
              )}

              <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
                <fieldset disabled={busy} className="xl:col-span-7 space-y-4 min-w-0 border-0 p-0 m-0">
                  {/* Step 1: sample */}
                  <section className={panelClass} aria-label={t.decoderStudioStepSample}>
                    <h3 className="text-sm font-semibold text-[var(--ink-primary)]">{t.decoderStudioStepSample}</h3>
                    <p className="text-xs text-[var(--ink-secondary)]">{t.decoderStudioPrivacyNote}</p>
            <label className={labelClass} htmlFor="decoder-studio-sample">
              {t.decoderStudioSampleLabel}
            </label>
            <textarea
              id="decoder-studio-sample"
              value={sample}
              onChange={(e) => setSample(e.target.value)}
              placeholder={t.decoderStudioSamplePlaceholder}
              rows={4}
              spellCheck={false}
              className={inputClass}
            />
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-[11px] text-[var(--ink-muted)] font-tabular">
                {fmt(t.decoderStudioSampleCount, { count: sample.length, max: MAX_SAMPLE_LENGTH })}
              </span>
              <button type="button" className={buttonClass} onClick={analyze} disabled={busy || sample.trim() === ''}>
                <Wand2 className="w-3.5 h-3.5" />
                {busy ? t.decoderStudioAnalyzing : t.decoderStudioAnalyze}
              </button>
            </div>
          </section>

          {/* Step 2: detected structure */}
          {analysis && (
            <section className={panelClass} aria-label={t.decoderStudioStepDetect}>
              <h2 className="text-sm font-semibold text-[var(--ink-primary)]">{t.decoderStudioStepDetect}</h2>
              <div className="flex flex-wrap gap-1.5">
                {analysis.candidates.map((c, index) => (
                  <button
                    key={`${c.primitive}-${index}`}
                    type="button"
                    onClick={() => chooseCandidate(index)}
                    aria-pressed={index === candidateIndex}
                    className={`px-2.5 py-1 rounded-[3px] border text-[11px] cursor-pointer ${
                      index === candidateIndex
                        ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)] border-[var(--border-strong)]'
                        : 'bg-[var(--bg-well)] text-[var(--ink-secondary)] border-[var(--border-hairline)]'
                    }`}
                  >
                    {c.label}
                    {' · '}
                    {c.detected
                      ? index === analysis.recommendedIndex
                        ? t.decoderStudioRecommended
                        : fmt(t.decoderStudioTokensCount, { count: c.tokens.length })
                      : t.decoderStudioNotDetected}
                  </button>
                ))}
              </div>
              {analysis.recommendedIndex < 0 && (
                <div className="space-y-2">
                  <p className="text-xs text-[var(--ink-secondary)]">{t.decoderStudioNothingDetected}</p>
                  <button type="button" className={buttonClass} onClick={useRegex}>
                    {t.decoderStudioUseRegex}
                  </button>
                </div>
              )}
            </section>
          )}

          {/* Step 3: map tokens */}
          {tokens.length > 0 && (candidate || isRegexDraft) && (
            <section className={panelClass} aria-label={t.decoderStudioStepMap}>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-sm font-semibold text-[var(--ink-primary)]">{t.decoderStudioStepMap}</h2>
                <button type="button" className={buttonClass} onClick={() => setDraft((d) => autoMapTokens(d, tokens))}>
                  {t.decoderStudioAutoSuggest}
                </button>
              </div>
              <p className="text-xs text-[var(--ink-secondary)]">{t.decoderStudioMapHint}</p>
              <ul className="flex flex-wrap gap-1.5" aria-label={t.decoderStudioStepMap}>
                {tokens.map((token) => {
                  const targets = mappingsForToken(draft, token.key);
                  const selected = selectedToken?.key === token.key;
                  return (
                    <li key={token.key}>
                      <button
                        type="button"
                        aria-pressed={selected}
                        onClick={() => setSelectedToken(selected ? null : token)}
                        title={targets.length > 0 ? fmt(t.decoderStudioFeeds, { targets: targets.map(targetId).join(', ') }) : t.decoderStudioUnmapped}
                        className={`text-left px-2 py-1 rounded-[3px] border text-[11px] font-tabular cursor-pointer max-w-[22rem] ${
                          selected
                            ? 'border-[var(--accent-dispatch)] bg-[var(--bg-elevated)]'
                            : targets.length > 0
                              ? 'border-[var(--border-strong)] bg-[var(--bg-elevated)]'
                              : 'border-[var(--border-hairline)] bg-[var(--bg-well)]'
                        }`}
                      >
                        <span className="text-[var(--ink-primary)] font-semibold">{token.key}</span>
                        <span className="text-[var(--ink-muted)]">{' = '}</span>
                        <span className="text-[var(--ink-secondary)] break-all">{token.value}</span>
                        {targets.length > 0 && (
                          <span className="block text-[10px] text-[var(--accent-dispatch)]">
                            {fmt(t.decoderStudioFeeds, { targets: targets.map((m) => m.key).join(', ') })}
                          </span>
                        )}
                      </button>
                    </li>
                  );
                })}
              </ul>

              <div className="border-t border-[var(--border-hairline)] pt-3 space-y-2">
                <div className="text-xs text-[var(--ink-secondary)]">
                  {selectedToken ? fmt(t.decoderStudioTokenSelected, { token: selectedToken.key }) : t.decoderStudioMapHint}
                </div>
                <div className={labelClass}>{t.decoderStudioCoreTargets}</div>
                <div className="flex flex-wrap gap-1">
                  {CORE_TARGETS.map((key) => renderTargetButton({ kind: 'normalized', key }, key))}
                </div>
                <div className={labelClass}>{t.decoderStudioExtendedTargets}</div>
                <div className="flex flex-wrap gap-1">
                  {EXTENDED_TARGETS.map((key) => renderTargetButton({ kind: 'normalized', key }, key))}
                </div>
                <div className={labelClass}>{t.decoderStudioAttributeTarget}</div>
                <div className="flex flex-wrap items-center gap-1.5">
                  <input
                    aria-label={t.decoderStudioAttributeTarget}
                    value={attributeName}
                    onChange={(e) => setAttributeName(e.target.value)}
                    placeholder={t.decoderStudioAttributePlaceholder}
                    className={`${inputClass} !w-48`}
                  />
                  <button
                    type="button"
                    className={buttonClass}
                    disabled={!selectedToken || toAttributeName(attributeName) === ''}
                    onClick={() => {
                      mapToken({ kind: 'attribute', key: toAttributeName(attributeName) });
                      setAttributeName('');
                    }}
                  >
                    {t.decoderStudioMapAttribute}
                  </button>
                </div>
                <div className={labelClass}>{t.decoderStudioLogsourceTargets}</div>
                <div className="flex flex-wrap gap-1">
                  {renderTargetButton({ kind: 'logsource', key: 'product' }, t.decoderStudioLogsourceProduct)}
                  {renderTargetButton({ kind: 'logsource', key: 'service' }, t.decoderStudioLogsourceService)}
                  {renderTargetButton({ kind: 'logsource', key: 'category' }, t.decoderStudioLogsourceCategory)}
                </div>
                <button
                  type="button"
                  className={buttonClass}
                  disabled={!selectedToken}
                  onClick={() => selectedToken && setDraft((d) => clearToken(d, selectedToken.key))}
                >
                  {t.decoderStudioClearToken}
                </button>
              </div>
            </section>
          )}

          {/* Step 4: pack details */}
          <section className={panelClass} aria-label={t.decoderStudioStepPack}>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-[var(--ink-primary)]">{t.decoderStudioStepPack}</h2>
              <span className="text-[11px] text-[var(--ink-muted)]">
                {editingId ? fmt(t.decoderStudioEditingPack, { id: editingId }) : t.decoderStudioEditingNew}
              </span>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className={labelClass} htmlFor="decoder-studio-id">{t.decoderStudioFieldId}</label>
                <input id="decoder-studio-id" className={inputClass} value={draft.id} onChange={(e) => patchDraft((d) => ({ ...d, id: e.target.value }))} />
              </div>
              <div>
                <label className={labelClass} htmlFor="decoder-studio-version">{t.decoderStudioFieldVersion}</label>
                <input id="decoder-studio-version" className={inputClass} value={draft.version} onChange={(e) => patchDraft((d) => ({ ...d, version: e.target.value }))} />
              </div>
              <div>
                <label className={labelClass} htmlFor="decoder-studio-vendor">{t.decoderStudioFieldVendor}</label>
                <input id="decoder-studio-vendor" className={inputClass} value={draft.vendor} onChange={(e) => patchDraft((d) => ({ ...d, vendor: e.target.value }))} />
              </div>
              <div>
                <label className={labelClass} htmlFor="decoder-studio-name">{t.decoderStudioFieldName}</label>
                <input id="decoder-studio-name" className={inputClass} value={draft.name ?? ''} onChange={(e) => patchDraft((d) => ({ ...d, name: e.target.value }))} />
              </div>
              <div>
                <label className={labelClass} htmlFor="decoder-studio-product">{t.decoderStudioLogsourceProduct}</label>
                <input id="decoder-studio-product" className={inputClass} value={draft.logSource.product ?? ''} onChange={(e) => patchDraft((d) => ({ ...d, logSource: { ...d.logSource, product: e.target.value } }))} />
              </div>
              <div>
                <label className={labelClass} htmlFor="decoder-studio-service">{t.decoderStudioLogsourceService}</label>
                <input id="decoder-studio-service" className={inputClass} value={draft.logSource.service ?? ''} onChange={(e) => patchDraft((d) => ({ ...d, logSource: { ...d.logSource, service: e.target.value } }))} />
              </div>
              <div>
                <label className={labelClass} htmlFor="decoder-studio-category">{t.decoderStudioLogsourceCategory}</label>
                <input id="decoder-studio-category" className={inputClass} value={draft.logSource.category ?? ''} onChange={(e) => patchDraft((d) => ({ ...d, logSource: { ...d.logSource, category: e.target.value } }))} />
              </div>
              <div>
                <label className={labelClass} htmlFor="decoder-studio-condition">{t.decoderStudioFieldCondition}</label>
                <select
                  id="decoder-studio-condition"
                  className={inputClass}
                  value={draft.match.condition ?? 'any'}
                  onChange={(e) => patchDraft((d) => ({ ...d, match: { ...d.match, condition: e.target.value } }))}
                >
                  <option value="any">{t.decoderStudioConditionAny}</option>
                  <option value="all">{t.decoderStudioConditionAll}</option>
                  <option value="starts_with">{t.decoderStudioConditionStartsWith}</option>
                </select>
              </div>
            </div>
            <div>
              <label className={labelClass} htmlFor="decoder-studio-literals">{t.decoderStudioFieldLiterals}</label>
              <textarea
                id="decoder-studio-literals"
                rows={3}
                className={inputClass}
                value={draft.match.literals.join('\n')}
                onChange={(e) => patchDraft((d) => ({ ...d, match: { ...d.match, literals: parseLiteralLines(e.target.value) } }))}
              />
            </div>
            {draft.parse.primitive === 'regex' && (
              <div>
                <label className={labelClass} htmlFor="decoder-studio-pattern">{t.decoderStudioFieldPattern}</label>
                <textarea
                  id="decoder-studio-pattern"
                  rows={3}
                  spellCheck={false}
                  className={inputClass}
                  value={draft.parse.pattern ?? ''}
                  onChange={(e) => patchDraft((d) => ({ ...d, parse: { ...d.parse, pattern: e.target.value } }))}
                />
              </div>
            )}
            <label className="flex items-center gap-2 text-xs text-[var(--ink-secondary)]">
              <input
                type="checkbox"
                checked={draft.mappings.keepUnmapped}
                onChange={(e) => patchDraft((d) => ({ ...d, mappings: { ...d.mappings, keepUnmapped: e.target.checked } }))}
              />
              {t.decoderStudioFieldKeepUnmapped}
            </label>
            {draft.id !== '' || draft.vendor !== '' ? (
              <ul className="text-xs text-[var(--state-critical)] space-y-0.5" aria-label="draft issues">
                {issues.map((issue) => (
                  <li key={`${issue.code}-${issue.field}`}>{t[ISSUE_KEYS[issue.code]]}</li>
                ))}
              </ul>
            ) : null}
          </section>
                </fieldset>

                <div className="xl:col-span-5 xl:sticky xl:top-0 space-y-4 min-w-0">
                  {/* Step 5: live preview */}
                  <section className={panelClass} aria-label={t.decoderStudioStepPreview} aria-live="polite">
                    <h3 className="text-sm font-semibold text-[var(--ink-primary)]">{t.decoderStudioStepPreview}</h3>
            {previewBusy && <p className="text-xs text-[var(--ink-muted)]">{t.decoderStudioPreviewRunning}</p>}
            {previewError && <p className="text-xs text-[var(--state-critical)]">{previewError}</p>}
            {!preview && !previewBusy && !previewError && (
              <p className="text-xs text-[var(--ink-secondary)]">
                {sampleCheck.error ? fmt(t[SAMPLE_ERROR_KEYS[sampleCheck.error]], { max: MAX_SAMPLE_LENGTH }) : t.decoderStudioPreviewIdle}
              </p>
            )}
            {preview && !preview.valid && (
              <div className="space-y-1">
                <p className="text-xs text-[var(--state-critical)]">{t.decoderStudioPreviewInvalid}</p>
                <ul className="text-xs text-[var(--state-critical)] space-y-0.5">
                  {preview.errors.map((e, i) => (
                    <li key={`${e.code}-${i}`}>
                      <span className="font-tabular">{e.code}</span>: {e.message}
                    </li>
                  ))}
                </ul>
              </div>
            )}
            {preview?.valid && result && !result.sampleMatched && (
              <p className="text-xs text-[var(--ink-secondary)]">{t.decoderStudioPreviewNoMatch}</p>
            )}
            {preview?.valid && result && result.sampleMatched && !result.sampleDecoded && (
              <p className="text-xs text-[var(--ink-secondary)]">{t.decoderStudioPreviewNoDecode}</p>
            )}

            {preview?.valid && result?.sampleDecoded && (
              <div className="space-y-4">
                <div>
                  <div className={labelClass}>{t.decoderStudioNormalizedEvent}</div>
                  <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 text-xs font-tabular">
                    {normalizedRows.map(([key, value]) => (
                      <React.Fragment key={key}>
                        <dt className="text-[var(--ink-muted)]">{key}</dt>
                        <dd className="text-[var(--ink-primary)] break-all">{String(value)}</dd>
                      </React.Fragment>
                    ))}
                  </dl>
                </div>

                {preview.logSource && (
                  <div>
                    <div className={labelClass}>{t.decoderStudioCanonicalLogsource}</div>
                    <div className="text-xs font-tabular text-[var(--ink-primary)]">
                      {[preview.logSource.product, preview.logSource.service, preview.logSource.category].filter(Boolean).join(' / ')}
                    </div>
                  </div>
                )}

                {preview.bucket && (
                  <div>
                    <div className={labelClass}>{t.decoderStudioBucketTitle}</div>
                    {preview.bucket.hasLogsourceTags ? (
                      <>
                        <p className="text-xs text-[var(--ink-secondary)]">
                          {fmt(t.decoderStudioBucketCounts, {
                            enabled: preview.bucket.enabledScopedRuleCount,
                            blocked: preview.bucket.blockedByMissingFieldsCount,
                            global: preview.bucket.globalBucketRuleCount,
                            total: preview.bucket.totalRuleCount,
                          })}
                        </p>
                        <p className="text-[11px] text-[var(--ink-muted)] font-tabular">{preview.bucket.matchedBuckets.join(', ')}</p>
                      </>
                    ) : (
                      <p className="text-xs text-[var(--ink-secondary)]">{t.decoderStudioBucketNoTags}</p>
                    )}
                  </div>
                )}

                <div>
                  <div className={labelClass}>{t.decoderStudioMissingTitle}</div>
                  {preview.missingFields.length === 0 ? (
                    <p className="text-xs text-[var(--ink-secondary)]">{t.decoderStudioMissingNone}</p>
                  ) : (
                    <ul className="space-y-1.5">
                      {preview.missingFields.map((hint) => {
                        const matchingToken = hint.suggestedTarget ? findTokenForTarget(tokens, hint.suggestedTarget.replace(/^attributes\./, '')) : null;
                        return (
                          <li key={hint.field} className="flex flex-wrap items-center gap-2 text-xs">
                            <span className="text-[var(--ink-primary)]">
                              {fmt(t.decoderStudioMissingRow, {
                                field: hint.field,
                                required: hint.requiredByRuleCount,
                                missing: hint.missingForRuleCount,
                              })}
                            </span>
                            {!hint.suggestedTarget ? (
                              <span className="text-[var(--ink-muted)]">{t.decoderStudioNotProducible}</span>
                            ) : matchingToken ? (
                              <button
                                type="button"
                                className={buttonClass}
                                onClick={() => {
                                  const next = applyHintToDraft(draft, hint, matchingToken);
                                  if (next) setDraft(next);
                                }}
                              >
                                {fmt(t.decoderStudioMapSuggested, { token: matchingToken.key })}
                              </button>
                            ) : (
                              <span className="text-[var(--ink-muted)]">{`${hint.suggestedTarget}: ${t.decoderStudioNoTokenForHint}`}</span>
                            )}
                          </li>
                        );
                      })}
                    </ul>
                  )}
                </div>
              </div>
            )}

                  </section>
                </div>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 border-t border-[var(--border-hairline)] bg-[var(--bg-elevated)] shrink-0">
              <div className="text-xs text-[var(--ink-muted)]">
                {inventory && !inventory.enabled ? t.decoderStudioDisabled : ''}
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button type="button" className={buttonClass} onClick={exportDraft} disabled={!preview?.canonicalYaml}>
                  <Download className="w-3.5 h-3.5" />
                  {t.decoderStudioExport}
                </button>
                <button type="button" className={buttonClass} disabled={busy} onClick={() => setAuthorModalOpen(false)}>
                  {t.decoderStudioCancel}
                </button>
                <button
                  type="button"
                  className={primaryButtonClass}
                  onClick={() => void save()}
                  disabled={busy || issues.length > 0 || !inventory?.enabled}
                >
                  {saveLabel}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Import Modal */}
      {importModalOpen && (
        <div
          ref={importDialogRef}
          role="dialog"
          aria-modal="true"
          aria-label={t.decoderStudioImport}
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-3 sm:p-5"
        >
          <div className="w-[95vw] max-w-2xl max-h-[90vh] flex flex-col rounded-[4px] border border-[var(--border-strong)] bg-[var(--bg-surface)] shadow-2xl overflow-hidden">
            <div className="flex items-center justify-between gap-3 px-4 py-3 border-b border-[var(--border-hairline)] shrink-0">
              <h2 className="text-sm font-semibold text-[var(--ink-primary)] flex items-center gap-2 m-0">
                <Upload className="w-4 h-4" />
                {t.decoderStudioImport}
              </h2>
              <button
                type="button"
                aria-label={t.decoderStudioClose}
                disabled={busy}
                onClick={() => setImportModalOpen(false)}
                className="p-1 rounded-[2px] text-[var(--ink-muted)] hover:text-[var(--ink-primary)] cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="flex-1 overflow-y-auto p-4 space-y-3">
              {error && (
                <div role="alert" className="px-3.5 py-2.5 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs">
                  {error}
                </div>
              )}
              <textarea
                aria-label={t.decoderStudioImportPlaceholder}
                rows={6}
                spellCheck={false}
                disabled={busy}
                className={inputClass}
                value={importText}
                placeholder={t.decoderStudioImportPlaceholder}
                onChange={(e) => setImportText(e.target.value)}
              />
              <label className="flex items-center gap-2 text-xs text-[var(--ink-secondary)]">
                <input type="checkbox" disabled={busy} checked={importReplace} onChange={(e) => setImportReplace(e.target.checked)} />
                {t.decoderStudioImportReplace}
              </label>
              <label className="flex items-center gap-2 text-xs text-[var(--ink-secondary)]">
                <input type="checkbox" disabled={busy} checked={importOverride} onChange={(e) => setImportOverride(e.target.checked)} />
                {t.decoderStudioImportOverride}
              </label>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 border-t border-[var(--border-hairline)] bg-[var(--bg-elevated)] shrink-0">
              <label className={`${buttonClass} ${busy ? 'opacity-50 pointer-events-none' : 'cursor-pointer'}`}>
                {t.decoderStudioImportFile}
                <input
                  type="file"
                  accept=".yml,.yaml,.json,text/yaml,application/json"
                  className="sr-only"
                  disabled={busy}
                  onChange={(e) => void loadImportFile(e.target.files?.[0])}
                />
              </label>
              <div className="flex items-center gap-2">
                <button type="button" className={buttonClass} disabled={busy} onClick={() => setImportModalOpen(false)}>
                  {t.decoderStudioCancel}
                </button>
                <button
                  type="button"
                  className={primaryButtonClass}
                  disabled={busy || importText.trim() === '' || !inventory?.enabled}
                  onClick={() => void importPack()}
                >
                  {t.decoderStudioImportRun}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
