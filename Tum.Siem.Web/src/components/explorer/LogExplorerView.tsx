// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useState, useEffect, useCallback, useRef, useMemo } from 'react';
import { Search, Copy, Check, ChevronDown, ChevronRight, Bot, ShieldAlert, Download, Bookmark, Trash2, Columns3 } from 'lucide-react';
import { siemApi } from '../../api/siemApi';
import { telemetryApi, type PersonalViewPreset } from '../../api/telemetryApi';
import type { EventQueryResult, TumLogEntry } from '../../types/siem';
import { fmt, tr, type Language } from '../../i18n/translations';
import { TIME_RANGES, TIME_RANGE_STORAGE_KEY, fromUtcFor, loadTimeRange, type TimeRangeKey } from './timeRange';
import { formatTimestamp } from '../../utils/dateFormat';
import { ExplorerActionDrawer, type ExplorerDrawerMode } from './ExplorerActionDrawer';
import {
  areAllVisibleSelected,
  loadExplorerSessionState,
  retainValidSelection,
  saveExplorerSessionState,
  toggleSelectAll,
  toggleSelection,
} from './explorerState';

interface LogExplorerViewProps {
  lang?: Language;
  onAnalyzeEvent?: (event: TumLogEntry) => void;
  onAnalyzeEvents?: (events: TumLogEntry[]) => void;
  onCreateIncident?: (event: TumLogEntry) => void;
  onCreateIncidents?: (events: TumLogEntry[]) => void;
}

/** Deep link (e.g. from a Sigma backtest sample): ?q=<query>&at=<ISO time>&logid=<id> opens that event, expanded, in a +-1 min window. */
function readDeepLink(): { q: string; hasExplicitQuery: boolean; fromUtc?: string; toUtc?: string; logId: string | null } {
  const params = new URLSearchParams(window.location.search);
  const at = Date.parse(params.get('at') ?? '');
  return {
    q: params.get('q') || '*',
    hasExplicitQuery: params.has('q'),
    fromUtc: Number.isNaN(at) ? undefined : new Date(at - 60_000).toISOString(),
    toUtc: Number.isNaN(at) ? undefined : new Date(at + 60_000).toISOString(),
    logId: params.get('logid'),
  };
}

/** One page of results; a pinned (deep-linked) event that the page missed is fetched by id and put first. */
async function fetchLogs(q: string, fromUtc: string, toUtc: string | undefined, pinnedLogId: string | null): Promise<EventQueryResult> {
  const data = await siemApi.queryLogs(q, 100, 0, fromUtc, toUtc);
  if (!pinnedLogId || data.items.some((e) => e.logId === pinnedLogId)) return data;
  try {
    const pinned = await siemApi.queryLogs(`logid:${pinnedLogId}`, 1, 0, fromUtc, toUtc);
    return pinned.items.length > 0 ? { ...data, items: [...pinned.items, ...data.items] } : data;
  } catch {
    return data; // the pinned lookup is a supplement: its failure must not discard the page we have
  }
}

export const LogExplorerView: React.FC<LogExplorerViewProps> = ({
  lang = 'th',
  onAnalyzeEvent,
  onAnalyzeEvents,
  onCreateIncident,
  onCreateIncidents,
}) => {
  const [deepLink] = useState(readDeepLink);
  const hasDeepLink = Boolean(deepLink.logId || deepLink.fromUtc || deepLink.hasExplicitQuery);
  const [initialSession] = useState(() => (hasDeepLink ? null : loadExplorerSessionState()));
  const [query, setQuery] = useState<string>(initialSession?.query ?? deepLink.q);
  const [timeRange, setTimeRange] = useState<TimeRangeKey>(
    (initialSession?.timeRange as TimeRangeKey | undefined) ?? loadTimeRange(),
  );
  // Explicit bounds from a deep link win over the relative range until the user picks a range.
  const [bounds, setBounds] = useState<{ fromUtc: string; toUtc?: string } | null>(
    deepLink.fromUtc ? { fromUtc: deepLink.fromUtc, toUtc: deepLink.toUtc } : null,
  );
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<EventQueryResult | null>(null);
  const [expandedId, setExpandedId] = useState<string | null>(deepLink.logId);
  const [copiedHash, setCopiedHash] = useState<string | null>(null);
  const [selectedIds, setSelectedIds] = useState<string[]>(initialSession?.selectedIds ?? []);
  const [drawerMode, setDrawerMode] = useState<ExplorerDrawerMode | null>(null);
  const handleCloseDrawer = useCallback(() => setDrawerMode(null), []);

  // TS-211: Personal view presets, column customization, and JSON export
  const [presets, setPresets] = useState<PersonalViewPreset[]>([]);
  const [selectedPresetId, setSelectedPresetId] = useState<string>('');
  const [presetName, setPresetName] = useState<string>('');
  const [showPresetForm, setShowPresetForm] = useState<boolean>(false);
  const [visibleColumns, setVisibleColumns] = useState<string[]>(['timestamp', 'severity', 'sourceIp', 'event', 'payload', 'wormHash']);
  const [showColumnsMenu, setShowColumnsMenu] = useState<boolean>(false);
  const [exporting, setExporting] = useState<boolean>(false);

  useEffect(() => {
    void telemetryApi
      .listPresets()
      .then((list) => setPresets(list.filter((p) => p.viewType === 'explorer')))
      .catch(() => {});
  }, []);

  const handleApplyPreset = (presetId: string) => {
    setSelectedPresetId(presetId);
    const preset = presets.find((p) => p.presetId === presetId);
    if (!preset) return;
    const nextQuery = preset.query || '*';
    const nextRange = (preset.timeRange as TimeRangeKey) || '24h';
    setQuery(nextQuery);
    if (preset.columns && preset.columns.length > 0) {
      setVisibleColumns(preset.columns);
    }
    changeTimeRange(nextRange, nextQuery);
  };

  const handleSavePreset = async () => {
    const trimmed = presetName.trim();
    if (!trimmed) return;
    try {
      const saved = await telemetryApi.savePreset({
        name: trimmed,
        viewType: 'explorer',
        query,
        timeRange,
        columns: visibleColumns,
      });
      setPresets((prev) => [saved, ...prev.filter((p) => p.presetId !== saved.presetId)]);
      setSelectedPresetId(saved.presetId);
      setPresetName('');
      setShowPresetForm(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to save preset');
    }
  };

  const handleDeletePreset = async () => {
    if (!selectedPresetId) return;
    try {
      await telemetryApi.deletePreset(selectedPresetId);
      setPresets((prev) => prev.filter((p) => p.presetId !== selectedPresetId));
      setSelectedPresetId('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to delete preset');
    }
  };

  const handleExportJson = async () => {
    setExporting(true);
    try {
      const blob = await telemetryApi.exportJson(query, bounds?.fromUtc ?? fromUtcFor(timeRange), bounds?.toUtc, 500);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `tum-telemetry-${new Date().toISOString().replace(/[:.]/g, '-')}.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Export failed');
    } finally {
      setExporting(false);
    }
  };

  const toggleColumn = (col: string) => {
    setVisibleColumns((prev) =>
      prev.includes(col) ? (prev.length > 1 ? prev.filter((c) => c !== col) : prev) : [...prev, col],
    );
  };

  const visibleEntries = useMemo(() => result?.items ?? [], [result]);
  const visibleIds = useMemo(() => visibleEntries.map((e) => e.logId), [visibleEntries]);
  const allVisibleSelected = useMemo(
    () => areAllVisibleSelected(selectedIds, visibleIds),
    [selectedIds, visibleIds],
  );
  const selectedEntries = useMemo(() => {
    if (selectedIds.length === 0) return [];
    const selectedSet = new Set(selectedIds);
    return visibleEntries.filter((e) => selectedSet.has(e.logId));
  }, [selectedIds, visibleEntries]);

  const scrollTopRef = useRef<number>(initialSession?.scrollTop ?? 0);
  const restoredScrollRef = useRef<boolean>(false);

  useEffect(() => {
    saveExplorerSessionState({ query, timeRange, selectedIds, scrollTop: scrollTopRef.current });
  }, [query, timeRange, selectedIds]);

  useEffect(() => {
    const onScroll = () => {
      scrollTopRef.current = window.scrollY;
    };
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => {
      window.removeEventListener('scroll', onScroll);
      saveExplorerSessionState({ query, timeRange, selectedIds, scrollTop: scrollTopRef.current });
    };
  }, [query, timeRange, selectedIds]);

  useEffect(() => {
    if (loading || !result || restoredScrollRef.current) return;
    restoredScrollRef.current = true;
    if (scrollTopRef.current > 0) {
      const targetY = scrollTopRef.current;
      requestAnimationFrame(() => window.scrollTo(0, targetY));
    }
  }, [loading, result]);

  // Responses can arrive out of order: only the latest search (by generation) may update result, error or loading.
  const searchGeneration = useRef(0);

  const executeSearch = useCallback(async (searchTerm: string, range: TimeRangeKey = timeRange, window = bounds) => {
    const generation = ++searchGeneration.current;
    const isLatest = () => generation === searchGeneration.current;
    setLoading(true);
    setError(null);
    try {
      // Pin the deep-linked event only for the deep link's own query: another query must not show it unmatched.
      const pin = window && searchTerm === deepLink.q ? deepLink.logId : null;
      const data = await fetchLogs(searchTerm, window?.fromUtc ?? fromUtcFor(range), window?.toUtc, pin);
      if (isLatest()) {
        setResult(data);
        setSelectedIds((prev) => retainValidSelection(prev, data.items.map((i) => i.logId)));
      }
    } catch (err) {
      if (isLatest()) setError(err instanceof Error ? err.message : 'Unable to execute log query');
    } finally {
      if (isLatest()) setLoading(false);
    }
  }, [timeRange, bounds, deepLink]);

  const changeTimeRange = (range: TimeRangeKey, searchTermOverride?: string) => {
    setTimeRange(range);
    try {
      const allowedRange = TIME_RANGES.find((r) => r.key === range);
      if (allowedRange) {
        // Store the static allowlist key rather than the parameter reference (tssecurity:S8475).
        localStorage.setItem(TIME_RANGE_STORAGE_KEY, allowedRange.key);
      }
    } catch {
      // storage unavailable (private mode): the choice just isn't remembered
    }
    setBounds(null);
    void executeSearch(searchTermOverride ?? query, range, null);
  };

  useEffect(() => {
    const generations = searchGeneration;
    const generation = ++generations.current; // the initial search is a generation too: a newer search supersedes it
    fetchLogs(query, bounds?.fromUtc ?? fromUtcFor(timeRange), bounds?.toUtc, deepLink.logId)
      .then((data) => {
        if (generation === generations.current) {
          setResult(data);
          setSelectedIds((prev) => retainValidSelection(prev, data.items.map((i) => i.logId)));
        }
      })
      .catch((err) => {
        if (generation === generations.current) setError(err instanceof Error ? err.message : 'Unable to execute log query');
      });
    return () => {
      generations.current++; // unmounted: drop whatever is still in flight
    };
    // Initial mount query only; subsequent searches use executeSearch
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const copyToClipboard = (text: string) => {
    void navigator.clipboard.writeText(text).catch(() => {});
    setCopiedHash(text);
    setTimeout(() => setCopiedHash(null), 2000);
  };

  const sampleQueries = [
    { label: 'All (*)', q: '*' },
    { label: 'Critical', q: 'Severity=Critical' },
    { label: 'SQLi Pattern', q: 'PayloadSanitized LIKE %UNION%' },
    { label: 'PII Redacted', q: 'PiiRedactedCount > 0' },
  ];

  const renderEntryDetails = (entry: TumLogEntry) => (
    <tr className="bg-[var(--bg-well)]">
      <td colSpan={7} className="p-4 border-b border-[var(--border-hairline)]">
        <div className="grid grid-cols-1 sm:grid-cols-4 gap-3 mb-3 font-tabular text-xs">
          <div>
            <span className="text-[var(--ink-muted)] block text-[11px]">Log ID</span>
            <span className="text-[var(--ink-primary)] break-all">{entry.logId}</span>
          </div>
          <div>
            <span className="text-[var(--ink-muted)] block text-[11px]">Timestamp (UTC)</span>
            <span className="text-[var(--ink-primary)]">{entry.timestampUtc}</span>
          </div>
          <div>
            <span className="text-[var(--ink-muted)] block text-[11px]">Client IP</span>
            <span className="text-[var(--ink-primary)]">{entry.clientIp || '—'}</span>
          </div>
          <div>
            <span className="text-[var(--ink-muted)] block text-[11px]">Category / PII Masked</span>
            <span className="text-[var(--ink-primary)]">
              {entry.category} ({entry.piiRedactedCount})
            </span>
          </div>
        </div>
        <div className="space-y-2">
          <div>
            <span className="text-[var(--ink-muted)] block text-[11px] mb-1">Sanitized Payload</span>
            <pre className="p-2.5 rounded-[2px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] font-tabular text-xs text-[var(--ink-primary)] whitespace-pre-wrap break-all">
              {entry.payloadSanitized || entry.eventName}
            </pre>
          </div>
          <div>
            <span className="text-[var(--ink-muted)] block text-[11px] mb-1">WORM SHA-256 Hash</span>
            <code className="block font-tabular text-[11px] text-[var(--state-verified)] break-all">
              {entry.tamperProofHash || 'PENDING'}
            </code>
          </div>
        </div>
      </td>
    </tr>
  );

  return (
    <div className="space-y-4">
      <section data-tour="log-search" className="dispatch-surface p-4 space-y-3">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void executeSearch(query);
          }}
          className="flex flex-col sm:flex-row gap-2"
        >
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-[var(--ink-muted)] absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder={
                tr(lang).logExplorerSearchLogsWithQuerySyntaxE
              }
              className="w-full pl-9 pr-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-[var(--ink-primary)] font-tabular text-xs focus:outline-none placeholder:text-[var(--ink-muted)]"
            />
          </div>
          <select
            aria-label={tr(lang).logExplorerTimeRange}
            value={bounds?.fromUtc ? '__citation' : timeRange}
            onChange={(e) => changeTimeRange(e.target.value as TimeRangeKey)}
            className="px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-[var(--ink-primary)] font-tabular text-xs focus:outline-none cursor-pointer"
          >
            {bounds?.fromUtc && (
              <option value="__citation" disabled>
                {bounds.toUtc
                  ? `${formatTimestamp(bounds.fromUtc)} – ${formatTimestamp(bounds.toUtc)}`
                  : fmt(tr(lang).logExplorerSince, { fromUtc: formatTimestamp(bounds.fromUtc) })}
              </option>
            )}
            {TIME_RANGES.map((r) => (
              <option key={r.key} value={r.key}>
                {lang === 'th' ? `ย้อนหลัง ${r.th}` : `Last ${r.en}`}
              </option>
            ))}
          </select>
          <button
            type="submit"
            disabled={loading}
            className="px-4 py-2 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] font-semibold text-xs cursor-pointer transition-colors disabled:opacity-50"
          >
            {loading ? (tr(lang).logExplorerSearching) : tr(lang).logExplorerSearchLogs}
          </button>
        </form>

        <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-[var(--border-hairline)]">
          <div className="flex flex-wrap items-center gap-1.5">
            {sampleQueries.map((item) => (
              <button
                key={item.label}
                type="button"
                onClick={() => {
                  setQuery(item.q);
                  void executeSearch(item.q);
                }}
                className="px-2.5 py-1 rounded-[2px] bg-[var(--bg-well)] hover:bg-[var(--bg-elevated)] text-[var(--ink-secondary)] hover:text-[var(--ink-primary)] border border-[var(--border-hairline)] font-tabular text-[11px] transition-colors cursor-pointer"
              >
                {item.label}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-1.5 relative">
            <select
              aria-label="Personal View Presets"
              value={selectedPresetId}
              onChange={(e) => handleApplyPreset(e.target.value)}
              className="px-2 py-1 rounded-[2px] bg-[var(--bg-well)] border border-[var(--border-hairline)] text-[var(--ink-primary)] font-tabular text-[11px] cursor-pointer"
            >
              <option value="">{presets.length > 0 ? 'Presets…' : 'No saved presets'}</option>
              {presets.map((p) => (
                <option key={p.presetId} value={p.presetId}>
                  {p.name}
                </option>
              ))}
            </select>
            <button
              type="button"
              onClick={() => setShowPresetForm((v) => !v)}
              title="Save current view as preset"
              className="px-2 py-1 rounded-[2px] bg-[var(--bg-well)] hover:bg-[var(--bg-elevated)] border border-[var(--border-hairline)] text-[var(--ink-secondary)] hover:text-[var(--ink-primary)] font-tabular text-[11px] inline-flex items-center gap-1 cursor-pointer"
            >
              <Bookmark className="w-3 h-3" />
              <span>Save View</span>
            </button>
            {selectedPresetId && (
              <button
                type="button"
                onClick={() => void handleDeletePreset()}
                title="Delete selected preset"
                className="p-1 rounded-[2px] bg-[var(--bg-well)] hover:bg-[var(--state-critical-tint)] border border-[var(--border-hairline)] text-[var(--ink-muted)] hover:text-[var(--state-critical)] cursor-pointer"
              >
                <Trash2 className="w-3 h-3" />
              </button>
            )}
            <button
              type="button"
              onClick={() => setShowColumnsMenu((v) => !v)}
              className="px-2 py-1 rounded-[2px] bg-[var(--bg-well)] hover:bg-[var(--bg-elevated)] border border-[var(--border-hairline)] text-[var(--ink-secondary)] hover:text-[var(--ink-primary)] font-tabular text-[11px] inline-flex items-center gap-1 cursor-pointer"
            >
              <Columns3 className="w-3 h-3" />
              <span>Columns ({visibleColumns.length})</span>
            </button>
            <button
              type="button"
              disabled={exporting}
              onClick={() => void handleExportJson()}
              className="px-2 py-1 rounded-[2px] bg-[var(--bg-well)] hover:bg-[var(--bg-elevated)] border border-[var(--border-hairline)] text-[var(--ink-secondary)] hover:text-[var(--ink-primary)] font-tabular text-[11px] inline-flex items-center gap-1 cursor-pointer disabled:opacity-50"
            >
              <Download className="w-3 h-3" />
              <span>{exporting ? 'Exporting…' : 'Export JSON'}</span>
            </button>
          </div>
        </div>

        {showPresetForm && (
          <div className="flex flex-wrap items-center gap-2 pt-1">
            <input
              type="text"
              value={presetName}
              onChange={(e) => setPresetName(e.target.value)}
              placeholder="Preset name (e.g. Critical Auth Failures)"
              className="px-2.5 py-1 rounded-[2px] bg-[var(--bg-well)] border border-[var(--border-strong)] text-xs text-[var(--ink-primary)] font-tabular min-w-[220px]"
            />
            <button
              type="button"
              onClick={() => void handleSavePreset()}
              className="px-2.5 py-1 rounded-[2px] bg-[var(--accent-dispatch)] text-[var(--accent-dispatch-ink)] text-xs font-semibold cursor-pointer"
            >
              Save
            </button>
          </div>
        )}

        {showColumnsMenu && (
          <div className="flex flex-wrap items-center gap-3 pt-1 text-[11px] font-tabular text-[var(--ink-secondary)]">
            {(['timestamp', 'severity', 'sourceIp', 'event', 'payload', 'wormHash'] as const).map((col) => (
              <label key={col} className="inline-flex items-center gap-1 cursor-pointer">
                <input
                  type="checkbox"
                  checked={visibleColumns.includes(col)}
                  onChange={() => toggleColumn(col)}
                  className="accent-[var(--accent-dispatch)]"
                />
                <span>{col}</span>
              </label>
            ))}
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-2">

          {result && (
            <div className="flex flex-wrap items-center gap-3 font-tabular text-[11px] text-[var(--ink-secondary)]">
              <span>Matched: <strong className="text-[var(--ink-primary)]">{result.totalMatched}</strong></span>
              <span>Scanned: <strong className="text-[var(--ink-primary)]">{result.totalScanned ?? '—'}</strong></span>
              <span>Duration: <strong className="text-[var(--state-verified)]">{result.executionDurationMs.toFixed(2)} ms</strong></span>
              <span
                title={result.backend === 'ClickHouse'
                  ? 'Searched the full history in ClickHouse'
                  : 'ClickHouse is not configured: only the most recent in-memory events were searched'}
              >
                Source: <strong className="text-[var(--ink-primary)]">
                  {result.backend === 'ClickHouse' ? 'ClickHouse (full history)' : 'Recent events only'}
                </strong>
              </span>
            </div>
          )}
        </div>

        {result?.translatedSqlWhere && (
          <div className="px-3 py-2 rounded-[2px] bg-[var(--bg-well)] border border-[var(--border-hairline)] font-tabular text-[11px] text-[var(--ink-secondary)] overflow-x-auto whitespace-nowrap">
            SQL WHERE: <span className="text-[var(--ink-primary)]">{result.translatedSqlWhere}</span>
          </div>
        )}

        {error && (
          <div className="px-3 py-2 rounded-[2px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs font-tabular break-words">
            {error}
          </div>
        )}
      </section>

      <section className="dispatch-surface overflow-hidden">
        {/* Fixed Single Action Toolbar (zero layout shift; permanent disabled/active actions) */}
        <div className="px-3.5 py-2.5 bg-[var(--bg-rail)] border-b border-[var(--border-hairline)] flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-3">
            <label className="inline-flex items-center gap-2 text-xs text-[var(--ink-secondary)] cursor-pointer select-none">
              <input
                type="checkbox"
                checked={allVisibleSelected}
                disabled={visibleIds.length === 0}
                onChange={() => setSelectedIds((prev) => toggleSelectAll(prev, visibleIds))}
                aria-label={tr(lang).logExplorerSelectAllEvents}
                className="w-3.5 h-3.5 accent-[var(--accent-dispatch)] cursor-pointer disabled:opacity-40"
              />
              <span>{tr(lang).logExplorerSelectAll}</span>
            </label>
            <span className="font-tabular text-xs text-[var(--ink-muted)]">
              {selectedEntries.length > 0
                ? fmt(tr(lang).logExplorerSelected, { selectedEntriesCount: selectedEntries.length })
                : tr(lang).logExplorer0Selected}
            </span>
            {selectedEntries.length > 0 && (
              <button
                type="button"
                onClick={() => {
                  setSelectedIds([]);
                  setDrawerMode(null);
                }}
                className="text-[11px] text-[var(--ink-muted)] hover:text-[var(--ink-primary)] underline cursor-pointer"
              >
                {tr(lang).logExplorerClear}
              </button>
            )}
          </div>

          {/* App passes each callback only to roles that hold the permission; no callback, no action. */}
          <div className="flex items-center gap-2">
            {onCreateIncident && (
            <button
              type="button"
              disabled={selectedEntries.length === 0}
              onClick={() => setDrawerMode('incident')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[3px] text-xs font-medium bg-[var(--bg-surface)] hover:bg-[var(--bg-elevated)] border border-[var(--border-strong)] hover:border-[var(--accent-dispatch)] text-[var(--ink-primary)] transition-colors cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
            >
              <ShieldAlert className="w-3.5 h-3.5 text-[var(--state-warning)] shrink-0" />
              <span>
                {tr(lang).logExplorerOpenIncident}
                {selectedEntries.length > 0 ? ` (${selectedEntries.length})` : ''}
              </span>
            </button>
            )}
            {onAnalyzeEvent && (
            <button
              type="button"
              disabled={selectedEntries.length === 0}
              onClick={() => setDrawerMode('ai')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[3px] text-xs font-medium bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] transition-colors cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
            >
              <Bot className="w-3.5 h-3.5 shrink-0" />
              <span>
                {tr(lang).logExplorerAnalyzeWithAI}
                {selectedEntries.length > 0 ? ` (${selectedEntries.length})` : ''}
              </span>
            </button>
            )}
          </div>
        </div>

        {/* Mobile stacked list (< md) */}
        <div className="md:hidden divide-y divide-[var(--border-hairline)]">
          {!result || result.items.length === 0 ? (
            <div className="py-10 px-4 text-center text-xs text-[var(--ink-muted)]">
              {tr(lang).logExplorerNoLogEventsMatchedYourQuery}
            </div>
          ) : (
            result.items.map((entry) => {
              const isCritical = entry.severity === 'Critical';
              const isWarning = entry.severity === 'Warning';
              const isExpanded = expandedId === entry.logId;
              const isCopied = copiedHash === entry.tamperProofHash;
              const isSelected = selectedIds.includes(entry.logId);

              return (
                <div key={entry.logId} className={isSelected ? 'bg-[var(--accent-dispatch)]/5' : undefined}>
                  <div className="flex items-start gap-2 px-3.5 py-3">
                    <input
                      type="checkbox"
                      checked={isSelected}
                      onChange={() => setSelectedIds((prev) => toggleSelection(prev, entry.logId))}
                      aria-label={`Select ${entry.eventName}`}
                      className="mt-1 w-3.5 h-3.5 accent-[var(--accent-dispatch)] cursor-pointer shrink-0"
                    />
                    <button
                      type="button"
                      onClick={() => setExpandedId(isExpanded ? null : entry.logId)}
                      aria-expanded={isExpanded}
                      className={`flex-1 text-left space-y-1.5 cursor-pointer transition-colors min-w-0 ${
                        isExpanded ? 'bg-[var(--bg-elevated)]' : 'hover:bg-[var(--bg-elevated)]/60'
                      }`}
                    >
                    <div className="flex items-center justify-between gap-2">
                      <span className="inline-flex items-center gap-1.5 font-tabular text-[11px] text-[var(--ink-secondary)] min-w-0">
                        {isExpanded ? (
                          <ChevronDown className="w-3.5 h-3.5 text-[var(--accent-dispatch)] shrink-0" />
                        ) : (
                          <ChevronRight className="w-3.5 h-3.5 text-[var(--ink-muted)] shrink-0" />
                        )}
                        <span className="truncate">
                          {new Date(entry.timestampUtc).toISOString().replace('T', ' ').slice(0, 19)}
                        </span>
                      </span>
                      <span
                        className={`stamp shrink-0 ${
                          isCritical
                            ? 'stamp-critical'
                            : isWarning
                            ? 'stamp-warning'
                            : 'stamp-verified'
                        }`}
                      >
                        {entry.severity}
                      </span>
                    </div>

                    <div className="pl-5 space-y-0.5">
                      <div className="flex items-center justify-between gap-2 font-tabular text-xs">
                        <span className="text-[var(--ink-primary)] font-medium truncate">
                          {entry.eventName}
                        </span>
                        <span className="text-[11px] text-[var(--ink-secondary)] shrink-0">
                          {entry.clientIp || '—'}
                        </span>
                      </div>
                      {entry.requestPath && (
                        <div className="font-tabular text-[11px] text-[var(--ink-muted)] truncate">
                          {entry.httpMethod} {entry.requestPath}
                        </div>
                      )}
                      <div className="text-xs text-[var(--ink-secondary)] truncate">
                        {entry.payloadSanitized}
                      </div>
                    </div>
                  </button>
                  </div>

                  {isExpanded && (
                    <div className="px-3.5 py-3 bg-[var(--bg-well)] border-t border-[var(--border-hairline)] space-y-2.5 text-xs">
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 font-tabular text-[11px]">
                        <div>
                          <span className="text-[var(--ink-muted)] block">Log ID</span>
                          <span className="text-[var(--ink-primary)] break-all">{entry.logId}</span>
                        </div>
                        <div>
                          <span className="text-[var(--ink-muted)] block">Category / PII Masked</span>
                          <span className="text-[var(--ink-primary)]">
                            {entry.category} ({entry.piiRedactedCount})
                          </span>
                        </div>
                      </div>
                      <div>
                        <span className="text-[var(--ink-muted)] block text-[11px] mb-1">
                          Sanitized Payload
                        </span>
                        <pre className="p-2.5 rounded-[2px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] font-tabular text-xs text-[var(--ink-primary)] whitespace-pre-wrap break-all">
                          {entry.payloadSanitized || entry.eventName}
                        </pre>
                      </div>
                      <div>
                        <div className="flex items-center justify-between gap-2 mb-1">
                          <span className="text-[var(--ink-muted)] text-[11px]">WORM SHA-256 Hash</span>
                          {entry.tamperProofHash && (
                            <button
                              type="button"
                              onClick={() => copyToClipboard(entry.tamperProofHash)}
                              aria-label="Copy SHA-256 hash"
                              className="inline-flex items-center gap-1 text-[11px] font-tabular text-[var(--ink-secondary)] hover:text-[var(--accent-dispatch)] cursor-pointer"
                            >
                              {isCopied ? (
                                <Check className="w-3 h-3 text-[var(--state-verified)]" />
                              ) : (
                                <Copy className="w-3 h-3" />
                              )}
                              <span>{isCopied ? 'Copied' : 'Copy'}</span>
                            </button>
                          )}
                        </div>
                        <code className="block font-tabular text-[11px] text-[var(--state-verified)] break-all">
                          {entry.tamperProofHash || 'PENDING'}
                        </code>
                      </div>
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>

        {/* Desktop/Tablet table (>= md) */}
        <div className="hidden md:block overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead className="bg-[var(--bg-rail)] border-b border-[var(--border-hairline)] text-[11px] font-medium text-[var(--ink-muted)]">
              <tr>
                <th className="py-2.5 px-3 w-10">
                  <input
                    type="checkbox"
                    checked={allVisibleSelected}
                    disabled={visibleIds.length === 0}
                    onChange={() => setSelectedIds((prev) => toggleSelectAll(prev, visibleIds))}
                    aria-label={tr(lang).logExplorerSelectAllRows}
                    className="w-3.5 h-3.5 accent-[var(--accent-dispatch)] cursor-pointer disabled:opacity-40"
                  />
                </th>
                {visibleColumns.includes('timestamp') && <th className="py-2.5 px-3.5">Timestamp (UTC)</th>}
                {visibleColumns.includes('severity') && <th className="py-2.5 px-3.5">Severity</th>}
                {visibleColumns.includes('sourceIp') && <th className="py-2.5 px-3.5">Client IP</th>}
                {visibleColumns.includes('event') && <th className="py-2.5 px-3.5">Event / Path</th>}
                {visibleColumns.includes('payload') && <th className="py-2.5 px-3.5">Sanitized Content</th>}
                {visibleColumns.includes('wormHash') && <th className="py-2.5 px-3.5">WORM Hash</th>}
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-hairline)] text-xs font-tabular">
              {!result || result.items.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-10 text-center text-[var(--ink-muted)] font-sans">
                    {tr(lang).logExplorerNoLogEventsMatchedYourQuery}
                  </td>
                </tr>
              ) : (
                result.items.map((entry) => {
                  const isCritical = entry.severity === 'Critical';
                  const isWarning = entry.severity === 'Warning';
                  const isExpanded = expandedId === entry.logId;
                  const isCopied = copiedHash === entry.tamperProofHash;
                  const isSelected = selectedIds.includes(entry.logId);

                  return (
                    <React.Fragment key={entry.logId}>
                      <tr
                        onClick={() => setExpandedId(isExpanded ? null : entry.logId)}
                        className={`cursor-pointer transition-colors ${
                          isSelected
                            ? 'bg-[var(--accent-dispatch)]/10 hover:bg-[var(--accent-dispatch)]/15'
                            : isExpanded
                              ? 'bg-[var(--bg-elevated)]'
                              : 'hover:bg-[var(--bg-elevated)]/60'
                        }`}
                      >
                        <td
                          className="py-2.5 px-3 w-10"
                          onClick={(e) => e.stopPropagation()}
                        >
                          <input
                            type="checkbox"
                            checked={isSelected}
                            onChange={() => setSelectedIds((prev) => toggleSelection(prev, entry.logId))}
                            aria-label={`Select ${entry.eventName}`}
                            className="w-3.5 h-3.5 accent-[var(--accent-dispatch)] cursor-pointer"
                          />
                        </td>
                        {visibleColumns.includes('timestamp') && (
                        <td className="py-2.5 px-3.5 text-[var(--ink-secondary)] whitespace-nowrap">
                          <span className="inline-flex items-center gap-1.5">
                            {isExpanded ? (
                              <ChevronDown className="w-3.5 h-3.5 text-[var(--accent-dispatch)]" />
                            ) : (
                              <ChevronRight className="w-3.5 h-3.5 text-[var(--ink-muted)]" />
                            )}
                            {new Date(entry.timestampUtc).toISOString().replace('T', ' ').slice(0, 19)}
                          </span>
                        </td>
                        )}
                        {visibleColumns.includes('severity') && (
                        <td className="py-2.5 px-3.5 whitespace-nowrap">
                          <span
                            className={`stamp ${
                              isCritical
                                ? 'stamp-critical'
                                : isWarning
                                ? 'stamp-warning'
                                : 'stamp-verified'
                            }`}
                          >
                            {entry.severity}
                          </span>
                        </td>
                        )}
                        {visibleColumns.includes('sourceIp') && (
                        <td className="py-2.5 px-3.5 text-[var(--ink-primary)] whitespace-nowrap">
                          {entry.clientIp || '—'}
                        </td>
                        )}
                        {visibleColumns.includes('event') && (
                        <td className="py-2.5 px-3.5 whitespace-nowrap">
                          <span className="text-[var(--ink-primary)]">{entry.eventName}</span>
                          {entry.requestPath && (
                            <span className="block text-[11px] text-[var(--ink-muted)]">
                              {entry.httpMethod} {entry.requestPath}
                            </span>
                          )}
                        </td>
                        )}
                        {visibleColumns.includes('payload') && (
                        <td className="py-2.5 px-3.5 max-w-xs truncate text-[var(--ink-secondary)]">
                          {entry.payloadSanitized}
                        </td>
                        )}
                        {visibleColumns.includes('wormHash') && (
                        <td className="py-2.5 px-3.5 whitespace-nowrap">
                          <div className="flex items-center gap-1.5">
                            <span className="text-[11px] text-[var(--ink-muted)] truncate max-w-[120px]">
                              {entry.tamperProofHash || 'PENDING'}
                            </span>
                            {entry.tamperProofHash && (
                              <button
                                type="button"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  copyToClipboard(entry.tamperProofHash);
                                }}
                                aria-label="Copy SHA-256 hash"
                                className="text-[var(--ink-muted)] hover:text-[var(--accent-dispatch)] p-0.5 cursor-pointer"
                              >
                                {isCopied ? (
                                  <Check className="w-3.5 h-3.5 text-[var(--state-verified)]" />
                                ) : (
                                  <Copy className="w-3.5 h-3.5" />
                                )}
                              </button>
                            )}
                          </div>
                        </td>
                        )}
                      </tr>
                      {isExpanded && renderEntryDetails(entry)}
                    </React.Fragment>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>

      {drawerMode !== null && selectedEntries.length > 0 && (
        <ExplorerActionDrawer
          key={selectedEntries.map((e) => e.logId).join(',')}
          mode={drawerMode}
          selectedEntries={selectedEntries}
          lang={lang}
          onModeChange={setDrawerMode}
          onClose={handleCloseDrawer}
          canAnalyze={Boolean(onAnalyzeEvents || onAnalyzeEvent)}
          canCreateIncident={Boolean(onCreateIncidents || onCreateIncident)}
          onOpenFullAi={
            onAnalyzeEvents
              ? onAnalyzeEvents
              : onAnalyzeEvent
                ? (entries) => {
                    if (entries[0]) onAnalyzeEvent(entries[0]);
                  }
                : undefined
          }
          onOpenFullIncident={
            onCreateIncidents
              ? onCreateIncidents
              : onCreateIncident
                ? (entries) => {
                    if (entries[0]) onCreateIncident(entries[0]);
                  }
                : undefined
          }
        />
      )}
    </div>
  );
};
