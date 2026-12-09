// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Bookmark, Maximize2, Minimize2, Minus, Plus, RotateCcw, Search, Trash2, X } from 'lucide-react';
import type { AttackGraphData, AttackGraphNode } from '../../types/siem';
import { fmt, tr, translations, type Language } from '../../i18n/translations';
import { telemetryApi, type PersonalViewPreset } from '../../api/telemetryApi';
import { ThreatMapView } from './ThreatMapView';
import {
  filterAttackGraphPresets,
  presetToAttackGraphState,
  stateToSavePresetRequest,
} from './attackGraphPresets';
import {
  COLUMN_ORDER,
  RISK_ORDER,
  filterGraph,
  formatGraphEdgeCounts,
  layoutGraph,
  neighbourhood,
  resolveEffectiveSelectedId,
  selectDisplayEdges,
  shortLabel,
  type GraphLayoutMode,
} from './attackGraphLayout';

interface AttackGraphViewProps {
  data: AttackGraphData | null;
  onRefresh?: () => void;
  lang?: Language;
  compact?: boolean;
}

const TYPE_LABELS: Record<string, { th: string; en: string }> = {
  AttackerIp: { th: 'ผู้โจมตี', en: 'Attacker' },
  MitreTechnique: { th: 'เทคนิค', en: 'Technique' },
  TargetAsset: { th: 'เป้าหมาย', en: 'Target' },
  Application: { th: 'แอป', en: 'App' },
};

const getNodeColor = (type: string, risk: string) => {
  if (risk === 'Critical' || type === 'AttackerIp') return 'var(--state-critical)';
  if (type === 'MitreTechnique') return 'var(--accent-dispatch)';
  if (type === 'TargetAsset') return 'var(--state-info)';
  return 'var(--state-verified)';
};

const MIN_SCALE = 0.3;
const MAX_SCALE = 4;
const clampScale = (s: number) => Math.min(MAX_SCALE, Math.max(MIN_SCALE, s));
const typeRank = (type: string) => {
  const i = (COLUMN_ORDER as readonly string[]).indexOf(type);
  return i >= 0 ? i : COLUMN_ORDER.length;
};

const chipClass = (active: boolean) =>
  `px-2 py-0.5 rounded-[3px] border text-[11px] cursor-pointer transition-colors ${
    active
      ? 'bg-[var(--bg-elevated)] border-[var(--border-strong)] text-[var(--ink-primary)]'
      : 'border-[var(--border-hairline)] text-[var(--ink-muted)] line-through'
  }`;
const iconButton =
  'p-1 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-[var(--ink-primary)] cursor-pointer';

export const AttackGraphView: React.FC<AttackGraphViewProps> = ({
  data,
  onRefresh,
  lang = 'th',
  compact = false,
}) => {
  const t = translations[lang];
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [hoveredId, setHoveredId] = useState<string | null>(null);
  const [mode, setMode] = useState<GraphLayoutMode>('killchain');
  const [showThreatMap, setShowThreatMap] = useState(false);
  const [hiddenTypes, setHiddenTypes] = useState<Set<string>>(new Set());
  const [minRisk, setMinRisk] = useState('Low');
  const [search, setSearch] = useState('');
  const [view, setView] = useState({ scale: 1, x: 0, y: 0 });
  const [dragging, setDragging] = useState(false);
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [presets, setPresets] = useState<PersonalViewPreset[]>([]);
  const [selectedPresetId, setSelectedPresetId] = useState('');
  const [presetName, setPresetName] = useState('');
  const [showPresetForm, setShowPresetForm] = useState(false);
  const [loadingPresets, setLoadingPresets] = useState(true);
  const [mutatingPreset, setMutatingPreset] = useState<'save' | 'delete' | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [presetError, setPresetError] = useState<string | null>(null);
  const loadingPresetsRef = useRef(true);
  const mutatingPresetRef = useRef(false);
  const svgRef = useRef<SVGSVGElement | null>(null);
  const sectionRef = useRef<HTMLElement | null>(null);
  const fullscreenBtnRef = useRef<HTMLButtonElement | null>(null);
  const dragFrom = useRef<{ x: number; y: number } | null>(null);

  useEffect(() => {
    let cancelled = false;
    loadingPresetsRef.current = true;
    void telemetryApi
      .listPresets()
      .then((list) => {
        if (cancelled) return;
        setPresets(filterAttackGraphPresets(list));
      })
      .catch(() => {})
      .finally(() => {
        if (cancelled) return;
        loadingPresetsRef.current = false;
        setLoadingPresets(false);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    if (!isFullscreen) return undefined;
    const prevFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const fsBtn = fullscreenBtnRef.current;
    fsBtn?.focus();

    const getFocusable = () => {
      const root = sectionRef.current;
      if (!root) return [];
      return Array.from(
        root.querySelectorAll<HTMLElement>(
          'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
        )
      ).filter((el) => el.offsetParent !== null || el === document.activeElement);
    };

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.defaultPrevented) return;
      const active = document.activeElement as HTMLElement | null;
      const activeModal = active?.closest('[aria-modal="true"]');
      if (activeModal && activeModal !== sectionRef.current) {
        return;
      }
      if (e.key === 'Escape') {
        setIsFullscreen(false);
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
      if (e.shiftKey) {
        if (!active || active === first || !sectionRef.current?.contains(active)) {
          e.preventDefault();
          last.focus();
        }
      } else if (!active || active === last || !sectionRef.current?.contains(active)) {
        e.preventDefault();
        first.focus();
      }
    };

    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
      (prevFocus ?? fsBtn)?.focus();
    };
  }, [isFullscreen]);

  const allNodes = useMemo(() => data?.nodes ?? [], [data]);
  const allEdges = useMemo(() => data?.edges ?? [], [data]);
  const types = useMemo(() => [...new Set(allNodes.map((n) => n.type))].sort((a, b) => typeRank(a) - typeRank(b)), [allNodes]);
  const shown = useMemo(
    () => filterGraph({ nodes: allNodes, edges: allEdges }, { hiddenTypes, minRisk, search }),
    [allNodes, allEdges, hiddenTypes, minRisk, search]
  );
  const layout = useMemo(() => layoutGraph(shown.nodes, mode), [shown.nodes, mode]);
  const effectiveSelectedId = resolveEffectiveSelectedId(selectedId, shown.nodes);
  const focusId = effectiveSelectedId ?? hoveredId;
  const displayEdges = useMemo(() => selectDisplayEdges(shown.edges, focusId), [shown.edges, focusId]);
  const near = useMemo(() => (focusId ? neighbourhood(focusId, shown.edges) : null), [focusId, shown.edges]);
  const selected: AttackGraphNode | undefined = allNodes.find((n) => n.id === effectiveSelectedId);
  const fit = () => setView({ scale: 1, x: 0, y: 0 });
  // A new layout or filter starts from the whole graph in view.
  const refit = <T,>(set: (value: T) => void) => (value: T) => {
    set(value);
    fit();
  };
  const changeMode = refit(setMode);
  const changeMinRisk = refit(setMinRisk);
  const changeSearch = refit(setSearch);

  const handleApplyPreset = (presetId: string) => {
    setSelectedPresetId(presetId);
    setConfirmDeleteId(null);
    setPresetError(null);
    const preset = presets.find((p) => p.presetId === presetId);
    if (!preset) return;
    const next = presetToAttackGraphState(preset);
    setShowThreatMap(next.showThreatMap);
    setMode(next.mode);
    setHiddenTypes(next.hiddenTypes);
    setMinRisk(next.minRisk);
    setSearch(next.search);
    setSelectedId(null);
    fit();
  };

  const handleSavePreset = async () => {
    const trimmed = presetName.trim();
    if (!trimmed || loadingPresetsRef.current || mutatingPresetRef.current) return;
    mutatingPresetRef.current = true;
    setMutatingPreset('save');
    setPresetError(null);
    try {
      const existingByName = presets.find((p) => p.name.trim().toLowerCase() === trimmed.toLowerCase());
      const saved = await telemetryApi.savePreset(
        stateToSavePresetRequest(trimmed, { mode, showThreatMap, hiddenTypes, minRisk, search }, existingByName?.presetId),
      );
      setPresets((prev) => [saved, ...prev.filter((p) => p.presetId !== saved.presetId)]);
      setSelectedPresetId(saved.presetId);
      setConfirmDeleteId(null);
      setPresetName('');
      setShowPresetForm(false);
    } catch (err) {
      setPresetError(err instanceof Error ? err.message : tr(lang).attackGraphPresetSaveError);
    } finally {
      mutatingPresetRef.current = false;
      setMutatingPreset(null);
    }
  };

  const handleDeletePreset = async () => {
    const targetId = selectedPresetId;
    if (!targetId || loadingPresetsRef.current || mutatingPresetRef.current) return;
    mutatingPresetRef.current = true;
    setMutatingPreset('delete');
    setPresetError(null);
    try {
      await telemetryApi.deletePreset(targetId);
      setPresets((prev) => prev.filter((p) => p.presetId !== targetId));
      setSelectedPresetId('');
      setConfirmDeleteId(null);
    } catch (err) {
      setPresetError(err instanceof Error ? err.message : tr(lang).attackGraphPresetDeleteError);
    } finally {
      mutatingPresetRef.current = false;
      setMutatingPreset(null);
    }
  };

  const presetMutationBusy = loadingPresets || mutatingPreset !== null;

  // Wheel zoom needs a non-passive listener so the page does not scroll while zooming the graph.
  const hasGraph = shown.nodes.length > 0;
  useEffect(() => {
    const svg = svgRef.current;
    if (!svg) return undefined;
    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      setView((v) => ({ ...v, scale: clampScale(v.scale * (e.deltaY < 0 ? 1.15 : 1 / 1.15)) }));
    };
    svg.addEventListener('wheel', onWheel, { passive: false });
    return () => svg.removeEventListener('wheel', onWheel);
  }, [hasGraph, showThreatMap]);

  /** Screen pixels to SVG units, so a drag moves the graph exactly under the pointer. */
  const unitsPerPixel = () => {
    const box = svgRef.current?.getBoundingClientRect();
    if (!box || box.width === 0 || box.height === 0) return 1;
    return Math.max(layout.width / box.width, layout.height / box.height);
  };

  const zoomBy = (factor: number) => setView((v) => ({ ...v, scale: clampScale(v.scale * factor) }));
  const toggleType = (type: string) => {
    setHiddenTypes((prev) => {
      const next = new Set(prev);
      if (next.has(type)) next.delete(type);
      else next.add(type);
      return next;
    });
    fit();
  };

  const connections = selected
    ? shown.edges
        .filter((e) => e.source === selected.id || e.target === selected.id)
        .map((e) => {
          const otherId = e.source === selected.id ? e.target : e.source;
          return { edge: e, outgoing: e.source === selected.id, other: allNodes.find((n) => n.id === otherId) };
        })
    : [];

  const cx = layout.width / 2;
  const cy = layout.height / 2;

  return (
    <section
      ref={sectionRef}
      role={isFullscreen ? 'dialog' : undefined}
      aria-modal={isFullscreen ? true : undefined}
      aria-label={isFullscreen ? t.graphTitle : undefined}
      tabIndex={isFullscreen ? -1 : undefined}
      data-tour="attack-graph"
      className={`dispatch-surface flex flex-col overflow-hidden ${
        isFullscreen
          ? 'fixed inset-0 z-50 h-screen w-screen rounded-none'
          : compact
            ? 'relative h-[320px] sm:h-[400px]'
            : 'relative h-[480px] sm:h-[640px]'
      }`}
    >
      <div className="px-4 py-3 border-b border-[var(--border-hairline)] flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5 min-w-0">
          <h2 className="text-sm font-semibold text-[var(--ink-primary)]">{t.graphTitle}</h2>
          <span className="font-tabular text-xs text-[var(--ink-muted)]">
            {shown.nodes.length}/{allNodes.length} nodes · {formatGraphEdgeCounts(displayEdges.edges.length, displayEdges.totalAggregated, allEdges.length)}
          </span>
          {displayEdges.isCapped && (
            <span className="px-1.5 py-0.5 rounded bg-[var(--bg-elevated)] border border-[var(--border-hairline)] text-[10px] text-[var(--ink-secondary)]">
              {fmt(tr(lang).attackGraphTopEdgesClickNodeForAll, { edgesCount: displayEdges.edges.length })}
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <select
            aria-label={tr(lang).attackGraphPresetsLabel}
            value={selectedPresetId}
            disabled={mutatingPreset !== null}
            onChange={(e) => handleApplyPreset(e.target.value)}
            className="px-2 py-1 rounded-[3px] bg-[var(--bg-well)] border border-[var(--border-hairline)] text-[var(--ink-primary)] font-tabular text-[11px] cursor-pointer disabled:opacity-50"
          >
            <option value="">{presets.length > 0 ? tr(lang).attackGraphPresetsPlaceholder : tr(lang).attackGraphNoSavedPresets}</option>
            {presets.map((p) => (
              <option key={p.presetId} value={p.presetId}>
                {p.name}
              </option>
            ))}
          </select>
          <button
            type="button"
            onClick={() => {
              setPresetError(null);
              setShowPresetForm((v) => !v);
            }}
            title={tr(lang).attackGraphSaveViewTitle}
            className="px-2 py-1 rounded-[3px] bg-[var(--bg-well)] hover:bg-[var(--bg-elevated)] border border-[var(--border-hairline)] text-[var(--ink-secondary)] hover:text-[var(--ink-primary)] font-tabular text-[11px] inline-flex items-center gap-1 cursor-pointer"
          >
            <Bookmark className="w-3 h-3" />
            <span>{tr(lang).attackGraphSaveView}</span>
          </button>
          {selectedPresetId && (
            confirmDeleteId === selectedPresetId ? (
              <div className="inline-flex items-center gap-1 text-[11px]">
                <span className="text-[var(--ink-secondary)]">{tr(lang).attackGraphPresetConfirmDelete}</span>
                <button
                  type="button"
                  disabled={presetMutationBusy}
                  onClick={() => void handleDeletePreset()}
                  className="px-2 py-0.5 rounded-[3px] bg-[var(--state-critical)] text-white font-semibold cursor-pointer disabled:opacity-50"
                >
                  {tr(lang).attackGraphPresetDelete}
                </button>
                <button
                  type="button"
                  disabled={presetMutationBusy}
                  onClick={() => setConfirmDeleteId(null)}
                  className="px-1.5 py-0.5 rounded-[3px] border border-[var(--border-hairline)] text-[var(--ink-muted)] hover:text-[var(--ink-primary)] cursor-pointer disabled:opacity-50"
                >
                  {tr(lang).attackGraphPresetCancel}
                </button>
              </div>
            ) : (
              <button
                type="button"
                disabled={presetMutationBusy}
                onClick={() => {
                  setPresetError(null);
                  setConfirmDeleteId(selectedPresetId);
                }}
                aria-label={tr(lang).attackGraphDeletePresetTitle}
                title={tr(lang).attackGraphDeletePresetTitle}
                className="p-1 rounded-[3px] bg-[var(--bg-well)] hover:bg-[var(--state-critical-tint)] border border-[var(--border-hairline)] text-[var(--ink-muted)] hover:text-[var(--state-critical)] cursor-pointer disabled:opacity-50"
              >
                <Trash2 className="w-3 h-3" />
              </button>
            )
          )}
          {onRefresh && (
            <button
              type="button"
              onClick={onRefresh}
              className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] text-[var(--ink-primary)] border border-[var(--border-strong)] text-xs font-medium flex items-center gap-1.5 cursor-pointer transition-colors"
            >
              <RotateCcw className="w-3.5 h-3.5 text-[var(--accent-dispatch)]" />
              <span>{tr(lang).attackGraphRefresh}</span>
            </button>
          )}
        </div>
      </div>

      {(showPresetForm || presetError) && (
        <div className="px-4 py-2 border-b border-[var(--border-hairline)] flex flex-wrap items-center gap-2 text-xs bg-[var(--bg-surface)]">
          {showPresetForm && (
            <>
              <input
                type="text"
                value={presetName}
                onChange={(e) => setPresetName(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') {
                    e.preventDefault();
                    void handleSavePreset();
                  } else if (e.key === 'Escape') {
                    setShowPresetForm(false);
                  }
                }}
                placeholder={tr(lang).attackGraphPresetNamePlaceholder}
                aria-label={tr(lang).attackGraphPresetNamePlaceholder}
                className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-well)] border border-[var(--border-strong)] text-xs text-[var(--ink-primary)] font-tabular min-w-[220px]"
              />
              <button
                type="button"
                onClick={() => void handleSavePreset()}
                disabled={presetMutationBusy || !presetName.trim()}
                className="px-2.5 py-1 rounded-[3px] bg-[var(--accent-dispatch)] text-[var(--accent-dispatch-ink)] text-xs font-semibold cursor-pointer disabled:opacity-50"
              >
                {mutatingPreset === 'save' ? tr(lang).attackGraphPresetSaving : tr(lang).attackGraphPresetSave}
              </button>
              <button
                type="button"
                onClick={() => setShowPresetForm(false)}
                className="px-2 py-1 rounded-[3px] border border-[var(--border-hairline)] text-[var(--ink-muted)] hover:text-[var(--ink-primary)] text-xs cursor-pointer"
              >
                {tr(lang).attackGraphPresetCancel}
              </button>
            </>
          )}
          {presetError && <span className="text-[var(--state-critical)] text-xs">{presetError}</span>}
        </div>
      )}

      {allNodes.length > 0 && (
        <div className="px-4 py-2 border-b border-[var(--border-hairline)] flex flex-wrap items-center gap-2 text-xs">
          <div className="flex rounded-[3px] border border-[var(--border-strong)] overflow-hidden" role="group" aria-label={tr(lang).attackGraphLayout}>
            {(['killchain', 'radial'] as const).map((m) => (
              <button
                key={m}
                type="button"
                aria-pressed={!showThreatMap && mode === m}
                onClick={() => {
                  setShowThreatMap(false);
                  changeMode(m);
                }}
                className={`px-2 py-0.5 cursor-pointer ${!showThreatMap && mode === m ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)]' : 'text-[var(--ink-muted)]'}`}
              >
                {m === 'killchain' ? (tr(lang).attackGraphKillChain) : tr(lang).attackGraphRadial}
              </button>
            ))}
            <button
              type="button"
              aria-pressed={showThreatMap}
              onClick={() => setShowThreatMap(true)}
              className={`px-2 py-0.5 cursor-pointer ${showThreatMap ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)]' : 'text-[var(--ink-muted)]'}`}
            >
              {tr(lang).attackGraphThreatMap}
            </button>
          </div>

          {!showThreatMap && (
            <>

          <div className="flex flex-wrap gap-1" role="group" aria-label={tr(lang).attackGraphNodeTypes}>
            {types.map((type) => (
              <button key={type} type="button" aria-pressed={!hiddenTypes.has(type)} onClick={() => toggleType(type)} className={chipClass(!hiddenTypes.has(type))}>
                <span className="inline-block w-2 h-2 rounded-[1px] mr-1 align-middle" style={{ background: getNodeColor(type, '') }} />
                {TYPE_LABELS[type]?.[lang] ?? type}
              </button>
            ))}
          </div>

          <label className="flex items-center gap-1 text-[var(--ink-muted)]">
            {tr(lang).attackGraphMinRisk}
            <select
              value={minRisk}
              onChange={(e) => changeMinRisk(e.target.value)}
              className="bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px] px-1 py-0.5 text-[var(--ink-primary)]"
            >
              {Object.keys(RISK_ORDER).map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>
          </label>

          <label className="flex items-center gap-1 bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px] px-1.5 py-0.5">
            <Search className="w-3 h-3 text-[var(--ink-muted)]" />
            <input
              type="search"
              value={search}
              onChange={(e) => changeSearch(e.target.value)}
              placeholder={tr(lang).attackGraphFindNode}
              aria-label={tr(lang).attackGraphFindNode}
              className="bg-transparent outline-none w-28 text-[var(--ink-primary)]"
            />
          </label>

          <div className="flex items-center gap-1 ml-auto">
            <button type="button" onClick={() => zoomBy(1 / 1.25)} aria-label={tr(lang).attackGraphZoomOut} className={iconButton}>
              <Minus className="w-3.5 h-3.5" />
            </button>
            <span className="font-tabular w-10 text-center text-[var(--ink-muted)]">{Math.round(view.scale * 100)}%</span>
            <button type="button" onClick={() => zoomBy(1.25)} aria-label={tr(lang).attackGraphZoomIn} className={iconButton}>
              <Plus className="w-3.5 h-3.5" />
            </button>
            <button type="button" onClick={fit} aria-label={tr(lang).attackGraphResetView} title={tr(lang).attackGraphResetView} className={iconButton}>
              <RotateCcw className="w-3.5 h-3.5" />
            </button>
            <button
              ref={fullscreenBtnRef}
              type="button"
              onClick={() => setIsFullscreen((v) => !v)}
              aria-label={isFullscreen ? (tr(lang).attackGraphExitFullscreen) : (tr(lang).attackGraphFullscreen)}
              title={isFullscreen ? (tr(lang).attackGraphExitFullscreenEsc) : (tr(lang).attackGraphFullscreen)}
              className={iconButton}
            >
              {isFullscreen ? <Minimize2 className="w-3.5 h-3.5 text-[var(--accent-dispatch)]" /> : <Maximize2 className="w-3.5 h-3.5" />}
            </button>
          </div>
            </>
          )}
        </div>
      )}

      <div className="flex-1 relative overflow-hidden bg-[var(--bg-well)]">
        {showThreatMap ? (
          <div className="h-full overflow-auto p-3">
            <ThreatMapView data={data} lang={lang} compact={compact} />
          </div>
        ) : allNodes.length === 0 ? (
          <div className="h-full flex flex-col items-center justify-center text-center px-6">
            <p className="text-sm font-medium text-[var(--ink-secondary)]">
              {tr(lang).attackGraphNoCorrelatedAttackGraphYet}
            </p>
            <p className="text-xs text-[var(--ink-muted)] mt-1 max-w-sm">
              {tr(lang).attackGraphTopologyAppearsAsSoonAsCorrelated}
            </p>
          </div>
        ) : !hasGraph ? (
          <div className="h-full flex items-center justify-center text-xs text-[var(--ink-muted)]">
            {tr(lang).attackGraphNoNodeMatchesTheFilters}
          </div>
        ) : (
          <svg
            ref={svgRef}
            role="group"
            aria-label={t.graphTitle}
            className={`w-full h-full touch-none ${dragging ? 'cursor-grabbing' : 'cursor-grab'}`}
            viewBox={`0 0 ${layout.width} ${layout.height}`}
            preserveAspectRatio="xMidYMid meet"
            onPointerDown={(e) => {
              if ((e.target as Element).closest('[data-node]')) return;
              dragFrom.current = { x: e.clientX, y: e.clientY };
              setDragging(true);
              e.currentTarget.setPointerCapture(e.pointerId);
            }}
            onPointerMove={(e) => {
              if (!dragFrom.current) return;
              const k = unitsPerPixel();
              const dx = (e.clientX - dragFrom.current.x) * k;
              const dy = (e.clientY - dragFrom.current.y) * k;
              dragFrom.current = { x: e.clientX, y: e.clientY };
              setView((v) => ({ ...v, x: v.x + dx, y: v.y + dy }));
            }}
            onPointerUp={() => {
              dragFrom.current = null;
              setDragging(false);
            }}
            onClick={(e) => {
              if (!(e.target as Element).closest('[data-node]')) setSelectedId(null);
            }}
          >
            <defs>
              <marker id="arrow-crit" viewBox="0 0 10 10" refX="10" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse">
                <path d="M 0 0 L 10 5 L 0 10 z" style={{ fill: 'var(--state-critical)' }} />
              </marker>
              <marker id="arrow-norm" viewBox="0 0 10 10" refX="10" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse">
                <path d="M 0 0 L 10 5 L 0 10 z" style={{ fill: 'var(--ink-muted)' }} />
              </marker>
            </defs>

            {/* Zoom about the centre of the graph, then pan. */}
            <g transform={`translate(${view.x} ${view.y}) translate(${cx} ${cy}) scale(${view.scale}) translate(${-cx} ${-cy})`}>
              {displayEdges.edges.map((edge, idx) => {
                const s = layout.positions.get(edge.source);
                const d = layout.positions.get(edge.target);
                if (!s || !d) return null;
                const isCrit = edge.severity === 'Critical';
                const inFocus = near !== null && (edge.source === focusId || edge.target === focusId);
                const dimmed = near !== null && !inFocus;
                // Kill chain: leave and enter beside the node boxes on a horizontal curve; radial: a gentle arc.
                const dir = Math.sign(d.x - s.x) || 1;
                const sx = s.x + dir * 66;
                const ex = d.x - dir * 68;
                const bend = Math.max(40, Math.abs(ex - sx) / 2);
                const path =
                  mode === 'killchain' && Math.abs(d.x - s.x) > 1
                    ? `M ${sx} ${s.y} C ${sx + dir * bend} ${s.y}, ${ex - dir * bend} ${d.y}, ${ex} ${d.y}`
                    : `M ${s.x} ${s.y} Q ${(s.x + d.x) / 2 + (d.y - s.y) * 0.15} ${(s.y + d.y) / 2 - (d.x - s.x) * 0.15} ${d.x} ${d.y}`;
                return (
                  <g key={`edge-${idx}`} opacity={dimmed ? 0.12 : 1}>
                    <path
                      d={path}
                      fill="none"
                      style={{ stroke: isCrit ? 'var(--state-critical)' : 'var(--ink-muted)' }}
                      strokeWidth={inFocus ? 2 : isCrit ? 1.5 : 1}
                      strokeOpacity={inFocus ? 1 : 0.65}
                      markerEnd={isCrit ? 'url(#arrow-crit)' : 'url(#arrow-norm)'}
                    >
                      <title>{`${edge.source} → ${edge.target}: ${edge.relation} (${edge.count}×, ${edge.severity})`}</title>
                    </path>
                    {inFocus && (
                      <text
                        x={(s.x + d.x) / 2}
                        y={(s.y + d.y) / 2 - 6}
                        style={{ fill: isCrit ? 'var(--state-critical)' : 'var(--ink-secondary)', stroke: 'var(--bg-well)' }}
                        fontSize="10"
                        fontFamily="JetBrains Mono, monospace"
                        textAnchor="middle"
                        paintOrder="stroke"
                        strokeWidth="3"
                        className="select-none pointer-events-none"
                      >
                        {edge.relation}
                        {edge.count > 1 ? ` ×${edge.count}` : ''}
                      </text>
                    )}
                  </g>
                );
              })}

              {shown.nodes.map((node) => {
                const pos = layout.positions.get(node.id);
                if (!pos) return null;
                const color = getNodeColor(node.type, node.riskLevel);
                const isSelected = selectedId === node.id;
                const dimmed = near !== null && !near.has(node.id);
                return (
                  <g
                    key={node.id}
                    data-node
                    role="button"
                    tabIndex={0}
                    aria-label={`${shortLabel(node.label)} ${node.value}/100 ${node.riskLevel}, ${node.label}, ${node.type}`}
                    transform={`translate(${pos.x}, ${pos.y})`}
                    opacity={dimmed ? 0.2 : 1}
                    onClick={() => setSelectedId(node.id)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') setSelectedId(node.id);
                    }}
                    onPointerEnter={() => setHoveredId(node.id)}
                    onPointerLeave={() => setHoveredId(null)}
                    className="cursor-pointer"
                  >
                    <title>{node.label}</title>
                    <rect
                      x="-64"
                      y="-20"
                      width="128"
                      height="40"
                      rx="6"
                      strokeWidth={isSelected ? 2.5 : 1.25}
                      style={{ fill: 'var(--bg-surface)', stroke: isSelected ? 'var(--accent-dispatch)' : color }}
                    />
                    <rect x="-64" y="-20" width="5" height="40" rx="2" style={{ fill: color }} />
                    <text x="-52" y="-3" style={{ fill: 'var(--ink-primary)' }} fontSize="10.5" fontWeight="700" textAnchor="start" fontFamily="JetBrains Mono, monospace" className="select-none">
                      {shortLabel(node.label)}
                    </text>
                    {' '}
                    <text x="-52" y="12" style={{ fill: color }} fontSize="9.5" fontWeight="600" textAnchor="start" fontFamily="JetBrains Mono, monospace" className="select-none">
                      {node.value}/100 · {node.riskLevel}
                    </text>
                  </g>
                );
              })}
            </g>
          </svg>
        )}

        {selected && (
          <div className="absolute top-3 right-3 left-3 sm:left-auto sm:w-80 max-h-[85%] overflow-y-auto bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px] p-3.5 text-xs z-20">
            <div className="flex items-center justify-between pb-2 mb-2 border-b border-[var(--border-hairline)]">
              <span className="font-semibold text-[var(--ink-primary)] break-all">{selected.label}</span>
              <button
                type="button"
                onClick={() => setSelectedId(null)}
                aria-label="Close node detail"
                className="text-[var(--ink-secondary)] hover:text-[var(--ink-primary)] p-0.5 cursor-pointer shrink-0"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
            <dl className="space-y-1.5 font-tabular text-[11px]">
              <div className="flex justify-between gap-2">
                <dt className="text-[var(--ink-muted)]">Node ID</dt>
                <dd className="text-[var(--ink-primary)] truncate">{selected.id}</dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt className="text-[var(--ink-muted)]">Type</dt>
                <dd className="text-[var(--accent-dispatch)]">{selected.type}</dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt className="text-[var(--ink-muted)]">Risk</dt>
                <dd className="text-[var(--state-critical)] font-semibold">
                  {selected.value}/100 ({selected.riskLevel})
                </dd>
              </div>
            </dl>
            {connections.length > 0 && (
              <>
                <p className="mt-3 mb-1 text-[var(--ink-muted)]">
                  {tr(lang).attackGraphConnections} ({connections.length})
                </p>
                <ul className="space-y-1 font-tabular text-[11px]">
                  {connections.map(({ edge, outgoing, other }, i) => (
                    <li key={i}>
                      <button
                        type="button"
                        onClick={() => other && setSelectedId(other.id)}
                        className="w-full text-left flex justify-between gap-2 hover:bg-[var(--bg-elevated)] rounded-[2px] px-1 cursor-pointer"
                      >
                        <span className="text-[var(--ink-secondary)] truncate">
                          {outgoing ? '→' : '←'} {other?.label ?? (outgoing ? edge.target : edge.source)}
                        </span>
                        <span className={edge.severity === 'Critical' ? 'text-[var(--state-critical)]' : 'text-[var(--ink-muted)]'}>
                          {edge.relation}
                          {edge.count > 1 ? ` ×${edge.count}` : ''}
                        </span>
                      </button>
                    </li>
                  ))}
                </ul>
              </>
            )}
          </div>
        )}
      </div>
    </section>
  );
};
