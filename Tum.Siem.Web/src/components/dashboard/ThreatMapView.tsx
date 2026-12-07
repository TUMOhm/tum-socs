// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useMemo, useRef, useState } from 'react';
import { geoGraticule10, geoNaturalEarth1, geoPath } from 'd3-geo';
import { feature } from 'topojson-client';
import type { Topology, GeometryCollection } from 'topojson-specification';
import type { FeatureCollection, Geometry } from 'geojson';
import { Globe, Minus, Plus, RotateCcw, ShieldAlert, X } from 'lucide-react';
import worldAtlas from 'world-atlas/countries-110m.json';
import thailandProvincesRaw from '../../assets/thailand-provinces.json';
import type { AttackGraphData } from '../../types/siem';
import { type Language } from '../../i18n/translations';
import {
  buildSphericalArcPath,
  buildThreatMapOrigins,
  PROVINCE_ZOOM_THRESHOLD,
  shouldShowProvinceLayer,
  type AttackCategory,
} from './threatMapUtils';

interface ThreatMapViewProps {
  data: AttackGraphData | null;
  lang?: Language;
  compact?: boolean;
}

const MAP_W = 960;
const MAP_H = 480;
const MIN_SCALE = 1;
const MAX_SCALE = 18;
const clampScale = (s: number) => Math.min(MAX_SCALE, Math.max(MIN_SCALE, s));

const CATEGORY_TABS: Array<{ id: AttackCategory; en: string; th: string }> = [
  { id: 'all', en: 'All', th: 'ทั้งหมด' },
  { id: 'bruteForce', en: 'Brute Force', th: 'Brute Force' },
  { id: 'exploit', en: 'Exploit', th: 'Exploit' },
  { id: 'c2', en: 'C2 / Beacon', th: 'C2 / Beacon' },
  { id: 'lateral', en: 'Lateral Movement', th: 'Lateral Movement' },
];

const sevColor = (sev: string) => {
  if (sev === 'Critical') return 'var(--state-critical)';
  if (sev === 'High') return 'var(--accent-dispatch)';
  return 'var(--state-info)';
};

export const ThreatMapView: React.FC<ThreatMapViewProps> = ({ data, lang = 'th', compact = false }) => {
  const isTh = lang === 'th';
  const [category, setCategory] = useState<AttackCategory>('all');
  const [view, setView] = useState({ scale: 1, x: 0, y: 0 });
  const [dragging, setDragging] = useState(false);
  const [selectedOriginId, setSelectedOriginId] = useState<string | null>(null);
  const dragFrom = useRef<{ x: number; y: number } | null>(null);
  const svgRef = useRef<SVGSVGElement | null>(null);

  const projection = useMemo(
    () => geoNaturalEarth1().scale(175).translate([MAP_W / 2, MAP_H / 2 + 12]),
    [],
  );
  const pathGen = useMemo(() => geoPath(projection), [projection]);
  const graticulePath = useMemo(() => pathGen(geoGraticule10()) ?? '', [pathGen]);

  const countryPaths = useMemo(() => {
    const topo = worldAtlas as unknown as Topology<{
      countries: GeometryCollection<{ name?: string }>;
    }>;
    const fc = feature(topo, topo.objects.countries) as unknown as FeatureCollection<Geometry, { name?: string }>;
    return fc.features.map((f, idx) => ({
      key: String(f.id ?? idx),
      name: f.properties?.name ?? '',
      d: pathGen(f) ?? '',
      centroid: pathGen.centroid(f),
    }));
  }, [pathGen]);

  const provincePaths = useMemo(() => {
    const fc = thailandProvincesRaw as unknown as FeatureCollection<Geometry, { name?: string }>;
    return fc.features.map((f, idx) => ({
      key: `${f.properties?.name ?? 'prov'}-${idx}`,
      name: f.properties?.name ?? '',
      d: pathGen(f) ?? '',
    }));
  }, [pathGen]);

  const summary = useMemo(() => buildThreatMapOrigins(data, category), [data, category]);
  const selectedOrigin = useMemo(
    () => (selectedOriginId ? summary.located.find((o) => o.node.id === selectedOriginId) ?? null : null),
    [selectedOriginId, summary.located],
  );
  const showProvinces = shouldShowProvinceLayer(view.scale);

  const orgLocation = data?.orgLocation;
  const orgPoint = useMemo(() => {
    if (!orgLocation) return null;
    const { latitude, longitude, label } = orgLocation;
    const xy = projection([longitude, latitude]);
    if (!xy) return null;
    return {
      lonLat: [longitude, latitude] as [number, number],
      xy,
      label,
    };
  }, [orgLocation, projection]);

  const zoomAt = (factor: number, cx = MAP_W / 2, cy = MAP_H / 2) => {
    setView((v) => {
      const next = clampScale(v.scale * factor);
      const ratio = next / v.scale;
      return {
        scale: next,
        x: cx - (cx - v.x) * ratio,
        y: cy - (cy - v.y) * ratio,
      };
    });
  };

  const focusCountry = (centroid: [number, number], targetScale = 6.5) => {
    if (Number.isNaN(centroid[0]) || Number.isNaN(centroid[1])) return;
    setView({
      scale: targetScale,
      x: MAP_W / 2 - centroid[0] * targetScale,
      y: MAP_H / 2 - centroid[1] * targetScale,
    });
  };

  const resetView = () => setView({ scale: 1, x: 0, y: 0 });

  const onWheel: React.WheelEventHandler<SVGSVGElement> = (e) => {
    e.preventDefault();
    const rect = svgRef.current?.getBoundingClientRect();
    if (!rect) return;
    const px = ((e.clientX - rect.left) / rect.width) * MAP_W;
    const py = ((e.clientY - rect.top) / rect.height) * MAP_H;
    zoomAt(e.deltaY < 0 ? 1.25 : 0.8, px, py);
  };

  const onPointerDown: React.PointerEventHandler<SVGSVGElement> = (e) => {
    if ((e.target as HTMLElement).closest('[data-pin]')) return;
    dragFrom.current = { x: e.clientX, y: e.clientY };
    setDragging(true);
  };

  const onPointerMove: React.PointerEventHandler<SVGSVGElement> = (e) => {
    if (!dragFrom.current) return;
    const rect = svgRef.current?.getBoundingClientRect();
    const scaleX = rect ? MAP_W / rect.width : 1;
    const scaleY = rect ? MAP_H / rect.height : 1;
    const dx = (e.clientX - dragFrom.current.x) * scaleX;
    const dy = (e.clientY - dragFrom.current.y) * scaleY;
    dragFrom.current = { x: e.clientX, y: e.clientY };
    setView((v) => ({ ...v, x: v.x + dx, y: v.y + dy }));
  };

  const endDrag = () => {
    dragFrom.current = null;
    setDragging(false);
  };

  return (
    <div className="flex flex-col gap-2">
      {/* Attack category tabs + GeoIP status */}
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex flex-wrap items-center gap-1.5" role="tablist" aria-label={isTh ? 'ประเภทการโจมตี' : 'Attack categories'}>
          {CATEGORY_TABS.map((tab) => (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={category === tab.id}
              onClick={() => setCategory(tab.id)}
              className={`px-2.5 py-1 rounded-[3px] border text-[11px] font-medium cursor-pointer transition-colors ${
                category === tab.id
                  ? 'bg-[var(--accent-dispatch)]/15 border-[var(--accent-dispatch)] text-[var(--ink-primary)]'
                  : 'bg-[var(--bg-elevated)] border-[var(--border-hairline)] text-[var(--ink-muted)] hover:text-[var(--ink-primary)]'
              }`}
            >
              {isTh ? tab.th : tab.en}
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-2 text-[11px]">
          <span
            className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-[3px] border ${
              data?.geoAvailable
                ? 'border-[var(--state-verified)]/40 text-[var(--state-verified)] bg-[var(--state-verified)]/10'
                : 'border-[var(--border-strong)] text-[var(--ink-muted)] bg-[var(--bg-elevated)]'
            }`}
          >
            <Globe className="w-3 h-3" />
            {data?.geoAvailable
              ? isTh
                ? 'Offline GeoLite2 (.mmdb) พร้อมใช้งาน'
                : 'Offline GeoLite2 (.mmdb) active'
              : isTh
                ? 'ยังไม่ได้โหลดไฟล์ .mmdb'
                : 'GeoIP DB (.mmdb) not loaded'}
          </span>
          <span className="text-[var(--ink-muted)]">
            {isTh
              ? `ระบุพิกัด ${summary.located.length} · LAN/Private ${summary.privateIpCount}`
              : `Located ${summary.located.length} · Private ${summary.privateIpCount}`}
          </span>
        </div>
      </div>

      {/* Cartographic Map Canvas */}
      <div
        className={`relative rounded-[4px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] overflow-hidden ${
          compact ? 'h-[360px]' : 'h-[480px]'
        }`}
      >
        <svg
          ref={svgRef}
          viewBox={`0 0 ${MAP_W} ${MAP_H}`}
          className={`w-full h-full select-none ${dragging ? 'cursor-grabbing' : 'cursor-grab'}`}
          onWheel={onWheel}
          onPointerDown={onPointerDown}
          onPointerMove={onPointerMove}
          onPointerUp={endDrag}
          onPointerLeave={endDrag}
        >
          <g transform={`translate(${view.x} ${view.y}) scale(${view.scale})`}>
            <path d={graticulePath} fill="none" stroke="var(--border-hairline)" strokeWidth={0.5 / view.scale} opacity={0.4} />

            {/* Natural Earth countries */}
            {countryPaths.map((c) => (
              <path
                key={c.key}
                d={c.d}
                fill="var(--bg-elevated)"
                stroke="var(--border-strong)"
                strokeWidth={0.6 / view.scale}
                className="hover:fill-[var(--border-hairline)] transition-colors"
                onDoubleClick={() => focusCountry(c.centroid)}
              >
                {c.name && <title>{c.name}</title>}
              </path>
            ))}

            {/* Semantic Zoom: Thailand 77 Provinces appear automatically when zoomed in */}
            {showProvinces &&
              provincePaths.map((p) => (
                <path
                  key={p.key}
                  d={p.d}
                  fill="var(--bg-surface)"
                  fillOpacity={0.55}
                  stroke="var(--accent-dispatch)"
                  strokeOpacity={0.45}
                  strokeWidth={0.5 / view.scale}
                >
                  {p.name && <title>{p.name}</title>}
                </path>
              ))}

            {/* Great-Circle Attack Arcs (only when deployment configures OrgLocation) */}
            {orgPoint &&
              summary.located.map((item) => {
                const lon = item.geo.longitude!;
                const lat = item.geo.latitude!;
                const arcPath = buildSphericalArcPath([lon, lat], orgPoint.lonLat, (line) => pathGen(line));
                if (!arcPath) return null;
                const col = sevColor(item.node.riskLevel);
                return (
                  <path
                    key={`arc-${item.node.id}`}
                    d={arcPath}
                    fill="none"
                    stroke={col}
                    strokeWidth={1.6 / Math.sqrt(view.scale)}
                    strokeDasharray={`${5 / Math.sqrt(view.scale)} ${4 / Math.sqrt(view.scale)}`}
                    opacity={0.78}
                  />
                );
              })}

            {/* Organization SOC Anchor */}
            {orgPoint && (
              <g transform={`translate(${orgPoint.xy[0]} ${orgPoint.xy[1]})`}>
                <title>{orgPoint.label}</title>
                <circle r={7 / Math.sqrt(view.scale)} fill="var(--state-verified)" fillOpacity={0.22} stroke="var(--state-verified)" strokeWidth={1.5 / view.scale} />
                <circle r={3 / Math.sqrt(view.scale)} fill="var(--state-verified)" />
              </g>
            )}

            {/* Attacker Geo Pins */}
            {summary.located.map((item) => {
              const pt = projection([item.geo.longitude!, item.geo.latitude!]);
              if (!pt) return null;
              const col = sevColor(item.node.riskLevel);
              const isSel = selectedOrigin?.node.id === item.node.id;
              const r = (4 + Math.min(6, Math.log2(item.eventCount + 1))) / Math.sqrt(view.scale);
              return (
                <g
                  key={`pin-${item.node.id}`}
                  data-pin="1"
                  role="button"
                  tabIndex={0}
                  aria-label={`${item.node.label} (${item.geo.countryName ?? item.geo.countryIso ?? 'Unknown'}) — ${item.eventCount} events`}
                  transform={`translate(${pt[0]} ${pt[1]})`}
                  className="cursor-pointer outline-none"
                  onClick={() => setSelectedOriginId(item.node.id)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      setSelectedOriginId(item.node.id);
                    }
                  }}
                >
                  <circle r={r * 1.9} fill={col} fillOpacity={0.18} />
                  <circle
                    r={r}
                    fill={col}
                    stroke={isSel ? 'var(--ink-primary)' : 'var(--bg-canvas)'}
                    strokeWidth={(isSel ? 2 : 1) / Math.sqrt(view.scale)}
                  />
                </g>
              );
            })}
          </g>
        </svg>

        {/* Zoom controls & semantic zoom hint */}
        <div className="absolute top-2.5 right-2.5 flex items-center gap-1 bg-[var(--bg-surface)]/90 border border-[var(--border-hairline)] rounded-[4px] p-1">
          <button
            type="button"
            onClick={() => zoomAt(1 / 1.4)}
            title={isTh ? 'ซูมออก' : 'Zoom out'}
            className="p-1 rounded-[3px] hover:bg-[var(--bg-elevated)] text-[var(--ink-primary)] cursor-pointer"
          >
            <Minus className="w-3.5 h-3.5" />
          </button>
          <span className="px-1.5 text-[11px] font-mono text-[var(--ink-muted)]">{view.scale.toFixed(1)}x</span>
          <button
            type="button"
            onClick={() => zoomAt(1.4)}
            title={isTh ? 'ซูมเข้า' : 'Zoom in'}
            className="p-1 rounded-[3px] hover:bg-[var(--bg-elevated)] text-[var(--ink-primary)] cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" />
          </button>
          <button
            type="button"
            onClick={resetView}
            title={isTh ? 'รีเซ็ตมุมมอง' : 'Reset view'}
            className="p-1 rounded-[3px] hover:bg-[var(--bg-elevated)] text-[var(--ink-primary)] cursor-pointer"
          >
            <RotateCcw className="w-3.5 h-3.5" />
          </button>
        </div>

        <div className="absolute bottom-2.5 left-2.5 px-2 py-1 rounded-[3px] bg-[var(--bg-surface)]/90 border border-[var(--border-hairline)] text-[10px] text-[var(--ink-muted)]">
          {showProvinces
            ? isTh
              ? 'กำลังแสดงขอบเขต 77 จังหวัด (Semantic Zoom)'
              : '77-Province layer active (Semantic Zoom)'
            : isTh
              ? `Scroll หรือดับเบิลคลิกประเทศ (ซูม ≥ ${PROVINCE_ZOOM_THRESHOLD}x เพื่อดูระดับจังหวัด)`
              : `Scroll or double-click country (zoom ≥ ${PROVINCE_ZOOM_THRESHOLD}x for province borders)`}
        </div>

        {/* Empty / No GeoIP notice */}
        {summary.located.length === 0 && (
          <div className="absolute inset-0 pointer-events-none flex items-center justify-center">
            <div className="px-4 py-2.5 rounded-[4px] bg-[var(--bg-surface)]/92 border border-[var(--border-strong)] text-center max-w-sm">
              <div className="flex items-center justify-center gap-1.5 text-xs font-semibold text-[var(--ink-primary)]">
                <ShieldAlert className="w-4 h-4 text-[var(--accent-dispatch)]" />
                {isTh ? 'ยังไม่มีข้อมูลพิกัดโจมตีภายนอก' : 'No geo-located external attack origins'}
              </div>
              <p className="text-[11px] text-[var(--ink-muted)] mt-1">
                {data?.geoAvailable
                  ? isTh
                    ? 'ทราฟฟิกที่ตรวจจับได้ในขณะนี้เป็น IP ภายใน (Private/LAN) หรือยังไม่มีเหตุการณ์ในหมวดนี้'
                    : 'Current events are private/LAN IPs or no events match this attack category.'
                  : isTh
                    ? 'ตั้งค่า Siem:GeoIp:DatabasePath ชี้ไปยังไฟล์ GeoLite2-City.mmdb เพื่อแสดงพิกัดประเทศและจังหวัดแบบ Offline'
                    : 'Configure Siem:GeoIp:DatabasePath to a GeoLite2-City.mmdb file for offline country & province mapping.'}
              </p>
            </div>
          </div>
        )}

        {/* Selected Origin Inspector Drawer */}
        {selectedOrigin && (
          <div className="absolute top-2.5 left-2.5 w-64 rounded-[4px] bg-[var(--bg-surface)]/95 border border-[var(--border-strong)] p-3 text-xs shadow-lg">
            <div className="flex items-start justify-between gap-2">
              <div>
                <div className="font-semibold text-[var(--ink-primary)]">{selectedOrigin.node.label}</div>
                <div className="text-[11px] text-[var(--ink-muted)]">
                  {[selectedOrigin.geo.city, selectedOrigin.geo.province, selectedOrigin.geo.countryName]
                    .filter(Boolean)
                    .join(', ') || selectedOrigin.geo.countryIso || 'Unknown'}
                </div>
              </div>
              <button
                type="button"
                onClick={() => setSelectedOriginId(null)}
                className="p-0.5 text-[var(--ink-muted)] hover:text-[var(--ink-primary)] cursor-pointer"
                aria-label="Close"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
            <div className="mt-2 space-y-1 text-[11px] border-t border-[var(--border-hairline)] pt-2">
              <div className="flex justify-between">
                <span className="text-[var(--ink-muted)]">{isTh ? 'ความรุนแรง' : 'Severity'}</span>
                <span className="font-semibold">{selectedOrigin.node.riskLevel}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-[var(--ink-muted)]">{isTh ? 'จำนวนเหตุการณ์' : 'Events'}</span>
                <span className="font-mono">{selectedOrigin.eventCount}</span>
              </div>
              {selectedOrigin.geo.asn && (
                <div className="flex justify-between gap-2">
                  <span className="text-[var(--ink-muted)]">ASN</span>
                  <span className="truncate text-right">{selectedOrigin.geo.asn}</span>
                </div>
              )}
              {selectedOrigin.techniques.length > 0 && (
                <div className="pt-1">
                  <div className="text-[var(--ink-muted)]">MITRE</div>
                  <div className="text-[var(--ink-primary)] truncate">{selectedOrigin.techniques.join(', ')}</div>
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
