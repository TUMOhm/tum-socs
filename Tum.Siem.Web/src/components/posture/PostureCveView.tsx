// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useState, useEffect, useCallback } from 'react';
import { formatTimestamp } from '../../utils/dateFormat';
import {
  ShieldCheck,
  Bug,
  RefreshCw,
  Plus,
  Trash2,
  Search,
  ExternalLink,
  AlertTriangle,
  Database,
} from 'lucide-react';
import {
  phase3Api,
  Phase3ApiError,
  type ScaBaselineReport,
  type PackageCoordinate,
  type CveScanResponse,
} from '../../api/phase3Api';
import {
  endpointDepthApi,
  type FleetVulnerabilitySummaryResponse,
} from '../../api/endpointDepthApi';
import { operationsApi, type AgentItem } from '../../api/operationsApi';
import type { SystemStatus } from '../../types/siem';
import type { UserProfile } from '../../types/auth';
import type { Language } from '../../i18n/translations';
import { getQueryParam, setQueryParam } from '../../utils/router';
import { hasPermission, PERMISSIONS } from '../../utils/permissions';
import { KevUrgentQueuePanel } from './KevUrgentQueuePanel';

interface PostureCveViewProps {
  lang: Language;
  status: SystemStatus | null;
  user?: UserProfile | null;
}

type PosturePanel = 'sca' | 'cve' | 'fleet-cve';
type ScaFilter = 'All' | 'Pass' | 'Warning' | 'Fail';

const ECOSYSTEMS = ['NuGet', 'npm', 'PyPI', 'Go', 'Maven', 'Debian', 'Alpine', 'Ubuntu', 'crates.io'];

const INITIAL_PACKAGES: PackageCoordinate[] = [
  { ecosystem: 'NuGet', name: 'Npgsql', version: '8.0.6' },
  { ecosystem: 'npm', name: 'lodash', version: '4.17.20' },
  { ecosystem: 'PyPI', name: 'requests', version: '2.19.0' },
];

function getInitialPanel(): PosturePanel {
  const p = getQueryParam('panel');
  if (p === 'cve' || p === 'fleet-cve') return p;
  return 'sca';
}

function getStatusStampClass(status: string): string {
  const normalized = status.toLowerCase();
  if (normalized === 'pass') return 'stamp-verified';
  if (normalized === 'warning') return 'stamp-warning';
  return 'stamp-critical';
}

function getSeverityStampClass(sev: string): string {
  const s = sev.toUpperCase();
  if (s === 'CRITICAL' || s === 'HIGH') return 'stamp-critical';
  if (s === 'MEDIUM' || s === 'MODERATE') return 'stamp-warning';
  if (s === 'LOW') return 'stamp-info';
  return 'stamp-info';
}

export const PostureCveView: React.FC<PostureCveViewProps> = ({ lang, status, user = null }) => {
  const canScanPosture = hasPermission(user, PERMISSIONS.POSTURE_SCAN);
  const [panel, setPanel] = useState<PosturePanel>(() => getInitialPanel());

  // SCA state
  const [scaReport, setScaReport] = useState<ScaBaselineReport | null>(null);
  const [loadingSca, setLoadingSca] = useState<boolean>(true);
  const [scaError, setScaError] = useState<string | null>(null);
  const [scaFilter, setScaFilter] = useState<ScaFilter>('All');

  // CVE state
  const [packages, setPackages] = useState<PackageCoordinate[]>(INITIAL_PACKAGES);
  const [scanningCve, setScanningCve] = useState<boolean>(false);
  const [cveError, setCveError] = useState<{ message: string; code?: string } | null>(null);
  const [cveResult, setCveResult] = useState<CveScanResponse | null>(null);

  // Fleet CVE state
  const [fleetCve, setFleetCve] = useState<FleetVulnerabilitySummaryResponse | null>(null);
  const [fleetAgents, setFleetAgents] = useState<AgentItem[]>([]);
  const [loadingFleet, setLoadingFleet] = useState<boolean>(false);
  const [scanningAgentId, setScanningAgentId] = useState<string | null>(null);
  const [fleetCveError, setFleetCveError] = useState<string | null>(null);
  const [kevRefresh, setKevRefresh] = useState(0);

  const loadFleetCve = useCallback(async () => {
    setLoadingFleet(true);
    setFleetCveError(null);
    try {
      const [vulnData, agentsData] = await Promise.all([
        endpointDepthApi.getFleetVulnerabilities(),
        operationsApi.getAgents().catch(() => ({ agents: [] as AgentItem[] })),
      ]);
      setFleetCve(vulnData);
      setFleetAgents(agentsData.agents ?? []);
      setKevRefresh((k) => k + 1);   // new findings: the KEV queue reloads too
    } catch (err) {
      setFleetCveError(err instanceof Error ? err.message : 'Unable to load fleet vulnerabilities');
    } finally {
      setLoadingFleet(false);
    }
  }, []);

  const handleScanSingleAgent = async (agentId: string) => {
    setScanningAgentId(agentId);
    setFleetCveError(null);
    try {
      await endpointDepthApi.scanAgentVulnerabilities(agentId);
      await loadFleetCve();
    } catch (err) {
      setFleetCveError(err instanceof Error ? err.message : 'Agent CVE scan failed');
    } finally {
      setScanningAgentId(null);
    }
  };

  const loadSca = useCallback(async () => {
    setLoadingSca(true);
    setScaError(null);
    try {
      const report = await phase3Api.getScaBaseline();
      setScaReport(report);
    } catch (err) {
      setScaError(err instanceof Error ? err.message : 'Failed to load SCA baseline');
    } finally {
      setLoadingSca(false);
    }
  }, []);

  useEffect(() => {
    const timer = setTimeout(() => {
      void loadSca();
    }, 0);
    return () => clearTimeout(timer);
  }, [loadSca]);

  const handlePanelChange = (next: PosturePanel) => {
    setPanel(next);
    setQueryParam('panel', next);
    if (next === 'fleet-cve' && !fleetCve && !loadingFleet) {
      void loadFleetCve();
    }
  };

  useEffect(() => {
    if (panel === 'fleet-cve') {
      const timer = setTimeout(() => {
        void loadFleetCve();
      }, 0);
      return () => clearTimeout(timer);
    }
    return undefined;
  }, [panel, loadFleetCve]);

  const handleAddPackage = () => {
    setPackages((prev) => [...prev, { ecosystem: 'NuGet', name: '', version: '' }]);
  };

  const handleUpdatePackage = (index: number, field: keyof PackageCoordinate, value: string) => {
    setPackages((prev) =>
      prev.map((pkg, i) => (i === index ? { ...pkg, [field]: value } : pkg)),
    );
  };

  const handleRemovePackage = (index: number) => {
    setPackages((prev) => prev.filter((_, i) => i !== index));
  };

  const handleScanCves = async (e: React.FormEvent) => {
    e.preventDefault();
    const validPackages = packages
      .map((p) => ({
        ecosystem: p.ecosystem.trim(),
        name: p.name.trim(),
        version: p.version.trim(),
      }))
      .filter((p) => p.ecosystem && p.name && p.version);

    if (validPackages.length === 0) return;

    setScanningCve(true);
    setCveError(null);
    try {
      const res = await phase3Api.scanCves(validPackages);
      setCveResult(res);
    } catch (err) {
      setCveResult(null);
      if (err instanceof Phase3ApiError) {
        setCveError({ message: err.message, code: err.errorCode });
      } else {
        setCveError({ message: err instanceof Error ? err.message : 'CVE scan failed' });
      }
    } finally {
      setScanningCve(false);
    }
  };

  const filteredControls = (scaReport?.controls ?? []).filter((c) =>
    scaFilter === 'All' ? true : c.status.toLowerCase() === scaFilter.toLowerCase(),
  );

  return (
    <div className="space-y-5">
      <KevUrgentQueuePanel isTh={lang === 'th'} refreshKey={kevRefresh} />

      {/* KPI Summary Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-px bg-[var(--border-hairline)] border border-[var(--border-hairline)] rounded-[3px] overflow-hidden">
        <div className="dispatch-surface p-4">
          <div className="text-[11px] uppercase tracking-wider text-[var(--ink-muted)] font-semibold">
            {lang === 'th' ? 'คะแนนความแข็งแกร่ง (SCA)' : 'SCA Baseline Score'}
          </div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="text-2xl font-semibold font-tabular text-[var(--ink-primary)]">
              {scaReport ? `${scaReport.complianceScorePercent.toFixed(1)}%` : loadingSca ? '—' : 'N/A'}
            </span>
            {scaReport && (
              <span className={`stamp ${getStatusStampClass(scaReport.overallStatus)}`}>
                {scaReport.overallStatus.toUpperCase()}
              </span>
            )}
          </div>
          <div className="mt-1 text-xs text-[var(--ink-secondary)] font-tabular">
            {scaReport
              ? `${scaReport.passedCount} Pass / ${scaReport.warningCount} Warn / ${scaReport.failedCount} Fail`
              : '—'}
          </div>
        </div>

        <div className="dispatch-surface p-4">
          <div className="text-[11px] uppercase tracking-wider text-[var(--ink-muted)] font-semibold">
            {lang === 'th' ? 'ฐานข้อมูล Control Plane' : 'Control-Plane Backend'}
          </div>
          <div className="mt-1.5 flex items-center gap-2">
            <Database className="w-4 h-4 text-[var(--accent-dispatch)] shrink-0" />
            <span className="text-sm font-semibold font-tabular text-[var(--ink-primary)] truncate">
              {status?.controlPlaneBackend ?? 'LocalJsonStorage'}
            </span>
          </div>
          <div className="mt-1.5">
            <span className={`stamp ${status?.controlPlaneHealthy === false ? 'stamp-critical' : 'stamp-verified'}`}>
              {status?.controlPlaneHealthy === false ? 'UNHEALTHY' : 'HEALTHY'}
            </span>
          </div>
        </div>

        <div className="dispatch-surface p-4">
          <div className="text-[11px] uppercase tracking-wider text-[var(--ink-muted)] font-semibold">
            {lang === 'th' ? 'โฮสต์ที่ประเมิน' : 'Evaluated Host'}
          </div>
          <div className="mt-1.5 text-sm font-semibold font-tabular text-[var(--ink-primary)] truncate">
            {scaReport?.hostname ?? '—'}
          </div>
          <div className="mt-1 text-xs text-[var(--ink-secondary)] truncate" title={scaReport?.osDescription}>
            {scaReport?.osDescription ?? '—'}
          </div>
        </div>

        <div className="dispatch-surface p-4">
          <div className="text-[11px] uppercase tracking-wider text-[var(--ink-muted)] font-semibold">
            {lang === 'th' ? 'ช่องโหว่ที่พบล่าสุด (OSV.dev)' : 'Latest CVE Scan (OSV.dev)'}
          </div>
          <div className="mt-1.5 text-2xl font-semibold font-tabular text-[var(--ink-primary)]">
            {cveResult ? cveResult.totalVulnerabilitiesFound : '—'}
          </div>
          <div className="mt-1 text-xs text-[var(--ink-secondary)]">
            {cveResult
              ? `${cveResult.vulnerablePackagesCount}/${cveResult.totalPackagesScanned} ${lang === 'th' ? 'แพ็กเกจมีช่องโหว่' : 'vulnerable packages'}`
              : lang === 'th'
                ? 'ยังไม่ได้สแกนในเซสชันนี้'
                : 'No scan executed yet'}
          </div>
        </div>
      </div>

      {/* Sub-navigation */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--border-hairline)] pb-3">
        <div className="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            onClick={() => handlePanelChange('sca')}
            className={`inline-flex items-center gap-2 px-3 py-1.5 rounded-[3px] text-xs font-medium cursor-pointer border ${
              panel === 'sca'
                ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)] border-[var(--border-strong)]'
                : 'bg-[var(--bg-surface)] text-[var(--ink-secondary)] border-[var(--border-hairline)] hover:text-[var(--ink-primary)]'
            }`}
          >
            <ShieldCheck className="w-3.5 h-3.5" />
            <span>{lang === 'th' ? 'ตรวจความแข็งแกร่งระบบ (SCA Baseline)' : 'SCA Baseline Assessment'}</span>
          </button>

          <button
            type="button"
            onClick={() => handlePanelChange('cve')}
            className={`inline-flex items-center gap-2 px-3 py-1.5 rounded-[3px] text-xs font-medium cursor-pointer border ${
              panel === 'cve'
                ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)] border-[var(--border-strong)]'
                : 'bg-[var(--bg-surface)] text-[var(--ink-secondary)] border-[var(--border-hairline)] hover:text-[var(--ink-primary)]'
            }`}
          >
            <Bug className="w-3.5 h-3.5" />
            <span>{lang === 'th' ? 'สแกนช่องโหว่ CVE (OSV.dev Live)' : 'CVE Vulnerability Scanner (OSV.dev)'}</span>
          </button>

          <button
            type="button"
            onClick={() => handlePanelChange('fleet-cve')}
            className={`inline-flex items-center gap-2 px-3 py-1.5 rounded-[3px] text-xs font-medium cursor-pointer border ${
              panel === 'fleet-cve'
                ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)] border-[var(--border-strong)]'
                : 'bg-[var(--bg-surface)] text-[var(--ink-secondary)] border-[var(--border-hairline)] hover:text-[var(--ink-primary)]'
            }`}
          >
            <Database className="w-3.5 h-3.5" />
            <span>
              {lang === 'th'
                ? `ช่องโหว่ระดับฝูงเครื่อง (${fleetCve?.totalFindings ?? 0})`
                : `Fleet Vulnerability Inventory (${fleetCve?.totalFindings ?? 0})`}
            </span>
          </button>
        </div>

        {panel === 'sca' && (
          <button
            type="button"
            onClick={() => void loadSca()}
            disabled={loadingSca}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[3px] text-xs font-medium bg-[var(--bg-surface)] hover:bg-[var(--bg-elevated)] border border-[var(--border-hairline)] text-[var(--ink-secondary)] hover:text-[var(--ink-primary)] cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loadingSca ? 'animate-spin' : ''}`} />
            <span>{lang === 'th' ? 'ประเมินใหม่' : 'Re-evaluate SCA'}</span>
          </button>
        )}
      </div>

      {/* PANEL 1: SCA Baseline */}
      {panel === 'sca' && (
        <div className="space-y-4">
          {scaError && (
            <div className="px-3.5 py-2.5 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs">
              {scaError}
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-1.5">
              {(['All', 'Pass', 'Warning', 'Fail'] as ScaFilter[]).map((f) => (
                <button
                  key={f}
                  type="button"
                  onClick={() => setScaFilter(f)}
                  className={`px-2.5 py-1 rounded-[3px] text-xs font-tabular cursor-pointer border ${
                    scaFilter === f
                      ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)] border-[var(--border-strong)]'
                      : 'bg-[var(--bg-surface)] text-[var(--ink-secondary)] border-[var(--border-hairline)]'
                  }`}
                >
                  {f}
                </button>
              ))}
            </div>
            {scaReport && (
              <span className="text-[11px] font-tabular text-[var(--ink-muted)]">
                {lang === 'th' ? 'ประเมินล่าสุด:' : 'Evaluated:'}{' '}
                {formatTimestamp(scaReport.evaluatedAtUtc)}
              </span>
            )}
          </div>

          <div className="dispatch-surface border border-[var(--border-hairline)] rounded-[3px] overflow-hidden">
            <div role="region" aria-label="Fleet posture summary table" tabIndex={0} className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="bg-[var(--bg-well)] border-b border-[var(--border-hairline)] text-[var(--ink-muted)]">
                    <th className="py-2.5 px-4 font-medium">Control</th>
                    <th className="py-2.5 px-4 font-medium">Status</th>
                    <th className="py-2.5 px-4 font-medium">Standard</th>
                    <th className="py-2.5 px-4 font-medium">Live Evidence</th>
                    <th className="py-2.5 px-4 font-medium">Remediation</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-hairline)]">
                  {filteredControls.map((ctrl) => (
                    <tr key={ctrl.controlId}>
                      <td className="py-3 px-4 align-top">
                        <div className="font-tabular font-semibold text-[var(--ink-primary)] whitespace-nowrap">
                          {ctrl.controlId}
                        </div>
                        <div className="text-[var(--ink-secondary)] mt-0.5">{ctrl.title}</div>
                        <div className="text-[11px] text-[var(--ink-muted)] mt-0.5">{ctrl.category}</div>
                      </td>
                      <td className="py-3 px-4 align-top whitespace-nowrap">
                        <span className={`stamp ${getStatusStampClass(ctrl.status)}`}>
                          {ctrl.status.toUpperCase()}
                        </span>
                      </td>
                      <td className="py-3 px-4 align-top font-tabular text-[11px] text-[var(--ink-secondary)] whitespace-nowrap">
                        {ctrl.standardReference}
                      </td>
                      <td className="py-3 px-4 align-top font-tabular text-[var(--ink-primary)] max-w-md break-words">
                        {ctrl.evidence}
                      </td>
                      <td className="py-3 px-4 align-top text-[var(--ink-secondary)] max-w-md">
                        {ctrl.remediation}
                      </td>
                    </tr>
                  ))}
                  {!loadingSca && filteredControls.length === 0 && (
                    <tr>
                      <td colSpan={5} className="py-8 text-center text-[var(--ink-muted)]">
                        {lang === 'th' ? 'ไม่พบรายการที่ตรงกับตัวกรอง' : 'No controls match the selected filter.'}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* PANEL 2: OSV.dev CVE Scanner */}
      {panel === 'cve' && (
        <div className="space-y-4">
          <form
            onSubmit={handleScanCves}
            className="dispatch-surface border border-[var(--border-hairline)] rounded-[3px] p-4 space-y-4"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
                  {lang === 'th' ? 'ตรวจสอบช่องโหว่แพ็กเกจแบบสดผ่าน OSV.dev API' : 'Live Package CVE Correlation (OSV.dev)'}
                </h2>
                <p className="text-xs text-[var(--ink-secondary)] mt-0.5">
                  {lang === 'th'
                    ? 'ส่งรายการ Ecosystem / Package / Version สูงสุด 100 รายการ เพื่อตรวจสอบกับ api.osv.dev แบบ Fail-Closed'
                    : 'Submit up to 100 package coordinates to correlate against api.osv.dev (fails closed with HTTP 503 if offline).'}
                </p>
              </div>
              {canScanPosture && (
                <button
                  type="button"
                  onClick={handleAddPackage}
                  disabled={packages.length >= 100}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[3px] text-xs font-medium bg-[var(--bg-well)] hover:bg-[var(--bg-elevated)] border border-[var(--border-hairline)] text-[var(--ink-primary)] cursor-pointer disabled:opacity-50"
                >
                  <Plus className="w-3.5 h-3.5" />
                  <span>{lang === 'th' ? 'เพิ่มแพ็กเกจ' : 'Add Package'}</span>
                </button>
              )}
            </div>

            {!canScanPosture && (
              <div className="px-3.5 py-2.5 rounded-[3px] bg-[var(--state-warning-tint)] border border-[var(--state-warning-border)] text-[var(--state-warning)] text-xs font-tabular">
                {lang === 'th'
                  ? 'โหมดอ่านอย่างเดียว (posture:read) — ต้องมีสิทธิ์ posture:scan เพื่อสั่งสแกนช่องโหว่ CVE กับ OSV.dev'
                  : 'Read-only mode (posture:read) — posture:scan permission is required to execute live OSV.dev CVE scans.'}
              </div>
            )}

            <div className="space-y-2">
              {packages.map((pkg, idx) => (
                <div key={idx} className="grid grid-cols-1 sm:grid-cols-12 gap-2 items-center">
                  <select
                    aria-label={`Ecosystem ${idx + 1}`}
                    value={pkg.ecosystem}
                    disabled={!canScanPosture}
                    onChange={(e) => handleUpdatePackage(idx, 'ecosystem', e.target.value)}
                    className="sm:col-span-3 px-2.5 py-2 rounded-[3px] text-xs font-tabular bg-[var(--bg-well)] border border-[var(--border-hairline)] text-[var(--ink-primary)] disabled:opacity-60"
                  >
                    {ECOSYSTEMS.map((eco) => (
                      <option key={eco} value={eco}>
                        {eco}
                      </option>
                    ))}
                  </select>
                  <input
                    type="text"
                    aria-label={`Package name ${idx + 1}`}
                    value={pkg.name}
                    disabled={!canScanPosture}
                    onChange={(e) => handleUpdatePackage(idx, 'name', e.target.value)}
                    placeholder="Package name (e.g. Npgsql, lodash)"
                    className="sm:col-span-5 px-3 py-2 rounded-[3px] text-xs font-tabular bg-[var(--bg-well)] border border-[var(--border-hairline)] text-[var(--ink-primary)] disabled:opacity-60"
                  />
                  <input
                    type="text"
                    aria-label={`Package version ${idx + 1}`}
                    value={pkg.version}
                    disabled={!canScanPosture}
                    onChange={(e) => handleUpdatePackage(idx, 'version', e.target.value)}
                    placeholder="Version (e.g. 8.0.6)"
                    className="sm:col-span-3 px-3 py-2 rounded-[3px] text-xs font-tabular bg-[var(--bg-well)] border border-[var(--border-hairline)] text-[var(--ink-primary)] disabled:opacity-60"
                  />
                  {canScanPosture && (
                    <button
                      type="button"
                      onClick={() => handleRemovePackage(idx)}
                      disabled={packages.length <= 1}
                      aria-label="Remove package row"
                      className="sm:col-span-1 inline-flex items-center justify-center p-2 rounded-[3px] bg-[var(--bg-well)] hover:bg-[var(--state-critical-tint)] hover:text-[var(--state-critical)] border border-[var(--border-hairline)] text-[var(--ink-muted)] cursor-pointer disabled:opacity-40"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>
              ))}
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-[var(--border-hairline)]">
              <span className="text-[11px] text-[var(--ink-muted)] font-tabular">
                Endpoint: POST /api/posture/cve/scan → https://api.osv.dev/v1/querybatch
              </span>
              {canScanPosture && (
                <button
                  type="submit"
                  disabled={scanningCve}
                  className="inline-flex items-center gap-2 px-4 py-2 rounded-[3px] text-xs font-semibold bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] cursor-pointer disabled:opacity-50"
                >
                  <Search className="w-3.5 h-3.5" />
                  <span>
                    {scanningCve
                      ? lang === 'th'
                        ? 'กำลังตรวจสอบกับ OSV.dev...'
                        : 'Querying OSV.dev...'
                      : lang === 'th'
                        ? 'เริ่มสแกนช่องโหว่ (Scan CVEs)'
                        : 'Run CVE Scan'}
                  </span>
                </button>
              )}
            </div>

            {cveError && (
              <div className="px-3.5 py-2.5 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs flex items-start gap-2">
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                <div>
                  <div className="font-semibold font-tabular">
                    {cveError.code ? `${cveError.code} — ` : ''}
                    {lang === 'th' ? 'ไม่สามารถเชื่อมต่อฐานข้อมูลช่องโหว่ OSV.dev ได้ (Fail-Closed)' : 'OSV.dev Scan Failed Closed'}
                  </div>
                  <div className="mt-0.5">{cveError.message}</div>
                </div>
              </div>
            )}
          </form>

          {cveResult && (
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-tabular text-[var(--ink-secondary)]">
                <span>
                  {lang === 'th' ? 'แหล่งข้อมูล:' : 'Source:'} <strong className="text-[var(--ink-primary)]">{cveResult.dataSource}</strong>
                </span>
                <span>
                  {formatTimestamp(cveResult.scannedAtUtc)}
                </span>
              </div>

              {cveResult.results.map((pkg) => (
                <div
                  key={`${pkg.ecosystem}:${pkg.name}:${pkg.version}`}
                  className="dispatch-surface border border-[var(--border-hairline)] rounded-[3px] overflow-hidden"
                >
                  <div className="px-4 py-3 border-b border-[var(--border-hairline)] flex flex-wrap items-center justify-between gap-2 bg-[var(--bg-well)]">
                    <div className="flex items-center gap-2 font-tabular text-xs">
                      <span className="stamp stamp-info">{pkg.ecosystem}</span>
                      <span className="font-semibold text-[var(--ink-primary)]">{pkg.name}</span>
                      <span className="text-[var(--ink-muted)]">@{pkg.version}</span>
                    </div>
                    <span className={`stamp ${pkg.vulnerabilityCount > 0 ? 'stamp-critical' : 'stamp-verified'}`}>
                      {pkg.vulnerabilityCount > 0
                        ? `${pkg.vulnerabilityCount} VULNERABILITIES`
                        : 'NO KNOWN CVES'}
                    </span>
                  </div>

                  {pkg.vulnerabilities.length > 0 && (
                    <div className="divide-y divide-[var(--border-hairline)]">
                      {pkg.vulnerabilities.map((v) => (
                        <div key={v.id} className="p-4 space-y-1.5">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="font-tabular font-semibold text-xs text-[var(--ink-primary)]">
                                {v.id}
                              </span>
                              <span className={`stamp ${getSeverityStampClass(v.severity)}`}>
                                {v.severity}
                                {v.cvssScore ? ` (${v.cvssScore})` : ''}
                              </span>
                              {v.aliases.map((alias) => (
                                <span
                                  key={alias}
                                  className="px-1.5 py-0.5 rounded-[2px] bg-[var(--bg-well)] border border-[var(--border-hairline)] font-tabular text-[11px] text-[var(--ink-secondary)]"
                                >
                                  {alias}
                                </span>
                              ))}
                            </div>
                            {v.referenceUrl && (
                              <a
                                href={v.referenceUrl}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="inline-flex items-center gap-1 text-xs text-[var(--accent-dispatch)] hover:underline"
                              >
                                <span>Advisory</span>
                                <ExternalLink className="w-3 h-3" />
                              </a>
                            )}
                          </div>
                          <p className="text-xs text-[var(--ink-secondary)]">
                            {v.summary || (lang === 'th' ? 'ไม่มีคำอธิบายสรุปจาก OSV' : 'No summary provided by OSV.')}
                          </p>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Fleet Vulnerability Inventory Panel */}
      {panel === 'fleet-cve' && (
        <div className="space-y-4">
          <div className="dispatch-surface p-4 flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
                {lang === 'th'
                  ? 'สแกนและติดตามช่องโหว่ CVE จากแพ็กเกจจริงบน Endpoint Agents'
                  : 'Automated Endpoint Agent Fleet Vulnerability Inventory'}
              </h2>
              <p className="text-xs text-[var(--ink-secondary)] mt-0.5">
                {lang === 'th'
                  ? 'สแกนรายการแพ็กเกจ OS จริงที่ Agent ส่งมาเทียบกับฐานข้อมูลช่องโหว่ OSV.dev แบบ Fail-Closed'
                  : 'Correlates authentic installed packages uploaded by enrolled agents against live OSV.dev feeds.'}
              </p>
            </div>
            <button
              type="button"
              onClick={() => void loadFleetCve()}
              disabled={loadingFleet}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[3px] text-xs font-medium bg-[var(--bg-elevated)] border border-[var(--border-strong)] text-[var(--ink-primary)] cursor-pointer disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loadingFleet ? 'animate-spin' : ''}`} />
              <span>{lang === 'th' ? 'รีเฟรชผลสแกน' : 'Refresh Fleet CVEs'}</span>
            </button>
          </div>

          {fleetCveError && (
            <div className="px-4 py-3 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs font-tabular flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span>{fleetCveError}</span>
            </div>
          )}

          {/* Agent Scan Triggers */}
          <div className="dispatch-surface overflow-hidden">
            <div className="px-4 py-3 border-b border-[var(--border-hairline)] text-xs font-semibold text-[var(--ink-primary)]">
              {lang === 'th' ? 'สถานะการสแกนรายเครื่อง (Enrolled Agents)' : 'Enrolled Endpoint CVE Coverage'}
            </div>
            <div role="region" aria-label="Fleet CVE findings table" tabIndex={0} className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead className="bg-[var(--bg-rail)] border-b border-[var(--border-hairline)] text-[11px] text-[var(--ink-muted)]">
                  <tr>
                    <th className="py-2.5 px-3.5">Hostname / ID</th>
                    <th className="py-2.5 px-3.5">Packages</th>
                    <th className="py-2.5 px-3.5">Findings</th>
                    <th className="py-2.5 px-3.5">Last Scanned (UTC)</th>
                    <th className="py-2.5 px-3.5 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-hairline)]">
                  {fleetAgents.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="py-8 text-center text-[var(--ink-muted)]">
                        {lang === 'th'
                          ? 'ยังไม่มี Endpoint Agent ที่ลงทะเบียนในระบบ'
                          : 'No endpoint agents enrolled yet.'}
                      </td>
                    </tr>
                  ) : (
                    fleetAgents.map((ag) => {
                      const scan = fleetCve?.agentSummaries.find((s) => s.agentId === ag.agentId);
                      return (
                        <tr key={ag.agentId} className="hover:bg-[var(--bg-elevated)]/40">
                          <td className="py-2.5 px-3.5 font-tabular">
                            <div className="font-semibold text-[var(--ink-primary)]">{ag.hostname}</div>
                            <div className="text-[10px] text-[var(--ink-muted)]">{ag.agentId}</div>
                          </td>
                          <td className="py-2.5 px-3.5 font-tabular text-[var(--ink-secondary)]">
                            {scan ? `${scan.packagesEvaluated} scanned` : ag.installedPackagesCount != null ? `${ag.installedPackagesCount} reported` : 'No inventory yet'}
                          </td>
                          <td className="py-2.5 px-3.5 font-tabular">
                            {scan ? (
                              <span className={`stamp ${scan.findingsCount > 0 ? 'stamp-critical' : 'stamp-verified'}`}>
                                {scan.findingsCount} CVEs (C:{scan.criticalCount} H:{scan.highCount})
                              </span>
                            ) : (
                              <span className="stamp">UNSCANNED</span>
                            )}
                          </td>
                          <td className="py-2.5 px-3.5 font-tabular text-[var(--ink-muted)]">
                            {scan ? new Date(scan.scannedAtUtc).toISOString().replace('T', ' ').slice(0, 19) : '—'}
                          </td>
                          <td className="py-2.5 px-3.5 text-right">
                            {canScanPosture && (
                              <button
                                type="button"
                                disabled={scanningAgentId === ag.agentId}
                                onClick={() => void handleScanSingleAgent(ag.agentId)}
                                className="px-2.5 py-1 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] font-semibold text-[11px] inline-flex items-center gap-1 cursor-pointer disabled:opacity-50"
                              >
                                <Search className="w-3 h-3" />
                                <span>{scanningAgentId === ag.agentId ? 'Scanning…' : 'Scan Agent'}</span>
                              </button>
                            )}
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* All Fleet CVE Findings */}
          {fleetCve && fleetCve.findings.length > 0 && (
            <div className="dispatch-surface overflow-hidden">
              <div className="px-4 py-3 border-b border-[var(--border-hairline)] text-xs font-semibold text-[var(--ink-primary)]">
                {lang === 'th'
                  ? `รายการช่องโหว่ที่พบทั้งหมดในฝูงเครื่อง (${fleetCve.findings.length})`
                  : `All Fleet CVE Findings (${fleetCve.findings.length})`}
              </div>
              <div role="region" aria-label="SCA package vulnerabilities table" tabIndex={0} className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead className="bg-[var(--bg-rail)] border-b border-[var(--border-hairline)] text-[11px] text-[var(--ink-muted)]">
                    <tr>
                      <th className="py-2.5 px-3.5">Host</th>
                      <th className="py-2.5 px-3.5">Vulnerability</th>
                      <th className="py-2.5 px-3.5">Package</th>
                      <th className="py-2.5 px-3.5">Summary</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--border-hairline)]">
                    {fleetCve.findings.map((f, idx) => (
                      <tr key={`${f.agentId}-${f.vulnerabilityId}-${f.packageName}-${idx}`} className="hover:bg-[var(--bg-elevated)]/40">
                        <td className="py-2.5 px-3.5 font-tabular font-semibold text-[var(--ink-primary)] whitespace-nowrap">
                          {f.hostname}
                        </td>
                        <td className="py-2.5 px-3.5 font-tabular whitespace-nowrap">
                          <div className="flex items-center gap-1.5">
                            <span className={`stamp ${getSeverityStampClass(f.severity)}`}>{f.severity}</span>
                            {f.referenceUrl ? (
                              <a href={f.referenceUrl} target="_blank" rel="noopener noreferrer" className="text-[var(--accent-dispatch)] hover:underline font-semibold">
                                {f.vulnerabilityId}
                              </a>
                            ) : (
                              <span className="font-semibold text-[var(--ink-primary)]">{f.vulnerabilityId}</span>
                            )}
                          </div>
                        </td>
                        <td className="py-2.5 px-3.5 font-tabular text-[var(--ink-secondary)] whitespace-nowrap">
                          <span className="stamp stamp-info mr-1">{f.ecosystem}</span>
                          {f.packageName}@{f.installedVersion}
                        </td>
                        <td className="py-2.5 px-3.5 text-[var(--ink-secondary)] max-w-[380px]">
                          {f.summary}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
