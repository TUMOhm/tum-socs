// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useState, useEffect, useCallback } from 'react';
import { formatTimeOnly } from '../../utils/dateFormat';
import {
  Boxes,
  Server,
  Layers,
  Cpu,
  HardDrive,
  Network,
  Copy,
  Check,
  Download,
  Terminal,
  Zap,
  Cloud,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  WifiOff,
  RefreshCw,
} from 'lucide-react';
import type {
  ArchitectureTier,
  DeploymentConfig,
  DeploymentBundle,
  GovernorStats,
  HostNodeMetrics,
  CloudScaleResult,
  HostCommandResult,
} from '../../types/siem';
import { siemApi } from '../../api/siemApi';
import type { UserProfile } from '../../types/auth';
import { translations, type Language } from '../../i18n/translations';
import { getQueryParam, setQueryParam } from '../../utils/router';
import { hasPermission, PERMISSIONS } from '../../utils/permissions';

interface DeploymentViewProps {
  lang: Language;
  user?: UserProfile | null;
}

type SubTab = 'generator' | 'host-orchestrator';

function getNodeStatusBadge(status: HostNodeMetrics['status']) {
  switch (status) {
    case 1:
      return {
        label: 'HEALTHY',
        classes: 'bg-[var(--state-verified)]/15 text-[var(--state-verified)] border-[var(--state-verified)]/30',
        Icon: CheckCircle2,
      };
    case 2:
      return {
        label: 'WARNING',
        classes: 'bg-[var(--state-warning)]/15 text-[var(--state-warning)] border-[var(--state-warning)]/40',
        Icon: AlertTriangle,
      };
    case 3:
      return {
        label: 'CRITICAL',
        classes: 'bg-[var(--state-critical-tint)] text-[var(--state-critical)] border-[var(--state-critical)]/40',
        Icon: XCircle,
      };
    case 4:
      return {
        label: 'OFFLINE',
        classes: 'bg-[var(--bg-elevated)] text-[var(--ink-secondary)] border-[var(--border-strong)]',
        Icon: WifiOff,
      };
    default:
      return {
        label: 'UNKNOWN',
        classes: 'bg-[var(--bg-elevated)] text-[var(--ink-secondary)] border-[var(--border-strong)]',
        Icon: AlertTriangle,
      };
  }
}

export const DeploymentView: React.FC<DeploymentViewProps> = ({ lang, user = null }) => {
  const t = translations[lang];
  const canOperateInfra = hasPermission(user, PERMISSIONS.INFRA_OPERATE);

  const [activeSubTab, setActiveSubTab] = useState<SubTab>(() =>
    getQueryParam('view') === 'host-orchestrator' ? 'host-orchestrator' : 'generator'
  );

  const handleSubTabChange = (tab: SubTab) => {
    setActiveSubTab(tab);
    setQueryParam('view', tab === 'host-orchestrator' ? 'host-orchestrator' : null);
  };

  // Generator Config State
  const [config, setConfig] = useState<DeploymentConfig>({
    tier: 3 as ArchitectureTier,
    domainName: 'siem.tum-enterprise.internal',
    httpPort: 5200,
    syslogUdpPort: 514,
    syslogTcpPort: 514,
    wormRetentionDays: 90,
    clickHousePassword: '',
    clickHouseMemoryLimit: '32Gi',
    enableRedpandaQueue: true,
    enableSmartSamplingSurge: true,
    replicaCount: 6,
    storageSizeGb: 500,
    ntpServerHost: 'pool.ntp.org',
  });
  const [wormRetentionInput, setWormRetentionInput] = useState<string>('90');

  // Bundle & UI State
  const [bundle, setBundle] = useState<DeploymentBundle | null>(null);
  const [bundleError, setBundleError] = useState<string | null>(null);
  const [selectedFileIndex, setSelectedFileIndex] = useState<number>(0);
  const [copied, setCopied] = useState<boolean>(false);
  const [isGenerating, setIsGenerating] = useState<boolean>(false);
  const [isDownloading, setIsDownloading] = useState<boolean>(false);

  // Governor State
  const [governorStats, setGovernorStats] = useState<GovernorStats | null>(null);
  const [governorError, setGovernorError] = useState<string | null>(null);
  const [isTogglingSurge, setIsTogglingSurge] = useState<boolean>(false);

  // Host Telemetry & Orchestrator State
  const [nodes, setNodes] = useState<HostNodeMetrics[]>([]);
  const [nodesError, setNodesError] = useState<string | null>(null);
  const [k8sReplicas, setK8sReplicas] = useState<number>(6);
  const [awsInstanceType, setAwsInstanceType] = useState<string>('c6i.4xlarge');
  const [awsCount, setAwsCount] = useState<number>(2);
  const [isScaling, setIsScaling] = useState<boolean>(false);
  const [scaleResult, setScaleResult] = useState<CloudScaleResult | null>(null);
  const [hostCmd, setHostCmd] = useState<string>('uptime');
  const [isExecutingCmd, setIsExecutingCmd] = useState<boolean>(false);
  const [cmdResult, setCmdResult] = useState<HostCommandResult | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  // Fetch host nodes
  const fetchNodes = useCallback(async () => {
    try {
      const nodeList = await siemApi.getInfraNodes();
      setNodes(nodeList);
      setNodesError(null);
    } catch (err) {
      setNodesError(err instanceof Error ? err.message : 'Failed to fetch host nodes');
    }
  }, []);

  useEffect(() => {
    let active = true;
    const timer = setTimeout(async () => {
      setIsGenerating(true);
      try {
        const data = await siemApi.generateDeployment(config);
        if (!active) return;
        setBundle(data);
        setSelectedFileIndex(0);
        setBundleError(null);
      } catch (err) {
        if (!active) return;
        setBundleError(err instanceof Error ? err.message : 'Failed to generate deployment bundle');
      } finally {
        if (active) setIsGenerating(false);
      }
    }, 200);

    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [config]);

  useEffect(() => {
    let active = true;
    const poll = async () => {
      try {
        const [stats, nodeList] = await Promise.all([
          siemApi.getGovernorStatus().catch((err) => {
            if (active) setGovernorError(err instanceof Error ? err.message : 'Governor unavailable');
            return null;
          }),
          siemApi.getInfraNodes().catch((err) => {
            if (active) setNodesError(err instanceof Error ? err.message : 'Host nodes unavailable');
            return null;
          }),
        ]);
        if (!active) return;
        if (stats) {
          setGovernorStats(stats);
          setGovernorError(null);
        }
        if (nodeList) {
          setNodes(nodeList);
          setNodesError(null);
        }
      } catch (err) {
        if (active) {
          setGovernorError(err instanceof Error ? err.message : 'Telemetry polling failed');
        }
      }
    };

    const initialTimer = setTimeout(() => {
      void poll();
    }, 0);
    const interval = setInterval(() => {
      void poll();
    }, 3000);

    return () => {
      active = false;
      clearTimeout(initialTimer);
      clearInterval(interval);
    };
  }, []);

  const handleCopy = (text: string) => {
    void navigator.clipboard.writeText(text).catch(() => {});
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const handleDownloadZip = async () => {
    if (!config.clickHousePassword.trim()) {
      setActionError(
        lang === 'th'
          ? 'กรุณาระบุรหัสผ่าน ClickHouse ก่อนดาวน์โหลดชุดติดตั้ง'
          : 'Please enter a ClickHouse password before downloading the deployment bundle.'
      );
      return;
    }
    setActionError(null);
    setIsDownloading(true);
    try {
      const blob = await siemApi.downloadDeploymentZip(config);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `tum-opensiem-deployment-tier${config.tier}.zip`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Download error');
    } finally {
      setIsDownloading(false);
    }
  };

  const handleToggleSurge = async () => {
    if (!governorStats) return;
    setActionError(null);
    setIsTogglingSurge(true);
    try {
      const updated = await siemApi.configureGovernor({
        forceSurge: !governorStats.forceSurgeMode,
      });
      setGovernorStats(updated);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Surge toggle error');
    } finally {
      setIsTogglingSurge(false);
    }
  };

  const handleScaleK8s = async () => {
    setActionError(null);
    setIsScaling(true);
    try {
      const res = await siemApi.scaleInfra({
        provider: 1, // K8s
        namespace: 'security',
        targetDeploymentName: 'tum-opensiem',
        desiredReplicas: k8sReplicas,
      });
      setScaleResult(res);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Scale error');
    } finally {
      setIsScaling(false);
    }
  };

  const handleScaleAws = async () => {
    setActionError(null);
    setIsScaling(true);
    try {
      const res = await siemApi.scaleInfra({
        provider: 2, // AWS
        instanceType: awsInstanceType,
        desiredReplicas: awsCount,
      });
      setScaleResult(res);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'AWS scale error');
    } finally {
      setIsScaling(false);
    }
  };

  const handleExecuteCmd = async () => {
    if (!hostCmd) return;
    setActionError(null);
    setIsExecutingCmd(true);
    try {
      const res = await siemApi.executeHostCommand({
        nodeId: nodes[0]?.nodeId ?? 'local-master-node',
        command: hostCmd,
        timeoutSeconds: 10,
      });
      setCmdResult(res);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Command execution error');
    } finally {
      setIsExecutingCmd(false);
    }
  };

  const selectedFile = bundle?.files[selectedFileIndex] ?? null;

  return (
    <div className="space-y-6 animate-fadeIn pb-12">
      {/* View Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 bg-[var(--bg-surface)] border border-[var(--border-strong)] p-4 sm:p-5 rounded-[3px]">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <Boxes className="w-5 h-5 text-[var(--accent-dispatch)] shrink-0" />
            <h1 className="text-lg sm:text-xl font-bold tracking-tight text-[var(--ink-primary)]">{t.deploymentTitle}</h1>
          </div>
          <p className="text-xs text-[var(--ink-secondary)] mt-1">{t.deploymentSubtitle}</p>
        </div>

        {/* 2-Tab Sub Navigation */}
        <div className="flex flex-col sm:flex-row items-stretch sm:items-center bg-[var(--bg-well)] p-1 rounded border border-[var(--border-strong)] w-full md:w-auto shrink-0 gap-1 sm:gap-0">
          <button
            type="button"
            onClick={() => handleSubTabChange('generator')}
            className={`px-3 py-1.5 text-xs font-mono font-semibold rounded transition cursor-pointer flex items-center justify-center gap-1.5 ${
              activeSubTab === 'generator'
                ? 'bg-[var(--accent-dispatch)] text-[var(--accent-dispatch-ink)] shadow'
                : 'text-[var(--ink-secondary)] hover:text-[var(--ink-primary)]'
            }`}
          >
            <Boxes className="w-3.5 h-3.5 shrink-0" />
            <span>{t.subtabDeploymentGenerator}</span>
          </button>

          <button
            type="button"
            onClick={() => handleSubTabChange('host-orchestrator')}
            className={`px-3 py-1.5 text-xs font-mono font-semibold rounded transition cursor-pointer flex items-center justify-center gap-1.5 ${
              activeSubTab === 'host-orchestrator'
                ? 'bg-[var(--accent-dispatch)] text-[var(--accent-dispatch-ink)] shadow'
                : 'text-[var(--ink-secondary)] hover:text-[var(--ink-primary)]'
            }`}
          >
            <Server className="w-3.5 h-3.5 shrink-0" />
            <span>{t.subtabHostTelemetry}</span>
          </button>
        </div>
      </div>

      {actionError && (
        <div className="p-3 rounded bg-[var(--state-critical-tint)] border border-[var(--state-critical)]/40 text-[var(--state-critical)] text-xs font-mono">
          ERROR: {actionError}
        </div>
      )}

      {/* ========================================================================= */}
      {/* SUBTAB 1: DOCKER & K8S DEPLOYMENT GENERATOR                               */}
      {/* ========================================================================= */}
      {activeSubTab === 'generator' && (
        <div className="space-y-6">
          {/* Live Surge & Flash Crowd Governor HUD */}
          <div className="bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px] p-5">
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-[var(--border-hairline)]">
              <div>
                <div className="flex items-center gap-2">
                  <Zap className="w-4 h-4 text-[var(--state-warning)]" />
                  <h2 className="text-sm font-bold text-[var(--ink-primary)] uppercase tracking-wider">{t.surgeGovernorTitle}</h2>
                </div>
                <p className="text-xs text-[var(--ink-secondary)] mt-0.5">{t.retention100Forensic}</p>
              </div>

              <div className="flex flex-wrap items-center gap-2.5">
                <span
                  className={`stamp ${
                    !governorStats
                      ? ''
                      : governorStats.isSurgeActive
                      ? 'stamp-warning'
                      : 'stamp-verified'
                  }`}
                >
                  {!governorStats
                    ? 'UNAVAILABLE'
                    : governorStats.isSurgeActive
                    ? t.surgeActive
                    : t.surgeNormal}
                </span>

                {canOperateInfra && (
                  <button
                    type="button"
                    onClick={handleToggleSurge}
                    disabled={isTogglingSurge || !governorStats}
                    className="px-3 py-1.5 text-xs font-mono font-medium rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] text-[var(--ink-primary)] border border-[var(--border-strong)] transition cursor-pointer disabled:opacity-50"
                  >
                    {t.btnToggleSurge}: {governorStats ? (governorStats.forceSurgeMode ? 'ON' : 'OFF') : 'N/A'}
                  </button>
                )}
              </div>
            </div>

            {governorError && (
              <div className="mt-3 p-2.5 rounded bg-[var(--state-critical-tint)] border border-[var(--state-critical)]/40 text-[var(--state-critical)] text-xs font-mono">
                Governor telemetry unavailable: {governorError}
              </div>
            )}

            {/* Governor Metrics Grid */}
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 sm:gap-4 mt-4">
              <div className="bg-[var(--bg-well)] p-3 rounded border border-[var(--border-hairline)]">
                <span className="text-[11px] text-[var(--ink-secondary)] block font-mono">Current Ingestion EPS</span>
                <span className="text-lg font-bold font-mono text-[var(--accent-dispatch)]">
                  {governorStats ? `${governorStats.currentEps.toLocaleString()} EPS` : 'N/A'}
                </span>
              </div>

              <div className="bg-[var(--bg-well)] p-3 rounded border border-[var(--border-hairline)]">
                <span className="text-[11px] text-[var(--ink-secondary)] block font-mono">Surge Threshold</span>
                <span className="text-lg font-bold font-mono text-[var(--ink-primary)]">
                  {governorStats ? `${governorStats.surgeThresholdEps.toLocaleString()} EPS` : 'N/A'}
                </span>
              </div>

              <div className="bg-[var(--bg-well)] p-3 rounded border border-[var(--border-hairline)]">
                <span className="text-[11px] text-[var(--ink-secondary)] block font-mono">Benign Noise Sampling Ratio</span>
                <span className="text-lg font-bold font-mono text-[var(--state-warning)]">
                  {governorStats ? `1 : ${governorStats.benignSampleRate}` : 'N/A'}
                </span>
              </div>

              <div className="bg-[var(--bg-well)] p-3 rounded border border-[var(--border-hairline)]">
                <span className="text-[11px] text-[var(--ink-secondary)] block font-mono">Critical Events Retained</span>
                <span className="text-lg font-bold font-mono text-[var(--state-verified)]">
                  {governorStats ? governorStats.totalCriticalRetained.toLocaleString() : 'N/A'}
                </span>
              </div>
            </div>
          </div>

          {/* ClickHouse & Bundle Credentials Input */}
          <div className="bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px] p-4 grid grid-cols-1 md:grid-cols-3 gap-4">
            <div>
              <label htmlFor="deploy-domain" className="text-[11px] font-mono text-[var(--ink-secondary)] block mb-1">Domain Name</label>
              <input
                id="deploy-domain"
                aria-label="Domain Name"
                type="text"
                value={config.domainName}
                onChange={(e) => setConfig({ ...config, domainName: e.target.value })}
                className="w-full bg-[var(--bg-well)] border border-[var(--border-strong)] rounded px-3 py-1.5 text-xs font-mono text-[var(--ink-primary)]"
              />
            </div>
            <div>
              <label htmlFor="deploy-ch-pass" className="text-[11px] font-mono text-[var(--ink-secondary)] block mb-1">ClickHouse Password (Required for Bundle)</label>
              <input
                id="deploy-ch-pass"
                type="password"
                value={config.clickHousePassword}
                onChange={(e) => setConfig({ ...config, clickHousePassword: e.target.value })}
                placeholder="Enter ClickHouse password..."
                className="w-full bg-[var(--bg-well)] border border-[var(--border-strong)] rounded px-3 py-1.5 text-xs font-mono text-[var(--ink-primary)] placeholder:text-[var(--ink-muted)]"
              />
            </div>
            <div>
              <label htmlFor="deploy-worm-days" className="text-[11px] font-mono text-[var(--ink-secondary)] block mb-1">WORM Retention (Days)</label>
              <input
                id="deploy-worm-days"
                aria-label="WORM Retention (Days)"
                type="number"
                min={90}
                value={wormRetentionInput}
                onChange={(e) => {
                  const raw = e.target.value;
                  setWormRetentionInput(raw);
                  const parsed = Number.parseInt(raw, 10);
                  if (Number.isFinite(parsed) && parsed >= 90) {
                    setConfig((prev) => ({ ...prev, wormRetentionDays: parsed }));
                  }
                }}
                onBlur={() => {
                  const clamped = Math.max(90, Number.parseInt(wormRetentionInput, 10) || 90);
                  setWormRetentionInput(String(clamped));
                  setConfig((prev) => ({ ...prev, wormRetentionDays: clamped }));
                }}
                className="w-full bg-[var(--bg-well)] border border-[var(--border-strong)] rounded px-3 py-1.5 text-xs font-mono text-[var(--ink-primary)]"
              />
            </div>
          </div>

          {bundleError && (
            <div className="p-3 rounded bg-[var(--state-critical-tint)] border border-[var(--state-critical)]/40 text-[var(--state-critical)] text-xs font-mono">
              Deployment generator unavailable: {bundleError}
            </div>
          )}

          {/* Tier Selector Cards */}
          <div>
            <h2 className="text-xs font-mono uppercase tracking-wider text-[var(--ink-secondary)] mb-3">{t.tierSelectTitle}</h2>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              {/* Tier 1 */}
              <button
                type="button"
                aria-pressed={config.tier === 1}
                onClick={() => setConfig({ ...config, tier: 1 as ArchitectureTier })}
                className={`text-left p-4 rounded-[3px] border transition-all cursor-pointer ${
                  config.tier === 1
                    ? 'bg-[var(--accent-dispatch)]/10 border-[var(--accent-dispatch)] '
                    : 'bg-[var(--bg-surface)] border-[var(--border-strong)] hover:border-[var(--ink-secondary)]/50'
                }`}
              >
                <div className="flex items-center justify-between mb-2">
                  <Server className={`w-5 h-5 ${config.tier === 1 ? 'text-[var(--accent-dispatch)]' : 'text-[var(--ink-secondary)]'}`} />
                  <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-[var(--bg-elevated)] text-[var(--ink-secondary)]">
                    &lt; 5,000 EPS
                  </span>
                </div>
                <h3 className="text-sm font-bold text-[var(--ink-primary)]">{t.tier1Name}</h3>
                <p className="text-xs text-[var(--ink-secondary)] mt-1">{t.tier1Desc}</p>
              </button>

              {/* Tier 2 */}
              <button
                type="button"
                aria-pressed={config.tier === 2}
                onClick={() => setConfig({ ...config, tier: 2 as ArchitectureTier })}
                className={`text-left p-4 rounded-[3px] border transition-all cursor-pointer ${
                  config.tier === 2
                    ? 'bg-[var(--accent-dispatch)]/10 border-[var(--accent-dispatch)] '
                    : 'bg-[var(--bg-surface)] border-[var(--border-strong)] hover:border-[var(--ink-secondary)]/50'
                }`}
              >
                <div className="flex items-center justify-between mb-2">
                  <Layers className={`w-5 h-5 ${config.tier === 2 ? 'text-[var(--accent-dispatch)]' : 'text-[var(--ink-secondary)]'}`} />
                  <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-[var(--bg-elevated)] text-[var(--accent-dispatch)]">
                    5k - 50k EPS
                  </span>
                </div>
                <h3 className="text-sm font-bold text-[var(--ink-primary)]">{t.tier2Name}</h3>
                <p className="text-xs text-[var(--ink-secondary)] mt-1">{t.tier2Desc}</p>
              </button>

              {/* Tier 3 */}
              <button
                type="button"
                aria-pressed={config.tier === 3}
                onClick={() => setConfig({ ...config, tier: 3 as ArchitectureTier })}
                className={`text-left p-4 rounded-[3px] border transition-all cursor-pointer relative overflow-hidden ${
                  config.tier === 3
                    ? 'bg-[var(--accent-dispatch)]/10 border-[var(--accent-dispatch)] '
                    : 'bg-[var(--bg-surface)] border-[var(--border-strong)] hover:border-[var(--ink-secondary)]/50'
                }`}
              >
                <div className="absolute top-0 right-0 bg-[var(--state-warning)] text-[var(--bg-ground)] font-bold text-[9px] px-2 py-0.5 rounded-bl">
                  {lang === 'th' ? 'OCSC / ก.พ. READY' : 'OCSC / CIVIL SERVICE READY'}
                </div>
                <div className="flex items-center justify-between mb-2">
                  <Boxes className={`w-5 h-5 ${config.tier === 3 ? 'text-[var(--accent-dispatch)]' : 'text-[var(--ink-secondary)]'}`} />
                  <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-[var(--bg-elevated)] text-[var(--state-verified)]">
                    &gt; 100k EPS
                  </span>
                </div>
                <h3 className="text-sm font-bold text-[var(--ink-primary)]">{t.tier3Name}</h3>
                <p className="text-xs text-[var(--ink-secondary)] mt-1">{t.tier3Desc}</p>
              </button>
            </div>
          </div>

          {/* Hardware Spec & Sizing Blueprint */}
          {bundle && (
            <div className="bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px] p-4 sm:p-5">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 mb-4 pb-2 border-b border-[var(--border-hairline)]">
                <div className="flex items-center gap-2 min-w-0">
                  <Cpu className="w-4 h-4 text-[var(--accent-dispatch)] shrink-0" />
                  <h3 className="text-xs font-mono uppercase tracking-wider text-[var(--ink-primary)]">
                    {t.hardwareSpecTitle} ({bundle.tierName})
                  </h3>
                </div>
                <span className="text-xs text-[var(--ink-secondary)] italic">{bundle.targetScenario}</span>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3">
                <div className="bg-[var(--bg-well)] p-3 rounded border border-[var(--border-hairline)]">
                  <span className="text-[10px] text-[var(--ink-secondary)] font-mono flex items-center gap-1">
                    <Cpu className="w-3 h-3 text-[var(--accent-dispatch)]" /> CPU Cores
                  </span>
                  <span className="text-xs font-bold text-[var(--ink-primary)] mt-1 block">{bundle.hardware.minCpu}</span>
                </div>

                <div className="bg-[var(--bg-well)] p-3 rounded border border-[var(--border-hairline)]">
                  <span className="text-[10px] text-[var(--ink-secondary)] font-mono flex items-center gap-1">
                    <HardDrive className="w-3 h-3 text-[var(--state-verified)]" /> RAM Memory
                  </span>
                  <span className="text-xs font-bold text-[var(--ink-primary)] mt-1 block">{bundle.hardware.minRam}</span>
                </div>

                <div className="bg-[var(--bg-well)] p-3 rounded border border-[var(--border-hairline)]">
                  <span className="text-[10px] text-[var(--ink-secondary)] font-mono flex items-center gap-1">
                    <HardDrive className="w-3 h-3 text-[var(--state-warning)]" /> Storage Medium
                  </span>
                  <span className="text-xs font-bold text-[var(--ink-primary)] mt-1 block">{bundle.hardware.storageType}</span>
                </div>

                <div className="bg-[var(--bg-well)] p-3 rounded border border-[var(--border-hairline)]">
                  <span className="text-[10px] text-[var(--ink-secondary)] font-mono flex items-center gap-1">
                    <Network className="w-3 h-3 text-[var(--accent-dispatch)]" /> Network Fabric
                  </span>
                  <span className="text-xs font-bold text-[var(--ink-primary)] mt-1 block">{bundle.hardware.networkBandwidth}</span>
                </div>

                <div className="bg-[var(--bg-well)] p-3 rounded border border-[var(--border-hairline)]">
                  <span className="text-[10px] text-[var(--ink-secondary)] font-mono flex items-center gap-1">
                    <Zap className="w-3 h-3 text-[var(--accent-dispatch)]" /> Max Sustained EPS
                  </span>
                  <span className="text-xs font-bold text-[var(--accent-dispatch)] mt-1 block font-mono">
                    {bundle.hardware.maxSustainedEps}
                  </span>
                </div>

                <div className="bg-[var(--bg-well)] p-3 rounded border border-[var(--border-hairline)]">
                  <span className="text-[10px] text-[var(--ink-secondary)] font-mono flex items-center gap-1">
                    <Boxes className="w-3 h-3 text-[var(--state-warning)]" /> Peak Concurrency
                  </span>
                  <span className="text-xs font-bold text-[var(--state-warning)] mt-1 block font-mono">
                    {bundle.hardware.peakConcurrencyUsers}
                  </span>
                </div>
              </div>
            </div>
          )}

          {/* Manifest Viewer & Code Block */}
          {bundle && (
            <div className="bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px] overflow-hidden">
              <div className="flex flex-col lg:flex-row lg:items-center justify-between bg-[var(--bg-well)] border-b border-[var(--border-strong)] px-3 sm:px-4 pt-2 gap-2">
                <div className="flex items-center gap-1 overflow-x-auto pb-0.5 min-w-0">
                  {bundle.files.map((file, idx) => (
                    <button
                      key={file.path}
                      type="button"
                      onClick={() => setSelectedFileIndex(idx)}
                      className={`px-3 py-2 text-xs font-mono whitespace-nowrap transition-colors cursor-pointer border-b-2 shrink-0 ${
                        selectedFileIndex === idx
                          ? 'bg-[var(--bg-surface)] text-[var(--ink-primary)] border-[var(--accent-dispatch)] font-semibold'
                          : 'text-[var(--ink-secondary)] hover:text-[var(--ink-primary)] border-transparent'
                      }`}
                    >
                      {file.path}
                    </button>
                  ))}
                </div>

                <div className="flex flex-wrap items-center gap-2 pb-2 lg:py-1 shrink-0">
                  {isGenerating && (
                    <span className="text-[11px] font-mono text-[var(--ink-secondary)] animate-pulse">Generating...</span>
                  )}
                  <button
                    type="button"
                    onClick={() => selectedFile && handleCopy(selectedFile.content)}
                    className="flex items-center gap-1.5 px-3 py-1 text-xs rounded bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] text-[var(--ink-primary)] border border-[var(--border-strong)] cursor-pointer"
                  >
                    {copied ? <Check className="w-3.5 h-3.5 text-[var(--state-verified)]" /> : <Copy className="w-3.5 h-3.5" />}
                    {copied ? t.btnCopied : t.btnCopyCode}
                  </button>

                  <button
                    type="button"
                    onClick={handleDownloadZip}
                    disabled={isDownloading}
                    className="flex items-center gap-1.5 px-3 py-1 text-xs rounded bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] font-semibold cursor-pointer disabled:opacity-50"
                  >
                    <Download className="w-3.5 h-3.5" />
                    {isDownloading ? t.btnDownloading : t.btnDownloadZip}
                  </button>
                </div>
              </div>

              {selectedFile && (
                <div className="bg-[var(--bg-surface)] px-4 py-2 border-b border-[var(--border-hairline)] text-xs text-[var(--ink-secondary)] flex flex-wrap items-center justify-between gap-2">
                  <span>{selectedFile.description}</span>
                  <span className="font-mono text-[11px] text-[var(--accent-dispatch)] uppercase shrink-0">{selectedFile.language}</span>
                </div>
              )}

              <div className="p-3 sm:p-4 bg-[var(--bg-well)] overflow-x-auto">
                <pre className="text-xs font-mono text-[var(--ink-primary)] leading-relaxed select-text">
                  <code>{selectedFile?.content}</code>
                </pre>
              </div>

              <div className="bg-[var(--bg-surface)] p-4 border-t border-[var(--border-strong)] flex flex-col md:flex-row md:items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-2 min-w-0">
                  <Terminal className="w-4 h-4 text-[var(--state-verified)] shrink-0" />
                  <span className="text-xs text-[var(--ink-secondary)] font-mono shrink-0">Quick-Start Launch:</span>
                  <code className="text-xs font-mono bg-[var(--bg-well)] text-[var(--state-verified)] px-2 py-1 rounded border border-[var(--border-hairline)] break-all">
                    {bundle.quickStartCommand}
                  </code>
                </div>

                <button
                  type="button"
                  onClick={() => handleCopy(bundle.quickStartCommand)}
                  className="text-xs text-[var(--accent-dispatch)] hover:underline cursor-pointer flex items-center gap-1 shrink-0 self-start md:self-auto"
                >
                  <Copy className="w-3 h-3" /> Copy Command
                </button>
              </div>
            </div>
          )}
        </div>
      )}

      {/* ========================================================================= */}
      {/* SUBTAB 2: LIVE HOST OBSERVER & CLOUD ORCHESTRATOR (Zabbix-like HUD)       */}
      {/* ========================================================================= */}
      {activeSubTab === 'host-orchestrator' && (
        <div className="space-y-6">
          {/* Host Nodes List (Zabbix-like Cards) */}
          <div>
            <div className="flex items-center justify-between mb-3">
              <h2 className="text-sm font-bold text-[var(--ink-primary)] flex items-center gap-2">
                <Server className="w-4 h-4 text-[var(--accent-dispatch)]" />
                {t.nodesTitle}
              </h2>
              <button
                type="button"
                onClick={fetchNodes}
                className="text-xs text-[var(--ink-secondary)] hover:text-[var(--ink-primary)] flex items-center gap-1 font-mono cursor-pointer"
              >
                <RefreshCw className="w-3 h-3" /> Refresh
              </button>
            </div>

            {nodesError && (
              <div className="mb-3 p-2.5 rounded bg-[var(--state-critical-tint)] border border-[var(--state-critical)]/40 text-[var(--state-critical)] text-xs font-mono">
                Host node telemetry unavailable: {nodesError}
              </div>
            )}

            {nodes.length === 0 && !nodesError && (
              <div className="bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px] p-6 text-center text-xs font-mono text-[var(--ink-secondary)]">
                No host telemetry nodes reported yet.
              </div>
            )}

            <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
              {nodes.map((node) => {
                const badge = getNodeStatusBadge(node.status);
                const BadgeIcon = badge.Icon;
                return (
                <div key={node.nodeId} className="bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px] p-4 sm:p-5 space-y-4">
                  {/* Node Header */}
                  <div className="flex flex-wrap items-start justify-between gap-2 border-b border-[var(--border-hairline)] pb-3">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <h3 className="text-sm font-bold text-[var(--ink-primary)] break-all">{node.hostname}</h3>
                        <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-[var(--bg-elevated)] text-[var(--ink-secondary)]">
                          {node.ipAddress}
                        </span>
                      </div>
                      <span className="text-[11px] text-[var(--ink-secondary)] font-mono block mt-0.5 break-words">{node.osDescription}</span>
                    </div>

                    <div className={`flex items-center gap-1.5 px-2.5 py-1 rounded text-xs font-mono font-semibold border shrink-0 ${badge.classes}`}>
                      <BadgeIcon className="w-3.5 h-3.5" />
                      {badge.label}
                    </div>
                  </div>

                  {/* Resource Gauges */}
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                    {/* CPU */}
                    <div className="bg-[var(--bg-well)] p-3 rounded border border-[var(--border-hairline)]">
                      <div className="flex items-center justify-between text-[11px] text-[var(--ink-secondary)] font-mono">
                        <span>CPU Usage</span>
                        <span>{node.cpuCoreCount} Cores</span>
                      </div>
                      <div className="mt-1 flex items-baseline gap-1">
                        <span className="text-lg font-bold font-mono text-[var(--accent-dispatch)]">{node.cpuUsagePercent}%</span>
                      </div>
                      <div className="w-full bg-[var(--bg-elevated)] h-1.5 rounded-full mt-2 overflow-hidden">
                        <div
                          className="bg-[var(--state-info)] h-full rounded-full transition-all duration-500"
                          style={{ width: `${Math.min(100, node.cpuUsagePercent)}%` }}
                        />
                      </div>
                    </div>

                    {/* RAM */}
                    <div className="bg-[var(--bg-well)] p-3 rounded border border-[var(--border-hairline)]">
                      <div className="flex items-center justify-between text-[11px] text-[var(--ink-secondary)] font-mono">
                        <span>Memory</span>
                        <span>{Math.round(node.totalMemoryBytes / (1024 * 1024 * 1024))} GB</span>
                      </div>
                      <div className="mt-1 flex items-baseline gap-1">
                        <span className="text-lg font-bold font-mono text-[var(--state-verified)]">
                          {node.memoryUsagePercent.toFixed(1)}%
                        </span>
                        <span className="text-[10px] text-[var(--ink-secondary)] font-mono">
                          ({(node.usedMemoryBytes / (1024 * 1024)).toFixed(0)} MB used)
                        </span>
                      </div>
                      <div className="w-full bg-[var(--bg-elevated)] h-1.5 rounded-full mt-2 overflow-hidden">
                        <div
                          className="bg-[var(--state-verified)] h-full rounded-full transition-all duration-500"
                          style={{ width: `${Math.min(100, node.memoryUsagePercent)}%` }}
                        />
                      </div>
                    </div>

                    {/* TCP Sockets */}
                    <div className="bg-[var(--bg-well)] p-3 rounded border border-[var(--border-hairline)]">
                      <div className="flex items-center justify-between text-[11px] text-[var(--ink-secondary)] font-mono">
                        <span>Sockets</span>
                        <span>Active Sockets</span>
                      </div>
                      <div className="mt-1 flex items-baseline gap-1">
                        <span className="text-lg font-bold font-mono text-[var(--state-warning)]">
                          {node.tcpEstablishedCount} ESTAB
                        </span>
                      </div>
                      <span className="text-[10px] text-[var(--ink-secondary)] font-mono block mt-1">
                        {node.tcpListenCount} Listen | {node.tcpTimeWaitCount} TimeWait
                      </span>
                    </div>
                  </div>

                  {/* Disks Table */}
                  {node.disks && node.disks.length > 0 && (
                    <div className="bg-[var(--bg-well)] p-3 rounded border border-[var(--border-hairline)] text-xs">
                      <div className="text-[11px] text-[var(--ink-secondary)] font-mono mb-2 flex items-center gap-1">
                        <HardDrive className="w-3.5 h-3.5" /> Mounted Storage Volumes
                      </div>
                      <div className="space-y-1.5">
                        {node.disks.map((d) => (
                          <div key={d.mountPoint} className="flex items-center justify-between font-mono text-[11px]">
                            <span className="text-[var(--ink-primary)]">{d.mountPoint}</span>
                            <span className="text-[var(--ink-secondary)]">
                              {Math.round((d.totalBytes - d.freeBytes) / (1024 * 1024 * 1024))} /{' '}
                              {Math.round(d.totalBytes / (1024 * 1024 * 1024))} GB ({d.usagePercent}%)
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
                );
              })}
            </div>
          </div>

          {/* Cloud & Cluster Orchestration Controls (Requires infra:operate) */}
          {canOperateInfra && (
          <div className="bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px] p-5 space-y-5">
            <div className="border-b border-[var(--border-hairline)] pb-3">
              <h2 className="text-sm font-bold text-[var(--ink-primary)] flex items-center gap-2">
                <Cloud className="w-4 h-4 text-[var(--accent-dispatch)]" />
                {t.orchestratorTitle}
              </h2>
              <p className="text-xs text-[var(--ink-secondary)] mt-1">
                Dispatch dynamic scaling commands directly to Kubernetes API, AWS EC2, or execute Sentinel-guarded host diagnostics.
              </p>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
              {/* Kubernetes Scaler */}
              <div className="bg-[var(--bg-well)] p-4 rounded border border-[var(--border-hairline)] space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Boxes className="w-4 h-4 text-[var(--state-verified)] shrink-0" />
                    <span className="text-xs font-bold font-mono text-[var(--ink-primary)]">Kubernetes Pod Autoscaler</span>
                  </div>
                  <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-[var(--bg-elevated)] text-[var(--ink-secondary)]">
                    Provider: K8s
                  </span>
                </div>

                <div className="space-y-2">
                  <div className="flex items-center justify-between text-xs font-mono">
                    <span className="text-[var(--ink-secondary)]">Desired Ingestion Pods:</span>
                    <span className="text-[var(--accent-dispatch)] font-bold text-sm">{k8sReplicas} Replicas</span>
                  </div>
                  <input
                    type="range"
                    min={1}
                    max={32}
                    value={k8sReplicas}
                    onChange={(e) => setK8sReplicas(Number.parseInt(e.target.value, 10) || 1)}
                    className="w-full accent-[var(--accent-dispatch)] cursor-pointer"
                  />
                  <div className="flex justify-between gap-2 text-[10px] text-[var(--ink-secondary)] font-mono">
                    <span>1 Pod (5k)</span>
                    <span>16 Pods (80k)</span>
                    <span>32 Pods (160k)</span>
                  </div>
                </div>

                <button
                  type="button"
                  onClick={handleScaleK8s}
                  disabled={isScaling}
                  className="w-full py-2 rounded bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] text-xs font-semibold font-mono transition cursor-pointer disabled:opacity-50"
                >
                  {isScaling ? 'Scaling...' : `${t.btnScaleK8s} (${k8sReplicas} Pods)`}
                </button>
              </div>

              {/* AWS EC2 Provisioner */}
              <div className="bg-[var(--bg-well)] p-4 rounded border border-[var(--border-hairline)] space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Cloud className="w-4 h-4 text-[var(--state-warning)] shrink-0" />
                    <span className="text-xs font-bold font-mono text-[var(--ink-primary)]">AWS EC2 Auto-Provisioning</span>
                  </div>
                  <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-[var(--bg-elevated)] text-[var(--ink-secondary)]">
                    Provider: AWS
                  </span>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs font-mono">
                  <div>
                    <label htmlFor="aws-instance-type" className="text-[var(--ink-secondary)] block mb-1">Instance Type:</label>
                    <select
                      id="aws-instance-type"
                      value={awsInstanceType}
                      onChange={(e) => setAwsInstanceType(e.target.value)}
                      className="w-full bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded p-1.5 text-[var(--ink-primary)]"
                    >
                      <option value="c6i.4xlarge">c6i.4xlarge (16 vCPU, 32GB)</option>
                      <option value="c6i.8xlarge">c6i.8xlarge (32 vCPU, 64GB)</option>
                      <option value="r6i.4xlarge">r6i.4xlarge (16 vCPU, 128GB)</option>
                    </select>
                  </div>

                  <div>
                    <label htmlFor="aws-instance-count" className="text-[var(--ink-secondary)] block mb-1">Instance Count:</label>
                    <input
                      id="aws-instance-count"
                      type="number"
                      min={1}
                      max={8}
                      value={awsCount}
                      onChange={(e) => setAwsCount(Math.max(1, Number.parseInt(e.target.value, 10) || 1))}
                      className="w-full bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded p-1.5 text-[var(--ink-primary)]"
                    />
                  </div>
                </div>

                <button
                  type="button"
                  onClick={handleScaleAws}
                  disabled={isScaling}
                  className="w-full py-2 rounded bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] text-[var(--ink-primary)] border border-[var(--border-strong)] text-xs font-semibold font-mono transition cursor-pointer disabled:opacity-50"
                >
                  {isScaling ? 'Dispatching...' : `${t.btnScaleAws} (${awsCount}x ${awsInstanceType})`}
                </button>
              </div>
            </div>

            {/* Orchestration Execution Result Banner */}
            {scaleResult && (
              <div
                className={`p-3 rounded text-xs font-mono border ${
                  scaleResult.success
                    ? 'bg-[var(--state-verified)]/10 border-[var(--state-verified)]/30 text-[var(--state-verified)]'
                    : 'bg-[var(--state-warning)]/10 border-[var(--state-warning)]/30 text-[var(--state-warning)]'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="font-bold">{scaleResult.providerAttribution}</span>
                  <span className="text-[10px] text-[var(--ink-secondary)]">
                    {formatTimeOnly(scaleResult.executedAtUtc)}
                  </span>
                </div>
                <p className="mt-1">{scaleResult.message}</p>
              </div>
            )}

            {/* Host Diagnostic Terminal */}
            <div className="bg-[var(--bg-well)] p-4 rounded border border-[var(--border-hairline)] space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Terminal className="w-4 h-4 text-[var(--accent-dispatch)] shrink-0" />
                  <span className="text-xs font-bold font-mono text-[var(--ink-primary)]">
                    Sentinel-Guarded Host Diagnostic Terminal
                  </span>
                </div>
                <span className="text-[10px] font-mono text-[var(--ink-secondary)]">Safe Commands Only (Destructive Blocked)</span>
              </div>

              <div className="flex flex-col sm:flex-row gap-2">
                <input
                  type="text"
                  value={hostCmd}
                  onChange={(e) => setHostCmd(e.target.value)}
                  placeholder="e.g. uptime, docker ps, hostname"
                  className="flex-1 min-w-0 bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded px-3 py-1.5 text-xs font-mono text-[var(--ink-primary)]"
                />
                <button
                  type="button"
                  onClick={handleExecuteCmd}
                  disabled={isExecutingCmd}
                  className="px-4 py-1.5 rounded bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] text-xs font-semibold font-mono cursor-pointer disabled:opacity-50 shrink-0"
                >
                  {isExecutingCmd ? 'Executing...' : 'Execute'}
                </button>
              </div>

              {cmdResult && (
                <div className="bg-[var(--bg-surface)] p-3 rounded border border-[var(--border-hairline)] text-xs font-mono overflow-x-auto">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] text-[var(--ink-secondary)] pb-1 border-b border-[var(--border-hairline)] mb-2">
                    <span>Exit Code: {cmdResult.exitCode}</span>
                    <span>Duration: {cmdResult.executionDurationMs.toFixed(1)} ms</span>
                  </div>
                  {cmdResult.standardOutput && (
                    <pre className="text-[var(--ink-primary)] whitespace-pre-wrap break-all">{cmdResult.standardOutput}</pre>
                  )}
                  {cmdResult.standardError && (
                    <pre className="text-[var(--state-critical)] whitespace-pre-wrap break-all">{cmdResult.standardError}</pre>
                  )}
                </div>
              )}
            </div>
          </div>
          )}
        </div>
      )}
    </div>
  );
};
