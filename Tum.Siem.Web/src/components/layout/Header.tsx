// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useState, useEffect, useRef } from 'react';
import {
  Play,
  Download,
  RefreshCw,
  Database,
  LogOut,
  Menu,
  Layers,
  ChevronDown,
  Wrench,
  Compass,
  Search,
} from 'lucide-react';
import type { ActiveTab } from './Sidebar';
import type { SelfMonitoringSnapshot, SystemStatus } from '../../types/siem';
import type { UserProfile } from '../../types/auth';
import { fmt, translations, type Language } from '../../i18n/translations';
import { hasAnyPermission, hasPermission, PERMISSIONS } from '../../utils/permissions';
import { ThemeSwitcher } from '../../theme/ThemeSwitcher';

interface HeaderProps {
  activeTab: ActiveTab;
  status: SystemStatus | null;
  selfMonitoring?: SelfMonitoringSnapshot | null;
  user: UserProfile | null;
  telemetryError?: string | null;
  onOpenSimulator: () => void;
  onOpenDatasets: () => void;
  onOpenCyberRange: () => void;
  onExportAudit: () => void;
  onStartTour: () => void;
  onTriggerScan: () => void;
  onLogout: () => void;
  isScanning: boolean;
  lang: Language;
  onLanguageChange: (lang: Language) => void;
  onToggleMobileMenu?: () => void;
  onOpenCommandPalette?: () => void;
}

export const Header: React.FC<HeaderProps> = ({
  activeTab,
  status,
  selfMonitoring,
  user,
  telemetryError,
  onOpenSimulator,
  onOpenDatasets,
  onOpenCyberRange,
  onExportAudit,
  onStartTour,
  onTriggerScan,
  onLogout,
  isScanning,
  lang,
  onLanguageChange,
  onToggleMobileMenu,
  onOpenCommandPalette,
}) => {
  const [currentTime, setCurrentTime] = useState<string>(
    () => new Date().toISOString().substring(11, 19) + ' UTC'
  );
  const [toolsOpen, setToolsOpen] = useState<boolean>(false);
  const menuRef = useRef<HTMLDivElement | null>(null);
  const t = translations[lang];

  // Demo and lab tools only when the server enables them (Siem:EnableDemoTools); never on a production node.
  const demoTools = status?.demoToolsEnabled === true;
  const canIngestLogs = demoTools && hasPermission(user, PERMISSIONS.LOGS_INGEST);
  const canOperateInfra = demoTools && hasPermission(user, PERMISSIONS.INFRA_OPERATE);
  const canReadCompliance = hasPermission(user, PERMISSIONS.COMPLIANCE_READ);
  const canTriggerScan = hasAnyPermission(user, [PERMISSIONS.RADAR_READ, PERMISSIONS.COMPLIANCE_READ]);
  const hasOperationsSection = canIngestLogs || canOperateInfra;

  useEffect(() => {
    const interval = setInterval(() => {
      setCurrentTime(new Date().toISOString().substring(11, 19) + ' UTC');
    }, 1000);
    return () => clearInterval(interval);
  }, []);

  useEffect(() => {
    const handleClickOutside = (event: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(event.target as Node)) {
        setToolsOpen(false);
      }
    };
    const handleEsc = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setToolsOpen(false);
    };
    document.addEventListener('mousedown', handleClickOutside);
    document.addEventListener('keydown', handleEsc);
    return () => {
      document.removeEventListener('mousedown', handleClickOutside);
      document.removeEventListener('keydown', handleEsc);
    };
  }, []);

  const tabTitles: Record<ActiveTab, string> = {
    radar: t.radarTitle,
    hunting: t.huntingTitle,
    explorer: t.explorerTitle,
    graph: t.graphTitle,
    mitre: t.mitreTitle,
    incidents: t.incidentsTitle,
    rules: t.rulesTitle,
    decoders: t.decodersTitle,
    decoderStudio: t.decoderStudioTitle,
    posture: t.postureTitle,
    agents: t.agentsTitle,
    fim: t.fimTitle,
    ot: t.otTitle,
    ai: t.aiTitle,
    compliance: t.complianceTitle,
    audit: t.auditTitle,
    deployment: t.deploymentTitle,
    integrations: t.integrationsTitle,
    settings: t.settingsTitle,
  };

  return (
    <header className="h-14 px-3 sm:px-6 bg-[var(--bg-rail)] border-b border-[var(--border-hairline)] flex items-center justify-between gap-2 sm:gap-4 sticky top-0 z-30 shrink-0">
      {/* Left: Mobile drawer trigger + Page Title */}
      <div className="flex items-center gap-2 sm:gap-3 min-w-0 flex-1">
        {onToggleMobileMenu && (
          <button
            type="button"
            onClick={onToggleMobileMenu}
            className="lg:hidden p-1.5 rounded-[3px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] text-[var(--ink-secondary)] hover:text-[var(--ink-primary)] cursor-pointer shrink-0"
            aria-label="Open navigation menu"
          >
            <Menu className="w-4 h-4" />
          </button>
        )}
        <h1 className="text-sm sm:text-[15px] font-semibold tracking-tight text-[var(--ink-primary)] truncate">
          {tabTitles[activeTab]}
        </h1>
        {status && !telemetryError ? null : (
          <span className="hidden md:inline-flex stamp stamp-critical shrink-0">
            {status ? 'DEGRADED' : 'OFFLINE'}
          </span>
        )}
        {selfMonitoring &&
          (selfMonitoring.activeConditionCount > 0 ||
            selfMonitoring.conditions.some((c) => c.status === 'error')) && (
          <span
            className={`hidden md:inline-flex stamp shrink-0 ${
              selfMonitoring.overallStatus === 'Critical' ? 'stamp-critical' : 'stamp-warning'
            }`}
          >
            {fmt(t.selfMonitoringHeaderBadge, {
              count:
                selfMonitoring.activeConditionCount +
                selfMonitoring.conditions.filter((c) => c.status === 'error').length,
            })}
          </span>
        )}
      </div>

      {/* Right: Calm Operator Controls */}
      <div className="flex items-center gap-1.5 sm:gap-2 shrink-0">
        {onOpenCommandPalette && (
          <button
            type="button"
            onClick={onOpenCommandPalette}
            aria-label={t.headerCommandPalette}
            className="hidden sm:inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-[3px] text-xs bg-[var(--bg-well)] hover:bg-[var(--bg-elevated)] border border-[var(--border-hairline)] text-[var(--ink-muted)] hover:text-[var(--ink-primary)] transition-colors cursor-pointer"
          >
            <Search className="w-3.5 h-3.5 shrink-0" />
            <span className="hidden lg:inline">{t.headerJump}</span>
            <kbd className="px-1 py-0.5 text-[10px] font-mono bg-[var(--bg-surface)] border border-[var(--border-hairline)] rounded-[2px]">
              Ctrl+K
            </kbd>
          </button>
        )}
        <span className="hidden xl:inline-block text-xs font-tabular text-[var(--ink-muted)] mr-1">
          {currentTime}
        </span>

        {/* Secondary Workflows Menu (Relocated out of Header clutter) */}
        <div className="relative" ref={menuRef} data-tour="header-tools">
          <button
            type="button"
            onClick={() => setToolsOpen((prev) => !prev)}
            aria-expanded={toolsOpen}
            aria-haspopup="menu"
            aria-label={t.headerOperations}
            className="flex items-center gap-1 sm:gap-1.5 px-2 sm:px-3 py-1.5 rounded-[3px] text-xs font-medium bg-[var(--bg-surface)] hover:bg-[var(--bg-elevated)] border border-[var(--border-hairline)] text-[var(--ink-primary)] transition-colors duration-150 cursor-pointer"
          >
            <Wrench className="w-3.5 h-3.5 text-[var(--ink-secondary)] shrink-0" />
            <span className="hidden md:inline">{t.headerOperations}</span>
            <ChevronDown className="w-3.5 h-3.5 text-[var(--ink-muted)] shrink-0" />
          </button>

          {toolsOpen && (
            <div
              role="menu"
              className="fixed sm:absolute right-3 sm:right-0 top-14 sm:top-auto sm:mt-1.5 w-60 max-w-[calc(100vw-1.5rem)] bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px] shadow-xl py-1 z-50"
            >
              {canIngestLogs && (
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    setToolsOpen(false);
                    onOpenSimulator();
                  }}
                  className="w-full px-3.5 py-2 text-left text-xs text-[var(--ink-primary)] hover:bg-[var(--bg-elevated)] flex items-center gap-2.5 cursor-pointer"
                >
                  <Play className="w-3.5 h-3.5 text-[var(--state-critical)]" />
                  <span>{t.btnSimulate}</span>
                </button>
              )}
              {canIngestLogs && (
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    setToolsOpen(false);
                    onOpenDatasets();
                  }}
                  className="w-full px-3.5 py-2 text-left text-xs text-[var(--ink-primary)] hover:bg-[var(--bg-elevated)] flex items-center gap-2.5 cursor-pointer"
                >
                  <Database className="w-3.5 h-3.5 text-[var(--ink-secondary)]" />
                  <span>{t.btnDatasets}</span>
                </button>
              )}
              {canOperateInfra && (
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    setToolsOpen(false);
                    onOpenCyberRange();
                  }}
                  className="w-full px-3.5 py-2 text-left text-xs text-[var(--ink-primary)] hover:bg-[var(--bg-elevated)] flex items-center gap-2.5 cursor-pointer"
                >
                  <Layers className="w-3.5 h-3.5 text-[var(--state-info)]" />
                  <span>{t.btnCyberRange}</span>
                </button>
              )}
              {hasOperationsSection && (
                <div className="my-1 border-t border-[var(--border-hairline)]" />
              )}
              {canReadCompliance && (
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    setToolsOpen(false);
                    onExportAudit();
                  }}
                  className="w-full px-3.5 py-2 text-left text-xs text-[var(--ink-primary)] hover:bg-[var(--bg-elevated)] flex items-center gap-2.5 cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5 text-[var(--accent-dispatch)]" />
                  <span>{t.btnExport}</span>
                </button>
              )}
              <button
                type="button"
                role="menuitem"
                onClick={() => {
                  setToolsOpen(false);
                  onStartTour();
                }}
                className="w-full px-3.5 py-2 text-left text-xs text-[var(--ink-primary)] hover:bg-[var(--bg-elevated)] flex items-center gap-2.5 cursor-pointer"
              >
                <Compass className="w-3.5 h-3.5 text-[var(--accent-dispatch)]" />
                <span>{t.headerGuidedTour}</span>
              </button>
            </div>
          )}
        </div>

        {/* Guided Tour Quick Trigger (desktop/tablet; also available in Operations menu on mobile) */}
        <button
          type="button"
          onClick={onStartTour}
          title={t.headerGuidedTour}
          aria-label={t.headerGuidedTour}
          className="hidden sm:inline-flex p-1.5 rounded-[3px] bg-[var(--bg-surface)] hover:bg-[var(--bg-elevated)] border border-[var(--border-hairline)] text-[var(--ink-secondary)] hover:text-[var(--accent-dispatch)] transition-colors duration-150 cursor-pointer"
        >
          <Compass className="w-4 h-4" />
        </button>

        {/* Primary Verification Action */}
        {canTriggerScan && (
          <button
            type="button"
            onClick={onTriggerScan}
            disabled={isScanning}
            aria-label={isScanning ? t.btnScanning : t.btnScan}
            className="flex items-center gap-1.5 px-2.5 sm:px-3 py-1.5 rounded-[3px] text-xs font-semibold bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] transition-colors duration-150 cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 shrink-0 ${isScanning ? 'animate-spin' : ''}`} />
            <span className="hidden sm:inline">{isScanning ? t.btnScanning : t.btnScan}</span>
          </button>
        )}

        {/* Theme (Dark / Light / High contrast / System) */}
        <div className="hidden md:block">
          <ThemeSwitcher lang={lang} compact />
        </div>

        {/* Language Toggle */}
        <div className="flex items-center bg-[var(--bg-well)] border border-[var(--border-hairline)] rounded-[3px] p-0.5">
          <button
            type="button"
            onClick={() => onLanguageChange('th')}
            className={`px-1.5 sm:px-2 py-1 rounded-[2px] text-[11px] font-tabular font-semibold transition-colors duration-150 cursor-pointer ${
              lang === 'th'
                ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)]'
                : 'text-[var(--ink-muted)] hover:text-[var(--ink-primary)]'
            }`}
          >
            TH
          </button>
          <button
            type="button"
            onClick={() => onLanguageChange('en')}
            className={`px-1.5 sm:px-2 py-1 rounded-[2px] text-[11px] font-tabular font-semibold transition-colors duration-150 cursor-pointer ${
              lang === 'en'
                ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)]'
                : 'text-[var(--ink-muted)] hover:text-[var(--ink-primary)]'
            }`}
          >
            EN
          </button>
        </div>

        {/* Sign Out */}
        <button
          type="button"
          onClick={onLogout}
          title={t.btnLogout}
          aria-label={t.btnLogout}
          className="p-1.5 rounded-[3px] bg-[var(--bg-surface)] hover:bg-[var(--state-critical-tint)] hover:text-[var(--state-critical)] hover:border-[var(--state-critical-border)] border border-[var(--border-hairline)] text-[var(--ink-secondary)] transition-colors duration-150 cursor-pointer"
        >
          <LogOut className="w-4 h-4" />
        </button>
      </div>
    </header>
  );
};
