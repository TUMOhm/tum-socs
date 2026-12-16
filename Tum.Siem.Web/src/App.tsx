// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useState, useEffect, useCallback, useMemo, useRef } from 'react';
import { registerUiExtensions } from '@tum-ui-extensions';
import { fetchSystemCapabilities, type SystemCapabilities } from './api/capabilitiesApi';
import {
  bootstrapUiExtensions,
  findEnabledUiExtensionByPath,
  getEnabledUiExtensions,
  hasRegisteredUiExtensionPath,
  resolveActiveExtension,
  resolvePopStateTarget,
  type UiExtensionModule,
} from './extensions/extensionRegistry';
import { ExtensionSlotView } from './components/extensions/ExtensionSlotView';
import { ShieldAlert, ArrowLeft, LogOut } from 'lucide-react';
import { resolveIdleTimeoutMs, startIdleSessionMonitor } from './utils/idleSession';
import { Sidebar, type ActiveTab } from './components/layout/Sidebar';
import { Header } from './components/layout/Header';
import { SelfMonitoringBanner } from './components/layout/SelfMonitoringBanner';
import { isSharedSessionChange } from './utils/selfMonitoringFreshness';
import { CommandPalette } from './components/layout/CommandPalette';
import { MobileBottomNav } from './components/layout/MobileBottomNav';
import { MetricCards } from './components/dashboard/MetricCards';
import { RealtimeChart } from './components/dashboard/RealtimeChart';
import { LiveAttackFeed } from './components/dashboard/LiveAttackFeed';
import { EventInvestigationDrawer } from './components/dashboard/EventInvestigationDrawer';
import { AttackGraphView } from './components/dashboard/AttackGraphView';
import { ThreatHuntingView } from './components/hunting/ThreatHuntingView';
import { MitreMatrixView } from './components/mitre/MitreMatrixView';
import { LogExplorerView } from './components/explorer/LogExplorerView';
import { SigmaRulesView } from './components/rules/SigmaRulesView';
import { DecodersView } from './components/decoders/DecodersView';
import { DecoderStudioView } from './components/decoders/DecoderStudioView';
import { decoderStudioViewKey } from './components/decoders/decoderStudioState';
import { PostureCveView } from './components/posture/PostureCveView';
import { AiThreatAnalyzerView } from './components/ai/AiThreatAnalyzerView';
import { ComplianceView } from './components/compliance/ComplianceView';
import { DeploymentView } from './components/deployment/DeploymentView';
import { CloudIntegrationsView } from './components/integrations/CloudIntegrationsView';
import { IncidentsView } from './components/incidents/IncidentsView';
import { AgentsView } from './components/agents/AgentsView';
import { FimView } from './components/fim/FimView';
import { OtDriftView } from './components/ot/OtDriftView';
import { WebAuditView } from './components/audit/WebAuditView';
import { SettingsView } from './components/settings/SettingsView';
import { AttackSimulatorModal } from './components/simulation/AttackSimulatorModal';
import { DatasetManagerModal } from './components/datasets/DatasetManagerModal';
import { CyberRangeModal } from './components/range/CyberRangeModal';
import { ScanResultModal } from './components/common/ScanResultModal';
import { CyberNotificationModal, type NotificationState } from './components/common/CyberNotificationModal';
import { GuidedTour, TOUR_STORAGE_KEY } from './components/common/GuidedTour';
import { LoginPage } from './components/auth/LoginPage';
import { siemApi } from './api/siemApi';
import { operationsApi } from './api/operationsApi';
import { setDisplayDateSettings } from './utils/dateFormat';
import {
  AUTH_EXPIRED_EVENT,
  clearAuthSessionStorage,
  REFRESH_TOKEN_STORAGE_KEY,
  refreshOAuth2Token,
  TOKEN_STORAGE_KEY,
  USER_STORAGE_KEY,
} from './api/oidcApi';
import type {
  SelfMonitoringSnapshot,
  SystemStatus,
  ThreatDashboardSummary,
  AttackGraphData,
  ComplianceAuditSummary,
  TumLogEntry,
  IngestLogResponse,
} from './types/siem';
import type { UserProfile } from './types/auth';
import { fmt, tr, translations, type Language } from './i18n/translations';
import { getInitialTab, navigateToTab, parseTabFromPath, TAB_ROUTES } from './utils/router';
import { getShowOtSidebar, setShowOtSidebarPreference } from './utils/otVisibility';
import {
  ALL_PERMISSION_CODES,
  canAccessTab,
  formatRequiredPermissions,
  getEffectivePermissions,
  getFirstAllowedTab,
  hasPermission,
  PERMISSIONS,
} from './utils/permissions';

export interface ScanResultData {
  status: SystemStatus | null;
  summary: ThreatDashboardSummary | null;
  compliance: ComplianceAuditSummary | null;
  errors: string[];
  scannedAtUtc: string;
}

bootstrapUiExtensions(registerUiExtensions);
const DEFAULT_CAPABILITIES: SystemCapabilities = { edition: 'oss', features: [], licensedOrganization: null };

function computeObservedRiskIndex(summary: ThreatDashboardSummary): number {
  const weightedAlerts =
    summary.criticalAlertsCount * 20 +
    summary.highAlertsCount * 10 +
    summary.mediumAlertsCount * 4 +
    summary.lowAlertsCount;
  const epsContribution = Math.min(20, Math.round(summary.currentEventsPerSecond));
  return Math.min(100, Math.max(0, weightedAlerts + epsContribution));
}

export const App: React.FC = () => {
  const [user, setUser] = useState<UserProfile | null>(() => {
    const saved = localStorage.getItem(USER_STORAGE_KEY);
    if (!saved) return null;
    try {
      return JSON.parse(saved) as UserProfile;
    } catch {
      return null;
    }
  });

  const [lang, setLang] = useState<Language>(() => {
    const saved = localStorage.getItem('tum_siem_lang');
    return saved === 'en' ? 'en' : 'th';
  });

  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);

  const handleLanguageChange = (newLang: Language) => {
    setLang(newLang);
    localStorage.setItem('tum_siem_lang', newLang);
  };

  const [showOtSidebar, setShowOtSidebar] = useState<boolean>(() => getShowOtSidebar());
  const handleShowOtSidebarChange = (show: boolean) => {
    setShowOtSidebarPreference(show);
    setShowOtSidebar(show);
  };

  const [revocationIncomplete, setRevocationIncomplete] = useState(false);
  const [sessionExpired, setSessionExpired] = useState(false);
  const [isCommandPaletteOpen, setIsCommandPaletteOpen] = useState(false);
  const [inspectedEvent, setInspectedEvent] = useState<TumLogEntry | null>(null);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setIsCommandPaletteOpen((prev) => !prev);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);
  const latestLogout = useRef(0);
  const sessionGenerationRef = useRef(0);
  // Bumped when the shared session changes, so tenant-scoped views remount instead of keeping the old session's state.
  const [sessionEpoch, setSessionEpoch] = useState(0);
  const [selfMonitoring, setSelfMonitoring] = useState<SelfMonitoringSnapshot | null>(null);
  const [selfMonitoringCheckedAt, setSelfMonitoringCheckedAt] = useState(() => Date.now());
  const [activeTab, setActiveTab] = useState<ActiveTab>(() => getInitialTab());
  const [capabilities, setCapabilities] = useState<SystemCapabilities>(DEFAULT_CAPABILITIES);
  const [activeExtensionId, setActiveExtensionId] = useState<string | null>(null);
  const enabledExtensions = useMemo(
    () => (user ? getEnabledUiExtensions(capabilities) : []),
    [capabilities, user],
  );
  const activeExtension = useMemo(
    () => (user ? resolveActiveExtension(capabilities, activeExtensionId) : null),
    [activeExtensionId, capabilities, user],
  );
  const handleLogout = useCallback(() => {
    sessionGenerationRef.current += 1;
    const logoutId = ++latestLogout.current;
    setRevocationIncomplete(false);
    setSessionExpired(false);
    setInspectedEvent(null);
    setIsCommandPaletteOpen(false);
    // The snapshot names one tenant's assets: it must not outlive the session.
    setSelfMonitoring(null);
    setCapabilities(DEFAULT_CAPABILITIES);
    setActiveExtensionId(null);
    void siemApi.logout().then((complete) => {
      if (logoutId === latestLogout.current) {
        setRevocationIncomplete(!complete); // an older logout finishing late must not overwrite the newest result
      }
    });
    setUser(null);
  }, []);
  const [selectedEventForAi, setSelectedEventForAi] = useState<TumLogEntry | null>(null);
  const [selectedEventsForAi, setSelectedEventsForAi] = useState<TumLogEntry[]>([]);
  const [selectedEventForIncident, setSelectedEventForIncident] = useState<TumLogEntry | null>(null);
  const [selectedEventsForIncident, setSelectedEventsForIncident] = useState<TumLogEntry[]>([]);

  const handleTabChange = useCallback((tab: ActiveTab) => {
    setActiveExtensionId(null);
    setActiveTab(tab);
    navigateToTab(tab);
  }, []);

  const handleSelectExtension = useCallback((ext: UiExtensionModule) => {
    setActiveExtensionId(ext.id);
    if (typeof window !== 'undefined' && window.location.pathname !== ext.routePath) {
      window.history.pushState({ extId: ext.id }, '', ext.routePath);
    }
  }, []);

  const handleLoginSuccess = useCallback(
    (loggedInUser: UserProfile) => {
      sessionGenerationRef.current += 1;
      setSessionExpired(false);
      setRevocationIncomplete(false);
      setSelfMonitoring(null);
      setUser(loggedInUser);
      const isExtensionDeepLink =
        typeof window !== 'undefined' && hasRegisteredUiExtensionPath(window.location.pathname);
      if (!isExtensionDeepLink && !canAccessTab(loggedInUser, activeTab)) {
        const fallbackTab = getFirstAllowedTab(loggedInUser);
        if (fallbackTab) {
          setActiveTab(fallbackTab);
          navigateToTab(fallbackTab, { replace: true });
        }
      }
    },
    [activeTab]
  );

  // Sync live user profile & permissions from /api/auth/me on boot (with OAuth2 refresh fallback)
  const syncCurrentUser = useCallback(async () => {
    const gen = sessionGenerationRef.current;
    const token = localStorage.getItem(TOKEN_STORAGE_KEY);
    if (!token) return;
    try {
      const freshProfile = await siemApi.getCurrentUser();
      if (gen !== sessionGenerationRef.current) return;
      setUser(freshProfile);
    } catch {
      if (gen !== sessionGenerationRef.current) return;
      const refreshToken = localStorage.getItem(REFRESH_TOKEN_STORAGE_KEY);
      if (refreshToken) {
        try {
          const refreshed = await refreshOAuth2Token(refreshToken);
          if (gen !== sessionGenerationRef.current) return;
          setUser(refreshed.user);
          return;
        } catch {
          // fall through to sign out
        }
      }
      if (gen !== sessionGenerationRef.current) return;
      if (!localStorage.getItem(TOKEN_STORAGE_KEY)) {
        clearAuthSessionStorage();
        setInspectedEvent(null);
        setIsCommandPaletteOpen(false);
        setCapabilities(DEFAULT_CAPABILITIES);
        setActiveExtensionId(null);
        setUser(null);
      }
    }
  }, []);

  useEffect(() => {
    if (!user) return;
    const gen = sessionGenerationRef.current;
    const syncTimer = setTimeout(() => {
      void syncCurrentUser();
      if (hasPermission(user, PERMISSIONS.SETTINGS_READ)) {
        void operationsApi
          .getSystemSettings()
          .then((cfg) => {
            if (gen !== sessionGenerationRef.current) return;
            setDisplayDateSettings({
              displayCalendar: cfg.displayCalendar,
              displayTimeZone: cfg.displayTimeZone,
            });
          })
          .catch(() => {});
      }
    }, 0);
    return () => clearTimeout(syncTimer);
    // Sync once when transitioning into an authenticated session
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [Boolean(user), syncCurrentUser]);

  const canReadRadar = hasPermission(user, PERMISSIONS.RADAR_READ);
  const canReadLogs = hasPermission(user, PERMISSIONS.LOGS_READ);
  const canIngestLogs = hasPermission(user, PERMISSIONS.LOGS_INGEST);
  const canWriteIncidents = hasPermission(user, PERMISSIONS.INCIDENTS_WRITE);
  const canAnalyzeAi = hasPermission(user, PERMISSIONS.AI_ANALYZE);
  const canReadCompliance = hasPermission(user, PERMISSIONS.COMPLIANCE_READ);
  const canOperateInfra = hasPermission(user, PERMISSIONS.INFRA_OPERATE);

  const handleAnalyzeEventWithAi = useCallback(
    (event: TumLogEntry) => {
      if (!canAnalyzeAi) return;
      setSelectedEventForAi(event);
      setSelectedEventsForAi([event]);
      setActiveExtensionId(null);
      setActiveTab('ai');
      navigateToTab('ai');
    },
    [canAnalyzeAi]
  );

  const handleAnalyzeEventsWithAi = useCallback(
    (events: TumLogEntry[]) => {
      if (!canAnalyzeAi || events.length === 0) return;
      setSelectedEventForAi(events[0]);
      setSelectedEventsForAi(events);
      setActiveExtensionId(null);
      setActiveTab('ai');
      navigateToTab('ai');
    },
    [canAnalyzeAi]
  );

  const handleCreateIncidentFromLog = useCallback(
    (event: TumLogEntry) => {
      if (!canWriteIncidents) return;
      setSelectedEventForIncident(event);
      setSelectedEventsForIncident([event]);
      setActiveExtensionId(null);
      setActiveTab('incidents');
      navigateToTab('incidents');
    },
    [canWriteIncidents]
  );

  const handleCreateIncidentsFromLogs = useCallback(
    (events: TumLogEntry[]) => {
      if (!canWriteIncidents || events.length === 0) return;
      setSelectedEventForIncident(events[0]);
      setSelectedEventsForIncident(events);
      setActiveExtensionId(null);
      setActiveTab('incidents');
      navigateToTab('incidents');
    },
    [canWriteIncidents]
  );

  useEffect(() => {
    if (!user) return;
    const controller = new AbortController();
    void fetchSystemCapabilities(controller.signal).then((caps) => {
      if (controller.signal.aborted) return;
      setCapabilities(caps);
      const matched = findEnabledUiExtensionByPath(caps, window.location.pathname);
      setActiveExtensionId(matched ? matched.id : null);
    });
    return () => controller.abort();
  }, [user]);

  useEffect(() => {
    const handlePopState = () => {
      const { extensionId } = resolvePopStateTarget(capabilities, window.location.pathname);
      setActiveExtensionId(extensionId);
      if (!extensionId) setActiveTab(parseTabFromPath(window.location.pathname));
    };
    window.addEventListener('popstate', handlePopState);
    return () => window.removeEventListener('popstate', handlePopState);
  }, [capabilities]);

  useEffect(() => {
    if (!user) return;
    if (window.location.pathname === '/' || window.location.pathname === '') {
      const initialAllowed = canAccessTab(user, activeTab)
        ? activeTab
        : getFirstAllowedTab(user) ?? activeTab;
      if (initialAllowed !== activeTab) {
        const redirectTimer = setTimeout(() => {
          setActiveTab(initialAllowed);
          navigateToTab(initialAllowed, { replace: true });
        }, 0);
        return () => clearTimeout(redirectTimer);
      }
      navigateToTab(activeTab, { replace: true });
    }
  }, [user, activeTab]);

  useEffect(() => {
    const t = translations[lang];
    const titles: Record<ActiveTab, string> = {
      radar: t.navRadar,
      hunting: t.navHunting,
      explorer: t.navExplorer,
      graph: t.navGraph,
      mitre: t.navMitre,
      incidents: t.navIncidents,
      rules: t.navRules,
      decoders: t.navDecoders,
      decoderStudio: t.navDecoderStudio,
      posture: t.navPosture,
      agents: t.navAgents,
      fim: t.navFim,
      ot: t.navOt,
      ai: t.navAi,
      compliance: t.navCompliance,
      audit: t.navAudit,
      deployment: t.navDeployment,
      integrations: t.navIntegrations,
      settings: t.navSettings,
    };
    const isAllowed = Boolean(activeExtension) || canAccessTab(user, activeTab);
    document.title = user
      ? activeExtension
        ? `${activeExtension.navLabel} — TUM-OpenSIEM`
        : isAllowed
          ? `${titles[activeTab]} — TUM-OpenSIEM`
          : `403 Access Denied — TUM-OpenSIEM`
      : 'TUM-OpenSIEM — Operations Console';
  }, [activeTab, activeExtension, lang, user]);

  const [status, setStatus] = useState<SystemStatus | null>(null);
  // Simulator, datasets and cyber range exist only when the server enables demo tools (TS-118).
  const demoTools = status?.demoToolsEnabled === true;
  const [summary, setSummary] = useState<ThreatDashboardSummary | null>(null);
  const [attackGraph, setAttackGraph] = useState<AttackGraphData | null>(null);
  const [liveEvents, setLiveEvents] = useState<TumLogEntry[]>([]);
  const [chartData, setChartData] = useState<number[]>([]);
  const [telemetryError, setTelemetryError] = useState<string | null>(null);
  const [scanResult, setScanResult] = useState<ScanResultData | null>(null);

  useEffect(() => {
    const onAuthExpired = () => {
      sessionGenerationRef.current += 1;
      setUser(null);
      setSummary(null);
      setLiveEvents([]);
      setAttackGraph(null);
      setTelemetryError(null);
      setStatus(null);
      setSelfMonitoring(null);
      setChartData([]);
      setScanResult(null);
      setSelectedEventForAi(null);
      setSelectedEventsForAi([]);
      setSelectedEventForIncident(null);
      setSelectedEventsForIncident([]);
      setInspectedEvent(null);
      setIsCommandPaletteOpen(false);
      setCapabilities(DEFAULT_CAPABILITIES);
      setActiveExtensionId(null);
      setSessionExpired(true);
    };
    window.addEventListener(AUTH_EXPIRED_EVENT, onAuthExpired);
    return () => window.removeEventListener(AUTH_EXPIRED_EVENT, onAuthExpired);
  }, []);

  // The session token is shared by every tab. When another tab signs in as someone else, refreshes, or signs out,
  // drop what this tab fetched under the old token and re-resolve the user, so it never shows another tenant's data.
  useEffect(() => {
    const onStorage = (e: StorageEvent) => {
      if (e.storageArea !== localStorage || !isSharedSessionChange(e.key, e.oldValue, e.newValue, TOKEN_STORAGE_KEY)) {
        return;
      }

      sessionGenerationRef.current += 1;
      setSessionEpoch((epoch) => epoch + 1);
      setSelfMonitoring(null);
      setSummary(null);
      setLiveEvents([]);
      setAttackGraph(null);
      setInspectedEvent(null);
      if (!localStorage.getItem(TOKEN_STORAGE_KEY)) {
        window.dispatchEvent(new CustomEvent(AUTH_EXPIRED_EVENT));
        return;
      }

      void syncCurrentUser();
    };
    window.addEventListener('storage', onStorage);
    return () => window.removeEventListener('storage', onStorage);
  }, [syncCurrentUser]);

  useEffect(() => {
    if (!user) return undefined;
    const timeoutMs = resolveIdleTimeoutMs(import.meta.env.VITE_IDLE_TIMEOUT_MINUTES as string | undefined);
    return startIdleSessionMonitor({
      timeoutMs,
      onIdle: () => {
        clearAuthSessionStorage();
        window.dispatchEvent(new CustomEvent(AUTH_EXPIRED_EVENT));
      },
    });
  }, [user]);
  const [isSimulatorOpen, setIsSimulatorOpen] = useState<boolean>(false);
  const [isDatasetOpen, setIsDatasetOpen] = useState<boolean>(false);
  const [isCyberRangeOpen, setIsCyberRangeOpen] = useState<boolean>(false);
  const [isScanning, setIsScanning] = useState<boolean>(false);
  const [isScanResultOpen, setIsScanResultOpen] = useState<boolean>(false);
  const [isMobileMenuOpen, setIsMobileMenuOpen] = useState<boolean>(false);
  const [isTourOpen, setIsTourOpen] = useState<boolean>(() => {
    if (typeof window === 'undefined') return false;
    const isDefaultLanding = window.location.pathname === '/' || window.location.pathname === '/radar';
    return isDefaultLanding && !localStorage.getItem(TOUR_STORAGE_KEY);
  });
  const [notification, setNotification] = useState<NotificationState>({
    isOpen: false,
    type: 'info',
    title: '',
    message: '',
  });

  const isTelemetryInFlightRef = useRef(false);

  const fetchTelemetry = useCallback(async () => {
    if (!user || isTelemetryInFlightRef.current) return;
    isTelemetryInFlightRef.current = true;
    const gen = sessionGenerationRef.current;
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 10000);
    const { signal } = controller;

    try {
      const statusPromise = siemApi.getStatus(signal);
      const summaryPromise = canReadRadar ? siemApi.getDashboardSummary(signal) : Promise.resolve(null);
      const eventsPromise = canReadLogs ? siemApi.getLiveEvents(25, signal) : Promise.resolve(null);
      const graphPromise = canReadRadar ? siemApi.getAttackGraph(50, signal) : Promise.resolve(null);

      const [statusRes, summaryRes, eventsRes, graphRes] = await Promise.allSettled([
        statusPromise,
        summaryPromise,
        eventsPromise,
        graphPromise,
      ]);
      if (gen !== sessionGenerationRef.current) return;

      const errors: string[] = [];

      if (statusRes.status === 'fulfilled') {
        setStatus(statusRes.value);
      } else {
        setStatus(null);
        errors.push(`status: ${statusRes.reason instanceof Error ? statusRes.reason.message : 'failed'}`);
      }

      if (canReadRadar) {
        if (summaryRes.status === 'fulfilled' && summaryRes.value) {
          setSummary(summaryRes.value);
          const riskPoint = computeObservedRiskIndex(summaryRes.value);
          setChartData((prev) => [...prev.slice(-29), riskPoint]);
        } else if (summaryRes.status === 'rejected') {
          setSummary(null);
          errors.push(`summary: ${summaryRes.reason instanceof Error ? summaryRes.reason.message : 'failed'}`);
        }
      }

      if (canReadLogs) {
        if (eventsRes.status === 'fulfilled' && eventsRes.value) {
          setLiveEvents(eventsRes.value);
        } else if (eventsRes.status === 'rejected') {
          errors.push(`events: ${eventsRes.reason instanceof Error ? eventsRes.reason.message : 'failed'}`);
        }
      }

      if (canReadRadar) {
        if (graphRes.status === 'fulfilled' && graphRes.value) {
          setAttackGraph(graphRes.value);
        } else if (graphRes.status === 'rejected') {
          setAttackGraph(null);
          errors.push(`attack-graph: ${graphRes.reason instanceof Error ? graphRes.reason.message : 'failed'}`);
        }
      }

      setTelemetryError(errors.length > 0 ? errors.join(' | ') : null);
    } finally {
      clearTimeout(timeoutId);
      isTelemetryInFlightRef.current = false;
    }
  }, [user, canReadRadar, canReadLogs]);

  useEffect(() => {
    if (!user) return;
    const initTimer = setTimeout(() => {
      void fetchTelemetry();
    }, 0);
    const interval = setInterval(() => {
      void fetchTelemetry();
    }, 3000);
    return () => {
      clearTimeout(initTimer);
      clearInterval(interval);
    };
  }, [user, fetchTelemetry]);

  // Self-monitoring is polled on its own: a stalled monitoring request must neither hold back the live telemetry above
  // nor be skipped because that poll is still in flight.
  const isSelfMonitoringInFlightRef = useRef(false);

  const fetchSelfMonitoring = useCallback(async () => {
    if (!user || isSelfMonitoringInFlightRef.current) return;
    if (!canReadRadar) {
      setSelfMonitoring(null);
      return;
    }
    isSelfMonitoringInFlightRef.current = true;
    const gen = sessionGenerationRef.current;
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 10000);
    try {
      const snapshot = await siemApi.getSelfMonitoring(controller.signal);
      if (gen !== sessionGenerationRef.current) return;
      setSelfMonitoring(snapshot);
    } catch {
      // A failed poll keeps the last snapshot; its age then marks it stale in the banner.
    } finally {
      clearTimeout(timeoutId);
      isSelfMonitoringInFlightRef.current = false;
    }
    if (gen === sessionGenerationRef.current) {
      setSelfMonitoringCheckedAt(Date.now());
    }
  }, [user, canReadRadar]);

  useEffect(() => {
    if (!user) return;
    const initTimer = setTimeout(() => {
      void fetchSelfMonitoring();
    }, 0);
    const interval = setInterval(() => {
      void fetchSelfMonitoring();
    }, 3000);
    return () => {
      clearTimeout(initTimer);
      clearInterval(interval);
    };
  }, [user, fetchSelfMonitoring]);

  const handleAttackInjected = (response: IngestLogResponse) => {
    setChartData((prev) => [...prev.slice(-29), Math.min(100, Math.max(0, response.riskScore))]);
    void fetchTelemetry();
  };

  const handleDatasetChanged = () => {
    void fetchTelemetry();
  };

  const handleExportAudit = async () => {
    if (!canReadCompliance) return;
    try {
      const data = await siemApi.getComplianceReport();
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `TUM-EXECUTIVE-AUDIT-${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(url);
    } catch {
      setNotification({
        isOpen: true,
        type: 'error',
        title: tr(lang).appExportError,
        message:
          tr(lang).appUnableToRetrieveLegalComplianceAudit,
      });
    }
  };

  const handleTriggerScan = async () => {
    setIsScanning(true);
    try {
      const [statusRes, summaryRes, complianceRes] = await Promise.allSettled([
        siemApi.getStatus(),
        canReadRadar ? siemApi.getDashboardSummary() : Promise.resolve(null),
        canReadCompliance ? siemApi.getComplianceReport() : Promise.resolve(null),
      ]);

      const errors: string[] = [];
      const nextStatus =
        statusRes.status === 'fulfilled'
          ? statusRes.value
          : (errors.push(`/api/status: ${statusRes.reason instanceof Error ? statusRes.reason.message : 'failed'}`), null);
      const nextSummary =
        summaryRes.status === 'fulfilled'
          ? summaryRes.value
          : (errors.push(`/api/dashboard/summary: ${summaryRes.reason instanceof Error ? summaryRes.reason.message : 'failed'}`), null);
      const nextCompliance =
        complianceRes.status === 'fulfilled'
          ? complianceRes.value
          : (errors.push(`/api/dashboard/compliance: ${complianceRes.reason instanceof Error ? complianceRes.reason.message : 'failed'}`), null);

      if (nextStatus) setStatus(nextStatus);
      if (nextSummary) setSummary(nextSummary);

      setScanResult({
        status: nextStatus,
        summary: nextSummary,
        compliance: nextCompliance,
        errors,
        scannedAtUtc: new Date().toISOString(),
      });
      setIsScanResultOpen(true);
    } finally {
      setIsScanning(false);
    }
  };

  if (!user) {
    return (
      <>
        {sessionExpired && (
          <div role="alert" className="bg-amber-500/15 border-b border-amber-500/40 text-amber-200 text-sm px-4 py-2 text-center">
            {tr(lang).appYourSessionHasExpiredOrIs}
          </div>
        )}
        {revocationIncomplete && (
          <div role="alert" className="bg-amber-500/15 border-b border-amber-500/40 text-amber-200 text-sm px-4 py-2 text-center">
            {tr(lang).appSignedOutOnThisDeviceBut}
          </div>
        )}
        <LoginPage
          onLoginSuccess={handleLoginSuccess}
          lang={lang}
          onLanguageChange={handleLanguageChange}
          capabilities={capabilities}
        />
      </>
    );
  }

  const isAuthorizedForActiveTab = Boolean(activeExtension) || canAccessTab(user, activeTab);
  const firstAllowedTab = getFirstAllowedTab(user);
  const requiredPerms = formatRequiredPermissions(activeTab);
  const grantedPermCount = getEffectivePermissions(user).length;

  return (
    <div className="flex min-h-screen bg-[var(--bg-ground)] text-[var(--ink-primary)] antialiased">
      <Sidebar
        activeTab={activeTab}
        onTabChange={handleTabChange}
        status={status}
        user={user}
        lang={lang}
        isMobileOpen={isMobileMenuOpen}
        onCloseMobile={() => setIsMobileMenuOpen(false)}
        enabledExtensions={enabledExtensions}
        activeExtensionId={activeExtension?.id ?? null}
        onSelectExtension={handleSelectExtension}
        edition={user ? capabilities.edition : undefined}
        capabilities={capabilities}
        showOtSidebar={showOtSidebar}
      />

      <div className="flex-1 flex flex-col min-w-0">
        <Header
          activeTab={activeTab}
          status={status}
          selfMonitoring={selfMonitoring}
          user={user}
          telemetryError={telemetryError}
          onOpenSimulator={() => {
            if (demoTools && canIngestLogs) setIsSimulatorOpen(true);
          }}
          onOpenDatasets={() => {
            if (demoTools && canIngestLogs) setIsDatasetOpen(true);
          }}
          onOpenCyberRange={() => {
            if (demoTools && canOperateInfra) setIsCyberRangeOpen(true);
          }}
          onExportAudit={handleExportAudit}
          onStartTour={() => setIsTourOpen(true)}
          onTriggerScan={handleTriggerScan}
          onLogout={handleLogout}
          isScanning={isScanning}
          lang={lang}
          onLanguageChange={handleLanguageChange}
          onToggleMobileMenu={() => setIsMobileMenuOpen(!isMobileMenuOpen)}
          onOpenCommandPalette={() => setIsCommandPaletteOpen(true)}
        />

        <main className="flex-1 min-w-0 px-3 sm:px-6 py-4 sm:py-5 pb-24 lg:pb-8 max-w-[1680px] w-full mx-auto">
          {telemetryError && isAuthorizedForActiveTab && (
            <div className="mb-5 px-3.5 py-2.5 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs font-tabular">
              {tr(lang).appTelemetryPollingDegraded}
              {telemetryError}
            </div>
          )}

          {isAuthorizedForActiveTab && (
            <SelfMonitoringBanner
              snapshot={selfMonitoring}
              user={user}
              lang={lang}
              onNavigateTab={handleTabChange}
              checkedAtMs={selfMonitoringCheckedAt}
            />
          )}

          {!isAuthorizedForActiveTab ? (
            <section
              role="alert"
              className="max-w-2xl mx-auto mt-8 dispatch-surface overflow-hidden"
            >
              <div className="px-5 py-4 bg-[var(--bg-rail)] border-b border-[var(--border-hairline)] flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2.5 text-[var(--state-critical)]">
                  <ShieldAlert className="w-5 h-5 shrink-0" />
                  <h2 className="text-sm font-semibold">
                    {tr(lang).app403AccessDenied}
                  </h2>
                </div>
                <span className="stamp stamp-critical">HTTP 403 · RBAC GUARD</span>
              </div>

              <div className="p-5 sm:p-6 space-y-5">
                <p className="text-xs sm:text-sm text-[var(--ink-secondary)] leading-relaxed">
                  {fmt(tr(lang).appAccountDoesNotHoldTheRequired, { username: user.username, role: user.role, route: TAB_ROUTES[activeTab] })}
                </p>

                <dl className="dispatch-well p-4 space-y-2.5 text-xs font-tabular">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <dt className="text-[var(--ink-muted)]">
                      {tr(lang).appRequestedRoute}
                    </dt>
                    <dd className="text-[var(--ink-primary)] font-semibold">{TAB_ROUTES[activeTab]}</dd>
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <dt className="text-[var(--ink-muted)]">
                      {tr(lang).appRequiredPermission}
                    </dt>
                    <dd className="flex flex-wrap items-center gap-1.5">
                      {requiredPerms.map((perm) => (
                        <span key={perm} className="stamp stamp-warning">
                          {perm}
                        </span>
                      ))}
                    </dd>
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <dt className="text-[var(--ink-muted)]">
                      {tr(lang).appCurrentSessionGrants}
                    </dt>
                    <dd className="text-[var(--ink-secondary)]">
                      {user.role} · {grantedPermCount}/{ALL_PERMISSION_CODES.length} permissions
                    </dd>
                  </div>
                </dl>

                <div className="flex flex-wrap items-center justify-end gap-2.5 pt-2 border-t border-[var(--border-hairline)]">
                  {firstAllowedTab ? (
                    <button
                      type="button"
                      onClick={() => handleTabChange(firstAllowedTab)}
                      className="inline-flex items-center gap-2 px-4 py-2 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] font-semibold text-xs cursor-pointer transition-colors"
                    >
                      <ArrowLeft className="w-3.5 h-3.5" />
                      <span>
                        {fmt(tr(lang).appReturnToPermittedPage, { route: TAB_ROUTES[firstAllowedTab] })}
                      </span>
                    </button>
                  ) : (
                    <button
                      type="button"
                      onClick={handleLogout}
                      className="inline-flex items-center gap-2 px-4 py-2 rounded-[3px] bg-[var(--state-critical-tint)] hover:bg-[var(--state-critical)] hover:text-[var(--bg-ground)] text-[var(--state-critical)] border border-[var(--state-critical-border)] font-semibold text-xs cursor-pointer transition-colors"
                    >
                      <LogOut className="w-3.5 h-3.5" />
                      <span>{tr(lang).appSignOut}</span>
                    </button>
                  )}
                </div>
              </div>
            </section>
          ) : activeExtension ? (
            <ExtensionSlotView extension={activeExtension} lang={lang} user={user} />
          ) : (
            <>
              {activeTab === 'radar' && (
                <div className="space-y-5">
                  <MetricCards summary={summary} status={status} lang={lang} />

                  <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
                    <div className="xl:col-span-7 min-w-0">
                      <LiveAttackFeed
                        events={liveEvents}
                        lang={lang}
                        onAnalyzeEvent={canAnalyzeAi ? handleAnalyzeEventWithAi : undefined}
                        onCreateIncident={canWriteIncidents ? handleCreateIncidentFromLog : undefined}
                        onInspectEvent={setInspectedEvent}
                      />
                    </div>
                    <div className="xl:col-span-5 min-w-0 space-y-5">
                      <RealtimeChart dataPoints={chartData} lang={lang} />
                      <AttackGraphView data={attackGraph} lang={lang} compact />
                    </div>
                  </div>
                </div>
              )}

              {activeTab === 'explorer' && (
                <LogExplorerView
                  lang={lang}
                  onAnalyzeEvent={canAnalyzeAi ? handleAnalyzeEventWithAi : undefined}
                  onAnalyzeEvents={canAnalyzeAi ? handleAnalyzeEventsWithAi : undefined}
                  onCreateIncident={canWriteIncidents ? handleCreateIncidentFromLog : undefined}
                  onCreateIncidents={canWriteIncidents ? handleCreateIncidentsFromLogs : undefined}
                />
              )}

              {activeTab === 'graph' && (
                <AttackGraphView
                  data={attackGraph}
                  onRefresh={() => siemApi.getAttackGraph(50).then((g) => setAttackGraph(g))}
                  lang={lang}
                />
              )}

              {activeTab === 'hunting' && <ThreatHuntingView lang={lang} user={user} />}

              {activeTab === 'mitre' && <MitreMatrixView lang={lang} user={user} onOpenRules={() => handleTabChange('rules')} />}

              {activeTab === 'incidents' && (
                <IncidentsView
                  key={`${sessionEpoch}:${user?.username ?? ''}`}
                  lang={lang}
                  user={user}
                  prefillEvent={selectedEventForIncident}
                  prefillEvents={selectedEventsForIncident}
                  onClearPrefillEvent={() => {
                    setSelectedEventForIncident(null);
                    setSelectedEventsForIncident([]);
                  }}
                  onAnalyzeEvent={canAnalyzeAi ? handleAnalyzeEventWithAi : undefined}
                />
              )}

              {activeTab === 'rules' && <SigmaRulesView user={user} lang={lang} />}

              {activeTab === 'decoders' && (
                <DecodersView lang={lang} user={user} onIngested={() => void fetchTelemetry()} />
              )}

              {activeTab === 'decoderStudio' && (
                <DecoderStudioView key={decoderStudioViewKey(sessionEpoch, user)} lang={lang} user={user} />
              )}

              {activeTab === 'posture' && <PostureCveView lang={lang} status={status} user={user} />}

              {activeTab === 'agents' && <AgentsView lang={lang} user={user} />}

              {activeTab === 'fim' && (
                <FimView lang={lang} user={user} onOpenAgents={() => handleTabChange('agents')} />
              )}

              {activeTab === 'ot' && (
                <OtDriftView
                  lang={lang}
                  user={user}
                  showOtSidebar={showOtSidebar}
                  onShowOtSidebarChange={handleShowOtSidebarChange}
                />
              )}

              {activeTab === 'audit' && <WebAuditView lang={lang} user={user} />}

              {activeTab === 'ai' && (
                <AiThreatAnalyzerView
                  lang={lang}
                  user={user}
                  preselectedEvent={selectedEventForAi}
                  preselectedEvents={selectedEventsForAi}
                  onClearPreselectedEvent={() => {
                    setSelectedEventForAi(null);
                    setSelectedEventsForAi([]);
                  }}
                  liveEvents={liveEvents}
                  onRuleRegistered={() => void fetchTelemetry()}
                />
              )}

              {activeTab === 'compliance' && <ComplianceView user={user} lang={lang} />}

              {activeTab === 'deployment' && <DeploymentView lang={lang} user={user} />}

              {activeTab === 'integrations' && <CloudIntegrationsView lang={lang} user={user} />}

              {activeTab === 'settings' && (
                <SettingsView
                  lang={lang}
                  user={user}
                  onSystemSettingsUpdated={() => void fetchTelemetry()}
                  onCurrentUserUpdated={() => void syncCurrentUser()}
                  showOtSidebar={showOtSidebar}
                  onShowOtSidebarChange={handleShowOtSidebarChange}
                />
              )}
            </>
          )}
        </main>
      </div>

      {canIngestLogs && (
        <AttackSimulatorModal
          isOpen={isSimulatorOpen}
          onClose={() => setIsSimulatorOpen(false)}
          onAttackInjected={handleAttackInjected}
          lang={lang}
        />
      )}

      {canIngestLogs && (
        <DatasetManagerModal
          isOpen={isDatasetOpen}
          onClose={() => setIsDatasetOpen(false)}
          onDatasetChanged={handleDatasetChanged}
          lang={lang}
        />
      )}

      {canOperateInfra && (
        <CyberRangeModal
          isOpen={isCyberRangeOpen}
          onClose={() => setIsCyberRangeOpen(false)}
          lang={lang}
        />
      )}

      <ScanResultModal
        isOpen={isScanResultOpen}
        onClose={() => setIsScanResultOpen(false)}
        scanResult={scanResult}
        lang={lang}
      />

      <CyberNotificationModal
        notification={notification}
        onClose={() => setNotification((prev) => ({ ...prev, isOpen: false }))}
      />

      <GuidedTour
        isOpen={isTourOpen}
        onClose={() => setIsTourOpen(false)}
        activeTab={activeTab}
        onNavigateTab={handleTabChange}
        user={user}
        lang={lang}
      />

      <MobileBottomNav
        activeTab={activeTab}
        onTabChange={handleTabChange}
        onOpenSimulator={() => {
          if (demoTools && canIngestLogs) setIsSimulatorOpen(true);
        }}
        demoTools={demoTools}
        user={user}
        lang={lang}
      />

      <CommandPalette
        isOpen={isCommandPaletteOpen}
        onClose={() => setIsCommandPaletteOpen(false)}
        onSelectTab={handleTabChange}
        onTriggerScan={handleTriggerScan}
        user={user}
        lang={lang}
      />

      <EventInvestigationDrawer
        event={inspectedEvent}
        lang={lang}
        onClose={() => setInspectedEvent(null)}
        onAnalyzeEvent={canAnalyzeAi ? handleAnalyzeEventWithAi : undefined}
        onCreateIncident={canWriteIncidents ? handleCreateIncidentFromLog : undefined}
      />
    </div>
  );
};

export default App;
