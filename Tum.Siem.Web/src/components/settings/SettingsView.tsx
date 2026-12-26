// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useState, useEffect, useCallback, useRef } from 'react';
import {
  Users,
  Bell,
  Sliders,
  Plus,
  Trash2,
  CheckCircle,
  AlertCircle,
  KeyRound,
  Send,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Eye,
  EyeOff,
  Save,
  X,
  ChevronDown,
  ChevronRight,
  FolderLock,
  Palette,
  Activity,
  Factory,
} from 'lucide-react';
import { ThemeSwitcher } from '../../theme/ThemeSwitcher';
import { ReadOnlyApiKeysPanel } from './ReadOnlyApiKeysPanel';
import {
  operationsApi,
  ApiError,
  type UserAccountItem,
  type PermissionGroupItem,
  type AlertChannelItem,
  type TestAlertChannelResult,
  type SystemSettingsConfig,
  type DefenseMode,
} from '../../api/operationsApi';
import { oidcApi } from '../../api/oidcApi';
import type { PermissionDefinition, UserProfile } from '../../types/auth';
import { fmt, tr, type Language } from '../../i18n/translations';
import { getQueryParam, setQueryParam } from '../../utils/router';
import {
  COMMON_IANA_TIMEZONES,
  SUPPORTED_DISPLAY_CALENDARS,
  formatTimestamp,
  isValidIanaTimeZone,
  setDisplayDateSettings,
  type DisplayCalendar,
} from '../../utils/dateFormat';
import {
  ALL_PERMISSION_CODES,
  DEFAULT_ROLE_PRESETS,
  canAccessTab,
  hasAnyPermission,
  hasPermission,
  PERMISSIONS,
} from '../../utils/permissions';
import { SigmaEnginePanel } from './SigmaEnginePanel';
import { SigmaLogsourceHealthBanner } from '../rules/SigmaLogsourceHealthBanner';
import { PermissionMatrixEditor } from './PermissionMatrixEditor';
import { PermissionGroupsPanel } from './PermissionGroupsPanel';
import { OidcSsoSettingsTab } from './OidcSsoSettingsTab';
import { DiagnosticsTab } from './DiagnosticsTab';

type SettingsTab = 'users' | 'alerts' | 'system' | 'oidc' | 'diagnostics';

interface SettingsViewProps {
  lang: Language;
  user: UserProfile | null;
  onSystemSettingsUpdated?: () => void;
  onCurrentUserUpdated?: () => void;
  showOtSidebar?: boolean;
  onShowOtSidebarChange?: (show: boolean) => void;
}

function parseInitialTab(): SettingsTab {
  const param = getQueryParam('section') ?? getQueryParam('tab');
  if (
    param === 'alerts' ||
    param === 'system' ||
    param === 'users' ||
    param === 'oidc' ||
    param === 'diagnostics'
  ) {
    return param;
  }
  return 'users';
}

function getRoleStampClass(role: string): string {
  const lower = role.toLowerCase();
  if (lower.includes('admin')) return 'stamp-warning';
  if (lower.includes('auditor')) return 'stamp-verified';
  return 'stamp-info';
}

function getSeverityStampClass(sev: string): string {
  const lower = sev.toLowerCase();
  if (lower === 'critical') return 'stamp-critical';
  if (lower === 'high') return 'stamp-warning';
  if (lower === 'medium') return 'stamp-info';
  return '';
}

function isCustomPermissionSet(
  perms: readonly string[],
  role: string,
  roleTemplates: Record<string, string[]>
): boolean {
  const preset = roleTemplates[role] ?? DEFAULT_ROLE_PRESETS[role] ?? [];
  if (perms.length !== preset.length) return true;
  const setA = new Set(perms);
  return !preset.every((p) => setA.has(p));
}

export const SettingsView: React.FC<SettingsViewProps> = ({
  lang,
  user,
  onSystemSettingsUpdated,
  onCurrentUserUpdated,
  showOtSidebar = false,
  onShowOtSidebarChange,
}) => {
  const isTh = lang === 'th';
  const [showCreateUserModal, setShowCreateUserModal] = useState(false);
  const createTriggerRef = useRef<HTMLButtonElement>(null);
  const createModalRef = useRef<HTMLDivElement>(null);
  const wasCreateModalOpenRef = useRef(false);

  const canManageUsers = hasAnyPermission(user, [
    PERMISSIONS.USERS_READ,
    PERMISSIONS.USERS_MANAGE,
    PERMISSIONS.USERS_DELETE,
    PERMISSIONS.GROUPS_MANAGE,
  ]);
  const canManageAlerts = hasAnyPermission(user, [
    PERMISSIONS.ALERTS_READ,
    PERMISSIONS.ALERTS_MANAGE,
    PERMISSIONS.ALERTS_DELETE,
  ]);
  const canManageSettings = hasAnyPermission(user, [
    PERMISSIONS.SETTINGS_READ,
    PERMISSIONS.SETTINGS_MANAGE,
    PERMISSIONS.OIDC_MANAGE,
  ]);

  const allowedTabs: SettingsTab[] = [];
  if (canManageUsers) allowedTabs.push('users');
  if (canManageAlerts) allowedTabs.push('alerts');
  if (canManageSettings) {
    allowedTabs.push('system');
    allowedTabs.push('oidc');
    allowedTabs.push('diagnostics');
  }

  const [requestedTab, setRequestedTab] = useState<SettingsTab>(() => parseInitialTab());
  const activeTab: SettingsTab = allowedTabs.includes(requestedTab)
    ? requestedTab
    : allowedTabs[0] ?? 'users';

  const handleTabChange = (next: SettingsTab) => {
    if (!allowedTabs.includes(next)) return;
    setRequestedTab(next);
    setQueryParam('section', next);
    setQueryParam('tab', null);
  };

  // ============================================================================
  // Users, Groups & Granular RBAC Permission Matrix State
  // ============================================================================
  const [usersSubTab, setUsersSubTab] = useState<'accounts' | 'groups'>('accounts');
  const [users, setUsers] = useState<UserAccountItem[]>([]);
  const [permissionGroups, setPermissionGroups] = useState<PermissionGroupItem[]>([]);
  const [usersLoading, setUsersLoading] = useState<boolean>(false);
  const [usersError, setUsersError] = useState<string | null>(null);
  const [usersForbidden, setUsersForbidden] = useState<boolean>(false);
  const [userNotice, setUserNotice] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  const [permissionCatalog, setPermissionCatalog] = useState<PermissionDefinition[]>([]);
  const [roleTemplates, setRoleTemplates] = useState<Record<string, string[]>>(() => ({
    Administrator: [...DEFAULT_ROLE_PRESETS.Administrator],
    SOCAnalyst: [...DEFAULT_ROLE_PRESETS.SOCAnalyst],
    ComplianceAuditor: [...DEFAULT_ROLE_PRESETS.ComplianceAuditor],
  }));

  // Create user state
  const [newUsername, setNewUsername] = useState<string>('');
  const [newFullName, setNewFullName] = useState<string>('');
  const [newRole, setNewRole] = useState<string>('SOCAnalyst');
  const [newDepartment, setNewDepartment] = useState<string>('Security Operations');
  const [newPassword, setNewPassword] = useState<string>('');
  const [newPermissions, setNewPermissions] = useState<string[]>(() => [
    ...DEFAULT_ROLE_PRESETS.SOCAnalyst,
  ]);
  const [newGroupIds, setNewGroupIds] = useState<string[]>([]);
  const [showCreateMatrix, setShowCreateMatrix] = useState<boolean>(false);
  const [showNewPassword, setShowNewPassword] = useState<boolean>(false);
  const [creatingUser, setCreatingUser] = useState<boolean>(false);

  // Edit user modal state (includes interactive 22-permission matrix + group membership)
  const [editingUser, setEditingUser] = useState<UserAccountItem | null>(null);
  const [editFullName, setEditFullName] = useState<string>('');
  const [editRole, setEditRole] = useState<string>('SOCAnalyst');
  const [editDepartment, setEditDepartment] = useState<string>('');
  const [editIsActive, setEditIsActive] = useState<boolean>(true);
  const [editResetPassword, setEditResetPassword] = useState<string>('');
  const [editPermissions, setEditPermissions] = useState<string[]>([]);
  const [editGroupIds, setEditGroupIds] = useState<string[]>([]);
  const [savingUser, setSavingUser] = useState<boolean>(false);

  const [confirmDeleteUser, setConfirmDeleteUser] = useState<string | null>(null);
  const [deletingUser, setDeletingUser] = useState<string | null>(null);

  const getPresetForRole = useCallback(
    (role: string): string[] => {
      const template = roleTemplates[role] ?? DEFAULT_ROLE_PRESETS[role] ?? [];
      return [...template];
    },
    [roleTemplates]
  );

  const loadUsersAndCatalog = useCallback(async () => {
    setUsersLoading(true);
    setUsersError(null);
    setUsersForbidden(false);
    try {
      const [listRes, catalogRes, groupsRes] = await Promise.allSettled([
        operationsApi.getUsers(),
        oidcApi.getPermissionCatalog(),
        operationsApi.getPermissionGroups(),
      ]);

      if (listRes.status === 'fulfilled') {
        setUsers(listRes.value);
      } else {
        const err = listRes.reason;
        if (err instanceof ApiError && err.status === 403) {
          setUsersForbidden(true);
        } else {
          setUsersError(err instanceof Error ? err.message : 'Unable to load users');
        }
      }

      if (catalogRes.status === 'fulfilled') {
        setPermissionCatalog(catalogRes.value.permissions ?? []);
        if (catalogRes.value.roleTemplates && Object.keys(catalogRes.value.roleTemplates).length > 0) {
          setRoleTemplates(catalogRes.value.roleTemplates);
        }
      }

      if (groupsRes.status === 'fulfilled') {
        setPermissionGroups(groupsRes.value);
      }
    } finally {
      setUsersLoading(false);
    }
  }, []);

  // Close edit user modal on Escape
  useEffect(() => {
    if (!editingUser) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setEditingUser(null);
    };
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [editingUser]);

  // Manage focus trap, Escape key, and focus restoration for Create User modal
  useEffect(() => {
    if (!showCreateUserModal) {
      if (wasCreateModalOpenRef.current) {
        wasCreateModalOpenRef.current = false;
        createTriggerRef.current?.focus();
      }
      return;
    }

    wasCreateModalOpenRef.current = true;
    const modalEl = createModalRef.current;
    const focusableSelector =
      'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

    if (modalEl) {
      const firstFocusable = modalEl.querySelector<HTMLElement>(focusableSelector);
      (firstFocusable ?? modalEl).focus();
    }

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        if (!creatingUser) {
          setShowCreateUserModal(false);
        }
        return;
      }
      if (e.key === 'Tab' && modalEl) {
        const focusables = Array.from(modalEl.querySelectorAll<HTMLElement>(focusableSelector));
        if (focusables.length === 0) {
          e.preventDefault();
          return;
        }
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    };
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [showCreateUserModal, creatingUser]);

  // ============================================================================
  // Alert Channels State
  // ============================================================================
  const [channels, setChannels] = useState<AlertChannelItem[]>([]);
  const [channelsLoading, setChannelsLoading] = useState<boolean>(false);
  const [channelsError, setChannelsError] = useState<string | null>(null);
  const [channelNotice, setChannelNotice] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  const [chName, setChName] = useState<string>('');
  const [chType, setChType] = useState<string>('discord');
  const [chUrl, setChUrl] = useState<string>('');
  const [chMinSeverity, setChMinSeverity] = useState<string>('High');
  const [chEnabled, setChEnabled] = useState<boolean>(true);
  const [addingChannel, setAddingChannel] = useState<boolean>(false);

  const [testingChannelId, setTestingChannelId] = useState<string | null>(null);
  const [testResults, setTestResults] = useState<Record<string, TestAlertChannelResult>>({});
  const [togglingChannelId, setTogglingChannelId] = useState<string | null>(null);
  const [confirmDeleteChannel, setConfirmDeleteChannel] = useState<string | null>(null);
  const [deletingChannelId, setDeletingChannelId] = useState<string | null>(null);

  const loadChannels = useCallback(async () => {
    setChannelsLoading(true);
    setChannelsError(null);
    try {
      const list = await operationsApi.getAlertChannels();
      setChannels(list);
    } catch (err) {
      setChannelsError(err instanceof Error ? err.message : 'Unable to load alert channels');
    } finally {
      setChannelsLoading(false);
    }
  }, []);

  // ============================================================================
  // System Settings State
  // ============================================================================
  const [settings, setSettings] = useState<SystemSettingsConfig | null>(null);
  const [settingsLoading, setSettingsLoading] = useState<boolean>(false);
  const [settingsError, setSettingsError] = useState<string | null>(null);
  const [savingSettings, setSavingSettings] = useState<boolean>(false);
  const [settingsNotice, setSettingsNotice] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  const [appName, setAppName] = useState<string>('TUM-OpenSIEM');
  const [environment, setEnvironment] = useState<string>('Production');
  const [alertRiskThreshold, setAlertRiskThreshold] = useState<number>(70);
  const [wormRetentionDays, setWormRetentionDays] = useState<number>(90);
  const [retentionPolicyName, setRetentionPolicyName] = useState<string>('Global Default');
  const [advisoryMinRetentionDays, setAdvisoryMinRetentionDays] = useState<number>(90);
  const [maxWormRetentionDays, setMaxWormRetentionDays] = useState<number>(3650);
  const [enforcePolicyFloor, setEnforcePolicyFloor] = useState<boolean>(false);
  const [confirmRetentionShortening, setConfirmRetentionShortening] = useState<boolean>(false);
  const [ntpServerHost, setNtpServerHost] = useState<string>('time.nist.gov');
  const [defenseMode, setDefenseMode] = useState<DefenseMode>('AuditOnly');
  const [displayCalendar, setDisplayCalendar] = useState<DisplayCalendar>('Gregorian');
  const [displayTimeZone, setDisplayTimeZone] = useState<string>('UTC');
  const [enableThreatDetection, setEnableThreatDetection] = useState<boolean>(true);
  const [enableMerkleChaining, setEnableMerkleChaining] = useState<boolean>(true);

  const hydrateSettingsForm = useCallback((cfg: SystemSettingsConfig) => {
    setAppName(cfg.applicationName || 'TUM-OpenSIEM');
    setEnvironment(cfg.environment || 'Production');
    setAlertRiskThreshold(typeof cfg.alertRiskThreshold === 'number' ? cfg.alertRiskThreshold : 70);
    setWormRetentionDays(typeof cfg.wormRetentionDays === 'number' ? cfg.wormRetentionDays : 90);
    setRetentionPolicyName(cfg.retentionPolicyName || 'Global Default');
    setAdvisoryMinRetentionDays(typeof cfg.advisoryMinRetentionDays === 'number' ? cfg.advisoryMinRetentionDays : 90);
    setMaxWormRetentionDays(typeof cfg.maxWormRetentionDays === 'number' ? cfg.maxWormRetentionDays : 3650);
    setEnforcePolicyFloor(Boolean(cfg.enforcePolicyFloor));
    setConfirmRetentionShortening(false);
    setNtpServerHost(cfg.ntpServerHost || 'time.nist.gov');
    setDefenseMode(cfg.defenseMode || 'AuditOnly');
    const cal = (SUPPORTED_DISPLAY_CALENDARS.find((c) => c.id === cfg.displayCalendar)?.id ?? 'Gregorian') as DisplayCalendar;
    const tz = cfg.displayTimeZone || 'UTC';
    setDisplayCalendar(cal);
    setDisplayTimeZone(tz);
    setDisplayDateSettings({ displayCalendar: cal, displayTimeZone: tz });
    setEnableThreatDetection(Boolean(cfg.enableThreatDetection));
    setEnableMerkleChaining(Boolean(cfg.enableMerkleChaining));
  }, []);

  const loadSystemSettings = useCallback(async () => {
    setSettingsLoading(true);
    setSettingsError(null);
    try {
      const cfg = await operationsApi.getSystemSettings();
      setSettings(cfg);
      hydrateSettingsForm(cfg);
    } catch (err) {
      setSettingsError(err instanceof Error ? err.message : 'Unable to load system settings');
    } finally {
      setSettingsLoading(false);
    }
  }, [hydrateSettingsForm]);

  useEffect(() => {
    const timer = setTimeout(() => {
      if (activeTab === 'users' && canManageUsers) {
        void loadUsersAndCatalog();
      } else if (activeTab === 'alerts' && canManageAlerts) {
        void loadChannels();
      } else if (activeTab === 'system' && canManageSettings) {
        void loadSystemSettings();
      }
    }, 0);
    return () => clearTimeout(timer);
  }, [
    activeTab,
    canManageUsers,
    canManageAlerts,
    canManageSettings,
    loadUsersAndCatalog,
    loadChannels,
    loadSystemSettings,
  ]);

  // ============================================================================
  // Users Handlers
  // ============================================================================
  const handleNewRoleChange = (nextRole: string) => {
    setNewRole(nextRole);
    setNewPermissions(getPresetForRole(nextRole));
  };

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newUsername.trim() || !newPassword.trim()) return;
    setCreatingUser(true);
    setUserNotice(null);
    try {
      await operationsApi.createUser({
        username: newUsername.trim(),
        fullName: newFullName.trim() || newUsername.trim(),
        role: newRole,
        department: newDepartment.trim(),
        password: newPassword,
        isActive: true,
        permissions: newPermissions,
        groupIds: newGroupIds,
      });
      setNewUsername('');
      setNewFullName('');
      setNewPassword('');
      setNewRole('SOCAnalyst');
      setNewDepartment('Security Operations');
      setNewPermissions(getPresetForRole('SOCAnalyst'));
      setNewGroupIds([]);
      setShowNewPassword(false);
      setShowCreateMatrix(false);
      setShowCreateUserModal(false);
      setUserNotice({
        type: 'success',
        text: tr(lang).settingsUserAccountAndGranularRBACPermissions,
      });
      await loadUsersAndCatalog();
    } catch (err) {
      const msg =
        err instanceof ApiError && err.status === 403
          ? tr(lang).settingsUsersManagePermissionRequiredToCreate
          : err instanceof Error
          ? err.message
          : 'Failed to create user';
      setUserNotice({ type: 'error', text: msg });
    } finally {
      setCreatingUser(false);
    }
  };

  const handleToggleUserActive = async (target: UserAccountItem) => {
    setUserNotice(null);
    try {
      await operationsApi.updateUser(target.username, {
        fullName: target.fullName,
        role: target.role,
        department: target.department,
        isActive: !target.isActive,
        permissions: target.permissions.length > 0 ? target.permissions : getPresetForRole(target.role),
      });
      setUserNotice({
        type: 'success',
        text: fmt(!target.isActive ? tr(lang).settingsUserActivated : tr(lang).settingsUserDisabled, { username: target.username }),
      });
      await loadUsersAndCatalog();
    } catch (err) {
      setUserNotice({
        type: 'error',
        text: err instanceof Error ? err.message : 'Unable to update user status',
      });
    }
  };

  const beginEditUser = (target: UserAccountItem) => {
    setEditingUser(target);
    setEditFullName(target.fullName);
    setEditRole(target.role);
    setEditDepartment(target.department);
    setEditIsActive(target.isActive);
    setEditResetPassword('');
    const basePerms =
      target.directPermissions && target.directPermissions.length > 0
        ? target.directPermissions
        : target.permissions;
    setEditPermissions(
      basePerms && basePerms.length > 0
        ? [...basePerms]
        : getPresetForRole(target.role)
    );
    setEditGroupIds((target.groups ?? []).map((g) => g.groupId));
    setConfirmDeleteUser(null);
  };

  const handleEditRoleChange = (nextRole: string) => {
    setEditRole(nextRole);
    setEditPermissions(getPresetForRole(nextRole));
  };

  const handleSaveUserEdit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editingUser) return;
    setSavingUser(true);
    setUserNotice(null);
    try {
      const payload: {
        fullName: string;
        role: string;
        department: string;
        isActive: boolean;
        permissions: string[];
        groupIds: string[];
        password?: string;
        newPassword?: string;
      } = {
        fullName: editFullName.trim() || editingUser.fullName,
        role: editRole,
        department: editDepartment.trim(),
        isActive: editIsActive,
        permissions: editPermissions,
        groupIds: editGroupIds,
      };
      if (editResetPassword.trim()) {
        payload.password = editResetPassword;
        payload.newPassword = editResetPassword;
      }
      await operationsApi.updateUser(editingUser.username, payload);
      const isEditingSelf =
        user?.username.toLowerCase() === editingUser.username.toLowerCase();
      setEditingUser(null);
      setEditResetPassword('');
      setUserNotice({
        type: 'success',
        text: fmt(tr(lang).settingsSavedProfileAndPermissionMatrixFor, { username: editingUser.username }),
      });
      await loadUsersAndCatalog();
      if (isEditingSelf) {
        onCurrentUserUpdated?.();
      }
    } catch (err) {
      setUserNotice({
        type: 'error',
        text: err instanceof Error ? err.message : 'Unable to save user changes',
      });
    } finally {
      setSavingUser(false);
    }
  };

  const handleDeleteUser = async (username: string) => {
    if (confirmDeleteUser !== username) {
      setConfirmDeleteUser(username);
      return;
    }
    setDeletingUser(username);
    setUserNotice(null);
    try {
      await operationsApi.deleteUser(username);
      setConfirmDeleteUser(null);
      if (editingUser?.username === username) setEditingUser(null);
      setUserNotice({
        type: 'success',
        text: fmt(tr(lang).settingsDeletedUser, { username }),
      });
      await loadUsersAndCatalog();
    } catch (err) {
      setUserNotice({
        type: 'error',
        text: err instanceof Error ? err.message : 'Unable to delete user',
      });
    } finally {
      setDeletingUser(null);
    }
  };

  // ============================================================================
  // Alert Channels Handlers
  // ============================================================================
  const handleAddChannel = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!chName.trim() || !chUrl.trim()) return;
    setAddingChannel(true);
    setChannelNotice(null);
    try {
      await operationsApi.createAlertChannel({
        name: chName.trim(),
        channelType: chType,
        endpointUrl: chUrl.trim(),
        minSeverity: chMinSeverity,
        enabled: chEnabled,
      });
      setChName('');
      setChUrl('');
      setChannelNotice({
        type: 'success',
        text: tr(lang).settingsAlertChannelAdded,
      });
      await loadChannels();
    } catch (err) {
      const msg =
        err instanceof ApiError && err.status === 403
          ? tr(lang).settingsAlertsManagePermissionRequiredToAdd
          : err instanceof Error
          ? err.message
          : 'Failed to add alert channel';
      setChannelNotice({ type: 'error', text: msg });
    } finally {
      setAddingChannel(false);
    }
  };

  const handleToggleChannel = async (ch: AlertChannelItem) => {
    setTogglingChannelId(ch.id);
    setChannelNotice(null);
    try {
      await operationsApi.updateAlertChannel(ch.id, {
        name: ch.name,
        channelType: ch.channelType,
        minSeverity: ch.minSeverity,
        enabled: !ch.enabled,
      });
      await loadChannels();
    } catch (err) {
      setChannelNotice({
        type: 'error',
        text: err instanceof Error ? err.message : 'Unable to toggle channel',
      });
    } finally {
      setTogglingChannelId(null);
    }
  };

  const handleTestChannel = async (ch: AlertChannelItem) => {
    setTestingChannelId(ch.id);
    setChannelNotice(null);
    try {
      const result = await operationsApi.testAlertChannel(ch.id);
      setTestResults((prev) => ({ ...prev, [ch.id]: result }));
    } catch (err) {
      setTestResults((prev) => ({
        ...prev,
        [ch.id]: {
          success: false,
          statusCode: err instanceof ApiError ? err.status : 0,
          latencyMs: 0,
          message: err instanceof Error ? err.message : 'Test request failed',
        },
      }));
    } finally {
      setTestingChannelId(null);
    }
  };

  const handleDeleteChannel = async (id: string) => {
    if (confirmDeleteChannel !== id) {
      setConfirmDeleteChannel(id);
      return;
    }
    setDeletingChannelId(id);
    setChannelNotice(null);
    try {
      await operationsApi.deleteAlertChannel(id);
      setConfirmDeleteChannel(null);
      setChannelNotice({
        type: 'success',
        text: tr(lang).settingsAlertChannelRemoved,
      });
      await loadChannels();
    } catch (err) {
      setChannelNotice({
        type: 'error',
        text: err instanceof Error ? err.message : 'Unable to delete alert channel',
      });
    } finally {
      setDeletingChannelId(null);
    }
  };

  // ============================================================================
  // System Settings Handlers
  // ============================================================================
  const handleSaveSystemSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    const prevDays = settings?.wormRetentionDays ?? 90;
    if (wormRetentionDays < 1 || wormRetentionDays > maxWormRetentionDays) {
      setSettingsNotice({
        type: 'error',
        text: `WormRetentionDays must be between 1 and ${maxWormRetentionDays} days.`,
      });
      return;
    }
    if (enforcePolicyFloor && advisoryMinRetentionDays > 0 && wormRetentionDays < advisoryMinRetentionDays) {
      setSettingsNotice({
        type: 'error',
        text: `EnforcePolicyFloor is enabled: WormRetentionDays cannot be below ${advisoryMinRetentionDays} days.`,
      });
      return;
    }
    if (wormRetentionDays < prevDays && !confirmRetentionShortening) {
      setSettingsNotice({
        type: 'error',
        text: `Lowering WORM retention (${prevDays}d -> ${wormRetentionDays}d) requires checking the Shortening Confirmation box.`,
      });
      return;
    }
    if (!isValidIanaTimeZone(displayTimeZone)) {
      setSettingsNotice({
        type: 'error',
        text: tr(lang).settingsInvalidIANATimezoneIdentifierEG,
      });
      return;
    }
    setSavingSettings(true);
    setSettingsNotice(null);
    try {
      const updated = await operationsApi.updateSystemSettings({
        applicationName: appName.trim() || 'TUM-OpenSIEM',
        environment: environment.trim() || 'Production',
        alertRiskThreshold: Math.min(100, Math.max(10, Number(alertRiskThreshold) || 70)),
        wormRetentionDays: Math.max(1, Number(wormRetentionDays) || 90),
        retentionPolicyName: retentionPolicyName.trim() || 'Global Default',
        advisoryMinRetentionDays: Math.max(0, Number(advisoryMinRetentionDays) || 0),
        maxWormRetentionDays: Math.max(1, Number(maxWormRetentionDays) || 3650),
        enforcePolicyFloor,
        confirmRetentionShortening: wormRetentionDays < prevDays ? confirmRetentionShortening : false,
        ...(wormRetentionDays < prevDays && confirmRetentionShortening
          ? { confirmedFromRetentionDays: prevDays, confirmedToRetentionDays: Math.max(1, Number(wormRetentionDays) || 90) }
          : {}),
        ntpServerHost: ntpServerHost.trim() || 'time.nist.gov',
        defenseMode,
        displayCalendar,
        displayTimeZone: displayTimeZone.trim() || 'UTC',
        enableThreatDetection,
        enableMerkleChaining,
      });
      setSettings(updated);
      hydrateSettingsForm(updated);
      setSettingsNotice({
        type: 'success',
        text: tr(lang).settingsRuntimeSystemSettingsSavedAndPersisted,
      });
      onSystemSettingsUpdated?.();
    } catch (err) {
      const msg =
        err instanceof ApiError && err.status === 403
          ? tr(lang).settingsSettingsManagePermissionRequiredToModify
          : err instanceof Error
          ? err.message
          : 'Failed to save system settings';
      setSettingsNotice({ type: 'error', text: msg });
    } finally {
      setSavingSettings(false);
    }
  };

  const activeUsersCount = users.filter((u) => u.isActive).length;
  const customPermUsersCount = users.filter((u) =>
    isCustomPermissionSet(
      u.permissions.length > 0 ? u.permissions : getPresetForRole(u.role),
      u.role,
      roleTemplates
    )
  ).length;
  const enabledChannelsCount = channels.filter((c) => c.enabled).length;
  const totalPermSlots = permissionCatalog.length || ALL_PERMISSION_CODES.length;

  return (
    <div className="space-y-5">
      {/* Appearance: every user, whatever their permissions */}
      <section className="dispatch-surface px-4 py-3 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-[var(--ink-primary)]">
            <Palette className="w-4 h-4 text-[var(--accent-dispatch)]" />
            {tr(lang).settingsAppearance}
            <span className="text-xs font-normal text-[var(--ink-muted)]">
              {tr(lang).settingsSavedInThisBrowser}
            </span>
          </div>
          <ThemeSwitcher lang={lang} />
        </div>

        {canAccessTab(user, 'ot') && onShowOtSidebarChange && (
          <div className="pt-3 border-t border-[var(--border-hairline)] flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-start gap-2.5 min-w-0">
              <Factory className="w-4 h-4 text-[var(--ink-muted)] mt-0.5 shrink-0" />
              <div className="min-w-0">
                <div className="text-xs font-semibold text-[var(--ink-primary)]">
                  {tr(lang).settingsShowOtSidebar}
                </div>
                <p className="text-[11px] text-[var(--ink-muted)]">
                  {tr(lang).settingsShowOtSidebarHint}
                </p>
              </div>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={showOtSidebar}
              aria-label={tr(lang).settingsShowOtSidebar}
              onClick={() => onShowOtSidebarChange(!showOtSidebar)}
              className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full border transition-colors ${
                showOtSidebar
                  ? 'bg-[var(--accent-dispatch)] border-[var(--accent-dispatch)]'
                  : 'bg-[var(--bg-well)] border-[var(--border-strong)]'
              }`}
            >
              <span
                className={`inline-block h-3.5 w-3.5 transform rounded-full bg-[var(--bg-ground)] transition-transform ${
                  showOtSidebar ? 'translate-x-4' : 'translate-x-0.5'
                }`}
              />
            </button>
          </div>
        )}
      </section>

      {/* Sub-navigation bar */}
      <section className="dispatch-surface px-4 py-3 flex flex-wrap items-center justify-between gap-3">
        <div
          role="tablist"
          aria-label={tr(lang).settingsSettingsSections}
          className="flex flex-wrap items-center gap-1 bg-[var(--bg-well)] p-0.5 rounded-[3px] border border-[var(--border-hairline)] max-w-full"
        >
          {canManageUsers && (
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'users'}
              onClick={() => handleTabChange('users')}
              className={`px-3 py-1.5 rounded-[2px] text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer transition-colors ${
                activeTab === 'users'
                  ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)] font-semibold'
                  : 'text-[var(--ink-secondary)] hover:text-[var(--ink-primary)]'
              }`}
            >
              <Users className="w-3.5 h-3.5 text-[var(--accent-dispatch)] shrink-0" />
              <span>{tr(lang).settingsUsersRBAC}</span>
            </button>
          )}

          {canManageAlerts && (
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'alerts'}
              onClick={() => handleTabChange('alerts')}
              className={`px-3 py-1.5 rounded-[2px] text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer transition-colors ${
                activeTab === 'alerts'
                  ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)] font-semibold'
                  : 'text-[var(--ink-secondary)] hover:text-[var(--ink-primary)]'
              }`}
            >
              <Bell className="w-3.5 h-3.5 text-[var(--accent-dispatch)] shrink-0" />
              <span>{tr(lang).settingsAlertChannels}</span>
            </button>
          )}

          {canManageSettings && (
            <>
              <button
                type="button"
                role="tab"
                aria-selected={activeTab === 'system'}
                onClick={() => handleTabChange('system')}
                className={`px-3 py-1.5 rounded-[2px] text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer transition-colors ${
                  activeTab === 'system'
                    ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)] font-semibold'
                    : 'text-[var(--ink-secondary)] hover:text-[var(--ink-primary)]'
                }`}
              >
                <Sliders className="w-3.5 h-3.5 text-[var(--accent-dispatch)] shrink-0" />
                <span>{tr(lang).settingsSystemSettings}</span>
              </button>

              <button
                type="button"
                role="tab"
                aria-selected={activeTab === 'oidc'}
                onClick={() => handleTabChange('oidc')}
                className={`px-3 py-1.5 rounded-[2px] text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer transition-colors ${
                  activeTab === 'oidc'
                    ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)] font-semibold'
                    : 'text-[var(--ink-secondary)] hover:text-[var(--ink-primary)]'
                }`}
              >
                <KeyRound className="w-3.5 h-3.5 text-[var(--accent-dispatch)] shrink-0" />
                <span>OAuth 2.0 / OIDC SSO</span>
              </button>

              <button
                type="button"
                role="tab"
                aria-selected={activeTab === 'diagnostics'}
                onClick={() => handleTabChange('diagnostics')}
                className={`px-3 py-1.5 rounded-[2px] text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer transition-colors ${
                  activeTab === 'diagnostics'
                    ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)] font-semibold'
                    : 'text-[var(--ink-secondary)] hover:text-[var(--ink-primary)]'
                }`}
              >
                <Activity className="w-3.5 h-3.5 text-[var(--accent-dispatch)] shrink-0" />
                <span>{tr(lang).settingsDiagnostics}</span>
              </button>
            </>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-1.5 text-xs font-tabular">
          {canManageUsers && <span className="stamp stamp-verified">users:manage</span>}
          {canManageAlerts && <span className="stamp stamp-verified">alerts:manage</span>}
          {canManageSettings && <span className="stamp stamp-verified">settings:manage</span>}
        </div>
      </section>

      {/* ==================================================================== */}
      {/* TAB 1: USERS & GRANULAR RBAC PERMISSION MATRIX                       */}
      {/* ==================================================================== */}
      {activeTab === 'users' && canManageUsers && (
        <div className="space-y-5">
          {usersForbidden ? (
            <section className="dispatch-surface p-6 space-y-2">
              <div className="flex items-center gap-2 text-[var(--state-warning)]">
                <ShieldAlert className="w-5 h-5 shrink-0" />
                <h2 className="text-sm font-semibold">
                  {tr(lang).settingsPermissionRequiredUsersManageHTTP403}
                </h2>
              </div>
              <p className="text-xs text-[var(--ink-secondary)] leading-relaxed">
                {tr(lang).settingsYourCurrentAccountDoesNotHold}
              </p>
            </section>
          ) : (
            <>
              {/* Users vs Permission Groups Switcher */}
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="inline-flex items-center gap-1 bg-[var(--bg-well)] p-1 rounded-[3px] border border-[var(--border-hairline)]">
                  <button
                    type="button"
                    onClick={() => setUsersSubTab('accounts')}
                    className={`px-3 py-1.5 rounded-[2px] text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer transition-colors ${
                      usersSubTab === 'accounts'
                        ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)] font-semibold'
                        : 'text-[var(--ink-secondary)] hover:text-[var(--ink-primary)]'
                    }`}
                  >
                    <Users className="w-3.5 h-3.5 text-[var(--accent-dispatch)]" />
                    <span>{fmt(tr(lang).settingsUserAccounts, { usersCount: users.length })}</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => setUsersSubTab('groups')}
                    className={`px-3 py-1.5 rounded-[2px] text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer transition-colors ${
                      usersSubTab === 'groups'
                        ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)] font-semibold'
                        : 'text-[var(--ink-secondary)] hover:text-[var(--ink-primary)]'
                    }`}
                  >
                    <FolderLock className="w-3.5 h-3.5 text-[var(--accent-dispatch)]" />
                    <span>{fmt(tr(lang).settingsPermissionGroups2, { permissionGroupsCount: permissionGroups.length })}</span>
                  </button>
                </div>
              </div>

              {/* Users KPI Strip */}
              <section className="dispatch-surface overflow-hidden grid grid-cols-2 sm:grid-cols-4 gap-px bg-[var(--border-hairline)]">
                <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-3.5 min-w-0">
                  <span className="text-xs text-[var(--ink-secondary)]">
                    {tr(lang).settingsTotalAccounts}
                  </span>
                  <div className="text-2xl font-semibold text-[var(--ink-primary)] font-tabular mt-1">
                    {users.length}
                  </div>
                </div>
                <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-3.5 min-w-0">
                  <span className="text-xs text-[var(--ink-secondary)]">
                    {tr(lang).settingsActiveAccounts}
                  </span>
                  <div className="text-2xl font-semibold text-[var(--state-verified)] font-tabular mt-1">
                    {activeUsersCount}
                  </div>
                </div>
                <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-3.5 min-w-0">
                  <span className="text-xs text-[var(--ink-secondary)]">
                    {tr(lang).settingsPermissionGroups}
                  </span>
                  <div className="text-2xl font-semibold text-[var(--accent-dispatch)] font-tabular mt-1">
                    {permissionGroups.length}
                  </div>
                </div>
                <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-3.5 min-w-0">
                  <span className="text-xs text-[var(--ink-secondary)]">
                    {tr(lang).settingsCustomPermissionOverrides}
                  </span>
                  <div className="text-2xl font-semibold text-[var(--accent-dispatch)] font-tabular mt-1">
                    {customPermUsersCount}
                  </div>
                </div>
              </section>

              {usersError && (
                <div className="px-4 py-3 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs font-tabular flex items-center gap-2 break-words">
                  <AlertCircle className="w-4 h-4 shrink-0" />
                  <span>{usersError}</span>
                </div>
              )}

              {userNotice && (
                <div
                  className={`px-4 py-3 rounded-[3px] border text-xs font-tabular flex items-start gap-2 break-words ${
                    userNotice.type === 'success'
                      ? 'bg-[var(--state-verified-tint)] border-[var(--state-verified-border)] text-[var(--state-verified)]'
                      : 'bg-[var(--state-critical-tint)] border-[var(--state-critical-border)] text-[var(--state-critical)]'
                  }`}
                >
                  {userNotice.type === 'success' ? (
                    <CheckCircle className="w-4 h-4 shrink-0 mt-0.5" />
                  ) : (
                    <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                  )}
                  <span>{userNotice.text}</span>
                </div>
              )}

              {usersSubTab === 'groups' ? (
                <PermissionGroupsPanel
                  lang={lang}
                  groups={permissionGroups}
                  users={users}
                  permissionCatalog={permissionCatalog}
                  roleTemplates={roleTemplates}
                  onGroupsChanged={loadUsersAndCatalog}
                  onNotice={setUserNotice}
                />
              ) : (
              <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
                {/* Users Directory */}
                <section className="xl:col-span-12 dispatch-surface overflow-hidden min-w-0">
                  <div className="px-4 py-3 border-b border-[var(--border-hairline)] flex flex-wrap items-center justify-between gap-2">
                    <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
                      {tr(lang).settingsRBACUserDirectoryGrants}
                    </h2>
                    <div className="flex items-center gap-2">
                      <button
                        ref={createTriggerRef}
                        type="button"
                        onClick={() => setShowCreateUserModal(true)}
                        className="px-3 py-1.5 rounded-[3px] bg-[var(--accent-dispatch)] hover:opacity-90 text-[var(--bg-ground)] text-xs font-semibold inline-flex items-center gap-1.5 cursor-pointer"
                      >
                        <Plus className="w-3.5 h-3.5" />
                        <span>{tr(lang).settingsCreateUserAccount}</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => void loadUsersAndCatalog()}
                        disabled={usersLoading}
                        className="px-2.5 py-1.5 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-xs text-[var(--ink-primary)] inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
                      >
                        <RefreshCw className={`w-3.5 h-3.5 ${usersLoading ? 'animate-spin' : ''}`} />
                        <span>{tr(lang).settingsRefresh}</span>
                      </button>
                    </div>
                  </div>

                  {/* Mobile stacked list */}
                  <div className="md:hidden divide-y divide-[var(--border-hairline)]">
                    {users.length === 0 ? (
                      <div className="py-10 px-4 text-center text-xs text-[var(--ink-muted)]">
                        {usersLoading
                          ? tr(lang).settingsLoadingUsers
                          : tr(lang).settingsNoUserAccountsFound}
                      </div>
                    ) : (
                      users.map((u) => {
                        const isSelf = user?.username.toLowerCase() === u.username.toLowerCase();
                        const isConfirmDelete = confirmDeleteUser === u.username;
                        const effectivePerms =
                          u.permissions.length > 0 ? u.permissions : getPresetForRole(u.role);
                        const isCustom = isCustomPermissionSet(effectivePerms, u.role, roleTemplates);

                        return (
                          <div key={u.username} className="p-3.5 space-y-2.5">
                            <div className="flex items-start justify-between gap-2">
                              <div className="min-w-0">
                                <div className="font-tabular text-xs font-semibold text-[var(--ink-primary)] break-all">
                                  {u.username}{' '}
                                  {isSelf && (
                                    <span className="text-[10px] text-[var(--accent-dispatch)]">(YOU)</span>
                                  )}
                                </div>
                                <div className="text-xs text-[var(--ink-secondary)] truncate">{u.fullName}</div>
                                <div className="text-[11px] text-[var(--ink-muted)] truncate">
                                  {u.department || '—'}
                                </div>
                              </div>
                              <div className="flex flex-col items-end gap-1 shrink-0">
                                <span className={`stamp ${getRoleStampClass(u.role)}`}>{u.role}</span>
                                <span className={`stamp ${u.isActive ? 'stamp-verified' : 'stamp-critical'}`}>
                                  {u.isActive ? 'ACTIVE' : 'DISABLED'}
                                </span>
                              </div>
                            </div>

                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="stamp stamp-info">
                                {effectivePerms.length}/{totalPermSlots} PERMS
                              </span>
                              {isCustom && <span className="stamp stamp-warning">CUSTOM</span>}
                              {effectivePerms.slice(0, 3).map((code) => (
                                <span
                                  key={code}
                                  className="px-1.5 py-0.5 rounded-[2px] bg-[var(--bg-well)] border border-[var(--border-hairline)] font-tabular text-[10px] text-[var(--ink-secondary)]"
                                >
                                  {code}
                                </span>
                              ))}
                              {effectivePerms.length > 3 && (
                                <span className="font-tabular text-[10px] text-[var(--ink-muted)]">
                                  +{effectivePerms.length - 3}
                                </span>
                              )}
                            </div>

                            <div className="flex flex-wrap items-center gap-1.5 pt-1">
                              <button
                                type="button"
                                onClick={() => void handleToggleUserActive(u)}
                                disabled={isSelf}
                                className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-[11px] text-[var(--ink-primary)] cursor-pointer disabled:opacity-40"
                              >
                                {u.isActive ? (tr(lang).settingsDisable) : tr(lang).settingsEnable}
                              </button>
                              <button
                                type="button"
                                onClick={() => beginEditUser(u)}
                                className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-[11px] text-[var(--ink-primary)] inline-flex items-center gap-1 cursor-pointer"
                              >
                                <ShieldCheck className="w-3 h-3 text-[var(--accent-dispatch)]" />
                                <span>{tr(lang).settingsEditPerms}</span>
                              </button>
                              {!isSelf && (
                                <>
                                  {isConfirmDelete && (
                                    <button
                                      type="button"
                                      onClick={() => setConfirmDeleteUser(null)}
                                      className="px-2 py-1 rounded-[3px] bg-[var(--bg-elevated)] border border-[var(--border-strong)] text-[11px] text-[var(--ink-secondary)] cursor-pointer"
                                    >
                                      {tr(lang).settingsCancel}
                                    </button>
                                  )}
                                  <button
                                    type="button"
                                    onClick={() => void handleDeleteUser(u.username)}
                                    disabled={deletingUser === u.username}
                                    className={`px-2.5 py-1 rounded-[3px] text-[11px] font-semibold inline-flex items-center gap-1 cursor-pointer disabled:opacity-50 ${
                                      isConfirmDelete
                                        ? 'bg-[var(--state-critical)] text-[var(--bg-ground)]'
                                        : 'bg-[var(--state-critical-tint)] text-[var(--state-critical)] border border-[var(--state-critical-border)]'
                                    }`}
                                  >
                                    <Trash2 className="w-3 h-3" />
                                    <span>{isConfirmDelete ? (tr(lang).settingsConfirm) : tr(lang).settingsDelete}</span>
                                  </button>
                                </>
                              )}
                            </div>
                          </div>
                        );
                      })
                    )}
                  </div>

                  {/* Desktop Table */}
                  <div className="hidden md:block overflow-x-auto">
                    <table className="w-full text-left border-collapse">
                      <thead className="bg-[var(--bg-rail)] border-b border-[var(--border-hairline)] text-[11px] font-medium text-[var(--ink-muted)]">
                        <tr>
                          <th className="py-2.5 px-3.5">{tr(lang).settingsAccount}</th>
                          <th className="py-2.5 px-3.5">{tr(lang).settingsRole}</th>
                          <th className="py-2.5 px-3.5">{tr(lang).settingsGrantedPermissions}</th>
                          <th className="py-2.5 px-3.5">{tr(lang).settingsStatus}</th>
                          <th className="py-2.5 px-3.5 text-right">{tr(lang).settingsActions}</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[var(--border-hairline)] text-xs">
                        {users.length === 0 ? (
                          <tr>
                            <td colSpan={5} className="py-10 text-center text-[var(--ink-muted)]">
                              {usersLoading
                                ? tr(lang).settingsLoadingUsers
                                : tr(lang).settingsNoUserAccountsFound}
                            </td>
                          </tr>
                        ) : (
                          users.map((u) => {
                            const isSelf = user?.username.toLowerCase() === u.username.toLowerCase();
                            const isConfirmDelete = confirmDeleteUser === u.username;
                            const effectivePerms =
                              u.permissions.length > 0 ? u.permissions : getPresetForRole(u.role);
                            const isCustom = isCustomPermissionSet(effectivePerms, u.role, roleTemplates);

                            return (
                              <tr key={u.username} className="hover:bg-[var(--bg-elevated)]/60">
                                <td className="py-2.5 px-3.5">
                                  <div className="font-tabular font-semibold text-[var(--ink-primary)] whitespace-nowrap">
                                    {u.username}
                                    {isSelf && (
                                      <span className="ml-1.5 text-[10px] text-[var(--accent-dispatch)]">(YOU)</span>
                                    )}
                                  </div>
                                  <div className="text-[11px] text-[var(--ink-secondary)]">
                                    {u.fullName}
                                    {u.department ? ` · ${u.department}` : ''}
                                  </div>
                                </td>
                                <td className="py-2.5 px-3.5 whitespace-nowrap">
                                  <span className={`stamp ${getRoleStampClass(u.role)}`}>{u.role}</span>
                                  {(u.groups ?? []).length > 0 && (
                                    <div className="flex flex-wrap gap-1 mt-1">
                                      {(u.groups ?? []).map((g) => (
                                        <span
                                          key={g.groupId}
                                          className="px-1.5 py-0.5 rounded-[2px] bg-[var(--bg-elevated)] border border-[var(--accent-dispatch)]/40 font-tabular text-[10px] text-[var(--accent-dispatch)]"
                                        >
                                          {g.name}
                                        </span>
                                      ))}
                                    </div>
                                  )}
                                </td>
                                <td className="py-2.5 px-3.5">
                                  <div className="flex flex-wrap items-center gap-1 max-w-[260px]">
                                    <span className="stamp stamp-info">
                                      {effectivePerms.length}/{totalPermSlots}
                                    </span>
                                    {isCustom && <span className="stamp stamp-warning">CUSTOM</span>}
                                    {effectivePerms.slice(0, 2).map((code) => (
                                      <span
                                        key={code}
                                        className="px-1.5 py-0.5 rounded-[2px] bg-[var(--bg-well)] border border-[var(--border-hairline)] font-tabular text-[10px] text-[var(--ink-secondary)]"
                                      >
                                        {code}
                                      </span>
                                    ))}
                                    {effectivePerms.length > 2 && (
                                      <span className="font-tabular text-[10px] text-[var(--ink-muted)]">
                                        +{effectivePerms.length - 2}
                                      </span>
                                    )}
                                  </div>
                                </td>
                                <td className="py-2.5 px-3.5 whitespace-nowrap">
                                  <span className={`stamp ${u.isActive ? 'stamp-verified' : 'stamp-critical'}`}>
                                    {u.isActive ? 'ACTIVE' : 'DISABLED'}
                                  </span>
                                </td>
                                <td className="py-2.5 px-3.5 whitespace-nowrap text-right">
                                  <div className="inline-flex items-center gap-1.5">
                                    <button
                                      type="button"
                                      onClick={() => void handleToggleUserActive(u)}
                                      disabled={isSelf}
                                      className="px-2 py-1 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-[11px] text-[var(--ink-primary)] cursor-pointer disabled:opacity-40"
                                    >
                                      {u.isActive ? (tr(lang).settingsDisable) : tr(lang).settingsEnable2}
                                    </button>
                                    <button
                                      type="button"
                                      onClick={() => beginEditUser(u)}
                                      className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-[11px] text-[var(--ink-primary)] inline-flex items-center gap-1 cursor-pointer"
                                    >
                                      <ShieldCheck className="w-3 h-3 text-[var(--accent-dispatch)]" />
                                      <span>{tr(lang).settingsEditMatrix}</span>
                                    </button>
                                    {!isSelf && (
                                      <>
                                        {isConfirmDelete && (
                                          <button
                                            type="button"
                                            onClick={() => setConfirmDeleteUser(null)}
                                            className="px-2 py-1 rounded-[3px] bg-[var(--bg-elevated)] border border-[var(--border-strong)] text-[11px] text-[var(--ink-secondary)] cursor-pointer"
                                          >
                                            {tr(lang).settingsCancel}
                                          </button>
                                        )}
                                        <button
                                          type="button"
                                          onClick={() => void handleDeleteUser(u.username)}
                                          disabled={deletingUser === u.username}
                                          className={`px-2 py-1 rounded-[3px] text-[11px] font-semibold inline-flex items-center gap-1 cursor-pointer disabled:opacity-50 ${
                                            isConfirmDelete
                                              ? 'bg-[var(--state-critical)] text-[var(--bg-ground)]'
                                              : 'bg-[var(--state-critical-tint)] hover:bg-[var(--state-critical)] hover:text-[var(--bg-ground)] text-[var(--state-critical)] border border-[var(--state-critical-border)]'
                                          }`}
                                        >
                                          <Trash2 className="w-3 h-3" />
                                          <span>{isConfirmDelete ? (tr(lang).settingsConfirm2) : tr(lang).settingsDelete}</span>
                                        </button>
                                      </>
                                    )}
                                  </div>
                                </td>
                              </tr>
                            );
                          })
                        )}
                      </tbody>
                    </table>
                  </div>
                </section>

                {/* Create User Modal (with Role Preset + Collapsible Permission Matrix) */}
                {showCreateUserModal && (
                  <div
                    ref={createModalRef}
                    tabIndex={-1}
                    role="dialog"
                    aria-modal="true"
                    aria-label={tr(lang).settingsCreateUserAccount}
                    className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4"
                  >
                    <section className="w-full max-w-[95vw] xl:max-w-6xl max-h-[90vh] overflow-y-auto dispatch-surface shadow-2xl min-w-0">
                      <div className="px-4 py-3 border-b border-[var(--border-hairline)] flex items-center justify-between gap-2 sticky top-0 bg-[var(--bg-surface)] z-10">
                        <div className="flex items-center gap-2">
                          <Plus className="w-4 h-4 text-[var(--accent-dispatch)] shrink-0" />
                          <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
                            {tr(lang).settingsCreateUserAccount}
                          </h2>
                        </div>
                        <button
                          type="button"
                          disabled={creatingUser}
                          onClick={() => setShowCreateUserModal(false)}
                          className="p-1 rounded hover:bg-[var(--bg-elevated)] text-[var(--ink-secondary)] cursor-pointer disabled:opacity-40"
                          aria-label="Close"
                        >
                          <X className="w-4 h-4" />
                        </button>
                      </div>

                  <form onSubmit={(e) => void handleCreateUser(e)} className="p-4 space-y-3 text-xs">
                    <div>
                      <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                        {tr(lang).settingsUsername} *
                      </label>
                      <input
                        type="text"
                        required
                        value={newUsername}
                        onChange={(e) => setNewUsername(e.target.value)}
                        placeholder="soc_operator_01"
                        className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none"
                      />
                    </div>

                    <div>
                      <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                        {tr(lang).settingsFullName} *
                      </label>
                      <input
                        type="text"
                        required
                        value={newFullName}
                        onChange={(e) => setNewFullName(e.target.value)}
                        placeholder={tr(lang).settingsSomchaiSecops}
                        className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs text-[var(--ink-primary)] focus:outline-none"
                      />
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <div>
                        <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                          {tr(lang).settingsRolePreset}
                        </label>
                        <select
                          aria-label={tr(lang).settingsRolePreset}
                          value={newRole}
                          onChange={(e) => handleNewRoleChange(e.target.value)}
                          className="w-full px-2.5 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs text-[var(--ink-primary)] focus:outline-none"
                        >
                          <option value="SOCAnalyst">SOCAnalyst</option>
                          <option value="ComplianceAuditor">ComplianceAuditor</option>
                          <option value="Administrator">Administrator</option>
                        </select>
                      </div>
                      <div>
                        <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                          {tr(lang).settingsDepartment}
                        </label>
                        <input
                          type="text"
                          value={newDepartment}
                          onChange={(e) => setNewDepartment(e.target.value)}
                          placeholder="SOC Team"
                          className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs text-[var(--ink-primary)] focus:outline-none"
                        />
                      </div>
                    </div>

                    <div>
                      <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                        {tr(lang).settingsPasswordPbkdf2Sha256} *
                      </label>
                      <div className="relative">
                        <input
                          type={showNewPassword ? 'text' : 'password'}
                          required
                          minLength={8}
                          value={newPassword}
                          onChange={(e) => setNewPassword(e.target.value)}
                          placeholder={tr(lang).settingsMinimum8Characters}
                          className="w-full pl-3 pr-9 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none"
                        />
                        <button
                          type="button"
                          onClick={() => setShowNewPassword((p) => !p)}
                          aria-label={showNewPassword ? 'Hide password' : 'Show password'}
                          className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[var(--ink-muted)] hover:text-[var(--ink-primary)] cursor-pointer"
                        >
                          {showNewPassword ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                        </button>
                      </div>
                    </div>

                    {permissionGroups.length > 0 && (
                      <div className="pt-2 border-t border-[var(--border-hairline)]">
                        <label className="block text-[11px] text-[var(--ink-secondary)] mb-1.5">
                          {tr(lang).settingsAssignPermissionGroups}
                        </label>
                        <div className="flex flex-wrap gap-1.5">
                          {permissionGroups.map((g) => {
                            const checked = newGroupIds.includes(g.groupId);
                            return (
                              <label
                                key={g.groupId}
                                className={`inline-flex items-center gap-1.5 px-2 py-1 rounded-[3px] border cursor-pointer text-[11px] ${
                                  checked
                                    ? 'bg-[var(--bg-elevated)] border-[var(--accent-dispatch)] text-[var(--ink-primary)]'
                                    : 'bg-[var(--bg-well)] border-[var(--border-hairline)] text-[var(--ink-secondary)]'
                                }`}
                              >
                                <input
                                  type="checkbox"
                                  checked={checked}
                                  onChange={() =>
                                    setNewGroupIds((prev) =>
                                      prev.includes(g.groupId) ? prev.filter((x) => x !== g.groupId) : [...prev, g.groupId]
                                    )
                                  }
                                  className="accent-[var(--accent-dispatch)]"
                                />
                                <span>{g.name}</span>
                              </label>
                            );
                          })}
                        </div>
                      </div>
                    )}

                    {/* Collapsible Granular Permission Matrix for New Account */}
                    <div className="pt-2 border-t border-[var(--border-hairline)]">
                      <button
                        type="button"
                        onClick={() => setShowCreateMatrix((prev) => !prev)}
                        aria-expanded={showCreateMatrix}
                        className="w-full flex items-center justify-between gap-2 px-2.5 py-2 rounded-[3px] bg-[var(--bg-well)] hover:bg-[var(--bg-elevated)] border border-[var(--border-hairline)] text-left cursor-pointer"
                      >
                        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-[var(--ink-primary)]">
                          {showCreateMatrix ? (
                            <ChevronDown className="w-3.5 h-3.5 text-[var(--accent-dispatch)]" />
                          ) : (
                            <ChevronRight className="w-3.5 h-3.5 text-[var(--ink-muted)]" />
                          )}
                          <span>
                            {tr(lang).settingsCustomizePermissions}
                          </span>
                        </span>
                        <span className="stamp stamp-info">
                          {newPermissions.length}/{totalPermSlots}
                        </span>
                      </button>

                      {showCreateMatrix && (
                        <div className="mt-3">
                          {/* Permission Group Memberships inside Edit Modal */}
              {permissionGroups.length > 0 && (
                <div className="p-3 rounded-[3px] bg-[var(--bg-rail)] border border-[var(--border-hairline)]">
                  <div className="text-[11px] font-semibold text-[var(--ink-primary)] mb-2">
                    {tr(lang).settingsPermissionGroupMembershipsAddRemove}
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {permissionGroups.map((g) => {
                      const checked = editGroupIds.includes(g.groupId);
                      return (
                        <label
                          key={g.groupId}
                          className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-[3px] border cursor-pointer text-xs ${
                            checked
                              ? 'bg-[var(--bg-elevated)] border-[var(--accent-dispatch)] text-[var(--ink-primary)]'
                              : 'bg-[var(--bg-well)] border-[var(--border-hairline)] text-[var(--ink-secondary)]'
                          }`}
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() =>
                              setEditGroupIds((prev) =>
                                prev.includes(g.groupId) ? prev.filter((x) => x !== g.groupId) : [...prev, g.groupId]
                              )
                            }
                            className="accent-[var(--accent-dispatch)]"
                          />
                          <span>{g.name}</span>
                          <span className="font-tabular text-[10px] text-[var(--ink-muted)]">
                            (+{g.permissions.length} perms)
                          </span>
                        </label>
                      );
                    })}
                  </div>
                </div>
              )}

              <PermissionMatrixEditor
                            lang={lang}
                            selectedPermissions={newPermissions}
                            onChange={setNewPermissions}
                            role={newRole}
                            roleTemplates={roleTemplates}
                            catalog={permissionCatalog}
                            compact
                          />
                        </div>
                      )}
                    </div>

                    <button
                      type="submit"
                      disabled={creatingUser}
                      className="w-full px-4 py-2 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] font-semibold text-xs cursor-pointer transition-colors disabled:opacity-50"
                    >
                      {creatingUser
                        ? tr(lang).settingsCreatingAccount
                        : fmt(tr(lang).settingsCreateUserPerms, { newPermissionsCount: newPermissions.length })}
                    </button>
                  </form>
                </section>
              </div>
                )}
              </div>
              )}
            </>
          )}
        </div>
      )}

      {/* Edit User & Interactive RBAC Permission Matrix Modal */}
      {editingUser && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label={
            fmt(tr(lang).settingsEditUserAndPermissionsFor, { username: editingUser.username })
          }
          className="fixed inset-0 z-50 flex items-center justify-center p-3 sm:p-6 bg-black/75"
        >
          <button
            type="button"
            aria-label={tr(lang).settingsCloseModal}
            tabIndex={-1}
            className="fixed inset-0 w-full h-full bg-transparent border-0 p-0 cursor-default"
            onClick={() => setEditingUser(null)}
          />
          <div
            className="relative w-full max-w-5xl max-h-[90vh] flex flex-col dispatch-surface border-[var(--border-strong)] overflow-hidden"
          >
            <div className="px-5 py-3.5 bg-[var(--bg-rail)] border-b border-[var(--border-hairline)] flex items-center justify-between gap-3 shrink-0">
              <div className="flex items-center gap-2.5 min-w-0">
                <ShieldCheck className="w-4 h-4 text-[var(--accent-dispatch)] shrink-0" />
                <div className="min-w-0">
                  <h3 className="text-sm font-semibold text-[var(--ink-primary)] truncate">
                    {tr(lang).settingsEditAccountRBACPermissionMatrix}
                    <span className="font-tabular text-[var(--accent-dispatch)]">
                      {editingUser.username}
                    </span>
                  </h3>
                  <p className="text-[11px] text-[var(--ink-muted)]">
                    {tr(lang).settingsChooseARolePresetAndFine}
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setEditingUser(null)}
                aria-label="Close modal"
                className="p-1.5 rounded-[3px] text-[var(--ink-secondary)] hover:text-[var(--ink-primary)] hover:bg-[var(--bg-elevated)] cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form
              onSubmit={(e) => void handleSaveUserEdit(e)}
              className="flex-1 overflow-y-auto p-5 space-y-5 text-xs"
            >
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
                <div>
                  <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                    {tr(lang).settingsFullName2}
                  </label>
                  <input
                    type="text"
                    required
                    value={editFullName}
                    onChange={(e) => setEditFullName(e.target.value)}
                    className="w-full px-2.5 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs text-[var(--ink-primary)] focus:outline-none"
                  />
                </div>

                <div>
                  <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                    {tr(lang).settingsRolePreset2}
                  </label>
                  <select
                    value={editRole}
                    onChange={(e) => handleEditRoleChange(e.target.value)}
                    className="w-full px-2.5 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs text-[var(--ink-primary)] focus:outline-none"
                  >
                    <option value="Administrator">Administrator</option>
                    <option value="SOCAnalyst">SOCAnalyst</option>
                    <option value="ComplianceAuditor">ComplianceAuditor</option>
                  </select>
                </div>

                <div>
                  <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                    {tr(lang).settingsDepartment2}
                  </label>
                  <input
                    type="text"
                    value={editDepartment}
                    onChange={(e) => setEditDepartment(e.target.value)}
                    className="w-full px-2.5 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs text-[var(--ink-primary)] focus:outline-none"
                  />
                </div>

                <div>
                  <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                    {tr(lang).settingsResetPasswordOptional}
                  </label>
                  <input
                    type="password"
                    value={editResetPassword}
                    onChange={(e) => setEditResetPassword(e.target.value)}
                    placeholder="••••••••"
                    className="w-full px-2.5 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none"
                  />
                </div>
              </div>

              {user?.username.toLowerCase() !== editingUser.username.toLowerCase() && (
                <label className="inline-flex items-center gap-2 text-xs text-[var(--ink-primary)] cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={editIsActive}
                    onChange={(e) => setEditIsActive(e.target.checked)}
                    className="accent-[var(--accent-dispatch)] w-4 h-4"
                  />
                  <span>{tr(lang).settingsAccountActive}</span>
                </label>
              )}

              {/* Permission Group Memberships inside Edit Modal */}
              {permissionGroups.length > 0 && (
                <div className="p-3 rounded-[3px] bg-[var(--bg-rail)] border border-[var(--border-hairline)]">
                  <div className="text-[11px] font-semibold text-[var(--ink-primary)] mb-2">
                    {tr(lang).settingsPermissionGroupMembershipsAddRemove}
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {permissionGroups.map((g) => {
                      const checked = editGroupIds.includes(g.groupId);
                      return (
                        <label
                          key={g.groupId}
                          className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-[3px] border cursor-pointer text-xs ${
                            checked
                              ? 'bg-[var(--bg-elevated)] border-[var(--accent-dispatch)] text-[var(--ink-primary)]'
                              : 'bg-[var(--bg-well)] border-[var(--border-hairline)] text-[var(--ink-secondary)]'
                          }`}
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() =>
                              setEditGroupIds((prev) =>
                                prev.includes(g.groupId) ? prev.filter((x) => x !== g.groupId) : [...prev, g.groupId]
                              )
                            }
                            className="accent-[var(--accent-dispatch)]"
                          />
                          <span>{g.name}</span>
                          <span className="font-tabular text-[10px] text-[var(--ink-muted)]">
                            (+{g.permissions.length} perms)
                          </span>
                        </label>
                      );
                    })}
                  </div>
                </div>
              )}

              <PermissionMatrixEditor
                lang={lang}
                selectedPermissions={editPermissions}
                onChange={setEditPermissions}
                role={editRole}
                roleTemplates={roleTemplates}
                catalog={permissionCatalog}
              />

              <div className="flex flex-wrap items-center justify-end gap-2.5 pt-4 border-t border-[var(--border-hairline)]">
                <button
                  type="button"
                  onClick={() => setEditingUser(null)}
                  className="px-3.5 py-2 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-xs text-[var(--ink-secondary)] cursor-pointer"
                >
                  {tr(lang).settingsCancel}
                </button>
                <button
                  type="submit"
                  disabled={savingUser}
                  className="px-4 py-2 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] font-semibold text-xs inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
                >
                  <Save className="w-3.5 h-3.5" />
                  <span>
                    {savingUser
                      ? tr(lang).settingsSaving
                      : fmt(tr(lang).settingsSaveUserPermissions, { editPermissionsCount: editPermissions.length })}
                  </span>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* ==================================================================== */}
      {/* TAB 2: ALERT CHANNELS                                                */}
      {/* ==================================================================== */}
      {activeTab === 'alerts' && canManageAlerts && (
        <div className="space-y-5">
          <section className="dispatch-surface overflow-hidden grid grid-cols-1 sm:grid-cols-3 gap-px bg-[var(--border-hairline)]">
            <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-3.5 min-w-0">
              <span className="text-xs text-[var(--ink-secondary)]">
                {tr(lang).settingsConfiguredChannels}
              </span>
              <div className="text-2xl font-semibold text-[var(--ink-primary)] font-tabular mt-1">
                {channels.length}
              </div>
            </div>
            <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-3.5 min-w-0">
              <span className="text-xs text-[var(--ink-secondary)]">
                {tr(lang).settingsEnabledChannels}
              </span>
              <div className="text-2xl font-semibold text-[var(--state-verified)] font-tabular mt-1">
                {enabledChannelsCount}
              </div>
            </div>
            <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-3.5 min-w-0">
              <span className="text-xs text-[var(--ink-secondary)]">
                {tr(lang).settingsSSRFEgressGuard}
              </span>
              <div className="mt-2">
                <span className="stamp stamp-verified">ENFORCED</span>
              </div>
            </div>
          </section>

          {channelsError && (
            <div className="px-4 py-3 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs font-tabular flex items-center gap-2 break-words">
              <AlertCircle className="w-4 h-4 shrink-0" />
              <span>{channelsError}</span>
            </div>
          )}

          {channelNotice && (
            <div
              className={`px-4 py-3 rounded-[3px] border text-xs font-tabular flex items-start gap-2 break-words ${
                channelNotice.type === 'success'
                  ? 'bg-[var(--state-verified-tint)] border-[var(--state-verified-border)] text-[var(--state-verified)]'
                  : 'bg-[var(--state-critical-tint)] border-[var(--state-critical-border)] text-[var(--state-critical)]'
              }`}
            >
              {channelNotice.type === 'success' ? (
                <CheckCircle className="w-4 h-4 shrink-0 mt-0.5" />
              ) : (
                <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              )}
              <span>{channelNotice.text}</span>
            </div>
          )}

          <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
            {/* Channels List */}
            <section className="xl:col-span-8 dispatch-surface overflow-hidden min-w-0">
              <div className="px-4 py-3 border-b border-[var(--border-hairline)] flex items-center justify-between gap-2">
                <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
                  {tr(lang).settingsAlertNotificationChannels}
                </h2>
                <button
                  type="button"
                  onClick={() => void loadChannels()}
                  disabled={channelsLoading}
                  className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-xs text-[var(--ink-primary)] inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${channelsLoading ? 'animate-spin' : ''}`} />
                  <span>{tr(lang).settingsRefresh}</span>
                </button>
              </div>

              <div className="divide-y divide-[var(--border-hairline)]">
                {channels.length === 0 ? (
                  <div className="py-12 px-6 text-center text-xs text-[var(--ink-muted)]">
                    {channelsLoading
                      ? tr(lang).settingsLoadingAlertChannels
                      : tr(lang).settingsNoAlertChannelsConfiguredYetAdd}
                  </div>
                ) : (
                  channels.map((ch) => {
                    const testRes = testResults[ch.id];
                    const isConfirmDelete = confirmDeleteChannel === ch.id;

                    return (
                      <div key={ch.id} className="p-4 space-y-2.5">
                        <div className="flex flex-wrap items-start justify-between gap-2">
                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="text-xs font-semibold text-[var(--ink-primary)]">
                                {ch.name}
                              </span>
                              <span className="stamp stamp-info uppercase">{ch.channelType}</span>
                              <span className={`stamp ${getSeverityStampClass(ch.minSeverity)}`}>
                                {'>='} {ch.minSeverity}
                              </span>
                              <span className={`stamp ${ch.enabled ? 'stamp-verified' : ''}`}>
                                {ch.enabled ? 'ENABLED' : 'PAUSED'}
                              </span>
                            </div>
                            <div className="font-tabular text-[11px] text-[var(--ink-muted)] break-all mt-1">
                              {ch.endpointUrlMasked || '—'}
                            </div>
                          </div>

                          <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                            <button
                              type="button"
                              onClick={() => void handleTestChannel(ch)}
                              disabled={testingChannelId === ch.id}
                              className="px-2.5 py-1.5 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-xs text-[var(--ink-primary)] inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-40"
                            >
                              <Send className="w-3.5 h-3.5 text-[var(--accent-dispatch)]" />
                              <span>
                                {testingChannelId === ch.id
                                  ? tr(lang).settingsTesting
                                  : tr(lang).settingsSendTest}
                              </span>
                            </button>

                            <button
                              type="button"
                              onClick={() => void handleToggleChannel(ch)}
                              disabled={togglingChannelId === ch.id}
                              className="px-2.5 py-1.5 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-xs text-[var(--ink-primary)] cursor-pointer disabled:opacity-40"
                            >
                              {ch.enabled ? (tr(lang).settingsDisable2) : tr(lang).settingsEnable}
                            </button>

                            {isConfirmDelete && (
                              <button
                                type="button"
                                onClick={() => setConfirmDeleteChannel(null)}
                                className="px-2 py-1.5 rounded-[3px] bg-[var(--bg-elevated)] border border-[var(--border-strong)] text-xs text-[var(--ink-secondary)] cursor-pointer"
                              >
                                <X className="w-3.5 h-3.5" />
                              </button>
                            )}
                            <button
                              type="button"
                              onClick={() => void handleDeleteChannel(ch.id)}
                              disabled={deletingChannelId === ch.id}
                              className={`px-2.5 py-1.5 rounded-[3px] text-xs font-semibold inline-flex items-center gap-1 cursor-pointer disabled:opacity-50 ${
                                isConfirmDelete
                                  ? 'bg-[var(--state-critical)] text-[var(--bg-ground)]'
                                  : 'bg-[var(--state-critical-tint)] text-[var(--state-critical)] border border-[var(--state-critical-border)]'
                              }`}
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                              <span>{isConfirmDelete ? (tr(lang).settingsConfirm) : tr(lang).settingsDelete}</span>
                            </button>
                          </div>
                        </div>

                        {testRes && (
                          <div
                            className={`px-3 py-2 rounded-[2px] border font-tabular text-[11px] flex flex-wrap items-center justify-between gap-2 ${
                              testRes.success
                                ? 'bg-[var(--state-verified-tint)] border-[var(--state-verified-border)] text-[var(--state-verified)]'
                                : 'bg-[var(--state-critical-tint)] border-[var(--state-critical-border)] text-[var(--state-critical)]'
                            }`}
                          >
                            <span className="break-words">{testRes.message}</span>
                            <span className="shrink-0">
                              HTTP {testRes.statusCode || 'ERR'} · {testRes.latencyMs} ms
                            </span>
                          </div>
                        )}
                      </div>
                    );
                  })
                )}
              </div>
            </section>

            {/* Add Channel Form */}
            <section className="xl:col-span-4 dispatch-surface overflow-hidden min-w-0">
              <div className="px-4 py-3 border-b border-[var(--border-hairline)] flex items-center gap-2">
                <Plus className="w-4 h-4 text-[var(--accent-dispatch)] shrink-0" />
                <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
                  {tr(lang).settingsAddAlertChannel}
                </h2>
              </div>

              <form onSubmit={(e) => void handleAddChannel(e)} className="p-4 space-y-3 text-xs">
                <div>
                  <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                    {tr(lang).settingsChannelName} *
                  </label>
                  <input
                    type="text"
                    required
                    value={chName}
                    onChange={(e) => setChName(e.target.value)}
                    placeholder="SOC-WarRoom-Discord"
                    className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs text-[var(--ink-primary)] focus:outline-none"
                  />
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                      {tr(lang).settingsType}
                    </label>
                    <select
                      value={chType}
                      onChange={(e) => setChType(e.target.value)}
                      className="w-full px-2.5 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs text-[var(--ink-primary)] focus:outline-none"
                    >
                      <option value="discord">Discord Webhook</option>
                      <option value="slack">Slack Webhook</option>
                      <option value="webhook">Generic HTTPS Webhook</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                      {tr(lang).settingsMinSeverity}
                    </label>
                    <select
                      value={chMinSeverity}
                      onChange={(e) => setChMinSeverity(e.target.value)}
                      className="w-full px-2.5 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs text-[var(--ink-primary)] focus:outline-none"
                    >
                      <option value="Critical">Critical</option>
                      <option value="High">High</option>
                      <option value="Medium">Medium</option>
                      <option value="Low">Low</option>
                    </select>
                  </div>
                </div>

                <div>
                  <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                    {tr(lang).settingsWebhookEndpointURL} *
                  </label>
                  <input
                    type="url"
                    required
                    value={chUrl}
                    onChange={(e) => setChUrl(e.target.value)}
                    placeholder="https://discord.com/api/webhooks/..."
                    className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none"
                  />
                </div>

                <label className="flex items-center gap-2 text-xs text-[var(--ink-secondary)] cursor-pointer select-none pt-1">
                  <input
                    type="checkbox"
                    checked={chEnabled}
                    onChange={(e) => setChEnabled(e.target.checked)}
                    className="accent-[var(--accent-dispatch)]"
                  />
                  <span>{tr(lang).settingsEnableImmediatelyUponCreation}</span>
                </label>

                <button
                  type="submit"
                  disabled={addingChannel}
                  className="w-full px-4 py-2 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] font-semibold text-xs cursor-pointer transition-colors disabled:opacity-50"
                >
                  {addingChannel
                    ? tr(lang).settingsAddingChannel
                    : tr(lang).settingsAddAlertChannel2}
                </button>
              </form>
            </section>
          </div>
        </div>
      )}

      {/* ==================================================================== */}
      {/* TAB 3: SYSTEM SETTINGS                                               */}
      {/* ==================================================================== */}
      {activeTab === 'system' && canManageSettings && (
        <div className="space-y-5">
          {/* The engine config API is platform-Administrator only. */}
          {user?.role === 'Administrator' && hasPermission(user, PERMISSIONS.SETTINGS_READ) && (
            <>
              <SigmaLogsourceHealthBanner
                lang={lang}
                canApplyFix={hasPermission(user, PERMISSIONS.SETTINGS_MANAGE)}
                canOpenExplain={hasPermission(user, PERMISSIONS.RULES_WRITE)}
              />
              <SigmaEnginePanel lang={lang} canManage={hasPermission(user, PERMISSIONS.SETTINGS_MANAGE)} />
            </>
          )}

          {settingsError && (
            <div className="px-4 py-3 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs font-tabular flex items-center gap-2 break-words">
              <AlertCircle className="w-4 h-4 shrink-0" />
              <span>{settingsError}</span>
            </div>
          )}

          {settingsNotice && (
            <div
              className={`px-4 py-3 rounded-[3px] border text-xs font-tabular flex items-start gap-2 break-words ${
                settingsNotice.type === 'success'
                  ? 'bg-[var(--state-verified-tint)] border-[var(--state-verified-border)] text-[var(--state-verified)]'
                  : 'bg-[var(--state-critical-tint)] border-[var(--state-critical-border)] text-[var(--state-critical)]'
              }`}
            >
              {settingsNotice.type === 'success' ? (
                <CheckCircle className="w-4 h-4 shrink-0 mt-0.5" />
              ) : (
                <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              )}
              <span>{settingsNotice.text}</span>
            </div>
          )}

          <section className="dispatch-surface overflow-hidden">
            <div className="px-4 py-3 border-b border-[var(--border-hairline)] flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
                  {tr(lang).settingsRuntimeEngineComplianceSettings}
                </h2>
                {settings?.updatedAtUtc && (
                  <p className="text-[11px] font-tabular text-[var(--ink-muted)] mt-0.5">
                    {tr(lang).settingsLastUpdated} {settings.updatedAtUtc}
                  </p>
                )}
              </div>
              <button
                type="button"
                onClick={() => void loadSystemSettings()}
                disabled={settingsLoading}
                className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-xs text-[var(--ink-primary)] inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${settingsLoading ? 'animate-spin' : ''}`} />
                <span>{tr(lang).settingsReload}</span>
              </button>
            </div>

            <form onSubmit={(e) => void handleSaveSystemSettings(e)} className="p-4 sm:p-5 space-y-5 text-xs">
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                <div>
                  <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                    {tr(lang).settingsApplicationName}
                  </label>
                  <input
                    type="text"
                    value={appName}
                    onChange={(e) => setAppName(e.target.value)}
                    className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none"
                  />
                </div>

                <div>
                  <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                    {tr(lang).settingsEnvironment}
                  </label>
                  <input
                    type="text"
                    value={environment}
                    onChange={(e) => setEnvironment(e.target.value)}
                    placeholder="Production"
                    className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none"
                  />
                </div>

                <div>
                  <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                    {tr(lang).settingsDefenseMode}
                  </label>
                  <select
                    value={defenseMode}
                    onChange={(e) => setDefenseMode(e.target.value as DefenseMode)}
                    className="w-full px-2.5 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none"
                  >
                    <option value="AuditOnly">AuditOnly (Log & Alert Only)</option>
                    <option value="ActiveBlock">ActiveBlock (Auto-Mitigate)</option>
                    <option value="Disabled">Disabled</option>
                  </select>
                </div>

                <div>
                  <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                    {tr(lang).settingsAlertRiskThreshold10100}
                  </label>
                  <input
                    type="number"
                    min={10}
                    max={100}
                    value={alertRiskThreshold}
                    onChange={(e) => setAlertRiskThreshold(Number(e.target.value))}
                    className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none"
                  />
                </div>

                <div>
                  <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                    WORM Ledger Retention (Days) · Policy: {retentionPolicyName}
                  </label>
                  <input
                    type="number"
                    min={1}
                    max={maxWormRetentionDays}
                    value={wormRetentionDays}
                    onChange={(e) => {
                      setWormRetentionDays(Number(e.target.value));
                      setConfirmRetentionShortening(false); // a confirmation covers only the decrease it was shown for
                    }}
                    className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none"
                  />
                  <span className="block text-[10px] text-[var(--ink-muted)] mt-1">
                    Mode: {enforcePolicyFloor ? 'Floor Enforced' : 'Warn-Only'} · Advisory min: {advisoryMinRetentionDays}d · Hot Search: {settings?.hotSearchRetentionDays ?? 90}d · OT: {settings?.otTelemetryRetentionDays ?? 90}d
                  </span>
                  {advisoryMinRetentionDays > 0 && wormRetentionDays < advisoryMinRetentionDays && (
                    <span className="block text-[11px] text-[var(--state-warning)] mt-1">
                      {`Warning: ${wormRetentionDays}d is below advisory minimum (${advisoryMinRetentionDays}d) for policy '${retentionPolicyName}'.`}
                    </span>
                  )}
                  {wormRetentionDays < (settings?.wormRetentionDays ?? 90) && (
                    <label className="mt-1.5 inline-flex items-center gap-1.5 text-[11px] text-[var(--state-warning)] cursor-pointer">
                      <input
                        type="checkbox"
                        checked={confirmRetentionShortening}
                        onChange={(e) => setConfirmRetentionShortening(e.target.checked)}
                        className="accent-[var(--accent-dispatch)]"
                      />
                      <span>Confirm shortening WORM retention ({settings?.wormRetentionDays ?? 90}d → {wormRetentionDays}d; audited in WORM, existing files preserved)</span>
                    </label>
                  )}
                </div>

                <div>
                  <label htmlFor="retention-policy-name" className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                    Retention Policy Name &amp; Advisory Floor (Days)
                  </label>
                  <div className="grid grid-cols-2 gap-2">
                    <input
                      id="retention-policy-name"
                      type="text"
                      value={retentionPolicyName}
                      onChange={(e) => setRetentionPolicyName(e.target.value)}
                      placeholder="Global Default"
                      className="w-full px-2.5 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)]"
                    />
                    <input
                      type="number"
                      min={0}
                      value={advisoryMinRetentionDays}
                      onChange={(e) => setAdvisoryMinRetentionDays(Number(e.target.value))}
                      aria-label="Advisory minimum retention days"
                      title="Advisory minimum days (0 disables warning)"
                      className="w-full px-2.5 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)]"
                    />
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2 mt-1 text-[10px] text-[var(--ink-muted)]">
                    <label className="inline-flex items-center gap-1 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={enforcePolicyFloor}
                        onChange={(e) => setEnforcePolicyFloor(e.target.checked)}
                        className="accent-[var(--accent-dispatch)]"
                      />
                      <span>EnforcePolicyFloor (opt-in strict block)</span>
                    </label>
                    <span>
                      {settings?.diskUsagePercent != null ? `Disk: ${settings.diskUsagePercent}%` : 'Disk: —'}
                      {settings?.estimatedDaysRemaining != null ? ` (~${settings.estimatedDaysRemaining}d left)` : ''}
                    </span>
                  </div>
                  {settings?.diskWatermarkAlert && (
                    <span className="block text-[11px] text-[var(--state-warning)] mt-1">{settings.diskWatermarkAlert}</span>
                  )}
                  {settings?.clockSkewWarning && (
                    <span className="block text-[11px] text-[var(--state-warning)] mt-1">{settings.clockSkewWarning}</span>
                  )}
                </div>

                <div>
                  <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                    {tr(lang).settingsNTPServerHost}
                  </label>
                  <input
                    type="text"
                    value={ntpServerHost}
                    onChange={(e) => setNtpServerHost(e.target.value)}
                    placeholder="time.nist.gov"
                    className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none"
                  />
                </div>

                <div>
                  <label htmlFor="settings-display-calendar" className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                    {tr(lang).settingsDisplayCalendarYearEra}
                  </label>
                  <select
                    id="settings-display-calendar"
                    value={displayCalendar}
                    onChange={(e) => setDisplayCalendar(e.target.value as DisplayCalendar)}
                    className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs text-[var(--ink-primary)] focus:outline-none"
                  >
                    {SUPPORTED_DISPLAY_CALENDARS.map((cal) => (
                      <option key={cal.id} value={cal.id}>
                        {isTh ? cal.labelTh : cal.labelEn}
                      </option>
                    ))}
                  </select>
                  <span className="block text-[10px] text-[var(--ink-muted)] mt-1">
                    {tr(lang).settingsUIDisplayOnlyWORMLedgerAPI}
                  </span>
                </div>

                <div>
                  <label htmlFor="settings-display-timezone" className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                    {tr(lang).settingsOrganizationDisplayTimezoneIANA}
                  </label>
                  <input
                    id="settings-display-timezone"
                    type="text"
                    list="tum-iana-timezones"
                    value={displayTimeZone}
                    onChange={(e) => setDisplayTimeZone(e.target.value)}
                    placeholder="UTC"
                    className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none"
                  />
                  <datalist id="tum-iana-timezones">
                    {COMMON_IANA_TIMEZONES.map((tz) => (
                      <option key={tz} value={tz} />
                    ))}
                  </datalist>
                  <span className="block text-[10px] text-[var(--ink-muted)] mt-1 font-tabular">
                    {tr(lang).settingsPreview}{' '}
                    {formatTimestamp(new Date(), {
                      locale: lang,
                      calendar: displayCalendar,
                      timeZone: isValidIanaTimeZone(displayTimeZone) ? displayTimeZone : 'UTC',
                      includeTimeZoneName: true,
                    })}
                  </span>
                </div>
              </div>

              {/* Engine Feature Toggles */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-px bg-[var(--border-hairline)] border border-[var(--border-hairline)] rounded-[3px] overflow-hidden">
                <div className="bg-[var(--bg-well)] p-4 flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="text-xs font-semibold text-[var(--ink-primary)]">
                      {tr(lang).settingsEnableThreatDetectionEngine}
                    </div>
                    <p className="text-[11px] text-[var(--ink-muted)] mt-0.5">
                      {tr(lang).settingsEvaluateIngestedLogsAgainstCompiledSigma}
                    </p>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={enableThreatDetection}
                    onClick={() => setEnableThreatDetection((v) => !v)}
                    className={`stamp shrink-0 cursor-pointer ${
                      enableThreatDetection ? 'stamp-verified' : ''
                    }`}
                  >
                    {enableThreatDetection ? 'ON' : 'OFF'}
                  </button>
                </div>

                <div className="bg-[var(--bg-well)] p-4 flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="text-xs font-semibold text-[var(--ink-primary)]">
                      {tr(lang).settingsEnableSHA256MerkleChaining}
                    </div>
                    <p className="text-[11px] text-[var(--ink-muted)] mt-0.5">
                      {tr(lang).settingsCryptographicallyChainWORMAuditEntriesTo}
                    </p>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={enableMerkleChaining}
                    onClick={() => setEnableMerkleChaining((v) => !v)}
                    className={`stamp shrink-0 cursor-pointer ${
                      enableMerkleChaining ? 'stamp-verified' : 'stamp-warning'
                    }`}
                  >
                    {enableMerkleChaining ? 'ON' : 'OFF'}
                  </button>
                </div>
              </div>

              <div className="flex justify-end pt-2 border-t border-[var(--border-hairline)]">
                <button
                  type="submit"
                  disabled={savingSettings}
                  className="w-full sm:w-auto px-5 py-2 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] font-semibold text-xs inline-flex items-center justify-center gap-1.5 cursor-pointer transition-colors disabled:opacity-50"
                >
                  <Save className="w-3.5 h-3.5" />
                  <span>
                    {savingSettings
                      ? tr(lang).settingsSaving
                      : tr(lang).settingsSaveSystemSettings}
                  </span>
                </button>
              </div>
            </form>
          </section>

          <ReadOnlyApiKeysPanel />
        </div>
      )}

      {/* ==================================================================== */}
      {/* TAB 4: OAUTH 2.0 / OIDC SSO (?section=oidc)                          */}
      {/* ==================================================================== */}
      {activeTab === 'oidc' && canManageSettings && (
        <OidcSsoSettingsTab lang={lang} canManageSettings={canManageSettings} />
      )}

      {/* ==================================================================== */}
      {/* TAB 5: APPLIANCE SELF-DIAGNOSTICS & DAY-0 CHECKLIST                  */}
      {/* ==================================================================== */}
      {activeTab === 'diagnostics' && canManageSettings && (
        <DiagnosticsTab lang={lang} />
      )}
    </div>
  );
};
