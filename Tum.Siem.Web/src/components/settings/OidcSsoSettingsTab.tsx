// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useState, useEffect, useCallback } from 'react';
import {
  KeyRound,
  RefreshCw,
  Copy,
  Check,
  ExternalLink,
  Save,
  Plus,
  Trash2,
  Eye,
  EyeOff,
  CheckCircle,
  AlertCircle,
  Globe,
  ShieldCheck,
} from 'lucide-react';
import { oidcApi } from '../../api/oidcApi';
import type {
  OidcConfig,
  OidcDiscoveryTestResult,
  OidcProvidersResponse,
  UpdateOidcConfigRequest,
} from '../../types/auth';
import type { Language } from '../../i18n/translations';

interface OidcSsoSettingsTabProps {
  lang: Language;
  canManageSettings: boolean;
}

interface IdpPreset {
  id: string;
  providerType: string;
  authProtocol: 'auto' | 'oidc' | 'oauth2';
  label: string;
  displayName: string;
  authorityPlaceholder: string;
  authorizationEndpoint?: string;
  tokenEndpoint?: string;
  userInfoEndpoint?: string;
  roleClaimName: string;
  scopes: string[];
}

const IDP_PRESETS: readonly IdpPreset[] = [
  {
    id: 'google',
    providerType: 'google',
    authProtocol: 'oidc',
    label: 'Google SSO',
    displayName: 'Google Workspace / Sign-In',
    authorityPlaceholder: 'https://accounts.google.com',
    authorizationEndpoint: 'https://accounts.google.com/o/oauth2/v2/auth',
    tokenEndpoint: 'https://oauth2.googleapis.com/token',
    userInfoEndpoint: 'https://www.googleapis.com/oauth2/v3/userinfo',
    roleClaimName: 'groups',
    scopes: ['openid', 'profile', 'email'],
  },
  {
    id: 'entra-id',
    providerType: 'entra-id',
    authProtocol: 'oidc',
    label: 'Microsoft Entra ID',
    displayName: 'Microsoft Entra ID',
    authorityPlaceholder: 'https://login.microsoftonline.com/<tenant-id>/v2.0',
    userInfoEndpoint: 'https://graph.microsoft.com/v1.0/me',
    roleClaimName: 'roles',
    scopes: ['openid', 'profile', 'email', 'User.Read'],
  },
  {
    id: 'github',
    providerType: 'github',
    authProtocol: 'oauth2',
    label: 'GitHub OAuth2',
    displayName: 'GitHub SSO (OAuth 2.0)',
    authorityPlaceholder: 'https://github.com',
    authorizationEndpoint: 'https://github.com/login/oauth/authorize',
    tokenEndpoint: 'https://github.com/login/oauth/access_token',
    userInfoEndpoint: 'https://api.github.com/user',
    roleClaimName: 'roles',
    scopes: ['read:user', 'user:email'],
  },
  {
    id: 'keycloak',
    providerType: 'keycloak',
    authProtocol: 'oidc',
    label: 'Keycloak',
    displayName: 'Keycloak Enterprise SSO',
    authorityPlaceholder: 'https://sso.corp.local/realms/tum-siem',
    roleClaimName: 'realm_access.roles',
    scopes: ['openid', 'profile', 'email', 'roles'],
  },
  {
    id: 'okta',
    providerType: 'okta',
    authProtocol: 'oidc',
    label: 'Okta Workforce',
    displayName: 'Okta SSO',
    authorityPlaceholder: 'https://your-org.okta.com/oauth2/default',
    roleClaimName: 'groups',
    scopes: ['openid', 'profile', 'email', 'groups'],
  },
  {
    id: 'auth0',
    providerType: 'auth0',
    authProtocol: 'oidc',
    label: 'Auth0',
    displayName: 'Auth0 Enterprise',
    authorityPlaceholder: 'https://your-tenant.auth0.com',
    roleClaimName: 'https://tum-siem/roles',
    scopes: ['openid', 'profile', 'email'],
  },
  {
    id: 'oauth2',
    providerType: 'oauth2',
    authProtocol: 'oauth2',
    label: 'Custom OAuth 2.0',
    displayName: 'Custom OAuth 2.0 IdP',
    authorityPlaceholder: 'https://idp.corp.local',
    authorizationEndpoint: 'https://idp.corp.local/oauth/authorize',
    tokenEndpoint: 'https://idp.corp.local/oauth/token',
    userInfoEndpoint: 'https://idp.corp.local/oauth/userinfo',
    roleClaimName: 'roles',
    scopes: ['profile', 'email'],
  },
];

interface RoleMappingRow {
  id: string;
  claimValue: string;
  siemRole: string;
}

function recordToRows(mappings: Record<string, string> | undefined): RoleMappingRow[] {
  const entries = Object.entries(mappings ?? {});
  if (entries.length === 0) {
    return [
      { id: 'map-0', claimValue: 'siem-admins', siemRole: 'Administrator' },
      { id: 'map-1', claimValue: 'soc-analysts', siemRole: 'SOCAnalyst' },
      { id: 'map-2', claimValue: 'compliance-auditors', siemRole: 'ComplianceAuditor' },
    ];
  }
  return entries.map(([claimValue, siemRole], idx) => ({
    id: `map-${idx}-${claimValue}`,
    claimValue,
    siemRole,
  }));
}

export const OidcSsoSettingsTab: React.FC<OidcSsoSettingsTabProps> = ({
  lang,
  canManageSettings,
}) => {
  const isTh = lang === 'th';

  const [providers, setProviders] = useState<OidcProvidersResponse | null>(null);
  const [config, setConfig] = useState<OidcConfig | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [loadError, setLoadError] = useState<string | null>(null);

  // Editable form fields
  const [enabled, setEnabled] = useState<boolean>(false);
  const [displayName, setDisplayName] = useState<string>('Enterprise OIDC SSO');
  const [providerType, setProviderType] = useState<string>('generic-oidc');
  const [authProtocol, setAuthProtocol] = useState<string>('auto');
  const [authority, setAuthority] = useState<string>('');
  const [authorizationEndpoint, setAuthorizationEndpoint] = useState<string>('');
  const [tokenEndpoint, setTokenEndpoint] = useState<string>('');
  const [userInfoEndpoint, setUserInfoEndpoint] = useState<string>('');
  const [clientId, setClientId] = useState<string>('');
  const [clientSecret, setClientSecret] = useState<string>('');
  const [showSecret, setShowSecret] = useState<boolean>(false);
  const [clearClientSecret, setClearClientSecret] = useState<boolean>(false);
  const [scopesText, setScopesText] = useState<string>('openid profile email roles');
  const [roleClaimName, setRoleClaimName] = useState<string>('roles');
  const [defaultRole, setDefaultRole] = useState<string>('SOCAnalyst');
  const [allowLocalLogin, setAllowLocalLogin] = useState<boolean>(true);
  const [callbackPath, setCallbackPath] = useState<string>('/api/auth/oidc/callback');
  const [mappingRows, setMappingRows] = useState<RoleMappingRow[]>(() => recordToRows(undefined));

  const [saving, setSaving] = useState<boolean>(false);
  const [saveNotice, setSaveNotice] = useState<{ type: 'success' | 'error'; text: string } | null>(null);
  const [testing, setTesting] = useState<boolean>(false);
  const [testResult, setTestResult] = useState<OidcDiscoveryTestResult | null>(null);
  const [testError, setTestError] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const hydrateFromConfig = useCallback((cfg: OidcConfig) => {
    setEnabled(Boolean(cfg.enabled));
    setDisplayName(cfg.displayName || 'Enterprise OIDC SSO');
    setProviderType(cfg.providerType || 'generic-oidc');
    setAuthProtocol(cfg.authProtocol || 'auto');
    setAuthority(cfg.authority || '');
    setAuthorizationEndpoint(cfg.authorizationEndpoint || '');
    setTokenEndpoint(cfg.tokenEndpoint || '');
    setUserInfoEndpoint(cfg.userInfoEndpoint || '');
    setClientId(cfg.clientId || '');
    setClientSecret('');
    setClearClientSecret(false);
    setScopesText((cfg.scopes && cfg.scopes.length > 0 ? cfg.scopes : ['openid', 'profile', 'email']).join(' '));
    setRoleClaimName(cfg.roleClaimName || 'roles');
    setDefaultRole(cfg.defaultRole || 'SOCAnalyst');
    setAllowLocalLogin(cfg.allowLocalLogin !== false);
    setCallbackPath(cfg.callbackPath || '/api/auth/oidc/callback');
    setMappingRows(recordToRows(cfg.roleMappings));
  }, []);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    const [provRes, cfgRes] = await Promise.allSettled([
      oidcApi.getOidcProviders(),
      oidcApi.getOidcConfig(),
    ]);

    if (provRes.status === 'fulfilled') {
      setProviders(provRes.value);
    }
    if (cfgRes.status === 'fulfilled') {
      setConfig(cfgRes.value);
      hydrateFromConfig(cfgRes.value);
    } else {
      setLoadError(
        cfgRes.reason instanceof Error
          ? cfgRes.reason.message
          : 'Unable to load OIDC SSO configuration'
      );
    }
    setLoading(false);
  }, [hydrateFromConfig]);

  useEffect(() => {
    const timer = setTimeout(() => {
      void loadAll();
    }, 0);
    return () => clearTimeout(timer);
  }, [loadAll]);

  const copyValue = (key: string, value: string) => {
    if (!navigator.clipboard) return;
    navigator.clipboard
      .writeText(value)
      .then(() => {
        setCopiedKey(key);
        setTimeout(() => {
          setCopiedKey((prev) => (prev === key ? null : prev));
        }, 1800);
      })
      .catch(() => {});
  };

  const buildPayload = (): UpdateOidcConfigRequest => {
    const scopes = scopesText
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    const roleMappings: Record<string, string> = {};
    for (const row of mappingRows) {
      const k = row.claimValue.trim();
      if (k) {
        roleMappings[k] = row.siemRole;
      }
    }

    const payload: UpdateOidcConfigRequest = {
      enabled,
      displayName: displayName.trim() || 'Enterprise OIDC SSO',
      providerType,
      authProtocol,
      authority: authority.trim(),
      authorizationEndpoint: authorizationEndpoint.trim() || undefined,
      tokenEndpoint: tokenEndpoint.trim() || undefined,
      userInfoEndpoint: userInfoEndpoint.trim() || undefined,
      clientId: clientId.trim(),
      scopes: scopes.length > 0 ? scopes : ['openid', 'profile', 'email'],
      roleClaimName: roleClaimName.trim() || 'roles',
      roleMappings,
      defaultRole,
      allowLocalLogin,
      callbackPath: callbackPath.trim() || '/api/auth/oidc/callback',
    };

    if (clientSecret.trim()) {
      payload.clientSecret = clientSecret.trim();
    }
    if (clearClientSecret) {
      payload.clearClientSecret = true;
    }

    return payload;
  };

  const handleApplyPreset = (preset: IdpPreset) => {
    if (!canManageSettings) return;
    setProviderType(preset.providerType);
    setAuthProtocol(preset.authProtocol);
    setDisplayName(preset.displayName);
    setAuthority(preset.authorityPlaceholder);
    setAuthorizationEndpoint(preset.authorizationEndpoint || '');
    setTokenEndpoint(preset.tokenEndpoint || '');
    setUserInfoEndpoint(preset.userInfoEndpoint || '');
    setRoleClaimName(preset.roleClaimName);
    setScopesText(preset.scopes.join(' '));
    setSaveNotice(null);
    setTestResult(null);
    setTestError(null);
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canManageSettings) return;
    if (!allowLocalLogin && !enabled) {
      setSaveNotice({
        type: 'error',
        text: isTh
          ? 'ไม่อนุญาตให้ปิดการเข้าสู่ระบบภายในในขณะที่ External OIDC SSO ยังปิดอยู่ (ป้องกัน Admin Lockout)'
          : 'Cannot disable local login while External OIDC SSO is disabled (prevents administrator lockout).',
      });
      return;
    }
    setSaving(true);
    setSaveNotice(null);
    try {
      const updated = await oidcApi.updateOidcConfig(buildPayload());
      setConfig(updated);
      hydrateFromConfig(updated);
      setSaveNotice({
        type: 'success',
        text: isTh
          ? 'บันทึกการตั้งค่า OAuth 2.0 / External OIDC SSO เรียบร้อยแล้ว'
          : 'OAuth 2.0 / External OIDC SSO configuration saved.',
      });
      try {
        const prov = await oidcApi.getOidcProviders();
        setProviders(prov);
      } catch {
        // non-fatal
      }
    } catch (err) {
      setSaveNotice({
        type: 'error',
        text: err instanceof Error ? err.message : 'Unable to save OIDC configuration',
      });
    } finally {
      setSaving(false);
    }
  };

  const handleTestDiscovery = async () => {
    if (!canManageSettings) return;
    setTesting(true);
    setTestError(null);
    setTestResult(null);
    try {
      const res = await oidcApi.testOidcDiscovery(buildPayload());
      setTestResult(res);
    } catch (err) {
      setTestError(err instanceof Error ? err.message : 'OIDC discovery test failed');
    } finally {
      setTesting(false);
    }
  };

  const handleAddMappingRow = () => {
    setMappingRows((prev) => [
      ...prev,
      { id: `map-${Date.now()}`, claimValue: '', siemRole: 'SOCAnalyst' },
    ]);
  };

  const handleUpdateMappingRow = (id: string, field: 'claimValue' | 'siemRole', value: string) => {
    setMappingRows((prev) =>
      prev.map((row) => (row.id === id ? { ...row, [field]: value } : row))
    );
  };

  const handleRemoveMappingRow = (id: string) => {
    setMappingRows((prev) => prev.filter((row) => row.id !== id));
  };

  const origin = typeof window !== 'undefined' ? window.location.origin : 'https://localhost:5001';
  const discoveryPath = providers?.oauth2DiscoveryUrl || '/.well-known/openid-configuration';
  const jwksPath = providers?.jwksUrl || '/.well-known/jwks.json';

  const builtInEndpoints = [
    {
      key: 'discovery',
      label: isTh ? 'OIDC Discovery Metadata' : 'OIDC Discovery Document',
      url: discoveryPath.startsWith('http') ? discoveryPath : `${origin}${discoveryPath}`,
      openable: true,
    },
    {
      key: 'jwks',
      label: isTh ? 'JWKS Public Key Set (RS256)' : 'JSON Web Key Set (JWKS)',
      url: jwksPath.startsWith('http') ? jwksPath : `${origin}${jwksPath}`,
      openable: true,
    },
    {
      key: 'authorize',
      label: 'OAuth 2.0 Authorize (PKCE S256)',
      url: `${origin}/oauth2/authorize`,
      openable: false,
    },
    {
      key: 'token',
      label: 'OAuth 2.0 Token Endpoint',
      url: `${origin}/oauth2/token`,
      openable: false,
    },
    {
      key: 'revoke',
      label: 'OAuth 2.0 Token Revocation',
      url: `${origin}/oauth2/revoke`,
      openable: false,
    },
    {
      key: 'callback',
      label: isTh ? 'Redirect / Callback URI สำหรับ IdP ภายนอก' : 'External OIDC Callback URI',
      url: `${origin}${callbackPath.startsWith('/') ? callbackPath : `/${callbackPath}`}`,
      openable: false,
    },
  ];

  return (
    <div className="space-y-5">
      {/* KPI Strip */}
      <section className="dispatch-surface overflow-hidden grid grid-cols-1 sm:grid-cols-3 gap-px bg-[var(--border-hairline)]">
        <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-3.5 min-w-0">
          <span className="text-xs text-[var(--ink-secondary)]">
            Built-in OAuth 2.0 / PKCE
          </span>
          <div className="mt-1.5 flex items-center gap-2">
            <span className="stamp stamp-verified">PKCE S256 ACTIVE</span>
          </div>
          <span className="text-[11px] font-tabular text-[var(--ink-muted)] block mt-1">
            {allowLocalLogin
              ? isTh
                ? 'เปิดใช้งาน Local Login ควบคู่'
                : 'Local password sign-in enabled'
              : isTh
              ? 'บังคับใช้ SSO เท่านั้น'
              : 'SSO-only login policy'}
          </span>
        </div>

        <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-3.5 min-w-0">
          <span className="text-xs text-[var(--ink-secondary)]">
            External Enterprise OIDC SSO
          </span>
          <div className="mt-1.5 flex items-center gap-2">
            <span className={`stamp ${config?.enabled ? 'stamp-verified' : 'stamp-warning'}`}>
              {config?.enabled ? 'ENABLED' : 'DISABLED'}
            </span>
          </div>
          <span className="text-[11px] font-tabular text-[var(--ink-muted)] truncate block mt-1">
            {config?.enabled && config.displayName ? config.displayName : 'Keycloak / Entra ID / Okta / Auth0'}
          </span>
        </div>

        <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-3.5 min-w-0">
          <span className="text-xs text-[var(--ink-secondary)]">
            {isTh ? 'ผลการทดสอบ OIDC Discovery' : 'Live OIDC Discovery Check'}
          </span>
          <div className="mt-1.5 flex items-center gap-2">
            {testResult ? (
              <span className={`stamp ${testResult.success ? 'stamp-verified' : 'stamp-critical'}`}>
                {testResult.success ? `VERIFIED (${testResult.latencyMs} ms)` : 'FAILED'}
              </span>
            ) : (
              <span className="stamp">UNTESTED</span>
            )}
          </div>
          <span className="text-[11px] font-tabular text-[var(--ink-muted)] truncate block mt-1">
            {config?.updatedAtUtc
              ? `${isTh ? 'อัปเดต' : 'Updated'}: ${config.updatedAtUtc}`
              : isTh
              ? 'ยังไม่ได้บันทึกการตั้งค่า IdP ภายนอก'
              : 'No external IdP persisted yet'}
          </span>
        </div>
      </section>

      {loadError && (
        <div className="px-4 py-3 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs font-tabular flex items-center gap-2 break-words">
          <AlertCircle className="w-4 h-4 shrink-0" />
          <span>{loadError}</span>
        </div>
      )}

      {/* Card 1: Built-in OIDC Discovery & JWKS Endpoints */}
      <section className="dispatch-surface overflow-hidden">
        <div className="px-4 py-3 border-b border-[var(--border-hairline)] flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Globe className="w-4 h-4 text-[var(--accent-dispatch)] shrink-0" />
            <div>
              <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
                Built-in OAuth 2.0 & OIDC Provider Endpoints
              </h2>
              <p className="text-[11px] text-[var(--ink-muted)]">
                {isTh
                  ? 'ปลายทางมาตรฐาน OIDC Discovery และ JWKS ของ TUM-OpenSIEM พร้อม Redirect URI สำหรับลงทะเบียนใน IdP องค์กร'
                  : 'Built-in OpenID Connect discovery, JWKS, PKCE token endpoints, and external SSO redirect URI.'}
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={() => void loadAll()}
            disabled={loading}
            className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-xs text-[var(--ink-primary)] inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>{isTh ? 'รีเฟรช' : 'Refresh'}</span>
          </button>
        </div>

        <div className="divide-y divide-[var(--border-hairline)]">
          {builtInEndpoints.map((ep) => (
            <div
              key={ep.key}
              className="px-4 py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs"
            >
              <div className="min-w-0">
                <div className="text-[11px] font-medium text-[var(--ink-secondary)]">{ep.label}</div>
                <code className="font-tabular text-xs text-[var(--ink-primary)] break-all">
                  {ep.url}
                </code>
              </div>

              <div className="flex items-center gap-1.5 shrink-0">
                <button
                  type="button"
                  onClick={() => copyValue(ep.key, ep.url)}
                  className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-[11px] font-tabular text-[var(--ink-primary)] inline-flex items-center gap-1 cursor-pointer"
                >
                  {copiedKey === ep.key ? (
                    <Check className="w-3 h-3 text-[var(--state-verified)]" />
                  ) : (
                    <Copy className="w-3 h-3 text-[var(--ink-secondary)]" />
                  )}
                  <span>{copiedKey === ep.key ? (isTh ? 'คัดลอกแล้ว' : 'Copied') : isTh ? 'คัดลอก' : 'Copy'}</span>
                </button>
                {ep.openable && (
                  <a
                    href={ep.url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-well)] hover:bg-[var(--bg-elevated)] border border-[var(--border-hairline)] text-[11px] font-tabular text-[var(--accent-dispatch)] inline-flex items-center gap-1"
                  >
                    <span>JSON</span>
                    <ExternalLink className="w-3 h-3" />
                  </a>
                )}
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* Card 2: External Enterprise OIDC IdP Configuration */}
      <section className="dispatch-surface overflow-hidden">
        <div className="px-4 py-3 border-b border-[var(--border-hairline)] flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-[var(--accent-dispatch)] shrink-0" />
            <div>
              <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
                {isTh
                  ? 'ตั้งค่า External Enterprise OIDC IdP (SSO Federation)'
                  : 'External Enterprise OIDC IdP Configuration'}
              </h2>
              <p className="text-[11px] text-[var(--ink-muted)]">
                {isTh
                  ? 'เชื่อมต่อ Keycloak, Microsoft Entra ID, Okta หรือ Auth0 พร้อมจับคู่ Role Claim สู่สิทธิ์ RBAC อัตโนมัติ'
                  : 'Federate login with Keycloak, Microsoft Entra ID, Okta, or Auth0 and map external group/role claims to SIEM roles.'}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            {IDP_PRESETS.map((preset) => (
              <button
                key={preset.id}
                type="button"
                disabled={!canManageSettings}
                onClick={() => handleApplyPreset(preset)}
                className="px-2.5 py-1 rounded-[2px] bg-[var(--bg-well)] hover:bg-[var(--bg-elevated)] border border-[var(--border-hairline)] text-[11px] font-tabular text-[var(--ink-secondary)] hover:text-[var(--ink-primary)] cursor-pointer disabled:opacity-50"
              >
                {preset.label}
              </button>
            ))}
          </div>
        </div>

        <form onSubmit={(e) => void handleSave(e)} className="p-4 sm:p-5 space-y-5 text-xs">
          {/* Enable & Local Login Toggles */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-px bg-[var(--border-hairline)] border border-[var(--border-hairline)] rounded-[3px] overflow-hidden">
            <div className="bg-[var(--bg-well)] p-3.5 flex items-center justify-between gap-3">
              <div className="min-w-0">
                <div className="font-semibold text-[var(--ink-primary)]">
                  {isTh ? 'เปิดใช้งานปุ่ม Enterprise OIDC SSO บนหน้า Login' : 'Enable External Enterprise OIDC SSO'}
                </div>
                <p className="text-[11px] text-[var(--ink-muted)] mt-0.5">
                  {isTh
                    ? 'แสดงปุ่มเข้าสู่ระบบด้วย IdP ภายนอกบนหน้า Login ของระบบ'
                    : 'Expose external OIDC provider button on the operator sign-in screen.'}
                </p>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={enabled}
                disabled={!canManageSettings}
                onClick={() => setEnabled((v) => !v)}
                className={`stamp shrink-0 cursor-pointer disabled:opacity-50 ${
                  enabled ? 'stamp-verified' : ''
                }`}
              >
                {enabled ? 'ON' : 'OFF'}
              </button>
            </div>

            <div className="bg-[var(--bg-well)] p-3.5 flex items-center justify-between gap-3">
              <div className="min-w-0">
                <div className="font-semibold text-[var(--ink-primary)]">
                  {isTh ? 'อนุญาตการลงชื่อเข้าใช้ด้วยรหัสผ่านภายใน (Local Login)' : 'Allow Local Password Login (PKCE)'}
                </div>
                <p className="text-[11px] text-[var(--ink-muted)] mt-0.5">
                  {isTh
                    ? 'แนะนำให้เปิดไว้จนกว่าจะทดสอบ OIDC Discovery และทดลองลงชื่อเข้าใช้ผ่าน SSO สำเร็จ'
                    : 'Keep enabled until OIDC discovery and SSO callback login are verified.'}
                </p>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={allowLocalLogin}
                disabled={!canManageSettings}
                onClick={() => setAllowLocalLogin((v) => !v)}
                className={`stamp shrink-0 cursor-pointer disabled:opacity-50 ${
                  allowLocalLogin ? 'stamp-verified' : 'stamp-warning'
                }`}
              >
                {allowLocalLogin ? 'ON' : 'SSO ONLY'}
              </button>
            </div>
          </div>

          {/* Core OIDC Fields */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label htmlFor="oidc-display-name" className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                {isTh ? 'ชื่อแสดงผลบนปุ่ม SSO (Display Name)' : 'Provider Display Name'}
              </label>
              <input
                id="oidc-display-name"
                type="text"
                value={displayName}
                disabled={!canManageSettings}
                onChange={(e) => setDisplayName(e.target.value)}
                placeholder="Corporate Entra ID"
                className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs text-[var(--ink-primary)] focus:outline-none disabled:opacity-60"
              />
            </div>

            <div>
              <label htmlFor="oidc-authority" className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                Authority / Issuer URL (HTTPS)
              </label>
              <input
                id="oidc-authority"
                type="url"
                value={authority}
                disabled={!canManageSettings}
                onChange={(e) => setAuthority(e.target.value)}
                placeholder="https://sso.corp.local/realms/tum-siem"
                className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none disabled:opacity-60"
              />
            </div>

            <div>
              <label htmlFor="oidc-client-id" className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                Client ID
              </label>
              <input
                id="oidc-client-id"
                type="text"
                value={clientId}
                disabled={!canManageSettings}
                onChange={(e) => setClientId(e.target.value)}
                placeholder="tum-siem-console"
                className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none disabled:opacity-60"
              />
            </div>

            <div>
              <div className="flex items-center justify-between gap-2 mb-1">
                <label htmlFor="oidc-client-secret" className="text-[11px] text-[var(--ink-secondary)]">
                  Client Secret ({isTh ? 'ไม่บังคับสำหรับ Public PKCE Client' : 'Optional for Public PKCE'})
                </label>
                {config?.hasClientSecret && (
                  <span className="stamp stamp-verified">
                    SAVED: {config.clientSecretMasked || '••••••••'}
                  </span>
                )}
              </div>
              <div className="relative">
                <input
                  id="oidc-client-secret"
                  type={showSecret ? 'text' : 'password'}
                  value={clientSecret}
                  disabled={!canManageSettings}
                  onChange={(e) => {
                    setClientSecret(e.target.value);
                    if (e.target.value.trim()) setClearClientSecret(false);
                  }}
                  placeholder={
                    config?.hasClientSecret
                      ? isTh
                        ? 'เว้นว่างเพื่อใช้ค่าเดิม หรือกรอกใหม่เพื่อแทนที่'
                        : 'Leave blank to retain saved secret'
                      : '••••••••••••'
                  }
                  autoComplete="off"
                  className="w-full pl-3 pr-9 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none disabled:opacity-60"
                />
                <button
                  type="button"
                  onClick={() => setShowSecret((s) => !s)}
                  aria-label={showSecret ? 'Hide client secret' : 'Show client secret'}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[var(--ink-muted)] hover:text-[var(--ink-primary)] cursor-pointer"
                >
                  {showSecret ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                </button>
              </div>
              {config?.hasClientSecret && (
                <label className="inline-flex items-center gap-2 text-[11px] text-[var(--ink-secondary)] mt-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={clearClientSecret}
                    disabled={!canManageSettings}
                    onChange={(e) => {
                      setClearClientSecret(e.target.checked);
                      if (e.target.checked) setClientSecret('');
                    }}
                    className="accent-[var(--state-critical)]"
                  />
                  <span>{isTh ? 'ล้าง Client Secret ที่บันทึกไว้' : 'Clear saved client secret'}</span>
                </label>
              )}
            </div>

            <div>
              <label htmlFor="oidc-scopes" className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                {isTh ? 'OIDC Scopes (คั่นด้วยช่องว่าง)' : 'OIDC Scopes (space-separated)'}
              </label>
              <input
                id="oidc-scopes"
                type="text"
                value={scopesText}
                disabled={!canManageSettings}
                onChange={(e) => setScopesText(e.target.value)}
                placeholder="openid profile email roles"
                className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none disabled:opacity-60"
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label htmlFor="oidc-role-claim" className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                  {isTh ? 'ชื่อ Claim สำหรับบทบาท (Role Claim)' : 'Role Claim Name'}
                </label>
                <input
                  id="oidc-role-claim"
                  type="text"
                  value={roleClaimName}
                  disabled={!canManageSettings}
                  onChange={(e) => setRoleClaimName(e.target.value)}
                  placeholder="roles"
                  className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none disabled:opacity-60"
                />
              </div>

              <div>
                <label htmlFor="oidc-default-role" className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                  {isTh ? 'บทบาทเริ่มต้นหากไม่ตรง Mapping' : 'Fallback Default Role'}
                </label>
                <select
                  id="oidc-default-role"
                  value={defaultRole}
                  disabled={!canManageSettings}
                  onChange={(e) => setDefaultRole(e.target.value)}
                  className="w-full px-2.5 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs text-[var(--ink-primary)] focus:outline-none disabled:opacity-60"
                >
                  <option value="ComplianceAuditor">ComplianceAuditor (Least Privilege)</option>
                  <option value="SOCAnalyst">SOCAnalyst</option>
                  <option value="Administrator">Administrator</option>
                </select>
              </div>
            </div>

            <div>
              <label htmlFor="oidc-auth-protocol" className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                {isTh ? 'โปรโตคอลการยืนยันตัวตน (Protocol)' : 'Auth Protocol & Provider Type'}
              </label>
              <div className="grid grid-cols-2 gap-2">
                <select
                  id="oidc-auth-protocol"
                  value={authProtocol}
                  disabled={!canManageSettings}
                  onChange={(e) => setAuthProtocol(e.target.value)}
                  className="px-2.5 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] text-xs text-[var(--ink-primary)]"
                >
                  <option value="auto">Auto (OIDC / OAuth2)</option>
                  <option value="oidc">OpenID Connect (JWKS + ID Token)</option>
                  <option value="oauth2">OAuth 2.0 (Token + UserInfo API)</option>
                </select>
                <input
                  type="text"
                  value={providerType}
                  disabled={!canManageSettings}
                  onChange={(e) => setProviderType(e.target.value)}
                  placeholder="google / entra-id / github / keycloak"
                  className="px-2.5 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)]"
                />
              </div>
            </div>

            <div>
              <label htmlFor="oidc-userinfo-endpoint" className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                {isTh ? 'UserInfo / Graph Endpoint (ไม่บังคับ)' : 'UserInfo / Graph API Endpoint (Optional)'}
              </label>
              <input
                id="oidc-userinfo-endpoint"
                type="url"
                value={userInfoEndpoint}
                disabled={!canManageSettings}
                onChange={(e) => setUserInfoEndpoint(e.target.value)}
                placeholder="https://www.googleapis.com/oauth2/v3/userinfo"
                className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)]"
              />
            </div>

            <div>
              <label htmlFor="oidc-auth-endpoint" className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                {isTh ? 'Authorization Endpoint Override (OAuth 2.0)' : 'Authorization Endpoint Override (Optional)'}
              </label>
              <input
                id="oidc-auth-endpoint"
                type="url"
                value={authorizationEndpoint}
                disabled={!canManageSettings}
                onChange={(e) => setAuthorizationEndpoint(e.target.value)}
                placeholder="https://github.com/login/oauth/authorize"
                className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)]"
              />
            </div>

            <div>
              <label htmlFor="oidc-token-endpoint" className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                {isTh ? 'Token Endpoint Override (OAuth 2.0)' : 'Token Endpoint Override (Optional)'}
              </label>
              <input
                id="oidc-token-endpoint"
                type="url"
                value={tokenEndpoint}
                disabled={!canManageSettings}
                onChange={(e) => setTokenEndpoint(e.target.value)}
                placeholder="https://github.com/login/oauth/access_token"
                className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)]"
              />
            </div>
          </div>

          {/* Role Claim Mappings */}
          <div className="dispatch-well p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-xs font-semibold text-[var(--ink-primary)]">
                  {isTh ? 'การจับคู่กลุ่ม IdP กับบทบาท SIEM (Role Claim Mappings)' : 'IdP Group / Role Claim Mappings'}
                </h3>
                <p className="text-[11px] text-[var(--ink-muted)] mt-0.5">
                  {isTh
                    ? `เมื่อผู้ใช้ลงชื่อเข้าใช้ผ่าน SSO ระบบจะอ่านค่าใน Claim "${roleClaimName || 'roles'}" แล้วกำหนดบทบาทตามตารางนี้`
                    : `Maps incoming values in the "${roleClaimName || 'roles'}" ID token claim to TUM-OpenSIEM RBAC roles.`}
                </p>
              </div>
              {canManageSettings && (
                <button
                  type="button"
                  onClick={handleAddMappingRow}
                  className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-[11px] text-[var(--ink-primary)] inline-flex items-center gap-1 cursor-pointer"
                >
                  <Plus className="w-3 h-3 text-[var(--accent-dispatch)]" />
                  <span>{isTh ? 'เพิ่มการจับคู่' : 'Add Mapping'}</span>
                </button>
              )}
            </div>

            <div className="space-y-2">
              {mappingRows.map((row) => (
                <div key={row.id} className="grid grid-cols-1 sm:grid-cols-12 gap-2 items-center">
                  <input
                    type="text"
                    value={row.claimValue}
                    disabled={!canManageSettings}
                    onChange={(e) => handleUpdateMappingRow(row.id, 'claimValue', e.target.value)}
                    placeholder="external-idp-group-name"
                    className="sm:col-span-6 px-3 py-1.5 bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] disabled:opacity-60"
                  />
                  <select
                    value={row.siemRole}
                    disabled={!canManageSettings}
                    onChange={(e) => handleUpdateMappingRow(row.id, 'siemRole', e.target.value)}
                    className="sm:col-span-5 px-2.5 py-1.5 bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px] text-xs text-[var(--ink-primary)] disabled:opacity-60"
                  >
                    <option value="Administrator">Administrator</option>
                    <option value="SOCAnalyst">SOCAnalyst</option>
                    <option value="ComplianceAuditor">ComplianceAuditor</option>
                  </select>
                  {canManageSettings && (
                    <button
                      type="button"
                      onClick={() => handleRemoveMappingRow(row.id)}
                      aria-label="Remove role mapping"
                      className="sm:col-span-1 inline-flex items-center justify-center p-1.5 rounded-[3px] bg-[var(--bg-surface)] hover:bg-[var(--state-critical-tint)] hover:text-[var(--state-critical)] border border-[var(--border-hairline)] text-[var(--ink-muted)] cursor-pointer"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>
              ))}
            </div>
          </div>

          {/* Feedback Banners */}
          {saveNotice && (
            <div
              className={`px-3.5 py-2.5 rounded-[3px] border text-xs font-tabular flex items-start gap-2 break-words ${
                saveNotice.type === 'success'
                  ? 'bg-[var(--state-verified-tint)] border-[var(--state-verified-border)] text-[var(--state-verified)]'
                  : 'bg-[var(--state-critical-tint)] border-[var(--state-critical-border)] text-[var(--state-critical)]'
              }`}
            >
              {saveNotice.type === 'success' ? (
                <CheckCircle className="w-4 h-4 shrink-0 mt-0.5" />
              ) : (
                <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              )}
              <span>{saveNotice.text}</span>
            </div>
          )}

          {testError && (
            <div className="px-3.5 py-2.5 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs font-tabular flex items-start gap-2 break-words">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{testError}</span>
            </div>
          )}

          {testResult && (
            <div
              className={`p-3.5 rounded-[3px] border space-y-2.5 text-xs ${
                testResult.success
                  ? 'bg-[var(--state-verified-tint)] border-[var(--state-verified-border)]'
                  : 'bg-[var(--state-critical-tint)] border-[var(--state-critical-border)]'
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className={`stamp ${testResult.success ? 'stamp-verified' : 'stamp-critical'}`}>
                    {testResult.success ? 'DISCOVERY VERIFIED' : 'DISCOVERY FAILED'}
                  </span>
                  <span className="font-tabular text-[var(--ink-primary)] font-semibold">
                    {testResult.latencyMs} ms
                  </span>
                </div>
                <span className="text-[var(--ink-primary)]">{testResult.message}</span>
              </div>

              {testResult.success && (
                <dl className="grid grid-cols-1 md:grid-cols-2 gap-2 pt-2 border-t border-[var(--border-hairline)] font-tabular text-[11px]">
                  <div>
                    <dt className="text-[var(--ink-muted)]">Issuer</dt>
                    <dd className="text-[var(--ink-primary)] break-all">{testResult.issuer || '—'}</dd>
                  </div>
                  <div>
                    <dt className="text-[var(--ink-muted)]">JWKS URI</dt>
                    <dd className="text-[var(--ink-primary)] break-all">{testResult.jwksUri || '—'}</dd>
                  </div>
                  <div>
                    <dt className="text-[var(--ink-muted)]">Authorization Endpoint</dt>
                    <dd className="text-[var(--ink-primary)] break-all">{testResult.authorizationEndpoint || '—'}</dd>
                  </div>
                  <div>
                    <dt className="text-[var(--ink-muted)]">Token Endpoint</dt>
                    <dd className="text-[var(--ink-primary)] break-all">{testResult.tokenEndpoint || '—'}</dd>
                  </div>
                  {testResult.userInfoEndpoint && (
                    <div className="md:col-span-2">
                      <dt className="text-[var(--ink-muted)]">UserInfo / Profile Endpoint</dt>
                      <dd className="text-[var(--ink-primary)] break-all">{testResult.userInfoEndpoint}</dd>
                    </div>
                  )}
                </dl>
              )}
            </div>
          )}

          {/* Action Bar */}
          <div className="flex flex-wrap items-center justify-end gap-2.5 pt-3 border-t border-[var(--border-hairline)]">
            <button
              type="button"
              onClick={() => void handleTestDiscovery()}
              disabled={!canManageSettings || testing || saving || (!authority.trim() && !authorizationEndpoint.trim())}
              className="px-3.5 py-2 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-xs font-medium text-[var(--ink-primary)] inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-45"
            >
              <ShieldCheck className={`w-3.5 h-3.5 text-[var(--accent-dispatch)] ${testing ? 'animate-spin' : ''}`} />
              <span>
                {testing
                  ? isTh
                    ? 'กำลังทดสอบ OIDC Discovery...'
                    : 'Testing Discovery...'
                  : isTh
                  ? 'ทดสอบ OIDC Discovery'
                  : 'Test OIDC Discovery'}
              </span>
            </button>

            <button
              type="submit"
              disabled={!canManageSettings || saving || testing}
              className="px-5 py-2 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] font-semibold text-xs inline-flex items-center gap-1.5 cursor-pointer transition-colors disabled:opacity-45"
            >
              <Save className="w-3.5 h-3.5" />
              <span>
                {saving
                  ? isTh
                    ? 'กำลังบันทึก...'
                    : 'Saving...'
                  : isTh
                  ? 'บันทึกการตั้งค่า OIDC SSO'
                  : 'Save OIDC Configuration'}
              </span>
            </button>
          </div>
        </form>
      </section>
    </div>
  );
};
