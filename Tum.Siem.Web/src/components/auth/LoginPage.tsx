// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useState, useEffect, useRef } from 'react';
import {
  Shield,
  AlertCircle,
  ArrowRight,
  Eye,
  EyeOff,
  KeyRound,
  Building2,
  Lock,
  Loader2,
} from 'lucide-react';
import { siemApi } from '../../api/siemApi';
import {
  exchangeAuthorizationCode,
  getOidcProviders,
  ID_TOKEN_STORAGE_KEY,
  isWebCryptoPkceAvailable,
  PKCE_STATE_SESSION_KEY,
  PKCE_VERIFIER_SESSION_KEY,
  REFRESH_TOKEN_STORAGE_KEY,
  TOKEN_STORAGE_KEY,
} from '../../api/oidcApi';
import type { SystemCapabilities } from '../../api/capabilitiesApi';
import { getFooterLicenseDisplay } from '../../utils/footerLicense';
import type { OidcProvidersResponse, UserProfile } from '../../types/auth';
import { fmt, tr, translations, type Language } from '../../i18n/translations';

interface LoginPageProps {
  onLoginSuccess: (user: UserProfile) => void;
  lang: Language;
  onLanguageChange: (lang: Language) => void;
  capabilities?: SystemCapabilities | null;
}

const EXTERNAL_SSO_PENDING_KEY = 'tum_siem_external_sso_pending';

function formatUtcNow(): string {
  return new Date().toISOString().replace('T', ' ').substring(0, 19) + ' UTC';
}

function parseCallbackParams(): URLSearchParams {
  const combined = new URLSearchParams(window.location.search);
  const hash = window.location.hash.replace(/^#/, '');
  if (hash && hash.includes('=')) {
    const hashParams = new URLSearchParams(hash);
    hashParams.forEach((value, key) => {
      if (!combined.has(key)) {
        combined.set(key, value);
      }
    });
  }
  return combined;
}

export const LoginPage: React.FC<LoginPageProps> = ({
  onLoginSuccess,
  lang,
  onLanguageChange,
  capabilities,
}) => {
  const [username, setUsername] = useState<string>('');
  const [password, setPassword] = useState<string>('');
  const [showPassword, setShowPassword] = useState<boolean>(false);
  const [loading, setLoading] = useState<boolean>(false);
  const [ssoProcessing, setSsoProcessing] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [currentTime, setCurrentTime] = useState<string>(() => formatUtcNow());
  const [providers, setProviders] = useState<OidcProvidersResponse | null>(null);

  const t = translations[lang];
  const pkceSupported = isWebCryptoPkceAvailable();
  const langRef = useRef(lang);
  const onLoginSuccessRef = useRef(onLoginSuccess);
  useEffect(() => {
    langRef.current = lang;
    onLoginSuccessRef.current = onLoginSuccess;
  }, [lang, onLoginSuccess]);

  useEffect(() => {
    const interval = setInterval(() => {
      setCurrentTime(formatUtcNow());
    }, 1000);
    return () => clearInterval(interval);
  }, []);

  // Load OIDC/OAuth2 provider discovery & handle OIDC callback params on mount
  useEffect(() => {
    let active = true;
    const initTimer = setTimeout(() => {
      void (async () => {
        // 1. Inspect client-owned OIDC/PKCE session state before consuming callback params
        const params = parseCallbackParams();
        const callbackError = params.get('error') ?? params.get('oidc_error');
        const callbackErrorDesc = params.get('error_description') ?? params.get('message');
        const savedVerifier = sessionStorage.getItem(PKCE_VERIFIER_SESSION_KEY);
        const savedState = sessionStorage.getItem(PKCE_STATE_SESSION_KEY);
        const ssoPending = sessionStorage.getItem(EXTERNAL_SSO_PENDING_KEY) === '1';
        const isCallbackPath = window.location.pathname === '/auth/callback';

        if (isCallbackPath && savedVerifier && savedState) {
          if (active) setSsoProcessing(true);
          try {
            const stateParam = params.get('state');
            if (stateParam !== savedState) {
              throw new Error(
                callbackError
                  ? `SSO Error (${callbackError}): ${callbackErrorDesc ?? callbackError}`
                  : tr(langRef.current).loginPagePkceStateMismatch
              );
            }
            const redirectUri = `${window.location.origin}/auth/callback`;
            const authCode = params.get('code') ?? '';
            const tokenRes = await exchangeAuthorizationCode(authCode, savedVerifier, redirectUri);
            sessionStorage.removeItem(PKCE_VERIFIER_SESSION_KEY);
            sessionStorage.removeItem(PKCE_STATE_SESSION_KEY);
            window.history.replaceState({}, '', '/radar');
            if (active) {
              onLoginSuccessRef.current(tokenRes.user);
              return;
            }
          } catch (err: unknown) {
            sessionStorage.removeItem(PKCE_VERIFIER_SESSION_KEY);
            sessionStorage.removeItem(PKCE_STATE_SESSION_KEY);
            if (active) {
              setError(
                callbackError
                  ? callbackErrorDesc
                    ? `SSO Error (${callbackError}): ${callbackErrorDesc}`
                    : `SSO Authentication failed: ${callbackError}`
                  : err instanceof Error
                  ? err.message
                  : tr(langRef.current).loginPagePkceCodeExchangeFailed
              );
            }
            window.history.replaceState({}, '', '/');
          } finally {
            if (active) setSsoProcessing(false);
          }
        } else if (ssoPending) {
          sessionStorage.removeItem(EXTERNAL_SSO_PENDING_KEY);
          if (active) setSsoProcessing(true);
          try {
            const accessToken = params.get('access_token') ?? params.get('token') ?? '';
            const idToken = params.get('id_token');
            const refreshToken = params.get('refresh_token');
            localStorage.setItem(TOKEN_STORAGE_KEY, accessToken);
            if (idToken) localStorage.setItem(ID_TOKEN_STORAGE_KEY, idToken);
            if (refreshToken) localStorage.setItem(REFRESH_TOKEN_STORAGE_KEY, refreshToken);
            const profile = await siemApi.getCurrentUser();
            window.history.replaceState({}, '', '/radar');
            if (active) {
              onLoginSuccessRef.current(profile);
              return;
            }
          } catch (err: unknown) {
            localStorage.removeItem(TOKEN_STORAGE_KEY);
            localStorage.removeItem(ID_TOKEN_STORAGE_KEY);
            localStorage.removeItem(REFRESH_TOKEN_STORAGE_KEY);
            if (active) {
              setError(
                callbackError
                  ? callbackErrorDesc
                    ? `SSO Error (${callbackError}): ${callbackErrorDesc}`
                    : `SSO Authentication failed: ${callbackError}`
                  : err instanceof Error
                  ? err.message
                  : tr(langRef.current).loginPageOidcSessionInvalid
              );
            }
            window.history.replaceState({}, '', '/');
          } finally {
            if (active) setSsoProcessing(false);
          }
        } else if (callbackError) {
          if (active) {
            setError(
              callbackErrorDesc
                ? `SSO Error (${callbackError}): ${callbackErrorDesc}`
                : `SSO Authentication failed: ${callbackError}`
            );
          }
          window.history.replaceState({}, '', window.location.pathname === '/auth/callback' ? '/' : window.location.pathname);
        }

        // 2. Fetch available OAuth 2.0 / External OIDC SSO providers
        try {
          const info = await getOidcProviders();
          if (active) {
            setProviders(info);
          }
        } catch {
          // Graceful degradation: local login remains usable if providers endpoint is unreachable
        }
      })();
    }, 0);

    return () => {
      active = false;
      clearTimeout(initTimer);
    };
  }, []);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError(null);

    try {
      const res = await siemApi.login(username, password);
      onLoginSuccess(res.user);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Authentication failed';
      if (msg.includes('502') || msg.includes('Failed to fetch')) {
        setError(
          tr(lang).loginPageUnableToReachTUMOpensiemServer
        );
      } else {
        setError(msg);
      }
    } finally {
      setLoading(false);
    }
  };

  const handleExternalSsoLogin = () => {
    const loginUrl = providers?.externalProvider?.loginUrl;
    if (!loginUrl) return;
    sessionStorage.setItem(EXTERNAL_SSO_PENDING_KEY, '1');
    setSsoProcessing(true);
    window.location.assign(loginUrl);
  };

  const localLoginEnabled = providers ? providers.localLoginEnabled : true;
  const externalProvider = providers?.externalProvider?.enabled ? providers.externalProvider : null;

  return (
    <div className="min-h-screen bg-[var(--bg-ground)] text-[var(--ink-primary)] grid grid-cols-1 lg:grid-cols-12">
      {/* Left: Dispatch Identity & Custody Specification */}
      <section className="lg:col-span-5 bg-[var(--bg-rail)] border-b lg:border-b-0 lg:border-r border-[var(--border-hairline)] p-5 sm:p-8 lg:p-12 flex flex-col justify-between gap-6 lg:gap-10">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="w-7 h-7 rounded-[2px] bg-[var(--accent-dispatch)] text-[var(--accent-dispatch-ink)] flex items-center justify-center">
              <Shield className="w-4 h-4 stroke-[2.25]" />
            </div>
            <span className="text-sm font-semibold tracking-tight">{t.brandName}</span>
          </div>

          <div className="flex items-center bg-[var(--bg-well)] border border-[var(--border-hairline)] rounded-[3px] p-0.5">
            <button
              type="button"
              onClick={() => onLanguageChange('th')}
              className={`px-2 py-1 rounded-[2px] text-[11px] font-tabular font-semibold cursor-pointer ${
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
              className={`px-2 py-1 rounded-[2px] text-[11px] font-tabular font-semibold cursor-pointer ${
                lang === 'en'
                  ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)]'
                  : 'text-[var(--ink-muted)] hover:text-[var(--ink-primary)]'
              }`}
            >
              EN
            </button>
          </div>
        </div>

        <div className="space-y-4 max-w-md">
          <div className="flex flex-wrap items-center gap-2">
            <span className={`stamp ${pkceSupported ? 'stamp-verified' : 'stamp-info'}`}>
              <KeyRound className="w-3 h-3" />
              {pkceSupported ? 'OAUTH 2.0 + PKCE (S256)' : 'STANDARD AUTH FALLBACK'}
            </span>
            {externalProvider && (
              <span className="stamp stamp-info">OIDC SSO READY</span>
            )}
          </div>
          <h1 className="text-2xl lg:text-3xl font-semibold tracking-tight leading-snug text-[var(--ink-primary)]">
            {t.loginPortalTitle}
          </h1>
          <p className="text-sm text-[var(--ink-secondary)] leading-relaxed">
            {t.loginPortalDesc}
          </p>
        </div>

        <dl className="hidden sm:block border-t border-[var(--border-hairline)] pt-5 space-y-2.5 text-xs">
          <div className="flex items-center justify-between gap-2">
            <dt className="text-[var(--ink-muted)]">
              {tr(lang).loginPageLocalSystemUTC}
            </dt>
            <dd className="font-tabular text-[var(--ink-primary)]">{currentTime}</dd>
          </div>
          <div className="flex items-center justify-between gap-2">
            <dt className="text-[var(--ink-muted)]">
              {tr(lang).loginPageIdentityProtocol}
            </dt>
            <dd className="font-tabular text-[var(--state-verified)]">
              {pkceSupported ? 'OAuth 2.0 Auth Code + PKCE S256' : 'HTTPS Required for WebCrypto PKCE'}
            </dd>
          </div>
          <div className="flex items-center justify-between gap-2">
            <dt className="text-[var(--ink-muted)]">
              {tr(lang).loginPageAuditStorage}
            </dt>
            <dd className="font-tabular text-[var(--ink-secondary)]">SHA-256 WORM JSONL</dd>
          </div>
          <div className="flex items-center justify-between gap-2">
            <dt className="text-[var(--ink-muted)]">
              {tr(lang).loginPageComplianceScope}
            </dt>
            <dd className="font-tabular text-[var(--ink-secondary)]">Thai CCA Sec. 26 / PDPA</dd>
          </div>
        </dl>
      </section>

      {/* Right: Operator Authentication Form */}
      <main className="lg:col-span-7 flex items-center justify-center p-6 sm:p-12">
        <div className="w-full max-w-md space-y-6">
          <div className="flex items-start justify-between gap-3">
            <div>
              <h2 className="text-lg font-semibold text-[var(--ink-primary)]">
                {tr(lang).loginPageOperatorSignIn}
              </h2>
              <p className="text-xs text-[var(--ink-secondary)] mt-1">
                {t.complianceNote}
              </p>
            </div>
            <span className="stamp shrink-0">
              <Lock className="w-3 h-3 text-[var(--accent-dispatch)]" />
              RBAC
            </span>
          </div>

          {ssoProcessing && (
            <div className="p-3.5 rounded-[3px] bg-[var(--state-info-tint)] border border-[var(--state-info-border)] text-[var(--state-info)] text-xs flex items-center gap-2.5 font-tabular">
              <Loader2 className="w-4 h-4 shrink-0 animate-spin" />
              <span>
                {tr(lang).loginPageCompletingEnterpriseOIDCSSOAuthentication}
              </span>
            </div>
          )}

          {error && (
            <div
              role="alert"
              className="p-3 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs flex items-start gap-2.5"
            >
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              <span className="leading-relaxed">{error}</span>
            </div>
          )}

          {externalProvider && (
            <div className="space-y-3">
              <button
                type="button"
                onClick={handleExternalSsoLogin}
                disabled={ssoProcessing || loading}
                className="w-full py-2.5 px-4 rounded-[3px] bg-[var(--bg-surface)] hover:bg-[var(--bg-elevated)] border border-[var(--border-strong)] hover:border-[var(--accent-dispatch)] text-[var(--ink-primary)] font-semibold text-sm flex items-center justify-center gap-2.5 cursor-pointer transition-colors disabled:opacity-50"
              >
                <Building2 className="w-4 h-4 text-[var(--accent-dispatch)] shrink-0" />
                <span>
                  {fmt(tr(lang).loginPageEnterpriseSSOOIDC, { displayName: externalProvider.displayName })}
                </span>
              </button>

              {localLoginEnabled && (
                <div className="relative flex items-center py-1">
                  <div className="flex-grow border-t border-[var(--border-hairline)]" />
                  <span className="shrink-0 mx-3 text-[11px] font-tabular uppercase text-[var(--ink-muted)]">
                    {tr(lang).loginPageOrLocalOperatorCredentials}
                  </span>
                  <div className="flex-grow border-t border-[var(--border-hairline)]" />
                </div>
              )}
            </div>
          )}

          {localLoginEnabled ? (
            <form onSubmit={handleSubmit} className="space-y-4">
              <div>
                <label
                  htmlFor="login-username"
                  className="block text-xs font-medium text-[var(--ink-secondary)] mb-1.5"
                >
                  {t.lblUsername}
                </label>
                <input
                  id="login-username"
                  type="text"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  required
                  autoComplete="username"
                  className="w-full px-3 py-2.5 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-[var(--ink-primary)] font-tabular text-sm focus:outline-none transition-colors placeholder:text-[var(--ink-muted)]"
                  placeholder={tr(lang).loginPageEnterUsername}
                />
              </div>

              <div>
                <label
                  htmlFor="login-password"
                  className="block text-xs font-medium text-[var(--ink-secondary)] mb-1.5"
                >
                  {t.lblPassword}
                </label>
                <div className="relative">
                  <input
                    id="login-password"
                    type={showPassword ? 'text' : 'password'}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    required
                    autoComplete="current-password"
                    className="w-full pl-3 pr-10 py-2.5 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-[var(--ink-primary)] font-tabular text-sm focus:outline-none transition-colors placeholder:text-[var(--ink-muted)]"
                    placeholder={tr(lang).loginPageEnterPassword}
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword(!showPassword)}
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[var(--ink-secondary)] hover:text-[var(--ink-primary)] cursor-pointer p-1"
                  >
                    {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
              </div>

              <button
                type="submit"
                disabled={loading || ssoProcessing}
                className="w-full py-2.5 px-4 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] font-semibold text-sm flex items-center justify-center gap-2 cursor-pointer transition-colors duration-150 disabled:opacity-50"
              >
                <span>{loading ? t.btnLoginning : t.btnLogin}</span>
                <ArrowRight className="w-4 h-4" />
              </button>

              <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-tabular text-[var(--ink-muted)]">
                <span>
                  {pkceSupported
                    ? tr(lang).loginPageSecuredViaWebcryptoSHA256PKCE
                    : tr(lang).loginPageFallbackModeWebcryptoSubtleRequiresHttps}
                </span>
                {providers?.oauth2DiscoveryUrl && (
                  <a
                    href={providers.oauth2DiscoveryUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="text-[var(--ink-secondary)] hover:text-[var(--accent-dispatch)] underline"
                  >
                    OIDC Discovery
                  </a>
                )}
              </div>
            </form>
          ) : (
            <div className="p-4 rounded-[3px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] text-xs text-[var(--ink-secondary)] leading-relaxed">
              {tr(lang).loginPageLocalPasswordAuthenticationIsDisabledBy}
            </div>
          )}

          <div className="pt-4 border-t border-[var(--border-hairline)] space-y-1 text-[11px] text-[var(--ink-muted)]">
            {(() => {
              const footer = getFooterLicenseDisplay(capabilities);
              if (footer.isCommercial) {
                return (
                  <p>
                    {footer.label}
                    {footer.organization ? ` · ${footer.organization}` : ''}
                  </p>
                );
              }
              return (
                <p>
                  {footer.label} ·{' '}
                  <a
                    href="https://github.com/TUMOhm/tum-socs"
                    target="_blank"
                    rel="noopener noreferrer"
                    className="underline hover:text-[var(--ink-primary)]"
                  >
                    {tr(lang).loginPageCorrespondingSource}
                  </a>
                </p>
              );
            })()}
          </div>
        </div>
      </main>
    </div>
  );
};
