// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import type {
  OAuth2AuthorizeResponse,
  OAuth2TokenRequest,
  OAuth2TokenResponse,
  OidcConfig,
  OidcDiscoveryTestResult,
  OidcProvidersResponse,
  PermissionCatalogResponse,
  UpdateOidcConfigRequest,
  UserProfile,
} from '../types/auth';

const SHARED_ACTIVITY_STORAGE_KEY = 'tum_siem_last_activity_ms';

export const OAUTH2_CLIENT_ID = 'tum-siem-web';
export const OAUTH2_DEFAULT_SCOPE = 'openid profile roles permissions offline_access';

export const TOKEN_STORAGE_KEY = 'tum_siem_token';
export const REFRESH_TOKEN_STORAGE_KEY = 'tum_siem_refresh_token';
export const ID_TOKEN_STORAGE_KEY = 'tum_siem_id_token';
export const USER_STORAGE_KEY = 'tum_siem_user';
export const AUTH_EXPIRED_EVENT = 'tum-siem:auth-expired';
export const PKCE_VERIFIER_SESSION_KEY = 'tum_siem_pkce_verifier';
export const PKCE_STATE_SESSION_KEY = 'tum_siem_pkce_state';

export class OidcApiError extends Error {
  status: number;
  code?: string;

  constructor(status: number, message: string, code?: string) {
    super(message);
    this.name = 'OidcApiError';
    this.status = status;
    this.code = code;
  }
}

export class WebCryptoUnavailableError extends Error {
  constructor() {
    super('WebCrypto SubtleCrypto SHA-256 is unavailable in this browser context');
    this.name = 'WebCryptoUnavailableError';
  }
}

export interface PkcePair {
  codeVerifier: string;
  codeChallenge: string;
  codeChallengeMethod: 'S256';
  state: string;
  nonce: string;
}

function getAuthHeader(): Record<string, string> {
  const token = localStorage.getItem(TOKEN_STORAGE_KEY);
  return token ? { Authorization: `Bearer ${token}` } : {};
}

function base64UrlEncode(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
}

function generateRandomBase64Url(byteLength: number): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return base64UrlEncode(bytes);
}

export function isWebCryptoPkceAvailable(): boolean {
  return (
    typeof window !== 'undefined' &&
    typeof window.crypto !== 'undefined' &&
    typeof window.crypto.getRandomValues === 'function' &&
    typeof window.crypto.subtle !== 'undefined' &&
    typeof window.crypto.subtle.digest === 'function'
  );
}

export async function generatePkcePair(): Promise<PkcePair> {
  if (!isWebCryptoPkceAvailable()) {
    throw new WebCryptoUnavailableError();
  }

  // 48 random bytes -> 64 base64url chars (RFC 7636 requires 43..128 chars)
  const codeVerifier = generateRandomBase64Url(48);
  const digest = await window.crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(codeVerifier)
  );
  const codeChallenge = base64UrlEncode(new Uint8Array(digest));
  const state = generateRandomBase64Url(24);
  const nonce = generateRandomBase64Url(24);

  return {
    codeVerifier,
    codeChallenge,
    codeChallengeMethod: 'S256',
    state,
    nonce,
  };
}

async function parseJsonResponse<T>(res: Response): Promise<T> {
  if (res.status === 401) {
    clearAuthSessionStorage(true);
  }

  if (!res.ok) {
    let message = `HTTP Error ${res.status}: ${res.statusText}`;
    let code: string | undefined;
    try {
      const data = (await res.json()) as Record<string, unknown>;
      if (typeof data.error_description === 'string' && data.error_description) {
        message = data.error_description;
      } else if (typeof data.detail === 'string' && data.detail) {
        message = data.detail;
      } else if (typeof data.title === 'string' && data.title) {
        message = data.title;
      } else if (typeof data.message === 'string' && data.message) {
        message = data.message;
      } else if (typeof data.error === 'string' && data.error) {
        message = data.error;
      }
      if (typeof data.error === 'string') {
        code = data.error;
      }
    } catch {
      // keep HTTP status fallback
    }
    throw new OidcApiError(res.status, message, code);
  }

  if (res.status === 204) {
    return {} as T;
  }

  const text = await res.text();
  return text ? (JSON.parse(text) as T) : ({} as T);
}

const SAFE_TOKEN_RE = /^[A-Za-z0-9._~+/=:-]{1,8192}$/;
const SAFE_USERNAME_RE = /^[^\p{Cc}<>]{1,256}$/u;
const SAFE_PROFILE_FIELD_RE = /^[\p{L}\p{M}\p{N} _.,:@/()[\]+-]{0,256}$/u;
const SAFE_PROFILE_DISALLOW_RE = /[^\p{L}\p{M}\p{N} _.,:@/()[\]+-]/gu;

function stripControlChars(value: string): string {
  let out = '';
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code >= 0x20 && code !== 0x7f) {
      out += value[i];
    }
  }
  return out;
}

function sanitizeProfileText(value: unknown, maxLen: number): string {
  if (typeof value !== 'string') {
    return '';
  }
  const cleaned = stripControlChars(value).replace(SAFE_PROFILE_DISALLOW_RE, '').slice(0, maxLen);
  return SAFE_PROFILE_FIELD_RE.test(cleaned) ? cleaned : '';
}

export function validateStorageToken(token: unknown): string | null {
  if (typeof token !== 'string' || !SAFE_TOKEN_RE.test(token)) {
    return null;
  }
  return token;
}

export function sanitizeUserProfileForStorage(user: unknown): UserProfile | null {
  if (!user || typeof user !== 'object') {
    return null;
  }
  const candidate = user as Record<string, unknown>;
  if (typeof candidate.username !== 'string') {
    return null;
  }
  const username = stripControlChars(candidate.username).trim().slice(0, 256);
  if (!username || !SAFE_USERNAME_RE.test(username)) {
    return null;
  }
  const sanitized: UserProfile = {
    username,
    fullName: sanitizeProfileText(candidate.fullName, 256),
    role: sanitizeProfileText(candidate.role, 128),
    department: sanitizeProfileText(candidate.department, 128),
  };
  if (Array.isArray(candidate.permissions)) {
    sanitized.permissions = candidate.permissions
      .filter((p): p is string => typeof p === 'string')
      .map((p) => sanitizeProfileText(p, 128))
      .filter(Boolean);
  }
  return sanitized;
}

export function persistSanitizedUserProfile(user: unknown): UserProfile | null {
  const safeUser = sanitizeUserProfileForStorage(user);
  if (safeUser) {
    localStorage.setItem(USER_STORAGE_KEY, JSON.stringify(safeUser));
  } else {
    localStorage.removeItem(USER_STORAGE_KEY);
  }
  return safeUser;
}

export function persistOAuth2Session(
  tokenResponse: OAuth2TokenResponse,
  recordInitialActivity = false
): void {
  const safeAccessToken = validateStorageToken(tokenResponse.access_token);
  if (!safeAccessToken) {
    throw new OidcApiError(500, 'Invalid access token in OAuth2 response');
  }
  const hasRefresh = typeof tokenResponse.refresh_token === 'string' && tokenResponse.refresh_token.length > 0;
  const safeRefreshToken = hasRefresh ? validateStorageToken(tokenResponse.refresh_token) : null;
  if (hasRefresh && !safeRefreshToken) {
    throw new OidcApiError(500, 'Invalid refresh token in OAuth2 response');
  }
  const hasIdToken = typeof tokenResponse.id_token === 'string' && tokenResponse.id_token.length > 0;
  const safeIdToken = hasIdToken ? validateStorageToken(tokenResponse.id_token) : null;
  if (hasIdToken && !safeIdToken) {
    throw new OidcApiError(500, 'Invalid ID token in OAuth2 response');
  }

  expiryNotified = false;
  localStorage.setItem(TOKEN_STORAGE_KEY, safeAccessToken);
  if (safeRefreshToken) {
    localStorage.setItem(REFRESH_TOKEN_STORAGE_KEY, safeRefreshToken);
  } else {
    localStorage.removeItem(REFRESH_TOKEN_STORAGE_KEY);
  }
  if (safeIdToken) {
    localStorage.setItem(ID_TOKEN_STORAGE_KEY, safeIdToken);
  } else {
    localStorage.removeItem(ID_TOKEN_STORAGE_KEY);
  }
  persistSanitizedUserProfile(tokenResponse.user);
  if (recordInitialActivity) {
    try {
      localStorage.setItem(SHARED_ACTIVITY_STORAGE_KEY, String(Date.now()));
    } catch {
      // storage unavailable
    }
  }
}

let sessionEpoch = 0;
let expiryNotified = false;

export function clearAuthSessionStorage(notify = false): void {
  sessionEpoch += 1;
  localStorage.removeItem(TOKEN_STORAGE_KEY);
  localStorage.removeItem(REFRESH_TOKEN_STORAGE_KEY);
  localStorage.removeItem(ID_TOKEN_STORAGE_KEY);
  localStorage.removeItem(USER_STORAGE_KEY);
  try {
    localStorage.removeItem(SHARED_ACTIVITY_STORAGE_KEY);
  } catch {
    // storage unavailable
  }
  try {
    sessionStorage.removeItem('tum_siem_explorer_state_v1');
  } catch {
    // ignore sessionStorage errors
  }
  if (notify && !expiryNotified && typeof window !== 'undefined') {
    expiryNotified = true;
    window.dispatchEvent(new CustomEvent(AUTH_EXPIRED_EVENT));
  }
}

export function notifySessionExpired(): void {
  clearAuthSessionStorage(true);
}

let activeRefreshPromise: Promise<string | null> | null = null;

async function withCrossTabRefreshLock<T>(fn: () => Promise<T>): Promise<T> {
  if (typeof navigator !== 'undefined' && navigator.locks && typeof navigator.locks.request === 'function') {
    return navigator.locks.request('tum-siem-oauth2-refresh', fn);
  }
  return fn();
}

/**
 * Attempts a single deduplicated OAuth2 refresh-token renewal across concurrent 401 callers
 * (and across same-origin tabs via Web Locks when available).
 * Returns the new access token on success, or null when no refresh token exists or renewal fails.
 */
export async function tryRefreshAccessToken(): Promise<string | null> {
  if (activeRefreshPromise) {
    return activeRefreshPromise;
  }

  const initialAccessToken = localStorage.getItem(TOKEN_STORAGE_KEY);
  const initialRefreshToken = localStorage.getItem(REFRESH_TOKEN_STORAGE_KEY);
  if (!initialRefreshToken) {
    return null;
  }

  activeRefreshPromise = (async () => {
    try {
      return await withCrossTabRefreshLock(async () => {
        const currentRefreshToken = localStorage.getItem(REFRESH_TOKEN_STORAGE_KEY);
        const currentAccessToken = localStorage.getItem(TOKEN_STORAGE_KEY);
        if (!currentRefreshToken) {
          return null;
        }
        // Another tab already rotated the token while we waited for the lock.
        if (currentRefreshToken !== initialRefreshToken || (currentAccessToken && currentAccessToken !== initialAccessToken)) {
          return currentAccessToken || null;
        }
        const refreshed = await refreshOAuth2Token(currentRefreshToken);
        return refreshed.access_token || null;
      });
    } catch {
      return null;
    } finally {
      activeRefreshPromise = null;
    }
  })();

  return activeRefreshPromise;
}

/**
 * Performs a fetch with the stored Bearer token. On HTTP 401, attempts one deduplicated
 * token refresh and retries once; if still unauthorized, clears session storage and emits
 * AUTH_EXPIRED_EVENT so the UI transitions cleanly back to Login.
 */
function awaitWithAbortSignal<T>(promise: Promise<T>, signal?: AbortSignal | null): Promise<T> {
  if (!signal) {
    return promise;
  }
  if (signal.aborted) {
    return Promise.reject(new DOMException('The operation was aborted.', 'AbortError'));
  }

  return new Promise<T>((resolve, reject) => {
    const onAbort = () => {
      reject(new DOMException('The operation was aborted.', 'AbortError'));
    };
    signal.addEventListener('abort', onAbort, { once: true });
    promise.then(
      (value) => {
        signal.removeEventListener('abort', onAbort);
        resolve(value);
      },
      (error) => {
        signal.removeEventListener('abort', onAbort);
        reject(error);
      }
    );
  });
}

export async function authorizedFetch(input: RequestInfo | URL, init: RequestInit = {}): Promise<Response> {
  const epochAtRequest = sessionEpoch;
  const headers = new Headers(init.headers);
  const token = localStorage.getItem(TOKEN_STORAGE_KEY);
  if (token && !headers.has('Authorization')) {
    headers.set('Authorization', `Bearer ${token}`);
  }

  const res = await fetch(input, { ...init, headers });
  if (res.status !== 401) {
    return res;
  }

  const nextToken = await awaitWithAbortSignal(tryRefreshAccessToken(), init.signal);
  if (init.signal?.aborted) {
    throw new DOMException('The operation was aborted.', 'AbortError');
  }
  if (!nextToken) {
    if (sessionEpoch === epochAtRequest) {
      notifySessionExpired();
    }
    return res;
  }

  const retryHeaders = new Headers(init.headers);
  retryHeaders.set('Authorization', `Bearer ${nextToken}`);
  const retryRes = await fetch(input, { ...init, headers: retryHeaders });
  if (retryRes.status === 401 && sessionEpoch === epochAtRequest) {
    notifySessionExpired();
  }
  return retryRes;
}

export async function loginWithOAuth2Pkce(
  username: string,
  password: string
): Promise<OAuth2TokenResponse> {
  const pkce = await generatePkcePair();
  const redirectUri = `${window.location.origin}/auth/callback`;

  const authPayload = {
    username,
    password,
    client_id: OAUTH2_CLIENT_ID,
    redirect_uri: redirectUri,
    response_type: 'code',
    scope: OAUTH2_DEFAULT_SCOPE,
    code_challenge: pkce.codeChallenge,
    code_challenge_method: 'S256',
    state: pkce.state,
    nonce: pkce.nonce,
  };

  const authRes = await fetch('/oauth2/authorize', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(authPayload),
  });
  const authData = await parseJsonResponse<OAuth2AuthorizeResponse & { redirect_uri?: string }>(authRes);

  if (authData.state && authData.state !== pkce.state) {
    throw new OidcApiError(400, 'OAuth 2.0 state mismatch detected (CSRF validation failed).', 'invalid_state');
  }

  const tokenReq: OAuth2TokenRequest = {
    grant_type: 'authorization_code',
    code: authData.code,
    redirect_uri: authData.redirect_uri || authData.redirectUri || redirectUri,
    client_id: OAUTH2_CLIENT_ID,
    code_verifier: pkce.codeVerifier,
  };

  const tokenRes = await fetch('/oauth2/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(tokenReq),
  });
  const tokenData = await parseJsonResponse<OAuth2TokenResponse>(tokenRes);
  persistOAuth2Session(tokenData, true);
  return tokenData;
}

export async function exchangeAuthorizationCode(
  code: string,
  codeVerifier: string,
  redirectUri: string
): Promise<OAuth2TokenResponse> {
  const tokenReq: OAuth2TokenRequest = {
    grant_type: 'authorization_code',
    code,
    redirect_uri: redirectUri,
    client_id: OAUTH2_CLIENT_ID,
    code_verifier: codeVerifier,
  };

  const res = await fetch('/oauth2/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(tokenReq),
  });
  const tokenData = await parseJsonResponse<OAuth2TokenResponse>(res);
  persistOAuth2Session(tokenData, true);
  return tokenData;
}

export async function refreshOAuth2Token(refreshToken?: string): Promise<OAuth2TokenResponse> {
  const epochAtStart = sessionEpoch;
  const effectiveRefresh = refreshToken ?? localStorage.getItem(REFRESH_TOKEN_STORAGE_KEY);
  if (!effectiveRefresh) {
    throw new OidcApiError(401, 'No refresh token available.', 'missing_refresh_token');
  }

  const tokenReq: OAuth2TokenRequest = {
    grant_type: 'refresh_token',
    client_id: OAUTH2_CLIENT_ID,
    refresh_token: effectiveRefresh,
  };

  const res = await fetch('/oauth2/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(tokenReq),
  });
  if (sessionEpoch !== epochAtStart) {
    throw new OidcApiError(401, 'Session cleared during token refresh.', 'session_cleared');
  }
  const tokenData = await parseJsonResponse<OAuth2TokenResponse>(res);
  if (sessionEpoch !== epochAtStart) {
    throw new OidcApiError(401, 'Session cleared during token refresh.', 'session_cleared');
  }
  persistOAuth2Session(tokenData);
  return tokenData;
}

/**
 * Revokes a token (RFC 7009). The server answers 503 when it could not store the revocation; that is retried with
 * backoff (1 s, 2 s, 4 s), as are network errors. Resolves true only for a successful (2xx) response.
 */
export async function revokeOAuth2Token(token?: string): Promise<boolean> {
  const target = token ?? localStorage.getItem(TOKEN_STORAGE_KEY);
  if (!target) return true;
  for (let attempt = 0; attempt < 4; attempt++) {
    if (attempt > 0) {
      await new Promise((resolve) => setTimeout(resolve, 1000 * 2 ** (attempt - 1)));
    }
    try {
      const res = await fetch('/oauth2/revoke', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...getAuthHeader() },
        body: JSON.stringify({ token: target }),
      });
      if (res.ok) {
        return true;
      }
      if (res.status !== 503) {
        return false; // not confirmed, and a retry would not change it
      }
    } catch {
      // network error: retry
    }
  }
  return false;
}

interface BackendOidcProvidersDto {
  localOAuth2Enabled?: boolean;
  localLoginEnabled?: boolean;
  externalOidcEnabled?: boolean;
  oauth2DiscoveryUrl?: string;
  jwksUrl?: string;
  providers?: Array<{ id?: string; name: string; providerType?: string; loginUrl: string }>;
  externalProvider?: { enabled: boolean; displayName: string; loginUrl: string } | null;
}

interface BackendExternalOidcConfigDto {
  enabled: boolean;
  providerName?: string;
  displayName?: string;
  providerType?: string;
  authProtocol?: string;
  authority: string;
  authorizationEndpoint?: string | null;
  tokenEndpoint?: string | null;
  userInfoEndpoint?: string | null;
  clientId: string;
  hasClientSecret: boolean;
  clientSecretMasked?: string | null;
  scopes: string | string[];
  roleClaimName: string;
  adminRoleValues?: string[];
  analystRoleValues?: string[];
  auditorRoleValues?: string[];
  roleMappings?: Record<string, string>;
  defaultRole: string;
  allowLocalLogin?: boolean;
  callbackPath?: string;
  updatedAtUtc?: string | null;
}

function mapBackendConfigToUi(raw: BackendExternalOidcConfigDto): OidcConfig {
  const scopes = Array.isArray(raw.scopes)
    ? raw.scopes
    : (raw.scopes || 'openid profile email').split(/[\s,]+/).filter(Boolean);

  const roleMappings: Record<string, string> = { ...(raw.roleMappings ?? {}) };
  if (Object.keys(roleMappings).length === 0) {
    for (const v of raw.adminRoleValues ?? []) roleMappings[v] = 'Administrator';
    for (const v of raw.analystRoleValues ?? []) roleMappings[v] = 'SOCAnalyst';
    for (const v of raw.auditorRoleValues ?? []) roleMappings[v] = 'ComplianceAuditor';
  }

  return {
    enabled: Boolean(raw.enabled),
    displayName: raw.providerName || raw.displayName || 'Enterprise SSO',
    providerType: raw.providerType || 'generic-oidc',
    authProtocol: raw.authProtocol || 'auto',
    authority: raw.authority || '',
    authorizationEndpoint: raw.authorizationEndpoint || '',
    tokenEndpoint: raw.tokenEndpoint || '',
    userInfoEndpoint: raw.userInfoEndpoint || '',
    clientId: raw.clientId || '',
    hasClientSecret: Boolean(raw.hasClientSecret),
    clientSecretMasked: raw.clientSecretMasked ?? null,
    scopes,
    roleClaimName: raw.roleClaimName || 'groups',
    roleMappings,
    defaultRole: raw.defaultRole || 'SOCAnalyst',
    allowLocalLogin: raw.allowLocalLogin ?? true,
    callbackPath: raw.callbackPath || '/api/auth/oidc/callback',
    updatedAtUtc: raw.updatedAtUtc ?? null,
  };
}

function mapUiConfigToBackend(payload: Partial<UpdateOidcConfigRequest>): Record<string, unknown> {
  const adminRoleValues: string[] = [];
  const analystRoleValues: string[] = [];
  const auditorRoleValues: string[] = [];
  for (const [claimVal, siemRole] of Object.entries(payload.roleMappings ?? {})) {
    const trimmed = claimVal.trim();
    if (!trimmed) continue;
    if (siemRole === 'Administrator') adminRoleValues.push(trimmed);
    else if (siemRole === 'ComplianceAuditor') auditorRoleValues.push(trimmed);
    else analystRoleValues.push(trimmed);
  }

  return {
    enabled: payload.enabled ?? false,
    providerName: payload.displayName,
    providerType: payload.providerType,
    authProtocol: payload.authProtocol,
    authority: payload.authority,
    authorizationEndpoint: payload.authorizationEndpoint,
    tokenEndpoint: payload.tokenEndpoint,
    userInfoEndpoint: payload.userInfoEndpoint,
    clientId: payload.clientId,
    clientSecret: payload.clientSecret,
    clearClientSecret: payload.clearClientSecret ?? false,
    scopes: Array.isArray(payload.scopes) ? payload.scopes.join(' ') : undefined,
    roleClaimName: payload.roleClaimName,
    adminRoleValues: adminRoleValues.length > 0 ? adminRoleValues : undefined,
    analystRoleValues: analystRoleValues.length > 0 ? analystRoleValues : undefined,
    auditorRoleValues: auditorRoleValues.length > 0 ? auditorRoleValues : undefined,
    defaultRole: payload.defaultRole,
  };
}

export async function getOidcProviders(): Promise<OidcProvidersResponse> {
  const res = await fetch('/api/auth/oidc/providers');
  const raw = await parseJsonResponse<BackendOidcProvidersDto>(res);
  const firstExternal = raw.providers && raw.providers.length > 0 ? raw.providers[0] : null;
  return {
    localLoginEnabled: raw.localOAuth2Enabled ?? raw.localLoginEnabled ?? true,
    oauth2DiscoveryUrl: raw.oauth2DiscoveryUrl || '/.well-known/openid-configuration',
    jwksUrl: raw.jwksUrl || '/.well-known/jwks.json',
    externalProvider:
      raw.externalProvider ??
      (raw.externalOidcEnabled && firstExternal
        ? {
            enabled: true,
            displayName: firstExternal.name,
            loginUrl: firstExternal.loginUrl || '/api/auth/oidc/login',
          }
        : null),
  };
}

export async function getOidcConfig(): Promise<OidcConfig> {
  const res = await authorizedFetch('/api/auth/oidc/config');
  const raw = await parseJsonResponse<BackendExternalOidcConfigDto>(res);
  return mapBackendConfigToUi(raw);
}

export async function updateOidcConfig(payload: UpdateOidcConfigRequest): Promise<OidcConfig> {
  const res = await authorizedFetch('/api/auth/oidc/config', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(mapUiConfigToBackend(payload)),
  });
  const raw = await parseJsonResponse<BackendExternalOidcConfigDto>(res);
  return mapBackendConfigToUi(raw);
}

export async function testOidcDiscovery(
  payload?: Partial<UpdateOidcConfigRequest>
): Promise<OidcDiscoveryTestResult> {
  const headers: Record<string, string> = {};
  let body: string | undefined;
  if (payload) {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(mapUiConfigToBackend(payload));
  }
  const res = await authorizedFetch('/api/auth/oidc/test', {
    method: 'POST',
    headers,
    body,
  });
  return parseJsonResponse<OidcDiscoveryTestResult>(res);
}

export async function getPermissionCatalog(): Promise<PermissionCatalogResponse> {
  const res = await authorizedFetch('/api/users/permissions');
  return parseJsonResponse<PermissionCatalogResponse>(res);
}

export function normalizeUserProfile(raw: UserProfile): UserProfile {
  return {
    username: raw.username,
    fullName: raw.fullName,
    role: raw.role,
    department: raw.department,
    permissions: Array.isArray(raw.permissions) ? raw.permissions.map(String) : undefined,
  };
}

export const oidcApi = {
  generatePkcePair,
  isWebCryptoPkceAvailable,
  loginWithOAuth2Pkce,
  exchangeAuthorizationCode,
  refreshOAuth2Token,
  revokeOAuth2Token,
  getOidcProviders,
  getOidcConfig,
  updateOidcConfig,
  testOidcDiscovery,
  getPermissionCatalog,
};
