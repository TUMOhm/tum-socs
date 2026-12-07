// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import assert from 'node:assert/strict';
import { afterEach, beforeEach, describe, it } from 'node:test';
import {
  clearAuthSessionStorage,
  loginWithOAuth2Pkce,
  OidcApiError,
  persistOAuth2Session,
  REFRESH_TOKEN_STORAGE_KEY,
  refreshOAuth2Token,
  revokeOAuth2Token,
  TOKEN_STORAGE_KEY,
  USER_STORAGE_KEY,
  generatePkcePair,
} from '../../Tum.Siem.Web/src/api/oidcApi.ts';
import { fetchJson } from '../../Tum.Siem.Web/src/api/endpointDepthApi.ts';
import { siemApi } from '../../Tum.Siem.Web/src/api/siemApi.ts';
import { navigateToTab, parseTabFromPath } from '../../Tum.Siem.Web/src/utils/router.ts';
import { adjustHexBrightness } from '../../Tum.Siem.Web/src/theme/theme.ts';
import {
  formatGraphEdgeCounts,
  resolveEffectiveSelectedId,
  shortLabel,
} from '../../Tum.Siem.Web/src/components/dashboard/attackGraphLayout.ts';
import {
  buildAnalyzeRequestFromEntries,
  clearExplorerSessionState,
  EXPLORER_STATE_STORAGE_KEY,
  loadExplorerSessionState,
  MAX_AI_SELECTED_EVENTS,
  saveExplorerSessionState,
} from '../../Tum.Siem.Web/src/components/explorer/explorerState.ts';
import type { TumLogEntry } from '../../Tum.Siem.Web/src/types/siem.ts';
import {
  formatTimestamp,
  getDisplayDateSettings,
  isValidIanaTimeZone,
  setDisplayDateSettings,
  type DisplayCalendar,
} from '../../Tum.Siem.Web/src/utils/dateFormat.ts';

function createMemoryStorage() {
  const store = new Map<string, string>();
  return {
    getItem: (key: string) => store.get(key) ?? null,
    setItem: (key: string, value: string) => {
      store.set(key, value);
    },
    removeItem: (key: string) => {
      store.delete(key);
    },
    clear: () => {
      store.clear();
    },
  };
}

function makeLogEntry(index: number): TumLogEntry {
  return {
    logId: `log-${index}`,
    timestampUtc: '2026-12-06T03:35:39Z',
    eventName: `EVENT.${index}`,
    category: 1,
    severity: 'Warning',
    applicationName: 'Tum.Siem.Server',
    environment: 'Production',
    clientIp: '198.51.100.10',
    requestPath: '/api/logs/live',
    httpMethod: 'GET',
    executionDurationMs: 5,
    payloadSanitized: `payload-${index}`,
    piiRedactedCount: 0,
    redactedDetails: [],
    securityThreats: [],
    tamperProofHash: `hash-${index}`,
    previousEntryHash: `prev-${index}`,
    merkleRoot: `merkle-${index}`,
    correlationId: `corr-${index}`,
  };
}

describe('v2.0.1 Web QA unit suite', () => {
  const originalFetch = globalThis.fetch;
  const originalLocalStorage = globalThis.localStorage;
  const originalSessionStorage = globalThis.sessionStorage;
  const originalWindow = globalThis.window;
  const originalSetTimeout = globalThis.setTimeout;

  beforeEach(() => {
    const local = createMemoryStorage();
    const session = createMemoryStorage();
    Object.defineProperty(globalThis, 'localStorage', {
      value: local,
      configurable: true,
    });
    Object.defineProperty(globalThis, 'sessionStorage', {
      value: session,
      configurable: true,
    });
    Object.defineProperty(globalThis, 'window', {
      value: {
        location: { origin: 'https://siem.local' },
        crypto: globalThis.crypto,
        localStorage: local,
        sessionStorage: session,
        dispatchEvent: () => true,
      },
      configurable: true,
    });
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    globalThis.setTimeout = originalSetTimeout;
    Object.defineProperty(globalThis, 'localStorage', {
      value: originalLocalStorage,
      configurable: true,
    });
    Object.defineProperty(globalThis, 'sessionStorage', {
      value: originalSessionStorage,
      configurable: true,
    });
    Object.defineProperty(globalThis, 'window', {
      value: originalWindow,
      configurable: true,
    });
    setDisplayDateSettings({ displayCalendar: 'Gregorian', displayTimeZone: 'UTC' });
  });

  describe('OAuth2 / OIDC session & PKCE invariants', () => {
    it('refreshOAuth2Token does not extend tum_siem_last_activity_ms', async () => {
      const initialActivity = '1700000000000';
      localStorage.setItem(REFRESH_TOKEN_STORAGE_KEY, 'refresh-initial');
      localStorage.setItem('tum_siem_last_activity_ms', initialActivity);

      globalThis.fetch = (async (url) => {
        assert.equal(url, '/oauth2/token');
        return new Response(
          JSON.stringify({
            access_token: 'fresh-access',
            refresh_token: 'fresh-refresh',
            token_type: 'Bearer',
            expires_in: 3600,
          }),
          { status: 200 },
        );
      }) as typeof fetch;

      await refreshOAuth2Token();

      assert.equal(localStorage.getItem(TOKEN_STORAGE_KEY), 'fresh-access');
      assert.equal(localStorage.getItem(REFRESH_TOKEN_STORAGE_KEY), 'fresh-refresh');
      assert.equal(localStorage.getItem('tum_siem_last_activity_ms'), initialActivity);

      // Contrast: interactive login (recordInitialActivity = true) does record activity
      persistOAuth2Session(
        {
          access_token: 'interactive-access',
          token_type: 'Bearer',
          expires_in: 3600,
        },
        true,
      );
      assert.notEqual(localStorage.getItem('tum_siem_last_activity_ms'), initialActivity);
    });

    it('revokeOAuth2Token retries 503 with 1s/2s/4s backoff and returns false after exhaustion', async () => {
      const delays: number[] = [];
      globalThis.setTimeout = ((fn: (...args: unknown[]) => void, ms?: number) => {
        delays.push(ms ?? 0);
        queueMicrotask(() => fn());
        return 0 as unknown as ReturnType<typeof setTimeout>;
      }) as typeof setTimeout;

      let calls = 0;
      globalThis.fetch = (async (url) => {
        assert.equal(url, '/oauth2/revoke');
        calls += 1;
        return new Response('Service Unavailable', { status: 503 });
      }) as typeof fetch;

      const revoked = await revokeOAuth2Token('token-to-revoke');
      assert.equal(revoked, false);
      assert.equal(calls, 4);
      assert.deepEqual(delays, [1000, 2000, 4000]);
    });

    it('revokeOAuth2Token fails fast without retrying on non-503 errors', async () => {
      let calls = 0;
      globalThis.fetch = (async () => {
        calls += 1;
        return new Response('Bad Request', { status: 400 });
      }) as typeof fetch;

      const revoked = await revokeOAuth2Token('token-to-revoke');
      assert.equal(revoked, false);
      assert.equal(calls, 1);
    });

    it('loginWithOAuth2Pkce fails closed on state mismatch without calling /oauth2/token', async () => {
      const seenUrls: string[] = [];
      globalThis.fetch = (async (url) => {
        seenUrls.push(String(url));
        return new Response(
          JSON.stringify({
            code: 'auth-code-123',
            state: 'tampered-state-value',
          }),
          { status: 200 },
        );
      }) as typeof fetch;

      await assert.rejects(
        () => loginWithOAuth2Pkce('admin', 'secret'),
        (err: unknown) =>
          err instanceof OidcApiError &&
          err.code === 'invalid_state' &&
          err.status === 400,
      );

      assert.deepEqual(seenUrls, ['/oauth2/authorize']);
      assert.equal(localStorage.getItem(TOKEN_STORAGE_KEY), null);
    });
  });

  describe('explorerState AI cap, scrollTop & logout isolation', () => {
    it('caps batch AI analysis requests at MAX_AI_SELECTED_EVENTS (50)', () => {
      const entries = Array.from({ length: 55 }, (_, i) => makeLogEntry(i));
      const req = buildAnalyzeRequestFromEntries(entries, 'en');

      assert.equal(MAX_AI_SELECTED_EVENTS, 50);
      assert.equal(req.mode, 'batch');
      assert.equal(req.events?.length, 50);
      assert.equal(req.events?.[0].eventName, 'EVENT.0');
      assert.equal(req.events?.[49].eventName, 'EVENT.49');
    });

    it('persists and restores scrollTop when authenticated, ignoring invalid values', () => {
      localStorage.setItem(TOKEN_STORAGE_KEY, 'active-token');
      localStorage.setItem(USER_STORAGE_KEY, '{"username":"analyst"}');

      saveExplorerSessionState({
        query: 'severity:Critical',
        timeRange: '24h',
        selectedIds: ['log-1', 'log-2'],
        scrollTop: 420,
      });

      const restored = loadExplorerSessionState();
      assert.deepEqual(restored, {
        query: 'severity:Critical',
        timeRange: '24h',
        selectedIds: ['log-1', 'log-2'],
        scrollTop: 420,
      });

      sessionStorage.setItem(
        EXPLORER_STATE_STORAGE_KEY,
        JSON.stringify({ query: '*', timeRange: '1h', selectedIds: [], scrollTop: -50 }),
      );
      assert.equal(loadExplorerSessionState()?.scrollTop, undefined);
    });

    it('isolates explorer snapshots on logout and refuses unauthenticated writes', () => {
      // Unauthenticated write is a no-op
      saveExplorerSessionState({
        query: 'secret-query',
        timeRange: '1h',
        selectedIds: ['log-9'],
        scrollTop: 100,
      });
      assert.equal(sessionStorage.getItem(EXPLORER_STATE_STORAGE_KEY), null);

      // Authenticated write succeeds, then clearAuthSessionStorage removes it
      localStorage.setItem(TOKEN_STORAGE_KEY, 'active-token');
      localStorage.setItem(USER_STORAGE_KEY, '{"username":"analyst"}');
      saveExplorerSessionState({
        query: 'auth-query',
        timeRange: '1h',
        selectedIds: ['log-1'],
        scrollTop: 250,
      });
      assert.ok(sessionStorage.getItem(EXPLORER_STATE_STORAGE_KEY) !== null);

      clearAuthSessionStorage(false);
      assert.equal(sessionStorage.getItem(EXPLORER_STATE_STORAGE_KEY), null);

      // Explicit clearExplorerSessionState also clears
      sessionStorage.setItem(EXPLORER_STATE_STORAGE_KEY, '{"query":"x","timeRange":"1h"}');
      clearExplorerSessionState();
      assert.equal(sessionStorage.getItem(EXPLORER_STATE_STORAGE_KEY), null);
    });
  });

  describe('AttackGraph display helpers', () => {
    it('truncates shortLabel at 16 Unicode code points without splitting emoji surrogate pairs or Thai text', () => {
      const exact16Emoji = '🔥'.repeat(16);
      assert.equal(shortLabel(exact16Emoji), exact16Emoji);

      const seventeenEmoji = '🔥'.repeat(17);
      const truncatedEmoji = shortLabel(seventeenEmoji);
      assert.equal(Array.from(truncatedEmoji).length, 16);
      assert.equal(truncatedEmoji, `${'🔥'.repeat(15)}…`);

      const seventeenThai = 'กขคงจฉชซฌญฎฏฐฑฒณดต';
      const truncatedThai = shortLabel(seventeenThai);
      assert.equal(Array.from(truncatedThai).length, 16);
      assert.equal(truncatedThai, 'กขคงจฉชซฌญฎฏฐฑฒ…');
    });

    it('clears effectiveSelectedId when filtering hides the selected node', () => {
      const visible = [{ id: 'node-a' }, { id: 'node-b' }];
      assert.equal(resolveEffectiveSelectedId('node-a', visible), 'node-a');
      assert.equal(resolveEffectiveSelectedId('node-hidden', visible), null);
      assert.equal(resolveEffectiveSelectedId(null, visible), null);
    });

    it('formats X/Y edges (Z raw) counts accurately', () => {
      assert.equal(formatGraphEdgeCounts(12, 12, 12), '12/12 edges');
      assert.equal(formatGraphEdgeCounts(60, 75, 120), '60/75 edges (120 raw)');
    });
  });

  describe('dateFormat 5-calendar & invalid timezone fallback', () => {
    it('formats timestamps across all 5 supported calendars', () => {
      const utcIso = '2026-12-06T10:15:30Z';
      const calendars: DisplayCalendar[] = ['Gregorian', 'Buddhist', 'Japanese', 'Islamic', 'Roc'];

      const outputs = new Map<DisplayCalendar, string>();
      for (const calendar of calendars) {
        const formatted = formatTimestamp(utcIso, {
          calendar,
          timeZone: 'Asia/Bangkok',
          locale: 'en',
        });
        assert.ok(formatted.includes('17:15:30'), `Expected 17:15:30 for ${calendar}, got ${formatted}`);
        outputs.set(calendar, formatted);
      }

      assert.ok(outputs.get('Gregorian')!.includes('2026'));
      assert.ok(outputs.get('Buddhist')!.includes('2569'));
      assert.ok(outputs.get('Roc')!.includes('115'));
    });

    it('falls back to UTC when given an invalid IANA timezone', () => {
      assert.equal(isValidIanaTimeZone('Mars/Olympus'), false);
      const formatted = formatTimestamp('2026-12-06T10:15:30Z', {
        calendar: 'Gregorian',
        timeZone: 'Mars/Olympus',
        locale: 'en',
      });
      assert.ok(formatted.includes('10:15:30'), `Expected UTC fallback 10:15:30, got ${formatted}`);

      setDisplayDateSettings({ displayCalendar: 'Gregorian', displayTimeZone: 'Invalid/Zone' });
      assert.equal(getDisplayDateSettings().displayTimeZone, 'UTC');
    });
  });

  describe('SonarCloud security & router guards', () => {
    it('strips trailing slashes in router.ts without regex backtracking', () => {
      assert.equal(parseTabFromPath('/explorer///'), 'explorer');
      assert.equal(parseTabFromPath('/'), 'radar');
      assert.equal(parseTabFromPath(''), 'radar');

      let pushedPath = '';
      Object.defineProperty(globalThis, 'window', {
        value: {
          location: { pathname: '/explorer///', search: '' },
          history: {
            pushState: (_s: unknown, _t: string, url: string) => {
              pushedPath = url;
            },
            replaceState: (_s: unknown, _t: string, url: string) => {
              pushedPath = url;
            },
          },
          dispatchEvent: () => true,
        },
        configurable: true,
      });
      navigateToTab('explorer');
      assert.equal(pushedPath, '');
      navigateToTab('rules');
      assert.equal(pushedPath, '/rules');
    });

    it('rejects non-/api/ URLs in endpointDepthApi.fetchJson and allows /api/ paths', async () => {
      await assert.rejects(() => fetchJson('https://evil.example/steal'), /Blocked non-API request path/);
      globalThis.fetch = (async () =>
        new Response(JSON.stringify({ ok: true }), { status: 200 })) as typeof fetch;
      const ok = await fetchJson<{ ok: boolean }>('/api/vulnerabilities/kev');
      assert.equal(ok.ok, true);
    });

    it('validates OAuth2 tokens in persistOAuth2Session and user profile in siemApi.getCurrentUser', async () => {
      assert.throws(
        () =>
          persistOAuth2Session({
            access_token: '',
            token_type: 'Bearer',
            expires_in: 3600,
          }),
        /Invalid access token/,
      );

      persistOAuth2Session({
        access_token: 'tok-valid',
        refresh_token: 'ref-valid',
        id_token: 'id-valid',
        token_type: 'Bearer',
        expires_in: 3600,
        user: { username: 'alice', fullName: 'Alice', role: 'Admin', permissions: [] },
      });
      assert.equal(localStorage.getItem(TOKEN_STORAGE_KEY), 'tok-valid');
      assert.equal(localStorage.getItem(REFRESH_TOKEN_STORAGE_KEY), 'ref-valid');

      // Rejected replacement refresh/id token must not overwrite or wipe existing refresh token
      assert.throws(
        () =>
          persistOAuth2Session({
            access_token: 'tok-new',
            refresh_token: 'bad token with spaces',
            token_type: 'Bearer',
            expires_in: 3600,
          }),
        /Invalid refresh token/,
      );
      assert.equal(localStorage.getItem(TOKEN_STORAGE_KEY), 'tok-valid');
      assert.equal(localStorage.getItem(REFRESH_TOKEN_STORAGE_KEY), 'ref-valid');

      const pkce = await generatePkcePair();
      assert.ok(pkce.codeChallenge.length > 0);
      assert.ok(!pkce.codeChallenge.includes('='));

      localStorage.setItem(TOKEN_STORAGE_KEY, 'tok-valid');
      globalThis.fetch = (async () =>
        new Response(
          JSON.stringify({ username: 'bob', fullName: 'Bob', role: 'SocAnalyst', permissions: [] }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        )) as typeof fetch;
      const me = await siemApi.getCurrentUser();
      assert.equal(me.username, 'bob');
      assert.ok(localStorage.getItem(USER_STORAGE_KEY)?.includes('bob'));

      // Legacy login path exercises validateStorageToken + persistSanitizedUserProfile
      globalThis.fetch = (async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.includes('/oauth2/')) {
          return new Response(JSON.stringify({ error: 'not_found' }), { status: 404 });
        }
        return new Response(
          JSON.stringify({
            token: 'legacy-tok-123',
            user: { username: 'carol', fullName: 'Carol', role: 'Admin', permissions: [] },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }) as typeof fetch;
      const loginRes = await siemApi.login('carol', 'Pass!123');
      assert.equal(loginRes.authFlow, 'legacy_password');
      assert.equal(localStorage.getItem(TOKEN_STORAGE_KEY), 'legacy-tok-123');
      assert.ok(localStorage.getItem(USER_STORAGE_KEY)?.includes('carol'));
    });

    it('preserves federated usernames including emoji and clears stale profile when session user is absent', () => {
      persistOAuth2Session({
        access_token: 'tok-emoji',
        token_type: 'Bearer',
        expires_in: 3600,
        user: { username: 'federated🦊+user@corp.example', fullName: 'Fed User', role: 'Viewer', department: 'SOC' },
      });
      const stored = JSON.parse(localStorage.getItem(USER_STORAGE_KEY) || '{}') as { username?: string };
      assert.equal(stored.username, 'federated🦊+user@corp.example');

      persistOAuth2Session({
        access_token: 'tok-no-user',
        token_type: 'Bearer',
        expires_in: 3600,
      });
      assert.equal(localStorage.getItem(USER_STORAGE_KEY), null);
    });

    it('parses hex colors cleanly in adjustHexBrightness', () => {
      assert.equal(adjustHexBrightness('#102030', 16), '#203040');
      assert.equal(adjustHexBrightness('invalid', 16), 'invalid');
    });
  });
});
