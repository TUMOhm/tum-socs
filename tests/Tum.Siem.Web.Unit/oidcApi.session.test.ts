// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import assert from 'node:assert/strict';
import { afterEach, beforeEach, describe, it } from 'node:test';
import {
  AUTH_EXPIRED_EVENT,
  authorizedFetch,
  clearAuthSessionStorage,
  REFRESH_TOKEN_STORAGE_KEY,
  TOKEN_STORAGE_KEY,
  tryRefreshAccessToken,
  USER_STORAGE_KEY,
} from '../../Tum.Siem.Web/src/api/oidcApi.ts';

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

describe('authorizedFetch and session expiration handling', () => {
  const originalFetch = globalThis.fetch;
  const originalLocalStorage = globalThis.localStorage;
  const originalWindow = globalThis.window;

  let dispatchedEvents: string[] = [];

  beforeEach(() => {
    dispatchedEvents = [];
    const storage = createMemoryStorage();
    Object.defineProperty(globalThis, 'localStorage', {
      value: storage,
      configurable: true,
    });
    Object.defineProperty(globalThis, 'window', {
      value: {
        dispatchEvent: (ev: { type: string }) => {
          dispatchedEvents.push(ev.type);
          return true;
        },
      },
      configurable: true,
    });
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    Object.defineProperty(globalThis, 'localStorage', {
      value: originalLocalStorage,
      configurable: true,
    });
    Object.defineProperty(globalThis, 'window', {
      value: originalWindow,
      configurable: true,
    });
  });

  it('passes through 200 responses with stored Bearer token without refreshing', async () => {
    localStorage.setItem(TOKEN_STORAGE_KEY, 'access-1');
    let seenAuth = '';
    globalThis.fetch = (async (_url, init) => {
      seenAuth = new Headers(init?.headers).get('Authorization') ?? '';
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    }) as typeof fetch;

    const res = await authorizedFetch('/api/dashboard/summary');
    assert.equal(res.status, 200);
    assert.equal(seenAuth, 'Bearer access-1');
    assert.deepEqual(dispatchedEvents, []);
  });

  it('deduplicates concurrent 401 refresh calls and retries with new token', async () => {
    localStorage.setItem(TOKEN_STORAGE_KEY, 'expired-access');
    localStorage.setItem(REFRESH_TOKEN_STORAGE_KEY, 'refresh-1');
    localStorage.setItem(USER_STORAGE_KEY, '{"username":"admin"}');

    let refreshCalls = 0;
    globalThis.fetch = (async (url, init) => {
      if (url === '/oauth2/token') {
        refreshCalls += 1;
        return new Response(
          JSON.stringify({
            access_token: 'fresh-access',
            refresh_token: 'refresh-2',
            token_type: 'Bearer',
            expires_in: 3600,
            user: { username: 'admin', role: 'Administrator', permissions: [] },
          }),
          { status: 200 }
        );
      }
      const auth = new Headers(init?.headers).get('Authorization');
      if (auth === 'Bearer fresh-access') {
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      return new Response(JSON.stringify({ title: 'Unauthorized' }), { status: 401 });
    }) as typeof fetch;

    const [r1, r2, r3] = await Promise.all([
      authorizedFetch('/api/dashboard/summary'),
      authorizedFetch('/api/logs/live'),
      authorizedFetch('/api/dashboard/attack-graph'),
    ]);

    assert.equal(refreshCalls, 1);
    assert.equal(r1.status, 200);
    assert.equal(r2.status, 200);
    assert.equal(r3.status, 200);
    assert.equal(localStorage.getItem(TOKEN_STORAGE_KEY), 'fresh-access');
    assert.deepEqual(dispatchedEvents, []);
  });

  it('clears storage and dispatches AUTH_EXPIRED_EVENT when 401 occurs without a refresh token', async () => {
    localStorage.setItem(TOKEN_STORAGE_KEY, 'expired-access');
    localStorage.setItem(USER_STORAGE_KEY, '{"username":"admin"}');

    globalThis.fetch = (async () =>
      new Response(JSON.stringify({ title: 'Unauthorized' }), { status: 401 })) as typeof fetch;

    const res = await authorizedFetch('/api/dashboard/summary');
    assert.equal(res.status, 401);
    assert.equal(localStorage.getItem(TOKEN_STORAGE_KEY), null);
    assert.equal(localStorage.getItem(USER_STORAGE_KEY), null);
    assert.deepEqual(dispatchedEvents, [AUTH_EXPIRED_EVENT]);
  });

  it('does not re-persist tokens if logout clears the session while refresh is in flight', async () => {
    localStorage.setItem(TOKEN_STORAGE_KEY, 'expired-access');
    localStorage.setItem(REFRESH_TOKEN_STORAGE_KEY, 'refresh-1');

    globalThis.fetch = (async (url) => {
      if (url === '/oauth2/token') {
        // Simulate logout clearing the session mid-flight
        clearAuthSessionStorage(false);
        return new Response(
          JSON.stringify({
            access_token: 'late-access',
            refresh_token: 'late-refresh',
            token_type: 'Bearer',
            expires_in: 3600,
            user: { username: 'admin', role: 'Administrator', permissions: [] },
          }),
          { status: 200 }
        );
      }
      return new Response('{}', { status: 401 });
    }) as typeof fetch;

    const token = await tryRefreshAccessToken();
    assert.equal(token, null);
    assert.equal(localStorage.getItem(TOKEN_STORAGE_KEY), null);
    assert.equal(localStorage.getItem(REFRESH_TOKEN_STORAGE_KEY), null);
  });
});
