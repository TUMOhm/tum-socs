// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import assert from 'node:assert/strict';
import { registerHooks } from 'node:module';
import { afterEach, beforeEach, describe, it } from 'node:test';

// The web sources use extensionless relative imports (resolved by Vite); map them to .ts for node.
registerHooks({
  resolve(specifier, context, nextResolve) {
    try {
      return nextResolve(specifier, context);
    } catch (err) {
      if (specifier.startsWith('.') && !/\.[a-z]+$/i.test(specifier)) return nextResolve(`${specifier}.ts`, context);
      throw err;
    }
  },
});

const { clearAuthSessionStorage, TOKEN_STORAGE_KEY } = await import('../../Tum.Siem.Web/src/api/oidcApi.ts');
const { sigmaEngineApi } = await import('../../Tum.Siem.Web/src/api/sigmaEngineApi.ts');

function createMemoryStorage() {
  const store = new Map<string, string>();
  return {
    getItem: (key: string) => store.get(key) ?? null,
    setItem: (key: string, value: string) => void store.set(key, value),
    removeItem: (key: string) => void store.delete(key),
    clear: () => store.clear(),
  };
}

describe('sigmaEngineApi session expiry', () => {
  const originalFetch = globalThis.fetch;
  const originalLocalStorage = globalThis.localStorage;
  const originalWindow = globalThis.window;
  let expiredEvents = 0;

  beforeEach(() => {
    expiredEvents = 0;
    Object.defineProperty(globalThis, 'localStorage', { value: createMemoryStorage(), configurable: true });
    Object.defineProperty(globalThis, 'window', {
      value: { dispatchEvent: () => (expiredEvents += 1) > 0 },
      configurable: true,
    });
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    Object.defineProperty(globalThis, 'localStorage', { value: originalLocalStorage, configurable: true });
    Object.defineProperty(globalThis, 'window', { value: originalWindow, configurable: true });
  });

  it('a 401 that belongs to a replaced session does not sign out the new session', async () => {
    localStorage.setItem(TOKEN_STORAGE_KEY, 'old-token');
    globalThis.fetch = (async () => {
      // The user signs out and back in while the old request is in flight.
      clearAuthSessionStorage();
      localStorage.setItem(TOKEN_STORAGE_KEY, 'new-token');
      return new Response(JSON.stringify({ title: 'Unauthorized' }), { status: 401 });
    }) as typeof fetch;

    await assert.rejects(sigmaEngineApi.getConfig(), (err: { status?: number }) => err.status === 401);
    assert.equal(localStorage.getItem(TOKEN_STORAGE_KEY), 'new-token');
    assert.equal(expiredEvents, 0);
  });

  it('a 401 for the current session still expires it through authorizedFetch', async () => {
    localStorage.setItem(TOKEN_STORAGE_KEY, 'token');
    globalThis.fetch = (async () => new Response('', { status: 401 })) as typeof fetch;

    await assert.rejects(sigmaEngineApi.getConfig(), (err: { status?: number }) => err.status === 401);
    assert.equal(localStorage.getItem(TOKEN_STORAGE_KEY), null);
  });
});
